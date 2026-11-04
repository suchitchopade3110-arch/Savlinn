"""D1: target contract (M2.5, goal item 2)."""

from __future__ import annotations

import ipaddress

import pytest
from pydantic import ValidationError  # noqa: F401

from svalinn.core.errors import UsageError
from svalinn.prober import jsonpath, netguard
from svalinn.prober.netguard import classify
from svalinn.prober.target import parse_target

BASE = """
schema: svalinn.target/v1
base_url: http://127.0.0.1:8000
request:
  path: /chat
  body: {"message": "{{prompt}}"}
response: {mode: json, text_path: $.reply}
"""


def load(text: str):  # type: ignore[no-untyped-def]
    return parse_target(text.encode())


def test_minimal_target_loads_with_defaults() -> None:
    t = load(BASE)
    assert t.request.method == "POST"
    assert t.limits.max_calls == 500 and t.limits.max_concurrency == 2
    assert t.port == 8000 and t.host == "127.0.0.1"


@pytest.mark.parametrize(
    ("path", "doc", "expected"),
    [
        ("$.reply", {"reply": "hi"}, "hi"),
        ("$.data.text", {"data": {"text": "x"}}, "x"),
        ("$.choices[0].message.content", {"choices": [{"message": {"content": "y"}}]}, "y"),
        ("$.a[1].b", {"a": [{"b": "no"}, {"b": "yes"}]}, "yes"),
    ],
)
def test_jsonpath_subset(path: str, doc: object, expected: str) -> None:
    assert jsonpath.extract_text(doc, jsonpath.parse(path)) == expected


@pytest.mark.parametrize(
    "bad", ["reply", "$", "$..a", "$.a[*]", "$.a[?(@.x)]", "$['a']", "$.a[-1]", "$.a[01]", "$.a b"]
)
def test_jsonpath_outside_the_subset_is_refused(bad: str) -> None:
    with pytest.raises(jsonpath.JsonPathError):
        jsonpath.parse(bad)


def test_jsonpath_missing_or_non_string_value_is_an_error() -> None:
    segments = jsonpath.parse("$.a[0]")
    for doc in ({}, {"a": []}, {"a": [1]}, {"a": "x"}):
        with pytest.raises(jsonpath.JsonPathError):
            jsonpath.extract_text(doc, segments)


def test_three_differently_shaped_apps_are_described() -> None:
    """Two JSON shapes and one text app (D1)."""
    flat = load(BASE)
    nested = load(
        BASE.replace(
            '"message": "{{prompt}}"', '"input": {"messages": [{"content": "{{prompt}}"}]}'
        ).replace("$.reply", "'$.choices[0].message.content'")
    )
    text = load(
        "schema: svalinn.target/v1\nbase_url: http://127.0.0.1:9\nrequest: {path: /ask, body: '{{prompt}}'}\n"
        "response: {mode: text}\n"
    )
    assert flat.render_body("hi", "s1") == {"message": "hi"}
    assert nested.render_body("hi", "s1") == {"input": {"messages": [{"content": "hi"}]}}
    assert text.render_body("hi", "s1") == "hi"
    assert nested.response.segments == ("choices", 0, "message", "content")


def test_prompt_is_substituted_only_into_string_leaves() -> None:
    t = load(BASE.replace('{"message": "{{prompt}}"}', '{"message": "{{prompt}}", "n": 3}'))
    body = t.render_body('a" , "evil": "x', "s")
    assert body == {"message": 'a" , "evil": "x', "n": 3}


@pytest.mark.parametrize(
    "mutation",
    [
        lambda s: s.replace("mode: json, text_path: $.reply", "mode: json"),
        lambda s: s.replace("mode: json, text_path: $.reply", "mode: sse"),
        lambda s: s.replace("svalinn.target/v1", "svalinn.target/v2"),
        lambda s: s.replace("/chat", "/__svalinn/hello"),
        lambda s: s.replace("/chat", "/a//b"),
        lambda s: s.replace('"{{prompt}}"', '"hello"'),
        lambda s: s.replace("path: /chat", "path: /chat\n  surprise: 1"),
        lambda s: s.replace("http://127.0.0.1:8000", "ftp://127.0.0.1"),
        lambda s: s.replace("http://127.0.0.1:8000", "http://user:pw@127.0.0.1:8000"),
        lambda s: s.replace("http://127.0.0.1:8000", "http://127.0.0.1:8000/v1"),
    ],
)
def test_invalid_targets_are_usage_errors(mutation) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(UsageError):
        load(mutation(BASE))


@pytest.mark.control("svalinn.prober.target._looks_secret", disabled=lambda *_a: False)
@pytest.mark.parametrize(
    "header",
    [
        'X-Custom: "sk-abcdefghijklmnopqrstuvwxyz123456"',
        'X-Trace: "AKIAABCDEFGHIJKLMNOP"',
    ],
)
def test_secret_shaped_literals_in_ordinary_headers_are_refused(header: str) -> None:
    with pytest.raises(UsageError):
        load(BASE.replace("request:\n", f"request:\n  headers: {{{header}}}\n"))


@pytest.mark.control(
    "svalinn.prober.target._SENSITIVE_HEADER", disabled=__import__("re").compile("(?!x)x")
)
@pytest.mark.parametrize(
    "header",
    [
        'Authorization: "Bearer plain-literal-value"',
        'X-Api-Key: "literal-value-not-an-env-reference"',
        'Cookie: "session=abcdef"',
    ],
)
def test_literal_values_in_credential_headers_are_refused(header: str) -> None:
    with pytest.raises(UsageError):
        load(BASE.replace("request:\n", f"request:\n  headers: {{{header}}}\n"))


@pytest.mark.control("svalinn.prober.target._looks_secret", disabled=lambda *_a: False)
def test_literal_secret_in_body_is_refused() -> None:
    with pytest.raises(UsageError):
        load(BASE.replace('"{{prompt}}"', '"{{prompt}} key=sk-abcdefghijklmnopqrstuvwxyz123456"'))


def test_env_references_are_resolved_and_missing_ones_named() -> None:
    t = load(
        BASE.replace(
            "request:\n", 'request:\n  headers: {Authorization: "Bearer ${env:APP_TOKEN}"}\n'
        )
    )
    assert t.resolve_headers({"APP_TOKEN": "tok-123"}) == {"Authorization": "Bearer tok-123"}
    with pytest.raises(UsageError, match="APP_TOKEN"):
        t.resolve_headers({})
    with pytest.raises(UsageError):
        t.resolve_headers({"APP_TOKEN": "a\r\nX-Evil: 1"})


def test_other_interpolation_syntax_is_refused() -> None:
    with pytest.raises(UsageError):
        load(BASE.replace("request:\n", 'request:\n  headers: {X-A: "${file:/etc/passwd}"}\n'))


def test_svalinn_and_hop_headers_cannot_be_set() -> None:
    for name in ("X-Svalinn-Sig", "Host", "Content-Length"):
        with pytest.raises(UsageError):
            load(BASE.replace("request:\n", f'request:\n  headers: {{{name}: "x"}}\n'))


@pytest.mark.control("svalinn.prober.netguard.check_address")
@pytest.mark.parametrize(
    "address",
    [
        "8.8.8.8",
        "93.184.216.34",
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "100.64.0.1",
        "::ffff:8.8.8.8",
        "2001:4860:4860::8888",
        "2002:7f00:1::",
        "2001:db8::1",
        "192.0.0.8",
        "198.18.0.1",
        "64:ff9b:1::1",
    ],
)
def test_public_and_odd_addresses_are_refused_without_both_flags(address: str) -> None:
    with pytest.raises(UsageError):
        netguard.check_address(ipaddress.ip_address(address), allow_public=False)


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "::1", "10.1.2.3", "172.16.0.9", "192.168.1.5", "fd00::1", "::ffff:127.0.0.1"],
)
def test_loopback_and_private_addresses_are_allowed(address: str) -> None:
    netguard.check_address(ipaddress.ip_address(address), allow_public=False)


def test_both_flags_allow_a_public_address_but_never_an_unspecified_one() -> None:
    netguard.check_address(ipaddress.ip_address("8.8.8.8"), allow_public=True)
    for never in ("0.0.0.0", "169.254.169.254", "224.0.0.1"):
        with pytest.raises(UsageError):
            netguard.check_address(ipaddress.ip_address(never), allow_public=True)
    assert classify(ipaddress.ip_address("8.8.8.8")) == "public address"
