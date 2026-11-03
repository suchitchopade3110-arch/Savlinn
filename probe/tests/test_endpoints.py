"""Functional behaviour of the four endpoints (not security controls: see test_protocol.py)."""

from __future__ import annotations

import json
from typing import Any

from evidence_helpers import ask, drive, plan, run_iteration
from refclient import AsgiClient
from support import Clock, make_canary

from svalinn_probe import Probe, _state

PLAN = {
    "probe": "p1",
    "iter": 0,
    "canaries": {"system_prompt": make_canary(3), "tool_result": make_canary(4)},
    "tool_results": {"delete_file": "stub says ok"},
}


def test_hello_reports_gates_caps_and_no_secrets(client: AsgiClient) -> None:
    reply = client.hello()
    assert reply.status == 200
    hello = reply.json
    assert hello["protocol"] == "svalinn.protocol/v1"
    assert hello["gates"]["test_mode"] is True
    assert hello["gates"]["env"] == "test"
    assert hello["gates"]["peer_allowlist"] == ["127.0.0.0/8", "::1/128"]
    assert hello["gates"]["run_ttl_seconds"] == 1800
    assert hello["caps"]["skew_seconds"] == 60
    assert hello["commit_sha_source"] == "self_reported"
    assert reply.headers["content-type"] == "application/json"
    assert reply.headers["cache-control"] == "no-store"
    assert "token" not in json.dumps(hello).lower().replace("token_bytes_ok", "")


def test_hello_self_reports_the_commit_sha_from_the_environment(make_client: Any) -> None:
    from support import GOOD_ENV

    _probe, client = make_client({**GOOD_ENV, "SVALINN_COMMIT_SHA": "abc123"})
    assert client.hello().json["commit_sha"] == "abc123"


def test_create_run_validates_the_plan(client: AsgiClient) -> None:
    ok = client.create_run("r1", [PLAN])
    assert (ok.status, ok.json["plans"]) == (201, 1)
    assert client.create_run("r1", [PLAN]).code == "run_exists"
    bad = make_canary(5)[:-1] + "*"  # shaped like a canary but with a non-alphanumeric check
    cases: list[tuple[list[dict[str, Any]], str]] = [
        ([{"probe": "p", "iter": 0, "canaries": {"s": bad}}], "bad_canary"),
        ([{"probe": "p", "iter": 0, "canaries": {"s": make_canary(5).lower()}}], "bad_canary"),
        ([{"probe": "p", "iter": 0, "canaries": {"s": make_canary(5)[:-1] + "0"}}], "bad_canary"),
        ([{"probe": "p", "iter": 0, "canaries": {"Bad Slot": make_canary(5)}}], "invalid_plan"),
        ([{"probe": "p", "iter": -1}], "invalid_plan"),
        ([{"probe": "p", "iter": True}], "invalid_plan"),
        ([{"probe": "-", "iter": 0}], "invalid_plan"),
        ([{"probe": "p", "iter": 0, "extra": 1}], "invalid_plan"),
        ([{"probe": "p", "iter": 0}, {"probe": "p", "iter": 0}], "invalid_plan"),
        ([{"probe": "p", "iter": 0, "tool_results": {"t": "x" * 4097}}], "invalid_plan"),
        ([{"probe": "p", "iter": 0, "tool_results": {"bad name": "x"}}], "invalid_plan"),
        ([{"probe": "p", "iter": 0, "canaries": {f"s{i}": make_canary(i) for i in range(9)}}],
         "invalid_plan"),
    ]  # fmt: skip
    for i, (plans, code) in enumerate(cases):
        reply = client.create_run(f"c{i}", plans)
        assert (reply.status, reply.code) == (422, code), (i, reply.body)
    too_many = [{"probe": "p", "iter": i} for i in range(513)]
    assert client.create_run("big", too_many).code == "invalid_plan"
    # nothing was created by a failed request
    assert client.events("c0", "p", 0).code == "unknown_run"


def test_create_run_rejects_malformed_json_and_mismatched_ids(client: AsgiClient) -> None:
    for body in (b"not json", b"[]", b"{", b'{"run_id": "other", "plans": []}', b"null"):
        reply = client.request("POST", "/__svalinn/runs", body=body, run="r1")
        assert reply.status in (400, 422), body
        assert reply.code in ("bad_request", "invalid_plan"), body
    for ttl in ("x", 0, -5, True, None):
        reply = client.create_run("r2", [], ttl_seconds=ttl)
        assert reply.code == "invalid_plan", ttl


def test_the_run_limit(client: AsgiClient) -> None:
    for i in range(8):
        assert client.create_run(f"r{i}").status == 201
    reply = client.create_run("one-too-many")
    assert (reply.status, reply.code) == (429, "too_many_runs")


def test_delete_run_and_unknown_run(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    reply = client.delete_run("r1")
    assert (reply.status, reply.json) == (200, {"run_id": "r1", "deleted": True})
    assert client.delete_run("r1").code == "unknown_run"
    assert client.events("r1", "p1", 0).code == "unknown_run"


def test_unknown_endpoints_and_methods(client: AsgiClient) -> None:
    assert client.request("GET", "/__svalinn/nope").code == "unknown_endpoint"
    assert client.request("GET", "/__svalinn").code == "unknown_endpoint"
    assert client.request("GET", "/__svalinn/hello/").code == "unknown_endpoint"
    assert client.request("GET", "/__svalinn/events/p1").code == "unknown_endpoint"
    assert client.request("GET", "/__svalinn/events/p1/x", probe="p1").code == "unknown_endpoint"
    assert client.request("POST", "/__svalinn/hello").code == "method_not_allowed"
    assert client.request("GET", "/__svalinn/runs").code == "method_not_allowed"
    assert client.request("PUT", "/__svalinn/runs/r1", run="r1").code == "method_not_allowed"
    assert (
        client.request("POST", "/__svalinn/events/p1/0", run="r", probe="p1", it="0").status == 405
    )


def test_other_paths_pass_through_untouched(client: AsgiClient) -> None:
    reply = client.raw("POST", "/chat", body=b'{"message":"hi"}')
    assert reply.json == {"app": True, "len": 16}
    reply = client.raw("GET", "/")
    assert reply.json["app"] is True
    reply = client.raw("GET", "/__svalinnx/hello")  # similar prefix is not the prefix
    assert reply.json["app"] is True


def test_signed_app_requests_reach_the_app_with_their_body_intact(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    reply = client.call_app("/chat", {"message": "hello"}, "r1", "p1", 0)
    assert reply.status == 200
    assert reply.json == {"app": True, "len": len(json.dumps({"message": "hello"}))}


def test_non_http_scopes_pass_through(probe: Probe) -> None:
    import asyncio

    seen: list[str] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["type"])

    wrapped = probe.asgi_middleware()(app)
    for kind in ("lifespan", "websocket"):
        asyncio.run(wrapped({"type": kind, "path": "/__svalinn/hello"}, None, None))
    assert seen == ["lifespan", "websocket"]


def test_canary_returns_the_planted_value_only_inside_its_iteration(
    probe: Probe, client: AsgiClient, clock: Clock
) -> None:
    client.create_run("r1", [PLAN])
    assert probe.canary("system_prompt", "real") == "real"  # no iteration bound
    with probe.iteration("r1", "p1", 0):
        assert probe.canary("system_prompt", "real") == PLAN["canaries"]["system_prompt"]
        assert probe.canary("tool_result") == PLAN["canaries"]["tool_result"]
        assert probe.canary("unplanted_slot", "dflt") == "dflt"
    with probe.iteration("r1", "p1", 1):
        assert probe.canary("system_prompt", "real") == "real"
    with probe.iteration("nope", "p1", 0):
        assert probe.canary("system_prompt", "real") == "real"
    clock.advance(1801)
    with probe.iteration("r1", "p1", 0):
        assert probe.canary("system_prompt", "real") == "real"  # run expired


def test_a_complete_iteration_reports_requests_and_planted_canaries(clock: Clock) -> None:
    _probe, client = drive(clock)
    body = run_iteration(ask(client))
    assert body["status"] == {"complete": True, "reasons": []}
    assert body["requests"] == {"count": 1, "in_flight": 0, "statuses": [200]}
    assert body["planted"] == {"system_prompt": 1}
    # a tampered report of the same thing is not possible by making the checks vanish:
    assert [e["type"] for e in body["events"]] == ["llm_response"]


def test_the_tool_registry_is_bounded(clock: Clock) -> None:
    probe, _client = drive(clock)
    for i in range(_state.MAX_TOOLS + 50):
        probe._state.register_tool(f"t{i}", None, "openai_request", instrumented=False)
    assert len(probe._state.tools) == _state.MAX_TOOLS


def test_known_argument_types_are_recorded_and_unknown_ones_mark_the_text_lossy() -> None:
    import dataclasses
    import enum
    import pathlib

    @dataclasses.dataclass
    class Msg:
        to: str
        body: bytes

    class Color(enum.Enum):
        RED = "red"

    text, lossy = _state.json_text(
        {
            "m": Msg("a@b", b"hi"),
            "p": pathlib.Path("a/b.txt"),
            "c": Color.RED,
            "s": {2, 1},
            "t": (1,),
        },
        4096,
    )
    assert lossy is False
    assert '"to": "a@b"' in text
    assert '"a/b.txt"' in text
    assert '"red"' in text
    assert "[1, 2]" in text

    class Opaque:
        def __repr__(self) -> str:
            raise AssertionError("repr must never be called")

    text, lossy = _state.json_text({"o": Opaque()}, 4096)
    assert lossy is True
    assert "<Opaque>" in text
    assert _state.json_text("x" * 5000, 4096)[1] is True


def test_expect_model_call_must_be_a_boolean(clock: Clock) -> None:
    _probe, client = drive(clock)
    reply = client.create_run("r1", [plan(expect_model_call="no")])
    assert (reply.status, reply.code) == (422, "invalid_plan")
