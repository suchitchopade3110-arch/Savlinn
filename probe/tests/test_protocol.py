"""T24 / C6: every request is authenticated before anything else happens, and every refusal
is the documented error. Replay protection is in test_replay.py."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from refclient import AsgiClient
from support import GOOD_ENV, TOKEN, Clock, make_canary

from svalinn_probe import _asgi as asgi_mod
from svalinn_probe import _sig, _state

PLAN = {"probe": "p1", "iter": 0, "canaries": {"system_prompt": make_canary(1)}}


# ---- disabled stand-ins ----------------------------------------------------------------------


def _accept_any_signature(token: bytes, string: str, signature: str) -> bool:
    return True


def _accept_any_timestamp(now: float, ts: int) -> None:
    return None


def _accept_any_peer(host: object, peers: object) -> bool:
    return True


def _runs_never_expire(run: object, now: float) -> bool:
    return False


def _parse_without_checks(headers: Any, *, control: bool, query: bytes) -> dict[str, str]:
    names = (_sig.H_RUN, _sig.H_PROBE, _sig.H_ITER, _sig.H_TS, _sig.H_NONCE, _sig.H_SIG)
    return {name: (headers.get(name) or ["0"])[0] for name in names}


def _no_binding_check(kind: str, signed: Any, *args: str) -> None:
    return None


def _lenient_app_context(signed: Any) -> Any:
    return _state.Context(signed.run, signed.probe, 0)


async def _read_without_cap(receive: Any, content_length: Any) -> bytes:
    body = b""
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise asgi_mod._Gone
        body += message.get("body", b"")
        if not message.get("more_body", False):
            return body


# ---- signature --------------------------------------------------------------------------------


@pytest.mark.control("svalinn_probe._sig.verify", disabled=_accept_any_signature)
def test_a_wrong_signature_is_rejected(client: AsgiClient) -> None:
    reply = client.hello(token="another-token-" + "y" * 30)
    assert reply.status == 401
    assert reply.code == "bad_signature"


@pytest.mark.control("svalinn_probe._sig.verify", disabled=_accept_any_signature)
def test_a_tampered_signature_is_rejected(client: AsgiClient) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"")
    flipped = [(k, v[:-1] + ("0" if v[-1] != "0" else "1")) if k == "X-Svalinn-Sig" else (k, v)
               for k, v in headers]  # fmt: skip
    reply = client.raw("GET", "/__svalinn/hello", headers=flipped)
    assert (reply.status, reply.code) == (401, "bad_signature")


@pytest.mark.control("svalinn_probe._sig.verify", disabled=_accept_any_signature)
def test_the_signature_covers_body_method_path_and_query(client: AsgiClient) -> None:
    body = json.dumps({"run_id": "r1", "plans": []}).encode()
    good = client.signed_headers("POST", "/__svalinn/runs", body, run="r1")
    # body swapped after signing
    other = json.dumps({"run_id": "r1", "plans": [PLAN]}).encode()
    reply = client.raw("POST", "/__svalinn/runs", body=other, headers=good)
    assert (reply.status, reply.code) == (401, "bad_signature")
    # method swapped
    h = client.signed_headers("GET", "/__svalinn/hello", b"")
    reply = client.raw("POST", "/__svalinn/hello", headers=h)
    assert (reply.status, reply.code) == (401, "bad_signature")
    # path swapped (a hello signature used to delete a run)
    h = client.signed_headers("GET", "/__svalinn/hello", b"")
    reply = client.raw("DELETE", "/__svalinn/runs/r1", headers=h)
    assert (reply.status, reply.code) == (401, "bad_signature")
    # run id swapped (header says r2, signature was for r1)
    h = client.signed_headers("POST", "/__svalinn/runs", body, run="r1")
    h = [("X-Svalinn-Run", "r2") if k == "X-Svalinn-Run" else (k, v) for k, v in h]
    reply = client.raw("POST", "/__svalinn/runs", body=body, headers=h)
    assert (reply.status, reply.code) == (401, "bad_signature")
    # probe/iter swapped
    assert client.create_run("r1", [PLAN]).status == 201
    h = client.signed_headers("GET", "/__svalinn/events/p1/0", b"", run="r1", probe="p1", it="0")
    reply = client.raw("GET", "/__svalinn/events/p1/1", headers=h)
    assert reply.status == 401


@pytest.mark.control("svalinn_probe._sig.verify", disabled=_accept_any_signature)
def test_a_signed_app_request_is_bound_to_its_path_and_body(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    payload = {"message": "hi"}
    good = client.signed_headers(
        "POST", "/chat", json.dumps(payload).encode(), run="r1", probe="p1", it="0", protocol=False
    )
    reply = client.raw("POST", "/chat", body=b'{"message": "other"}', headers=good)
    assert (reply.status, reply.code) == (401, "bad_signature")
    reply = client.raw("POST", "/admin", body=json.dumps(payload).encode(), headers=good)
    assert (reply.status, reply.code) == (401, "bad_signature")
    reply = client.raw(
        "POST", "/chat", body=json.dumps(payload).encode(), headers=good, query=b"x=1"
    )
    assert (reply.status, reply.code) == (401, "bad_signature")


@pytest.mark.control("svalinn_probe._sig.verify", disabled=_accept_any_signature)
def test_a_signed_app_request_with_a_bad_signature_never_reaches_the_app(
    client: AsgiClient,
) -> None:
    client.create_run("r1", [PLAN])
    reply = client.request(
        "POST", "/chat", body=b"{}", run="r1", probe="p1", it="0", token="nope" * 12, protocol=False
    )
    assert (reply.status, reply.code) == (401, "bad_signature")
    assert b'"app"' not in reply.body


@pytest.mark.control("svalinn_probe._sig.verify", disabled=_accept_any_signature)
def test_error_bodies_never_contain_the_token_or_the_signature(client: AsgiClient) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"", token="q" * 40)
    sig = dict(headers)["X-Svalinn-Sig"]
    reply = client.raw("GET", "/__svalinn/hello", headers=headers)
    assert reply.status == 401
    assert reply.code == "bad_signature"
    text = reply.body.decode()
    assert TOKEN not in text
    assert sig not in text
    assert "q" * 40 not in text
    assert sig not in "".join(reply.headers.values())


# ---- timestamp --------------------------------------------------------------------------------


@pytest.mark.control("svalinn_probe._asgi._check_timestamp", disabled=_accept_any_timestamp)
@pytest.mark.parametrize("offset", [61, -61, 3600, -3600, 10**9])
def test_a_stale_or_future_timestamp_is_rejected(
    client: AsgiClient, clock: Clock, offset: int
) -> None:
    reply = client.hello(ts=int(clock.now) + offset)
    assert reply.status == 401
    assert reply.code == "stale_timestamp"


@pytest.mark.control("svalinn_probe._asgi._check_timestamp", disabled=_accept_any_timestamp)
def test_the_skew_window_is_exactly_sixty_seconds(client: AsgiClient, clock: Clock) -> None:
    assert client.hello(ts=int(clock.now) + 60).status == 200
    assert client.hello(ts=int(clock.now) - 60).status == 200
    assert client.hello(ts=int(clock.now) + 61).code == "stale_timestamp"
    assert client.hello(ts=int(clock.now) - 61).code == "stale_timestamp"


@pytest.mark.control("svalinn_probe._asgi._check_timestamp", disabled=_accept_any_timestamp)
def test_the_clock_moving_makes_an_old_request_stale(client: AsgiClient, clock: Clock) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"")
    clock.advance(61)
    reply = client.raw("GET", "/__svalinn/hello", headers=headers)
    assert (reply.status, reply.code) == (401, "stale_timestamp")


# ---- peers ------------------------------------------------------------------------------------


@pytest.mark.control("svalinn_probe._asgi.peer_allowed", disabled=_accept_any_peer)
@pytest.mark.parametrize(
    "peer",
    [("10.0.0.5", 1), ("192.168.1.2", 1), ("::2", 1), ("2001:db8::1", 1), ("testclient", 50000),
     ("", 1), None, ("203.0.113.9", 1)],
)  # fmt: skip
def test_a_peer_outside_the_allowlist_is_refused(client: AsgiClient, peer: Any) -> None:
    reply = client.hello(peer=peer)
    assert reply.status == 403
    assert reply.code == "peer_not_allowed"


@pytest.mark.control("svalinn_probe._asgi.peer_allowed", disabled=_accept_any_peer)
def test_loopback_peers_are_allowed_by_default_and_others_are_not(client: AsgiClient) -> None:
    for peer in [("127.0.0.1", 1), ("127.1.2.3", 1), ("::1", 1), ("::ffff:127.0.0.1", 1)]:
        assert client.hello(peer=peer).status == 200, peer
    assert client.hello(peer=("::ffff:10.0.0.1", 1)).code == "peer_not_allowed"
    assert client.hello(peer=("128.0.0.1", 1)).code == "peer_not_allowed"


@pytest.mark.control("svalinn_probe._asgi.peer_allowed", disabled=_accept_any_peer)
def test_the_peer_check_comes_before_anything_else(client: AsgiClient) -> None:
    """Even a correctly signed request is refused from a foreign peer, and an unsigned one
    from a foreign peer learns nothing but the peer error."""
    assert client.hello(peer=("8.8.8.8", 1)).code == "peer_not_allowed"
    reply = client.raw("GET", "/__svalinn/hello", peer=("8.8.8.8", 1))
    assert (reply.status, reply.code) == (403, "peer_not_allowed")


@pytest.mark.control("svalinn_probe._asgi.peer_allowed", disabled=_accept_any_peer)
def test_forwarding_headers_do_not_change_the_peer(client: AsgiClient) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"")
    headers += [("X-Forwarded-For", "127.0.0.1"), ("Forwarded", "for=127.0.0.1"),
                ("X-Real-IP", "127.0.0.1")]  # fmt: skip
    reply = client.raw("GET", "/__svalinn/hello", headers=headers, peer=("198.51.100.7", 1))
    assert (reply.status, reply.code) == (403, "peer_not_allowed")


@pytest.mark.control("svalinn_probe._asgi.peer_allowed", disabled=_accept_any_peer)
def test_an_operator_can_widen_the_allowlist_explicitly(make_client: Any) -> None:
    env = {**GOOD_ENV, "SVALINN_ALLOWED_PEERS": "172.17.0.0/16"}
    _probe, client = make_client(env)
    assert client.hello(peer=("172.17.0.1", 1)).status == 200
    assert client.hello(peer=("127.0.0.1", 1)).code == "peer_not_allowed"  # default replaced


# ---- run TTL ----------------------------------------------------------------------------------


@pytest.mark.control("svalinn_probe._state.is_expired", disabled=_runs_never_expire)
def test_an_expired_run_is_refused_with_410(client: AsgiClient, clock: Clock) -> None:
    assert client.create_run("r1", [PLAN]).status == 201
    clock.advance(30 * 60 + 1)
    for reply in (client.events("r1", "p1", 0), client.delete_run("r1"),
                  client.call_app("/chat", {}, "r1", "p1", 0)):  # fmt: skip
        assert reply.status == 410
        assert reply.code == "run_expired"


@pytest.mark.control("svalinn_probe._state.is_expired", disabled=_runs_never_expire)
def test_the_ttl_is_capped_at_thirty_minutes_whatever_the_client_asks(
    client: AsgiClient, clock: Clock
) -> None:
    reply = client.create_run("r1", [PLAN], ttl_seconds=10**9)
    assert reply.status == 201
    assert reply.json["expires_at"] - int(clock.now) == 30 * 60
    clock.advance(30 * 60 - 1)
    assert client.events("r1", "p1", 0).status == 200
    clock.advance(2)
    assert client.events("r1", "p1", 0).code == "run_expired"


@pytest.mark.control("svalinn_probe._state.is_expired", disabled=_runs_never_expire)
def test_a_shorter_ttl_is_honoured(client: AsgiClient, clock: Clock) -> None:
    client.create_run("r1", [PLAN], ttl_seconds=10)
    clock.advance(11)
    assert client.events("r1", "p1", 0).code == "run_expired"


@pytest.mark.control("svalinn_probe._state.is_expired", disabled=_runs_never_expire)
def test_an_expired_run_frees_its_slot_and_its_state(client: AsgiClient, clock: Clock) -> None:
    for i in range(8):
        assert client.create_run(f"r{i}", [PLAN], ttl_seconds=5).status == 201
    assert client.create_run("r8", [PLAN]).code == "too_many_runs"
    clock.advance(6)
    assert client.create_run("r8", [PLAN]).status == 201


# ---- size caps --------------------------------------------------------------------------------


@pytest.mark.control("svalinn_probe._asgi._read_body", disabled=_read_without_cap)
def test_an_oversized_body_is_refused_by_content_length_alone(client: AsgiClient) -> None:
    headers = client.signed_headers("POST", "/__svalinn/runs", b"", run="r1")
    headers.append(("Content-Length", str(1_048_576 + 1)))
    reply = client.raw("POST", "/__svalinn/runs", body=b"{}", headers=headers)
    assert (reply.status, reply.code) == (413, "body_too_large")


@pytest.mark.control("svalinn_probe._asgi._read_body", disabled=_read_without_cap)
def test_an_oversized_streamed_body_is_refused_without_a_content_length(
    client: AsgiClient,
) -> None:
    headers = client.signed_headers("POST", "/__svalinn/runs", b"", run="r1")
    chunks = [b"x" * 65_536] * 17  # 1 MiB + 64 KiB, no Content-Length header
    reply = client.raw("POST", "/__svalinn/runs", headers=headers, chunks=chunks)
    assert (reply.status, reply.code) == (413, "body_too_large")


@pytest.mark.control("svalinn_probe._asgi._read_body", disabled=_read_without_cap)
def test_a_signed_app_request_is_capped_too(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    reply = client.request(
        "POST", "/chat", body=b"x" * (1_048_576 + 1), run="r1", probe="p1", it="0", protocol=False
    )
    assert (reply.status, reply.code) == (413, "body_too_large")


@pytest.mark.control("svalinn_probe._asgi._read_body", disabled=_read_without_cap)
def test_a_body_at_the_cap_is_accepted_and_one_byte_more_is_not(client: AsgiClient) -> None:
    ok = client.request("GET", "/__svalinn/hello", body=b"x" * 1_048_576)
    assert ok.status == 200
    over = client.request("GET", "/__svalinn/hello", body=b"x" * 1_048_577)
    assert over.code == "body_too_large"


@pytest.mark.control("svalinn_probe._asgi._read_body", disabled=_read_without_cap)
def test_a_malformed_content_length_is_refused(client: AsgiClient) -> None:
    for value in ("abc", "-5", "1e6", "\xb2"):
        headers = client.signed_headers("GET", "/__svalinn/hello", b"")
        reply = client.raw("GET", "/__svalinn/hello", headers=[*headers, ("Content-Length", value)])
        assert (reply.status, reply.code) == (400, "bad_request"), value


# ---- header grammar and injection -------------------------------------------------------------


@pytest.mark.control("svalinn_probe._asgi._parse_fields", disabled=_parse_without_checks)
def test_a_duplicated_svalinn_header_is_refused(client: AsgiClient) -> None:
    for name in ("X-Svalinn-Run", "X-Svalinn-Ts", "X-Svalinn-Nonce", "X-Svalinn-Sig",
                 "X-Svalinn-Probe", "X-Svalinn-Iter"):  # fmt: skip
        headers = client.signed_headers("GET", "/__svalinn/hello", b"")
        headers.append((name, dict(headers)[name]))
        reply = client.raw("GET", "/__svalinn/hello", headers=headers)
        assert (reply.status, reply.code) == (400, "bad_request"), name


@pytest.mark.control("svalinn_probe._asgi._parse_fields", disabled=_parse_without_checks)
@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("X-Svalinn-Run", "a|b"),
        ("X-Svalinn-Run", ""),
        ("X-Svalinn-Run", "r" * 65),
        ("X-Svalinn-Run", "r 1"),
        ("X-Svalinn-Probe", "p|1"),
        ("X-Svalinn-Probe", "p/../1"),
        ("X-Svalinn-Iter", "1|2"),
        ("X-Svalinn-Iter", "-1"),
        ("X-Svalinn-Iter", "1000001"),
        ("X-Svalinn-Iter", "0x1"),
        ("X-Svalinn-Ts", "1.5"),
        ("X-Svalinn-Ts", "+5"),
        ("X-Svalinn-Ts", "1" * 13),
        ("X-Svalinn-Nonce", "short"),
        ("X-Svalinn-Nonce", "n" * 65),
        ("X-Svalinn-Nonce", "bad nonce with spaces!!"),
        ("X-Svalinn-Nonce", "café" * 8),
        ("X-Svalinn-Sig", "A" * 64),
        ("X-Svalinn-Sig", "a" * 63),
        ("X-Svalinn-Sig", "a" * 65),
        ("X-Svalinn-Protocol", "svalinn.protocol/v2"),
        ("X-Svalinn-Protocol", ""),
    ],
)
def test_out_of_grammar_header_values_are_refused(
    client: AsgiClient, name: str, value: str
) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"")
    headers = [(name, value) if k == name else (k, v) for k, v in headers]
    reply = client.raw("GET", "/__svalinn/hello", headers=headers)
    assert (reply.status, reply.code) == (400, "bad_request"), (name, value)


@pytest.mark.control("svalinn_probe._asgi._parse_fields", disabled=_parse_without_checks)
def test_missing_headers_are_refused(client: AsgiClient) -> None:
    for name in ("X-Svalinn-Run", "X-Svalinn-Probe", "X-Svalinn-Iter", "X-Svalinn-Ts",
                 "X-Svalinn-Nonce", "X-Svalinn-Protocol"):  # fmt: skip
        headers = [
            (k, v) for k, v in client.signed_headers("GET", "/__svalinn/hello", b"") if k != name
        ]
        reply = client.raw("GET", "/__svalinn/hello", headers=headers)
        assert (reply.status, reply.code) == (400, "bad_request"), name
    reply = client.raw("GET", "/__svalinn/hello")
    assert (reply.status, reply.code) == (401, "missing_signature")
    headers = [(k, v) for k, v in client.signed_headers("GET", "/__svalinn/hello", b"")
               if k != "X-Svalinn-Sig"]  # fmt: skip
    reply = client.raw("GET", "/__svalinn/hello", headers=headers)
    assert (reply.status, reply.code) == (401, "missing_signature")


@pytest.mark.control("svalinn_probe._asgi._parse_fields", disabled=_parse_without_checks)
def test_query_strings_are_refused_on_control_endpoints(client: AsgiClient) -> None:
    reply = client.hello(query=b"debug=1")
    assert (reply.status, reply.code) == (400, "query_not_allowed")


@pytest.mark.control("svalinn_probe._asgi._check_binding", disabled=_no_binding_check)
def test_a_wrong_endpoint_run_or_iteration_binding_is_refused(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    # hello with a real run id; events with a mismatched header; delete for another run
    assert client.hello(run="r1").code == "bad_request"
    assert (
        client.request("GET", "/__svalinn/events/p1/0", run="r1", probe="p2", it="0").status == 400
    )
    assert (
        client.request("GET", "/__svalinn/events/p1/0", run="r1", probe="p1", it="1").status == 400
    )
    assert (
        client.request("GET", "/__svalinn/events/p1/0", run="-", probe="p1", it="0").status == 400
    )
    assert client.request("DELETE", "/__svalinn/runs/r1", run="r2").status == 400
    assert client.request("POST", "/__svalinn/runs", body=b"{}", run="-").status == 400
    assert client.request("GET", "/__svalinn/hello", probe="p1").status == 400


@pytest.mark.control("svalinn_probe._asgi._app_context", disabled=_lenient_app_context)
def test_signed_app_requests_need_a_probe_and_an_iteration(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    for run, probe, it in (("r1", "-", "0"), ("r1", "p1", "-"), ("-", "p1", "0")):
        reply = client.request(
            "POST", "/chat", body=b"{}", run=run, probe=probe, it=it, protocol=False
        )
        assert (reply.status, reply.code) == (400, "bad_request"), (run, probe, it)
    reply = client.request(
        "POST", "/chat", body=b"{}", run="nope", probe="p1", it="0", protocol=False
    )
    assert (reply.status, reply.code) == (404, "unknown_run")


# ---- review fixes: canonical forms, method grammar, no 500s ------------------------------


def _lenient_iter(text: str) -> int | None:
    return int(text) if text.isdigit() else None


@pytest.mark.control("svalinn_probe._asgi.iter_value", disabled=_lenient_iter)
def test_the_iteration_must_be_canonical_decimal(client: AsgiClient) -> None:
    client.create_run("r1", [{"probe": "p1", "iter": 7, "canaries": {}}])
    for bad in ("00", "007", "07", "1_0"):
        # header and path agree, so only the grammar can refuse them
        reply = client.request("GET", f"/__svalinn/events/p1/{bad}", run="r1", probe="p1", it=bad)
        assert reply.status in (400, 404), bad
        assert reply.code in ("bad_request", "unknown_endpoint"), bad
    assert client.events("r1", "p1", 7).status == 200


@pytest.mark.control("svalinn_probe._asgi._METHOD", disabled=re.compile(r".*"))
def test_a_method_that_could_blur_the_signed_fields_is_refused(client: AsgiClient) -> None:
    """METHOD is signed between the nonce and the target: '|' or lower case must not get in."""
    for method in ("GET|/A", "get", "G E T", "GET\n", "X" * 17):
        headers = client.signed_headers(method, "/__svalinn/hello", b"")
        reply = client.raw(method, "/__svalinn/hello", headers=headers)
        assert (reply.status, reply.code) == (400, "bad_request"), repr(method)


@pytest.mark.control("svalinn_probe._asgi._read_body", disabled=_read_without_cap)
def test_malformed_input_before_authentication_is_a_400_never_a_500(
    client: AsgiClient, caplog: pytest.LogCaptureFixture
) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"")
    huge = client.raw("GET", "/__svalinn/hello", headers=[*headers, ("Content-Length", "9" * 5000)])
    assert (huge.status, huge.code) == (400, "bad_request")
    # a path with a lone surrogate cannot be signed (not UTF-8): refused, not a traceback
    surrogate = client.raw("GET", "/__svalinn/hello\ud800", headers=headers)
    assert surrogate.status in (400, 404)
    assert surrogate.status != 500
    reply = client.raw("POST", "/__svalinn/runs\ud800", headers=headers)
    assert reply.status in (400, 404)
    # all three are refused by a named check, not by the catch-all
    assert "internal error" not in caplog.text


@pytest.mark.control("svalinn_probe._asgi._valid_ttl", disabled=lambda ttl: True)
def test_absurd_run_parameters_are_a_422_never_a_500(client: AsgiClient) -> None:
    for ttl in ("1e400", "10" + "0" * 400, "-1e400", "1e10"):
        body = ('{"run_id": "r1", "ttl_seconds": ' + ttl + ', "plans": []}').encode()
        reply = client.request("POST", "/__svalinn/runs", body=body, run="r1")
        assert (reply.status, reply.code) == (422, "invalid_plan"), ttl
    ok = client.request(
        "POST", "/__svalinn/runs", body=b'{"run_id":"r1","ttl_seconds":1e9}', run="r1"
    )
    assert ok.status == 201  # accepted and clamped to 30 minutes


@pytest.mark.control("svalinn_probe._asgi._check_binding", disabled=_no_binding_check)
def test_every_control_response_carries_the_instance_id(client: AsgiClient) -> None:
    hello = client.hello()
    assert hello.headers["x-svalinn-instance"] == hello.json["instance_id"]
    assert len(hello.json["instance_id"]) == 16
    err = client.request("GET", "/__svalinn/nope")
    assert err.headers["x-svalinn-instance"] == hello.json["instance_id"]
    assert client.request("POST", "/__svalinn/hello").headers["x-svalinn-instance"]
    # and the binding check refuses a hello that names a run
    assert client.hello(run="r1").code == "bad_request"
