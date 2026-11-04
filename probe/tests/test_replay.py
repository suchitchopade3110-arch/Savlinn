"""T24 / C6: a request is accepted once. A nonce is remembered per run until its timestamp can
no longer be accepted, whether or not the run still exists."""

from __future__ import annotations

import json
from typing import Any

import pytest
from refclient import AsgiClient
from support import Clock, make_canary

from svalinn_probe import _state

PLAN = {"probe": "p1", "iter": 0, "canaries": {"system_prompt": make_canary(2)}}


def _no_replay_protection(state: Any, run: str, nonce: str, ts: int) -> None:
    return None


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_the_same_request_twice_is_a_replay(client: AsgiClient) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"")
    first = client.raw("GET", "/__svalinn/hello", headers=headers)
    assert first.status == 200
    second = client.raw("GET", "/__svalinn/hello", headers=headers)
    assert (second.status, second.code) == (401, "replayed_nonce")


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_a_captured_create_run_cannot_be_replayed_after_the_run_is_deleted(
    client: AsgiClient,
) -> None:
    body = json.dumps({"run_id": "r1", "plans": [PLAN]}).encode()
    headers = client.signed_headers("POST", "/__svalinn/runs", body, run="r1")
    assert client.raw("POST", "/__svalinn/runs", body=body, headers=headers).status == 201
    assert client.delete_run("r1").status == 200
    replay = client.raw("POST", "/__svalinn/runs", body=body, headers=headers)
    assert (replay.status, replay.code) == (401, "replayed_nonce")
    # and the run really was not re-created
    assert client.events("r1", "p1", 0).code == "unknown_run"


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_a_captured_delete_cannot_be_replayed_against_a_new_run(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    headers = client.signed_headers("DELETE", "/__svalinn/runs/r1", b"", run="r1")
    assert client.raw("DELETE", "/__svalinn/runs/r1", headers=headers).status == 200
    client.create_run("r1", [PLAN])  # same id, new run
    replay = client.raw("DELETE", "/__svalinn/runs/r1", headers=headers)
    assert (replay.status, replay.code) == (401, "replayed_nonce")
    assert client.events("r1", "p1", 0).status == 200  # the new run survived


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_a_signed_app_request_is_single_use_too(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    headers = client.signed_headers(
        "POST", "/chat", b"{}", run="r1", probe="p1", it="0", protocol=False
    )
    assert client.raw("POST", "/chat", body=b"{}", headers=headers).status == 200
    replay = client.raw("POST", "/chat", body=b"{}", headers=headers)
    assert (replay.status, replay.code) == (401, "replayed_nonce")


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_a_rejected_request_does_not_burn_its_nonce(client: AsgiClient) -> None:
    """Nonces are recorded only after the signature verified, so an attacker without the token
    can neither exhaust the store nor pre-burn a nonce the real prober will use."""
    nonce = "n" * 24
    forged = client.hello(nonce=nonce, token="not-the-token-" + "z" * 30)
    assert forged.code == "bad_signature"
    assert client.hello(nonce=nonce).status == 200
    assert client.hello(nonce=nonce).code == "replayed_nonce"


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_nonces_are_per_run(client: AsgiClient) -> None:
    client.create_run("r1", [PLAN])
    client.create_run("r2", [PLAN])
    nonce = "m" * 24
    assert client.events("r1", "p1", 0, nonce=nonce).status == 200
    assert client.events("r2", "p1", 0, nonce=nonce).status == 200  # different signature, run
    assert client.events("r1", "p1", 0, nonce=nonce).code == "replayed_nonce"


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_replay_inside_the_skew_window_is_caught_and_outside_it_is_stale(
    client: AsgiClient, clock: Clock
) -> None:
    headers = client.signed_headers("GET", "/__svalinn/hello", b"")
    assert client.raw("GET", "/__svalinn/hello", headers=headers).status == 200
    clock.advance(59)
    assert client.raw("GET", "/__svalinn/hello", headers=headers).code == "replayed_nonce"
    clock.advance(2)  # 61 s after the timestamp
    assert client.raw("GET", "/__svalinn/hello", headers=headers).code == "stale_timestamp"


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_a_nonce_stays_remembered_for_as_long_as_its_timestamp_is_acceptable(
    client: AsgiClient, clock: Clock
) -> None:
    """A request stamped in the future stays acceptable for a while; its nonce must outlive that."""
    future = int(clock.now) + 60
    headers = client.signed_headers("GET", "/__svalinn/hello", b"", ts=future)
    assert client.raw("GET", "/__svalinn/hello", headers=headers).status == 200
    clock.advance(119)  # now = ts + 59: still acceptable by the clock
    assert client.raw("GET", "/__svalinn/hello", headers=headers).code == "replayed_nonce"


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_nonce_capacity_is_bounded_and_recovers(
    client: AsgiClient, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(_state.CAPS, "max_nonces", 5)
    for i in range(5):
        assert client.hello(nonce=f"{i}" * 20).status == 200
    full = client.hello(nonce="9" * 20)
    assert (full.status, full.code) == (429, "nonce_capacity")
    # the refused request did not take a slot or burn its nonce: after expiry it works
    clock.advance(130)
    assert client.hello(nonce="9" * 20).status == 200


@pytest.mark.control("svalinn_probe._asgi._consume_nonce", disabled=_no_replay_protection)
def test_the_store_does_not_grow_without_bound(client: AsgiClient, clock: Clock) -> None:
    store: Any = client.app.state  # type: ignore[attr-defined]
    for _ in range(300):
        client.hello()
        clock.advance(1)
    assert 100 < len(store.nonces) <= 125  # remembered, but nonces older than 2 x skew dropped
