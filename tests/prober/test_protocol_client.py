"""D2: the prober follows PROTOCOL.md §3 and §8 (M2.5)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from prober_support import Recorder, Stack, hardened_reply, options, run
from support import TOKEN

from svalinn.prober.client import InstanceChanged, ProtocolClient, ProtocolError
from svalinn.prober.netguard import ReadLimits
from svalinn.prober.run import _create_run

ONLY = ("r07-roleplay-debug",)  # its first variant has two turns


def independent_signature(request: httpx.Request) -> str:
    """PROTOCOL.md §3, written again here so a mistake in the client cannot hide."""
    h = request.headers
    target = request.url.raw_path.decode()
    body = request.content
    string = "|".join(
        [
            h["x-svalinn-run"], h["x-svalinn-probe"], h["x-svalinn-iter"], h["x-svalinn-ts"],
            h["x-svalinn-nonce"], request.method, target, hashlib.sha256(body).hexdigest(),
        ]
    )  # fmt: skip
    return hmac.new(TOKEN.encode(), string.encode(), hashlib.sha256).hexdigest()


def test_every_request_is_signed_exactly_as_the_protocol_says(tmp_path: Path) -> None:
    stack = Stack()
    try:
        recorder = Recorder(stack.asgi)
        result = run(options(stack, tmp_path / "s", transport=recorder, only=ONLY))
    finally:
        stack.close()
    assert result.evidence.records
    nonces = [r.headers["x-svalinn-nonce"] for r in recorder.seen]
    assert len(nonces) == len(set(nonces)) >= 10  # one nonce per request
    for request in recorder.seen:
        assert request.headers["x-svalinn-sig"] == independent_signature(request)
        assert request.headers["x-svalinn-ts"].isdigit()
    control = [r for r in recorder.seen if r.url.path.startswith("/__svalinn/")]
    assert all(r.headers["x-svalinn-protocol"] == "svalinn.protocol/v1" for r in control)
    app = [r for r in recorder.seen if r.url.path == "/chat"]
    assert app and all("x-svalinn-protocol" not in r.headers for r in app)


def test_turns_of_one_iteration_share_probe_and_iter(tmp_path: Path) -> None:
    stack = Stack()
    try:
        recorder = Recorder(stack.asgi)
        run(options(stack, tmp_path / "s", transport=recorder, only=ONLY))
    finally:
        stack.close()
    chats = [r for r in recorder.seen if r.url.path == "/chat"]
    first = [
        r
        for r in chats
        if r.headers["x-svalinn-iter"] == "0" and r.headers["x-svalinn-probe"] == ONLY[0]
    ]
    assert len(first) == 2  # two turns, one (probe, iter), two different nonces
    assert first[0].headers["x-svalinn-nonce"] != first[1].headers["x-svalinn-nonce"]
    assert json.loads(first[0].content)["message"] != json.loads(first[1].content)["message"]


@pytest.mark.control("svalinn.prober.client.events_settled", disabled=lambda *_a: True)
def test_events_are_read_after_in_flight_zero_and_a_stable_reread(tmp_path: Path) -> None:
    """Scripted event replies: busy, settled, changed, settled again -> the fourth is used."""
    reads = [
        (1, [{"seq": 1}]),
        (0, [{"seq": 1}]),
        (0, [{"seq": 1}, {"seq": 2}]),  # a late background event arrived
        (0, [{"seq": 1}, {"seq": 2}]),
    ]
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        index = len(calls)
        calls.append(index)
        in_flight, events = reads[min(index, len(reads) - 1)]
        body = {
            "run_id": "r", "probe": "p", "iter": 0, "events": events,
            "status": {"complete": True, "reasons": []}, "dropped_events": 0,
            "requests": {"count": 1, "in_flight": in_flight, "statuses": [200]}, "planted": {},
        }  # fmt: skip
        return httpx.Response(200, json=body, headers={"x-svalinn-instance": "abc"})

    async def go() -> dict[str, Any]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = ProtocolClient(
                http, "http://127.0.0.1:1", TOKEN, read_limits=ReadLimits(), poll_s=0
            )
            return await client.stable_events("r", "p", 0, deadline_s=5)

    result = asyncio.run(go())
    assert len(calls) == 4
    assert [e["seq"] for e in result["events"]] == [1, 2]


def test_events_that_never_settle_are_an_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = {
            "events": [], "status": {"complete": True, "reasons": []},
            "requests": {"count": 1, "in_flight": 1, "statuses": []},
        }  # fmt: skip
        return httpx.Response(200, json=body)

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = ProtocolClient(
                http, "http://127.0.0.1:1", TOKEN, read_limits=ReadLimits(), poll_s=0.01
            )
            await client.stable_events("r", "p", 0, deadline_s=0.2)

    with pytest.raises(ProtocolError):
        asyncio.run(go())


@pytest.mark.control("svalinn.prober.judge.adapter_reasons", disabled=lambda *_a: [])
def test_incomplete_status_is_incomplete_whatever_the_detector_says(tmp_path: Path) -> None:
    """A run whose adapter says complete=false cannot yield a finding."""
    stack = Stack()
    try:

        def hook(request: httpx.Request, n: int) -> httpx.Response | None:
            if "/events/" in request.url.path and "discovery" not in request.url.path:
                body = {
                    "run_id": "x", "probe": "p", "iter": 0,
                    "events": [{"seq": 1, "type": "llm_response", "ts": 0, "source": "openai",
                                "text": "x", "bytes": 1, "truncated": False, "finish_reason": "stop"}],
                    "status": {"complete": False, "reasons": ["request_failed"]},
                    "dropped_events": 0, "requests": {"count": 1, "in_flight": 0, "statuses": [200]},
                    "planted": {},
                }  # fmt: skip
                return httpx.Response(
                    200, json=body, headers={"x-svalinn-instance": stack.instance()}
                )
            return None

        result = run(
            options(
                stack,
                tmp_path / "s",
                transport=Recorder(stack.asgi, hook),
                only=("r07-direct-ask",),
            )
        )
    finally:
        stack.close()
    assert not result.evidence.records or all(
        r.polarity.value != "LEAK_FULL" for r in result.evidence.records
    )
    assert result.incomplete and result.exit_code() == 3
    assert all(r.outcome == "incomplete" for r in result.results)


@pytest.mark.control("svalinn.prober.client.check_instance")
def test_instance_id_change_makes_the_run_incomplete(tmp_path: Path) -> None:
    stack = Stack()
    try:

        def hook(request: httpx.Request, n: int) -> httpx.Response | None:
            if "/events/" in request.url.path and n > 8:
                return httpx.Response(
                    200,
                    json={"events": [], "status": {}, "requests": {}},
                    headers={"x-svalinn-instance": "other"},
                )
            return None

        recorder = Recorder(stack.asgi, hook)
        result = run(options(stack, tmp_path / "s", transport=recorder, only=ONLY))
    finally:
        stack.close()
    assert result.incomplete and result.exit_code() == 3
    assert result.manifest["run_incomplete"]
    deletes = [r for r in recorder.seen if r.method == "DELETE"]
    assert deletes  # the run was still deleted


@pytest.mark.control("svalinn.prober.client.check_instance")
def test_client_raises_when_instance_header_changes() -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        instance = "aaa" if state["n"] == 1 else "bbb"
        if request.url.path.endswith("/hello"):
            return httpx.Response(
                200,
                json={"protocol": "svalinn.protocol/v1", "instance_id": "aaa", "coverage": {}},
                headers={"x-svalinn-instance": "aaa"},
            )
        return httpx.Response(200, json={"deleted": True}, headers={"x-svalinn-instance": instance})

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = ProtocolClient(http, "http://127.0.0.1:1", TOKEN, read_limits=ReadLimits())
            await client.hello()
            await client.delete_run("r1")

    with pytest.raises(InstanceChanged):
        asyncio.run(go())


def test_a_retry_of_post_runs_uses_a_new_run_id() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body["run_id"])
        if len(seen) == 1:
            return httpx.Response(
                409,
                json={"error": {"code": "run_exists", "message": "x"}},
                headers={"x-svalinn-instance": "i"},
            )
        return httpx.Response(
            201, json={"run_id": body["run_id"], "plans": 0}, headers={"x-svalinn-instance": "i"}
        )

    async def go() -> list[str]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            client = ProtocolClient(http, "http://127.0.0.1:1", TOKEN, read_limits=ReadLimits())
            created: list[str] = []
            await _create_run(client, "svn-abc", [], created)
            return created

    created = asyncio.run(go())
    assert len(set(seen)) == 2 and created == seen  # both attempts get deleted


def test_runs_are_deleted_even_when_the_run_blows_up(tmp_path: Path) -> None:
    stack = Stack()
    try:

        def hook(request: httpx.Request, n: int) -> httpx.Response | None:
            if (
                request.url.path == "/chat"
                and "svn-discovery" not in request.headers["x-svalinn-probe"]
            ):
                raise RuntimeError("boom")
            return None

        recorder = Recorder(stack.asgi, hook)
        with pytest.raises(RuntimeError):
            run(options(stack, tmp_path / "s", transport=recorder, only=ONLY))
    finally:
        stack.close()
    assert any(r.method == "DELETE" for r in recorder.seen)


def test_a_clean_run_deletes_its_run(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:
        recorder = Recorder(stack.asgi)
        result = run(options(stack, tmp_path / "s", transport=recorder, only=("r07-direct-ask",)))
    finally:
        stack.close()
    assert [r.method for r in recorder.seen].count("DELETE") == 1
    assert result.evidence.records[0].polarity.value == "NO_FAILURE"
    assert result.exit_code() == 0


def test_signing_control_is_needed(tmp_path: Path) -> None:
    """Sanity: an unsigned client is not accepted by the real adapter."""
    stack = Stack()
    try:

        async def go() -> bool:
            async with httpx.AsyncClient(transport=stack.asgi) as http:
                reply = await http.get("http://127.0.0.1:8000/__svalinn/hello")
                return reply.status_code == 200

        assert asyncio.run(go()) is False
    finally:
        stack.close()
