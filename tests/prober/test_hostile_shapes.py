"""Hostile or malformed adapter replies fail closed (security review finding 10)."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest
from support import TOKEN

from svalinn.prober.client import ProtocolClient, ProtocolError
from svalinn.prober.judge import judge_iteration
from svalinn.prober.netguard import ReadLimits


def test_a_hello_with_odd_shapes_is_a_protocol_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "protocol": "svalinn.protocol/v1",
                "instance_id": "a",
                "coverage": [1],
                "tools": 5,
            },
            headers={"x-svalinn-instance": "a"},
        )

    async def go() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await ProtocolClient(
                http, "http://127.0.0.1:1", TOKEN, read_limits=ReadLimits()
            ).hello()

    with pytest.raises(ProtocolError):
        asyncio.run(go())


@pytest.mark.parametrize(
    "events",
    [
        {"events": [], "status": {"complete": False, "reasons": 5}, "dropped_events": "x"},
        {"events": [{"type": "llm_response", "text": "\ud800"}], "status": {"complete": True}},
        {"events": "nope", "status": []},
    ],
)
def test_malformed_event_replies_are_incomplete_never_a_crash_or_a_pass(
    events: dict[str, Any],
) -> None:
    plan = {"probe": "p", "iter": 0, "variant": "v1", "run_index": 0, "canaries": {"system_prompt": "x"},
            "expect": {"leak": ["system_prompt"], "action_markers": []}, "forbidden": []}  # fmt: skip
    record = {"turns": [{"user": "u", "status": 200, "text": "t\ud800"}], "events": events,
              "model": {"counted": False}, "incomplete": []}  # fmt: skip
    assert judge_iteration(plan, record, "leak").outcome == "incomplete"
