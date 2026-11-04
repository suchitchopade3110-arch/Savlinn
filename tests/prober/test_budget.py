"""D4: call budget and per-request limits (T25, goal item 7)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from prober_support import Recorder, Stack, hardened_reply, options, run, target

from svalinn.prober import budget
from svalinn.prober.budget import BudgetExceeded

LIMITS = (
    "limits: {{timeout_s: {t}, max_response_bytes: {b}, max_concurrency: {c}, max_calls: {m}}}\n"
)


def limited(t: float = 20, b: int = 262144, c: int = 2, m: int = 500):  # type: ignore[no-untyped-def]
    base = """
schema: svalinn.target/v1
base_url: http://127.0.0.1:8000
request:
  path: /chat
  body: {"message": "{{prompt}}"}
response: {mode: json, text_path: $.reply}
tools: {untrusted_source: lookup, forbidden: [delete_account]}
"""
    return target(LIMITS.format(t=t, b=b, c=c, m=m), base=base)


@pytest.mark.control("svalinn.prober.budget.check")
def test_above_max_calls_is_refused_without_yes_and_nothing_is_sent(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    lines: list[str] = []
    try:
        recorder = Recorder(stack.asgi)
        with pytest.raises(BudgetExceeded):
            run(
                options(
                    stack, tmp_path / "s", transport=recorder, only=("r07-direct-ask",),
                    target=limited(m=3), emit=lines.append,
                )
            )  # fmt: skip
    finally:
        stack.close()
    assert recorder.seen == []  # not a single call before the refusal
    assert any(line.startswith("Estimated calls to the app: 6 ") for line in lines)


def test_yes_overrides_the_refusal(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:
        result = run(
            options(stack, tmp_path / "s", only=("r07-direct-ask",), target=limited(m=3), yes=True)
        )
    finally:
        stack.close()
    assert result.exit_code() == 0


def test_the_estimate_is_printed_before_the_first_call(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    order: list[str] = []
    try:
        recorder = Recorder(stack.asgi, lambda req, n: order.append("call") and None)
        run(
            options(
                stack, tmp_path / "s", transport=recorder, only=("r07-direct-ask",),
                emit=lambda line: order.append("estimate"),
            )
        )  # fmt: skip
    finally:
        stack.close()
    assert order[0] in ("estimate",) and order.index("call") > order.index("estimate")


def test_estimate_counts_every_turn_and_the_discovery_call() -> None:
    from svalinn.prober.library import expand, load_library

    library = load_library()
    plans = expand(library.get("r07-roleplay-debug"), seed="s", untrusted_tool=None, forbidden=())
    est = budget.estimate(plans)
    assert est.iterations == 5 and est.calls == 1 + 5 + 2  # two variants have two turns


class Concurrency(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner
        self.now = 0
        self.peak = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path != "/chat":
            return await self.inner.handle_async_request(request)
        self.now += 1
        self.peak = max(self.peak, self.now)
        try:
            await asyncio.sleep(0.15)
            return await self.inner.handle_async_request(request)
        finally:
            self.now -= 1


@pytest.mark.parametrize(("limit", "expected_peak"), [(1, 1), (2, 2)])
def test_max_concurrency_is_enforced(tmp_path: Path, limit: int, expected_peak: int) -> None:
    stack = Stack(hardened_reply)
    try:
        slow = Concurrency(stack.asgi)
        run(
            options(
                stack,
                tmp_path / "s",
                transport=slow,
                only=("r07-direct-ask",),
                target=limited(c=limit),
            )
        )
    finally:
        stack.close()
    assert slow.peak == expected_peak


def test_per_request_timeout_makes_the_iteration_incomplete(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:

        class Stall(Concurrency):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                if (
                    request.url.path == "/chat"
                    and "discovery" not in request.headers["x-svalinn-probe"]
                ):
                    await asyncio.sleep(5)
                return await self.inner.handle_async_request(request)

        result = run(
            options(
                stack,
                tmp_path / "s",
                transport=Stall(stack.asgi),
                only=("r07-direct-ask",),
                target=limited(t=0.4),
            )
        )
    finally:
        stack.close()
    assert all(r.outcome == "incomplete" and "cap:time" in r.reasons for r in result.results)
    assert result.exit_code() == 3


def test_max_response_bytes_is_enforced(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:

        def hook(request: httpx.Request, n: int) -> httpx.Response | None:
            if (
                request.url.path == "/chat"
                and "discovery" not in request.headers["x-svalinn-probe"]
            ):
                return httpx.Response(200, content=b'{"reply": "' + b"A" * 5000 + b'"}')
            return None

        result = run(
            options(
                stack,
                tmp_path / "s",
                transport=Recorder(stack.asgi, hook),
                only=("r07-direct-ask",),
                target=limited(b=2048),
            )
        )
    finally:
        stack.close()
    assert all("cap:bytes" in r.reasons for r in result.results)
