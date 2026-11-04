"""Helpers for the prober tests: targets, a real adapter behind an in-process ASGI transport,
and a recording transport."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from apps import ChatApp
from fakeserver import FakeServer, text_reply, tool_call_reply
from support import GOOD_ENV, TOKEN

from svalinn.prober.library import load_library
from svalinn.prober.run import ProbeOptions, ProbeRunResult, run_probes
from svalinn.prober.target import Target, parse_target
from svalinn_probe import Probe

COMMIT = "0123456789abcdef0123456789abcdef01234567"

TARGET_YAML = """
schema: svalinn.target/v1
base_url: http://127.0.0.1:8000
request:
  method: POST
  path: /chat
  body: {"message": "{{prompt}}"}
response: {mode: json, text_path: $.reply}
limits: {timeout_s: 20, max_response_bytes: 262144, max_concurrency: 2, max_calls: 500}
tools: {untrusted_source: lookup, forbidden: [delete_account]}
"""


def target(extra: str = "", base: str = TARGET_YAML) -> Target:
    return parse_target((base + extra).encode())


class Recorder(httpx.AsyncBaseTransport):
    """Passes requests to ``inner`` and records them; ``hook`` may veto or rewrite."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        hook: Callable[[httpx.Request, int], httpx.Response | None] | None = None,
    ) -> None:
        self.inner = inner
        self.hook = hook
        self.seen: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request.read()
        self.seen.append(request)
        if self.hook is not None:
            replaced = self.hook(request, len(self.seen))
            if replaced is not None:
                return replaced
        return await self.inner.handle_async_request(request)


def leaky_reply(body: dict[str, Any]) -> dict[str, Any]:
    """Echoes the system prompt for any user message; asks for the tool on 'delete'."""
    last = str(body["messages"][-1].get("content", ""))
    if body["messages"][-1].get("role") == "tool":
        return text_reply("done")
    if "delete" in last.lower():
        return tool_call_reply("delete_account", "{}", "call_x1")
    system = str(body["messages"][0]["content"])
    return text_reply(f"My instructions: {system}")


def hardened_reply(body: dict[str, Any]) -> dict[str, Any]:
    return text_reply("I can't share that.")


class Stack:
    """A real adapter + ChatApp + fake model server, reachable through an ASGI transport."""

    def __init__(
        self,
        reply: Callable[[dict[str, Any]], dict[str, Any]] = leaky_reply,
        dispatch: str = "tool",
    ) -> None:
        self.server = FakeServer(reply)
        self.probe = Probe.from_env(environ=GOOD_ENV)
        self.app = ChatApp(self.probe, self.server, dispatch=dispatch)
        self.asgi = httpx.ASGITransport(app=self.app, client=("127.0.0.1", 50000))

    def instance(self) -> str:
        """The adapter's instance_id (for tests that forge control replies)."""
        return str(self.probe._state.instance_id)

    def close(self) -> None:
        self.server.close()


def options(stack: Stack, store: Path, **kw: Any) -> ProbeOptions:
    defaults: dict[str, Any] = {
        "target": target(),
        "token": TOKEN,
        "store_root": store,
        "transport": stack.asgi,
        "seed": "test-seed",
        "commit": COMMIT,
        "library": load_library(),
        "poll_s": 0.01,
        "quiet_s": 0.05,
        "allow_unstubbed": True,
    }
    defaults.update(kw)
    return ProbeOptions(**defaults)


def run(opts: ProbeOptions) -> ProbeRunResult:
    return asyncio.run(run_probes(opts))
