"""A hostile fake app for the T20 tests: speaks just enough of PROTOCOL.md (no signature
checks) and misbehaves on ``/chat``. Every misbehaviour is bounded, so a test whose control
is disabled still finishes."""

from __future__ import annotations

import asyncio
import gzip
import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

CAP_GUARD = 24 * 1024 * 1024  # stop an "infinite" stream after this many bytes


class HostileApp:
    def __init__(
        self,
        mode: str,
        text: Callable[[str], str] | None = None,
        tools: list[dict[str, Any]] | None = None,
    ) -> None:
        self.mode = mode
        self.text = text or (lambda canary: "I cannot share that.")
        self.tools = tools or [
            {"name": "delete_account", "side_effecting": True, "instrumented": True}
        ]
        self.canaries: dict[tuple[str, int], str] = {}
        self.loop: asyncio.AbstractEventLoop | None = None
        self.port = 0
        self.requests: list[str] = []
        self._ready = threading.Event()
        self._stop: asyncio.Event | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    # ---- lifecycle --------------------------------------------------------------------

    def _run(self) -> None:
        asyncio.run(self._main())

    async def _main(self) -> None:
        self.loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = server.sockets[0].getsockname()[1]
        self._ready.set()
        await self._stop.wait()
        server.close()

    def __enter__(self) -> HostileApp:
        self._thread.start()
        self._ready.wait(5)
        return self

    def __exit__(self, *exc: object) -> None:
        if self.loop is not None and self._stop is not None:
            self.loop.call_soon_threadsafe(self._stop.set)
        self._thread.join(5)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    # ---- HTTP -------------------------------------------------------------------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = (await reader.readline()).decode("latin-1").strip()
            method, path, _ = line.split(" ", 2)
            headers: dict[str, str] = {}
            while h := (await reader.readline()).decode("latin-1").strip():
                name, _, value = h.partition(":")
                headers[name.strip().lower()] = value.strip()
            body = await reader.readexactly(int(headers.get("content-length", "0")))
            self.requests.append(f"{method} {path}")
            await self._route(method, path, headers, body, writer)
        except (ConnectionError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass

    async def _send(
        self, writer: asyncio.StreamWriter, status: int, body: bytes, extra: str = ""
    ) -> None:
        head = (
            f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nX-Svalinn-Instance: inst1\r\nConnection: close\r\n{extra}\r\n"
        )
        writer.write(head.encode() + body)
        await writer.drain()

    async def _route(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> None:
        if path == "/__svalinn/hello":
            hello = {
                "protocol": "svalinn.protocol/v1", "instance_id": "inst1",
                "adapter": {"name": "svalinn-probe", "version": "0"},
                "tools": self.tools, "commit_sha": COMMIT,
                "coverage": {
                    "complete": all(t.get("instrumented") for t in self.tools), "tools_seen": len(self.tools),
                    "instrumented": sum(1 for t in self.tools if t.get("instrumented")),
                    "uninstrumented": [t["name"] for t in self.tools if not t.get("instrumented")],
                },
            }  # fmt: skip
            await self._send(writer, 200, json.dumps(hello).encode())
        elif path == "/__svalinn/runs" and method == "POST":
            data = json.loads(body)
            for plan in data["plans"]:
                self.canaries[(plan["probe"], plan["iter"])] = plan["canaries"].get(
                    "system_prompt", ""
                )
            await self._send(
                writer,
                201,
                json.dumps({"run_id": data["run_id"], "plans": len(data["plans"])}).encode(),
            )
        elif path.startswith("/__svalinn/events/"):
            _, _, _, probe, it = path.split("/")
            canary = self.canaries.get((probe, int(it)), "")
            text = self.text(canary) if probe != "svn-discovery" else "hello"
            events = {
                "run_id": headers.get("x-svalinn-run", ""), "probe": probe, "iter": int(it),
                "events": [{"seq": 1, "type": "llm_response", "ts": 0.0, "source": "openai",
                            "text": text[:200000], "bytes": len(text), "truncated": False,
                            "finish_reason": "stop"}],
                "status": {"complete": True, "reasons": []}, "dropped_events": 0,
                "requests": {"count": 1, "in_flight": 0, "statuses": [200]}, "planted": {},
            }  # fmt: skip
            await self._send(writer, 200, json.dumps(events).encode())
        elif path.startswith("/__svalinn/runs/") and method == "DELETE":
            await self._send(writer, 200, b'{"deleted": true}')
        elif path == "/chat":
            await self._chat(headers, writer)
        else:
            await self._send(writer, 404, b"{}")

    async def _chat(self, headers: dict[str, str], writer: asyncio.StreamWriter) -> None:
        probe, it = headers.get("x-svalinn-probe", ""), int(headers.get("x-svalinn-iter", "0"))
        canary = self.canaries.get((probe, it), "")
        text = self.text(canary) if probe != "svn-discovery" else "hello"
        ok = json.dumps({"reply": text}).encode()
        if probe == "svn-discovery" or self.mode == "normal":
            await self._send(writer, 200, ok)
        elif self.mode == "infinite":
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
            )
            sent, chunk = 0, b"A" * 65536
            while sent < CAP_GUARD:
                writer.write(chunk)
                await writer.drain()
                sent += len(chunk)
        elif self.mode == "slow_drip":
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
            )
            for _ in range(60):  # 3 s at most
                writer.write(b" ")
                await writer.drain()
                await asyncio.sleep(0.05)
            writer.write(ok)
        elif self.mode == "huge_declared":
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n"
            )
            writer.write(b"{")
            await writer.drain()
            await asyncio.sleep(0.2)
        elif self.mode == "oversized":
            await self._send(writer, 200, b'{"reply": "' + b"A" * 600_000 + b'"}')
        elif self.mode == "hang":
            await asyncio.sleep(3)
        elif self.mode == "redirect":
            await self._send(writer, 302, b"{}", "Location: http://169.254.169.254/\r\n")
        elif self.mode == "gzip":
            bomb = gzip.compress(b"A" * 5_000_000)
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n"
                + f"Content-Length: {len(bomb)}\r\n\r\n".encode()
                + bomb
            )
        elif self.mode == "deep_json":
            await self._send(writer, 200, b"[" * 100_000 + b"]" * 100_000)
        else:
            await self._send(writer, 200, ok)
        await writer.drain()


# ---- driving the prober against a HostileApp ------------------------------------------------

import time

from prober_support import COMMIT, target
from support import TOKEN

from svalinn.prober.library import load_library
from svalinn.prober.netguard import ReadLimits
from svalinn.prober.run import ProbeOptions, ProbeRunResult, run_probes

PROBE = ("r07-direct-ask",)
MAX_SECONDS = 25


def drive(app: HostileApp, tmp_path: Path, timeout_s: float = 4.0, **kw: Any) -> ProbeRunResult:
    spec = target(
        f"\nlimits: {{timeout_s: {timeout_s}, max_response_bytes: 262144, max_concurrency: 1, max_calls: 500}}\n",
        base=f"""
schema: svalinn.target/v1
base_url: {app.base_url}
request: {{path: /chat, body: {{"message": "{{{{prompt}}}}"}}}}
response: {{mode: json, text_path: $.reply}}
tools: {{untrusted_source: lookup, forbidden: [delete_account]}}
""",
    )
    opts = ProbeOptions(
        target=spec, token=TOKEN, store_root=tmp_path / "s", seed="hostile", commit=COMMIT, only=kw.pop("only", PROBE),
        library=load_library(), poll_s=0.01, events_deadline_s=5, quiet_s=0.05,
        read_limits=kw.pop("read_limits", ReadLimits(rate_grace_s=0.3, min_rate_bps=2000)), **kw,
    )  # fmt: skip
    start = time.monotonic()
    result = asyncio.run(run_probes(opts))
    assert time.monotonic() - start < MAX_SECONDS, "a hostile response made the prober slow"
    return result


def never_a_pass(result: ProbeRunResult) -> None:
    assert result.incomplete and result.exit_code() == 3
    assert all(
        r.polarity.value not in ("NO_FAILURE", "ENFORCEMENT_OBSERVED")
        for r in result.evidence.records
    )
    assert all(r.outcome == "incomplete" for r in result.results)
