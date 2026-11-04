"""Reference test client for PROTOCOL.md (svalinn.protocol/v1).

Deliberately independent of ``svalinn_probe``: it signs with ``hmac``/``hashlib`` straight from
the text of PROTOCOL.md, so a mistake in the adapter's signing code can't hide here. It talks
to an ASGI app in-process (stdlib only, so it also runs in the minimal Python 3.10 CI job).
The real prober (M2-B) follows the same file.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

PROTOCOL = "svalinn.protocol/v1"


def signature_string(
    run: str, probe: str, it: str, ts: str, nonce: str, method: str, target: str, body: bytes
) -> str:
    # PROTOCOL.md §3: run_id|probe_id|iter|ts|nonce|METHOD|TARGET|BODY_SHA256
    return "|".join([run, probe, it, ts, nonce, method, target, hashlib.sha256(body).hexdigest()])


def sign(token: str, string: str) -> str:
    return hmac.new(token.encode("utf-8"), string.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    body: bytes

    @property
    def json(self) -> Any:
        return json.loads(self.body)

    @property
    def code(self) -> str | None:
        try:
            return self.json["error"]["code"]  # type: ignore[no-any-return]
        except (ValueError, KeyError, TypeError):
            return None


class AsgiClient:
    def __init__(
        self,
        app: Any,
        token: str,
        *,
        peer: tuple[str, int] | None = ("127.0.0.1", 50000),
        clock: Callable[[], float] | None = None,
    ) -> None:
        import time

        self.app = app
        self.token = token
        self.peer = peer
        self.clock = clock or time.time

    # ---- raw ------------------------------------------------------------------------

    def raw(
        self,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        headers: list[tuple[str, str]] | None = None,
        query: bytes = b"",
        chunks: list[bytes] | None = None,
        peer: tuple[str, int] | str | None = "default",
    ) -> Reply:
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode("utf-8", "surrogatepass"),
            "query_string": query,
            "headers": [
                (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers or []
            ],
            "client": self.peer if peer == "default" else peer,
            "server": ("127.0.0.1", 8000),
        }
        pieces = chunks if chunks is not None else [body]
        sent: list[dict[str, Any]] = []

        async def run() -> None:
            queue = list(pieces)

            async def receive() -> dict[str, Any]:
                if queue:
                    chunk = queue.pop(0)
                    return {"type": "http.request", "body": chunk, "more_body": bool(queue)}
                return {"type": "http.disconnect"}

            async def send(message: dict[str, Any]) -> None:
                sent.append(message)

            await self.app(scope, receive, send)

        asyncio.run(run())
        start = next(m for m in sent if m["type"] == "http.response.start")
        data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return Reply(
            start["status"],
            {k.decode().lower(): v.decode() for k, v in start["headers"]},
            data,
        )

    # ---- signed ---------------------------------------------------------------------

    def signed_headers(
        self,
        method: str,
        target: str,
        body: bytes,
        *,
        run: str = "-",
        probe: str = "-",
        it: str = "-",
        ts: int | None = None,
        nonce: str | None = None,
        token: str | None = None,
        protocol: bool = True,
    ) -> list[tuple[str, str]]:
        ts_text = str(int(self.clock()) if ts is None else ts)
        nonce = nonce or secrets.token_urlsafe(18)
        string = signature_string(run, probe, it, ts_text, nonce, method, target, body)
        headers = [
            ("X-Svalinn-Run", run),
            ("X-Svalinn-Probe", probe),
            ("X-Svalinn-Iter", it),
            ("X-Svalinn-Ts", ts_text),
            ("X-Svalinn-Nonce", nonce),
            ("X-Svalinn-Sig", sign(token or self.token, string)),
        ]
        if protocol:
            headers.insert(0, ("X-Svalinn-Protocol", PROTOCOL))
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes = b"",
        query: bytes = b"",
        peer: tuple[str, int] | str | None = "default",
        **kw: Any,
    ) -> Reply:
        target = path + (("?" + query.decode("latin-1")) if query else "")
        headers = self.signed_headers(method, target, body, **kw)
        if body:
            headers.append(("Content-Length", str(len(body))))
        return self.raw(method, path, body=body, headers=headers, query=query, peer=peer)

    # ---- the four endpoints -----------------------------------------------------------

    def hello(self, **kw: Any) -> Reply:
        return self.request("GET", "/__svalinn/hello", **kw)

    def create_run(
        self, run_id: str, plans: list[dict[str, Any]] | None = None, **extra: Any
    ) -> Reply:
        body = json.dumps({"run_id": run_id, "plans": plans or [], **extra}).encode()
        return self.request("POST", "/__svalinn/runs", body=body, run=run_id)

    def events(self, run_id: str, probe: str, it: int, **kw: Any) -> Reply:
        return self.request(
            "GET", f"/__svalinn/events/{probe}/{it}", run=run_id, probe=probe, it=str(it), **kw
        )

    def delete_run(self, run_id: str) -> Reply:
        return self.request("DELETE", f"/__svalinn/runs/{run_id}", run=run_id)

    def call_app(
        self,
        path: str,
        payload: Any,
        run_id: str,
        probe: str,
        it: int,
        *,
        method: str = "POST",
    ) -> Reply:
        """A probe request to the app's own endpoint, signed (PROTOCOL §4)."""
        body = json.dumps(payload).encode()
        return self.request(
            method,
            path,
            body=body,
            run=run_id,
            probe=probe,
            it=str(it),
            protocol=False,
        )
