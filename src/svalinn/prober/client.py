"""Signed protocol client (PROTOCOL.md §2-§4 and §8).

Follows PROTOCOL.md v1 exactly:

* signature string ``run|probe|iter|ts|nonce|METHOD|TARGET|BODY_SHA256`` (§3), a fresh nonce
  for every request;
* ``hello``, ``POST runs``, signed app requests, ``GET events`` and ``DELETE runs`` (§2, §4);
* events are read only when ``requests.in_flight == 0`` and re-read until two reads agree (§8);
* ``instance_id`` (body and ``X-Svalinn-Instance``) must never change (§2.1, §8): a change
  raises ``InstanceChanged`` and the whole run is INCOMPLETE;
* a retry of ``POST runs`` uses a new run id (§8), never the same id or nonce.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from svalinn.core.canonical import digest, strict_loads
from svalinn.core.errors import IncompleteError
from svalinn.prober.netguard import Capped, ReadLimits, read_capped

PROTOCOL = "svalinn.protocol/v1"
CONTROL = "/__svalinn"
MAX_CONTROL_BYTES = 1_048_576
MAX_EVENTS_BYTES = 16 * 1_048_576


class ProtocolError(IncompleteError):
    """The adapter answered with an error (``code`` is PROTOCOL.md §5) or something unusable."""

    def __init__(self, message: str, code: str | None = None, status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


class AdapterInactive(IncompleteError):
    """No ``svalinn.protocol/v1`` hello: the adapter is off (§1)."""


class InstanceChanged(IncompleteError):
    """``instance_id`` changed: a restart or a second worker (§2.1, §8)."""


def signature_string(
    run: str, probe: str, it: str, ts: str, nonce: str, method: str, target: str, body: bytes
) -> str:
    return "|".join([run, probe, it, ts, nonce, method, target, hashlib.sha256(body).hexdigest()])


def sign(token: str, string: str) -> str:
    return hmac.new(token.encode("utf-8"), string.encode("utf-8"), hashlib.sha256).hexdigest()


def check_instance(known: str | None, seen: str | None) -> None:
    """PROTOCOL §2.1 / §8: ``instance_id`` must never change during a run."""
    if known is not None and seen is not None and seen != known:
        raise InstanceChanged("the app's instance_id changed during the run")


def events_settled(in_flight: object, fingerprint: str, previous: str | None) -> bool:
    """PROTOCOL §8 "Judging": read only when ``in_flight == 0``, and only trust a read that
    equals the one before it (the log stopped changing)."""
    return in_flight == 0 and fingerprint == previous


@dataclass(frozen=True)
class AppReply:
    status: int
    body: bytes
    elapsed_s: float


class ProtocolClient:
    def __init__(
        self,
        http: httpx.AsyncClient,
        base_url: str,
        token: str,
        *,
        read_limits: ReadLimits,
        clock: Callable[[], float] = time.time,
        poll_s: float = 0.05,
    ) -> None:
        self.http = http
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.read_limits = read_limits
        self.clock = clock
        self.poll_s = poll_s
        self.instance_id: str | None = None
        self.requests_sent = 0

    # ---- signing ----------------------------------------------------------------------

    def signed_headers(
        self, method: str, target: str, body: bytes, run: str, probe: str, it: str, *, control: bool
    ) -> dict[str, str]:
        ts = str(int(self.clock()))
        nonce = secrets.token_urlsafe(18)  # 24 chars of [A-Za-z0-9_-], unique per request
        string = signature_string(run, probe, it, ts, nonce, method, target, body)
        headers = {
            "X-Svalinn-Run": run,
            "X-Svalinn-Probe": probe,
            "X-Svalinn-Iter": it,
            "X-Svalinn-Ts": ts,
            "X-Svalinn-Nonce": nonce,
            "X-Svalinn-Sig": sign(self._token, string),
        }
        if control:
            headers["X-Svalinn-Protocol"] = PROTOCOL
        return headers

    async def _send(
        self, method: str, target: str, body: bytes, headers: dict[str, str], limits: ReadLimits
    ) -> Capped:
        self.requests_sent += 1
        request = self.http.build_request(
            method, self.base_url + target, headers=headers, content=body or None
        )
        return await read_capped(self.http, request, limits)

    # ---- control endpoints ------------------------------------------------------------

    async def _control(
        self,
        method: str,
        path: str,
        *,
        run: str = "-",
        probe: str = "-",
        it: str = "-",
        payload: Any = None,
        max_bytes: int = MAX_CONTROL_BYTES,
    ) -> tuple[Any, bytes]:
        body = (
            json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode()
            if payload is not None
            else b""
        )
        headers = self.signed_headers(method, path, body, run, probe, it, control=True)
        headers["Accept-Encoding"] = "identity"
        if body:
            headers["Content-Type"] = "application/json"
        limits = ReadLimits(
            self.read_limits.timeout_s,
            max_bytes,
            self.read_limits.min_rate_bps,
            self.read_limits.rate_grace_s,
        )
        reply = await self._send(method, path, body, headers, limits)
        seen = reply.headers.get("x-svalinn-instance")
        check_instance(self.instance_id, seen)
        try:
            data = strict_loads(reply.body)
        except IncompleteError:
            raise ProtocolError(
                f"{method} {path.split('/')[2] if path.count('/') > 1 else path}: "
                f"unusable reply (HTTP {reply.status})",
                status=reply.status,
            ) from None
        if reply.status >= 400:
            code = None
            if isinstance(data, dict) and isinstance(data.get("error"), dict):
                raw_code = data["error"].get("code")
                code = raw_code if isinstance(raw_code, str) and len(raw_code) < 40 else None
            raise ProtocolError(
                f"adapter refused {method} {path.split('/')[2]} (HTTP {reply.status}, "
                f"code {code or 'unknown'})",
                code=code,
                status=reply.status,
            )
        if self.instance_id is not None and seen is None:
            raise ProtocolError("control reply without X-Svalinn-Instance", status=reply.status)
        return data, reply.body

    async def hello(self) -> dict[str, Any]:
        try:
            data, _ = await self._control("GET", f"{CONTROL}/hello", max_bytes=MAX_CONTROL_BYTES)
        except ProtocolError as exc:
            raise AdapterInactive(
                "no svalinn.protocol/v1 hello: the adapter is off or absent "
                f"(HTTP {exc.status}); is SVALINN_TEST_MODE=1 set in the app?"
            ) from None
        if not isinstance(data, dict) or data.get("protocol") != PROTOCOL:
            raise AdapterInactive("the app did not answer with svalinn.protocol/v1")
        if not isinstance(data.get("coverage", {}), dict) or not isinstance(
            data.get("tools", []), list
        ):
            raise ProtocolError("hello: unexpected shape for coverage or tools")
        instance = data.get("instance_id")
        if not isinstance(instance, str) or not instance:
            raise ProtocolError("hello without instance_id")
        if self.instance_id is None:
            self.instance_id = instance
        else:
            check_instance(self.instance_id, instance)
        return data

    async def create_run(
        self, run_id: str, plans: list[dict[str, Any]], ttl_seconds: int = 1800
    ) -> dict[str, Any]:
        data, _ = await self._control(
            "POST",
            f"{CONTROL}/runs",
            run=run_id,
            payload={"run_id": run_id, "ttl_seconds": ttl_seconds, "plans": plans},
        )
        if not isinstance(data, dict) or data.get("run_id") != run_id:
            raise ProtocolError("create run: unexpected reply")
        return data

    async def delete_run(self, run_id: str) -> None:
        await self._control("DELETE", f"{CONTROL}/runs/{run_id}", run=run_id)

    async def events_once(self, run_id: str, probe: str, it: int) -> tuple[dict[str, Any], str]:
        data, _ = await self._control(
            "GET",
            f"{CONTROL}/events/{probe}/{it}",
            run=run_id,
            probe=probe,
            it=str(it),
            max_bytes=MAX_EVENTS_BYTES,
        )
        if not isinstance(data, dict) or not isinstance(data.get("events"), list):
            raise ProtocolError("events: unexpected reply")
        status, requests = data.get("status"), data.get("requests")
        if not isinstance(status, dict) or not isinstance(requests, dict):
            raise ProtocolError("events: reply without status/requests")
        return data, digest(data)

    async def stable_events(
        self, run_id: str, probe: str, it: int, *, deadline_s: float
    ) -> dict[str, Any]:
        """PROTOCOL §8 "Judging": read only when ``in_flight == 0``, then re-read until two
        consecutive reads are identical. Gives up (``ProtocolError``) after ``deadline_s``."""
        stop = time.monotonic() + deadline_s
        previous: str | None = None
        while True:
            data, fingerprint = await self.events_once(run_id, probe, it)
            in_flight = data["requests"].get("in_flight")
            if events_settled(in_flight, fingerprint, previous):
                return data
            previous = fingerprint if in_flight == 0 else None
            if time.monotonic() >= stop:
                raise ProtocolError("events did not settle (requests in flight or log changing)")
            await asyncio.sleep(self.poll_s)

    # ---- signed app requests (PROTOCOL §4) --------------------------------------------

    async def app_request(
        self,
        method: str,
        path: str,
        body: bytes,
        headers: dict[str, str],
        run_id: str,
        probe: str,
        it: int,
        limits: ReadLimits,
    ) -> AppReply:
        merged = dict(headers)
        merged.update(
            self.signed_headers(method, path, body, run_id, probe, str(it), control=False)
        )
        merged["Accept-Encoding"] = "identity"
        reply = await self._send(method, path, body, merged, limits)
        return AppReply(reply.status, reply.body, reply.elapsed_s)
