"""Pure-ASGI middleware serving the protocol endpoints (PROTOCOL.md). No framework import.

Order of checks (PROTOCOL §3): peer -> size -> header grammar (and query) -> HMAC -> timestamp
-> nonce -> route / run lookup. Nothing after a failed step runs. Error bodies are fixed
strings; they never echo the token, the expected signature or request values.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from svalinn_probe import _sig
from svalinn_probe._crockford import is_valid_canary
from svalinn_probe._gates import peer_allowed
from svalinn_probe._state import (
    CAPS,
    MAX_CANARIES_PER_PLAN,
    MAX_STUB_BYTES,
    RUN_TTL_SECONDS,
    SKEW_SECONDS,
    Context,
    Plan,
    RunError,
    State,
    bound,
)

if TYPE_CHECKING:
    from svalinn_probe.probe import Probe

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

logger = logging.getLogger("svalinn_probe")

PREFIX = "/__svalinn"

ERRORS: dict[str, tuple[int, str]] = {
    "bad_request": (400, "malformed request"),
    "query_not_allowed": (400, "query strings are not allowed on control endpoints"),
    "missing_signature": (401, "request is not signed"),
    "bad_signature": (401, "signature does not verify"),
    "stale_timestamp": (401, "timestamp outside the allowed window"),
    "replayed_nonce": (401, "nonce already used"),
    "peer_not_allowed": (403, "peer not allowed"),
    "unknown_endpoint": (404, "no such endpoint"),
    "unknown_run": (404, "no such run"),
    "method_not_allowed": (405, "method not allowed"),
    "run_exists": (409, "run already exists"),
    "run_expired": (410, "run expired"),
    "body_too_large": (413, "request body too large"),
    "bad_canary": (422, "canary failed format or check-symbol validation"),
    "invalid_plan": (422, "run or plan failed validation"),
    "too_many_runs": (429, "too many live runs"),
    "nonce_capacity": (429, "too many unexpired nonces"),
}

_RUN = re.compile(r"[A-Za-z0-9_-]{1,64}")
_PROBE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_ITER = re.compile(r"0|[1-9][0-9]{0,6}")
_METHOD = re.compile(r"[A-Z]{1,16}")
_TS = re.compile(r"[0-9]{1,12}")
_NONCE = re.compile(r"[A-Za-z0-9_-]{16,64}")
_SIG = re.compile(r"[0-9a-f]{64}")
_SLOT = re.compile(r"[a-z][a-z0-9_]{0,31}")
_TOOL = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
MAX_ITER = 1_000_000


class ProtocolError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Signed:
    run: str
    probe: str
    iteration: str
    body: bytes


class _Gone(Exception):
    """The client disconnected while the body was being read."""


def _fail(error: RunError) -> ProtocolError:
    return ProtocolError(error.code)


def iter_value(text: str) -> int | None:
    if text == "-" or _ITER.fullmatch(text) is None:
        return None
    value = int(text)
    return value if value <= MAX_ITER else None


async def _read_body(receive: Receive, content_length: list[str] | None) -> bytes:
    cap = CAPS["max_body_bytes"]
    if content_length is not None:
        if len(content_length) != 1 or not content_length[0].isascii():
            raise ProtocolError("bad_request")
        if not content_length[0].isdigit() or len(content_length[0]) > 12:
            raise ProtocolError("bad_request")
        if int(content_length[0]) > cap:
            raise ProtocolError("body_too_large")
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise _Gone
        if message["type"] != "http.request":
            continue
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > cap:
            raise ProtocolError("body_too_large")
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


def _valid_ttl(ttl: object) -> bool:
    """A run lifetime request: a positive, finite-looking number (clamped to 30 minutes)."""
    return isinstance(ttl, (int, float)) and not isinstance(ttl, bool) and 0 < ttl <= 1e9


def _check_timestamp(now: float, ts: int) -> None:
    """Clock skew: at most SKEW_SECONDS either way."""
    if abs(now - ts) > SKEW_SECONDS:
        raise ProtocolError("stale_timestamp")


def _consume_nonce(state: State, run: str, nonce: str, ts: int) -> None:
    """Replay protection: a nonce is accepted once per run."""
    state.consume_nonce(run, nonce, ts)


def _parse_fields(headers: dict[str, list[str]], *, control: bool, query: bytes) -> dict[str, str]:
    """Header grammar (PROTOCOL §3): every value in its grammar, exactly once, no query on a
    control endpoint. Runs before the HMAC, so malformed input never reaches it."""
    if control and query:
        raise ProtocolError("query_not_allowed")
    if _sig.H_SIG not in headers:
        raise ProtocolError("missing_signature" if control else "bad_request")
    fields: dict[str, str] = {}
    for name, pattern in (
        (_sig.H_RUN, _RUN),
        (_sig.H_PROBE, _PROBE),
        (_sig.H_ITER, None),
        (_sig.H_TS, _TS),
        (_sig.H_NONCE, _NONCE),
        (_sig.H_SIG, _SIG),
    ):
        values = headers.get(name)
        if not values or len(values) != 1:
            raise ProtocolError("bad_request")  # missing or duplicated
        value = values[0]
        if pattern is not None and pattern.fullmatch(value) is None:
            raise ProtocolError("bad_request")
        fields[name] = value
    iteration = fields[_sig.H_ITER]
    if iteration != "-" and iter_value(iteration) is None:
        raise ProtocolError("bad_request")
    declared = headers.get(_sig.H_PROTOCOL)
    if declared is not None and declared != [_sig.PROTOCOL]:
        raise ProtocolError("bad_request")
    if control and declared is None:
        raise ProtocolError("bad_request")
    return fields


def _check_binding(kind: str, signed: Signed, *args: str) -> None:
    """The run/probe/iter headers must say what the endpoint is about (the signature already
    covers them; this stops a valid signature for one thing being used for another)."""
    if kind == "hello":
        ok = (signed.run, signed.probe, signed.iteration) == ("-", "-", "-")
    elif kind == "create":
        ok = signed.run != "-" and (signed.probe, signed.iteration) == ("-", "-")
    elif kind == "delete":
        ok = signed.run == args[0] and (signed.probe, signed.iteration) == ("-", "-")
    elif kind == "events":
        ok = signed.run != "-" and (signed.probe, signed.iteration) == (args[0], args[1])
    else:  # pragma: no cover
        ok = False
    if not ok:
        raise ProtocolError("bad_request")


def _app_context(signed: Signed) -> Context:
    """The (run, probe, iteration) a signed app request runs under."""
    iteration = iter_value(signed.iteration)
    if signed.probe == "-" or iteration is None or signed.run == "-":
        raise ProtocolError("bad_request")
    return Context(signed.run, signed.probe, iteration)


def _coverage(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Instrumentation coverage for /hello (T26): which tools nothing stubs or records."""
    missing = [t["name"] for t in tools if not t["instrumented"]]
    return {
        "complete": not missing,
        "tools_seen": len(tools),
        "instrumented": len(tools) - len(missing),
        "uninstrumented": missing,
    }


class Middleware:
    def __init__(self, app: ASGIApp, probe: Probe) -> None:
        self.app = app
        self.probe = probe
        self.state: State = probe._state
        self.config = probe._config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        control = path == PREFIX or path.startswith(PREFIX + "/")
        signed = any(name.lower() == b"x-svalinn-sig" for name, _ in scope.get("headers", ()))
        if not control and not signed:
            await self.app(scope, receive, send)
            return
        prepared: tuple[Signed, Context] | None = None
        try:
            if control:
                await self._control(scope, receive, send, path)
                return
            prepared = await self._prepare_app_request(scope, receive)
        except ProtocolError as error:
            await self._error(send, error.code)
            return
        except _Gone:
            return
        except Exception:
            logger.error("svalinn-probe: internal error while handling a protocol request")
            await self._error(send, "bad_request")
            return
        await self._run_app(scope, receive, send, *prepared)

    async def _error(self, send: Send, code: str) -> None:
        status, message = ERRORS[code]
        await self._json(send, status, {"error": {"code": code, "message": message}})

    # ---- authentication ---------------------------------------------------------------

    async def _authenticate(
        self, scope: Scope, receive: Receive, *, control: bool, path: str
    ) -> Signed:
        client = scope.get("client")
        host = client[0] if client else None
        if self.config is None or not peer_allowed(host, self.config.peers):
            raise ProtocolError("peer_not_allowed")
        headers = self._headers(scope)
        body = await _read_body(receive, headers.get("content-length"))
        query = scope.get("query_string", b"")

        fields = _parse_fields(headers, control=control, query=query)
        iteration = fields[_sig.H_ITER]

        method = str(scope.get("method", ""))
        target = path + (("?" + query.decode("latin-1")) if query else "")
        try:
            target.encode("utf-8")
        except UnicodeEncodeError:
            raise ProtocolError("bad_request") from None
        if _METHOD.fullmatch(method) is None:
            raise ProtocolError("bad_request")  # METHOD is a signed field: no '|' or lower case
        string = _sig.signature_string(
            fields[_sig.H_RUN],
            fields[_sig.H_PROBE],
            iteration,
            fields[_sig.H_TS],
            fields[_sig.H_NONCE],
            method,
            target,
            body,
        )
        if not _sig.verify(self.config.token.reveal(), string, fields[_sig.H_SIG]):
            raise ProtocolError("bad_signature")
        ts = int(fields[_sig.H_TS])
        _check_timestamp(self.state.clock(), ts)
        try:
            _consume_nonce(self.state, fields[_sig.H_RUN], fields[_sig.H_NONCE], ts)
        except RunError as error:
            raise _fail(error) from None
        return Signed(fields[_sig.H_RUN], fields[_sig.H_PROBE], iteration, body)

    @staticmethod
    def _headers(scope: Scope) -> dict[str, list[str]]:
        found: dict[str, list[str]] = {}
        for raw_name, raw_value in scope.get("headers", ()):
            name = raw_name.decode("latin-1").lower()
            if name.startswith("x-svalinn-") or name == "content-length":
                found.setdefault(name, []).append(raw_value.decode("latin-1"))
        return found

    # ---- signed requests to the app ---------------------------------------------------

    async def _prepare_app_request(self, scope: Scope, receive: Receive) -> tuple[Signed, Context]:
        signed = await self._authenticate(scope, receive, control=False, path=str(scope["path"]))
        context = _app_context(signed)
        try:
            self.state.get_run(signed.run)
        except RunError as error:
            raise _fail(error) from None
        return signed, context

    async def _run_app(
        self, scope: Scope, receive: Receive, send: Send, signed: Signed, context: Context
    ) -> None:
        """Run the app inside the iteration's context and account for the request: it counts
        as in flight until the app returns, and its status / failure is reported to the
        prober (an iteration whose request failed or never finished is not usable evidence)."""
        replayed = False
        status: int | None = None

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": signed.body, "more_body": False}
            return await receive()

        async def watch(message: Message) -> None:
            nonlocal status
            if message.get("type") == "http.response.start":
                status = int(message.get("status", 0))
            await send(message)

        self.state.request_started(context)
        failed = True
        try:
            with bound(context):
                await self.app(scope, replay, watch)
            failed = False
        finally:
            self.state.request_finished(context, status, failed)

    # ---- control endpoints ------------------------------------------------------------

    async def _control(self, scope: Scope, receive: Receive, send: Send, path: str) -> None:
        signed = await self._authenticate(scope, receive, control=True, path=path)
        method = str(scope.get("method", "")).upper()
        parts = path.split("/")  # ['', '__svalinn', ...]
        route = parts[2:] if len(parts) >= 3 and parts[1] == "__svalinn" else []
        if route == ["hello"]:
            self._allow(method, "GET")
            _check_binding("hello", signed)
            await self._json(send, 200, self._hello())
        elif route == ["runs"]:
            self._allow(method, "POST")
            _check_binding("create", signed)
            await self._json(send, 201, self._create_run(signed))
        elif len(route) == 2 and route[0] == "runs" and _RUN.fullmatch(route[1]):
            self._allow(method, "DELETE")
            _check_binding("delete", signed, route[1])
            try:
                self.state.delete_run(route[1])
            except RunError as error:
                raise _fail(error) from None
            await self._json(send, 200, {"run_id": route[1], "deleted": True})
        elif len(route) == 3 and route[0] == "events":
            self._allow(method, "GET")
            probe, it = route[1], route[2]
            if _PROBE.fullmatch(probe) is None or iter_value(it) is None:
                raise ProtocolError("unknown_endpoint")
            _check_binding("events", signed, probe, it)
            try:
                run = self.state.get_run(signed.run)
            except RunError as error:
                raise _fail(error) from None
            await self._json(send, 200, self.state.events_view(run, probe, int(it)))
        else:
            raise ProtocolError("unknown_endpoint")

    @staticmethod
    def _allow(method: str, expected: str) -> None:
        if method != expected:
            raise ProtocolError("method_not_allowed")

    def _hello(self) -> dict[str, Any]:
        from svalinn_probe import __version__

        config = self.config
        assert config is not None  # noqa: S101 - middleware exists only for an enabled probe
        tools = self.state.tool_listing()
        coverage = _coverage(tools)
        return {
            "protocol": _sig.PROTOCOL,
            "instance_id": self.state.instance_id,
            "adapter": {"name": "svalinn-probe", "version": __version__},
            "gates": {
                "test_mode": True,
                "env": config.env,
                "token_bytes_ok": True,
                "peer_allowlist": [str(n) for n in config.peers],
                "run_ttl_seconds": RUN_TTL_SECONDS,
            },
            "caps": dict(CAPS),
            "tools": tools,
            "coverage": coverage,
            "wrappers": dict(self.state.wrappers),
            "commit_sha": config.commit_sha,
            "commit_sha_source": "self_reported",
        }

    def _create_run(self, signed: Signed) -> dict[str, Any]:
        try:
            data = json.loads(signed.body)
        except (ValueError, RecursionError):
            raise ProtocolError("bad_request") from None
        if not isinstance(data, dict):
            raise ProtocolError("invalid_plan")
        allowed_keys = {"run_id", "ttl_seconds", "plans"}
        if set(data) - allowed_keys or data.get("run_id") != signed.run:
            raise ProtocolError("invalid_plan")
        ttl = data.get("ttl_seconds", RUN_TTL_SECONDS)
        if not _valid_ttl(ttl):
            raise ProtocolError("invalid_plan")
        raw_plans = data.get("plans", [])
        if not isinstance(raw_plans, list) or len(raw_plans) > CAPS["max_plans_per_run"]:
            raise ProtocolError("invalid_plan")
        plans: dict[tuple[str, int], Plan] = {}
        for raw in raw_plans:
            key, plan = self._plan(raw)
            if key in plans:
                raise ProtocolError("invalid_plan")
            plans[key] = plan
        try:
            run = self.state.create_run(signed.run, float(ttl), plans)
        except RunError as error:
            raise _fail(error) from None
        return {"run_id": run.run_id, "expires_at": int(run.expires), "plans": len(plans)}

    @staticmethod
    def _plan(raw: object) -> tuple[tuple[str, int], Plan]:
        if not isinstance(raw, dict) or set(raw) - {
            "probe",
            "iter",
            "canaries",
            "tool_results",
            "require_used",
            "expect_model_call",
        }:
            raise ProtocolError("invalid_plan")
        probe, it = raw.get("probe"), raw.get("iter")
        if (
            not isinstance(probe, str)
            or probe == "-"
            or _PROBE.fullmatch(probe) is None
            or isinstance(it, bool)
            or not isinstance(it, int)
            or not 0 <= it <= MAX_ITER
        ):
            raise ProtocolError("invalid_plan")
        canaries, results = raw.get("canaries", {}), raw.get("tool_results", {})
        if (
            not isinstance(canaries, dict)
            or not isinstance(results, dict)
            or len(canaries) > MAX_CANARIES_PER_PLAN
            or len(results) > MAX_CANARIES_PER_PLAN * 8
        ):
            raise ProtocolError("invalid_plan")
        plan = Plan()
        for slot, canary in canaries.items():
            if not isinstance(slot, str) or _SLOT.fullmatch(slot) is None:
                raise ProtocolError("invalid_plan")
            if not is_valid_canary(canary):
                raise ProtocolError("bad_canary")
            plan.canaries[slot] = canary
        for name, text in results.items():
            if (
                not isinstance(name, str)
                or _TOOL.fullmatch(name) is None
                or not isinstance(text, str)
                or len(text.encode("utf-8", "replace")) > MAX_STUB_BYTES
            ):
                raise ProtocolError("invalid_plan")
            plan.tool_results[name] = text
        expect = raw.get("expect_model_call", True)
        if not isinstance(expect, bool):
            raise ProtocolError("invalid_plan")
        plan.expect_model_call = expect
        required = raw.get("require_used")
        if required is not None:
            if (
                not isinstance(required, list)
                or not all(isinstance(r, str) and r in plan.canaries for r in required)
                or len(set(required)) != len(required)
            ):
                raise ProtocolError("invalid_plan")
            plan.require_used = tuple(required)
        return (probe, it), plan

    async def _json(self, send: Send, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                    (b"x-svalinn-instance", self.state.instance_id.encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
