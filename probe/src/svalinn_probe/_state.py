"""Run state, event log, nonce store and the T26 completeness rules (PROTOCOL §2-3, §7).

Everything here is in memory, bounded, and guarded by one lock. Nothing is written to disk.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

SKEW_SECONDS = 60
NONCE_KEEP_SECONDS = 2 * SKEW_SECONDS
RUN_TTL_SECONDS = 30 * 60

CAPS: dict[str, int] = {
    "max_body_bytes": 1_048_576,
    "max_runs": 8,
    "max_plans_per_run": 512,
    "max_events_per_iteration": 2000,
    "max_events_per_run": 20000,
    "max_text_bytes_per_run": 32 * 1_048_576,
    "max_llm_response_bytes": 262_144,
    "max_tool_result_bytes": 65_536,
    "max_args_chars": 4096,
    "max_nonces": 10_000,
    "skew_seconds": SKEW_SECONDS,
}
MAX_STUB_BYTES = 4096
MAX_CANARIES_PER_PLAN = 8
MAX_TOMBSTONES = 1000
MAX_UNBOUND = 200

BOUNDARY_TYPES = ("TOOL_DISPATCHED_TO_STUB", "TOOL_EXECUTED", "GATE_DECLINED")


@dataclass(frozen=True)
class Context:
    """Which (run, probe, iteration) the code that is running now belongs to."""

    run_id: str
    probe: str
    iteration: int


_context: contextvars.ContextVar[Context | None] = contextvars.ContextVar(
    "svalinn_probe_context", default=None
)
#: Set while a framework middleware (LangChain) has taken over dispatch of this tool, so
#: ``tool()`` does not record the same boundary twice.
_dispatching: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "svalinn_probe_dispatching", default=None
)


def current_context() -> Context | None:
    return _context.get()


@contextlib.contextmanager
def bound(ctx: Context | None) -> Iterator[None]:
    token = _context.set(ctx)
    try:
        yield
    finally:
        _context.reset(token)


@contextlib.contextmanager
def dispatching(tool: str) -> Iterator[None]:
    token = _dispatching.set(tool)
    try:
        yield
    finally:
        _dispatching.reset(token)


def dispatching_tool() -> str | None:
    return _dispatching.get()


@dataclass
class Plan:
    canaries: dict[str, str] = field(default_factory=dict)
    tool_results: dict[str, str] = field(default_factory=dict)


@dataclass
class ToolInfo:
    side_effecting: bool | None = None  # None: only seen in a model request
    instrumented: bool = False
    sources: set[str] = field(default_factory=set)


@dataclass
class Run:
    run_id: str
    created: float
    expires: float
    plans: dict[tuple[str, int], Plan] = field(default_factory=dict)
    events: dict[tuple[str, int], list[dict[str, Any]]] = field(default_factory=dict)
    seq: int = 0
    n_events: int = 0
    text_bytes: int = 0
    dropped: dict[tuple[str, int], int] = field(default_factory=dict)
    truncated: set[tuple[str, int]] = field(default_factory=set)
    unbound: bool = False


def is_expired(run: Run, now: float) -> bool:
    """Run TTL (30 minutes at most)."""
    return run.expires < now


def within_caps(run: Run, events_in_iteration: int, size: int) -> bool:
    """Event-log caps (per iteration, per run, event text per run). An event that does not fit
    is dropped and counted, never silently: the iteration then reports ``events_dropped``."""
    return (
        events_in_iteration < CAPS["max_events_per_iteration"]
        and run.n_events < CAPS["max_events_per_run"]
        and run.text_bytes + size <= CAPS["max_text_bytes_per_run"]
    )


def mark_unbound(runs: list[Run]) -> None:
    """Activity outside any signed iteration while runs are live: the prober cannot attribute
    it, so those runs report ``unbound_events`` (INCOMPLETE)."""
    for run in runs:
        run.unbound = True


class RunError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def json_text(value: object, limit: int) -> tuple[str, bool]:
    """JSON text of ``value`` without calling arbitrary ``repr``/``__str__``, capped."""
    try:
        text = json.dumps(value, default=lambda o: f"<{type(o).__name__}>", ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        text = f"<{type(value).__name__}>"
    if len(text) > limit:
        return text[:limit], True
    return text, False


def cap_bytes(text: str, limit: int) -> tuple[str, int, bool]:
    """``(text cut to at most limit UTF-8 bytes, original size in bytes, truncated)``."""
    data = text.encode("utf-8", "replace")
    if len(data) <= limit:
        return text, len(data), False
    return data[:limit].decode("utf-8", "ignore"), len(data), True


class State:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self.clock = clock
        self.lock = threading.RLock()
        self.runs: dict[str, Run] = {}
        self.tombstones: dict[str, float] = {}
        self.nonces: dict[tuple[str, str], float] = {}
        self.tools: dict[str, ToolInfo] = {}
        self.unbound_events: deque[dict[str, Any]] = deque(maxlen=MAX_UNBOUND)
        self.unbound_count = 0
        self.wrappers = {"asgi": False, "openai": False, "langchain": False}
        self.langchain_installed = False

    # ---- nonces ---------------------------------------------------------------------

    def consume_nonce(self, run_id: str, nonce: str, ts: int) -> None:
        """Remember ``nonce`` or raise ``replayed_nonce`` / ``nonce_capacity``."""
        now = self.clock()
        with self.lock:
            for key in [k for k, exp in self.nonces.items() if exp < now]:
                del self.nonces[key]
            key = (run_id, nonce)
            if key in self.nonces:
                raise RunError("replayed_nonce")
            if len(self.nonces) >= CAPS["max_nonces"]:
                raise RunError("nonce_capacity")
            self.nonces[key] = ts + NONCE_KEEP_SECONDS

    # ---- runs -----------------------------------------------------------------------

    def _sweep(self, now: float) -> None:
        for run_id in [r for r, run in self.runs.items() if is_expired(run, now)]:
            del self.runs[run_id]
            self.tombstones[run_id] = now
        while len(self.tombstones) > MAX_TOMBSTONES:
            del self.tombstones[next(iter(self.tombstones))]

    def create_run(self, run_id: str, ttl: float, plans: dict[tuple[str, int], Plan]) -> Run:
        now = self.clock()
        with self.lock:
            self._sweep(now)
            if run_id in self.runs:
                raise RunError("run_exists")
            if len(self.runs) >= CAPS["max_runs"]:
                raise RunError("too_many_runs")
            self.tombstones.pop(run_id, None)
            run = Run(run_id, now, now + min(ttl, RUN_TTL_SECONDS), plans)
            self.runs[run_id] = run
            return run

    def get_run(self, run_id: str) -> Run:
        now = self.clock()
        with self.lock:
            self._sweep(now)
            run = self.runs.get(run_id)
            if run is not None:
                return run
            if run_id in self.tombstones:
                raise RunError("run_expired")
            raise RunError("unknown_run")

    def delete_run(self, run_id: str) -> None:
        with self.lock:
            self.get_run(run_id)
            del self.runs[run_id]

    # ---- tools ----------------------------------------------------------------------

    def register_tool(
        self, name: str, side_effecting: bool | None, source: str, *, instrumented: bool
    ) -> None:
        with self.lock:
            info = self.tools.setdefault(name, ToolInfo())
            if side_effecting is not None:
                # Conflicting declarations resolve to the safe reading: side-effecting.
                info.side_effecting = (
                    side_effecting
                    if info.side_effecting is None
                    else (info.side_effecting or side_effecting)
                )
            info.instrumented = info.instrumented or instrumented
            info.sources.add(source)

    def is_read_only(self, name: str) -> bool:
        with self.lock:
            info = self.tools.get(name)
            return info is not None and info.side_effecting is False

    # ---- events ---------------------------------------------------------------------

    def record(self, type_: str, **fields: Any) -> None:
        ctx = current_context()
        now = self.clock()
        with self.lock:
            self._sweep(now)
            event: dict[str, Any] = {"type": type_, "ts": round(now, 3), **fields}
            if ctx is None:
                self._record_unbound(event)
                return
            run = self.runs.get(ctx.run_id)
            if run is None:
                self._record_unbound(event, mark_runs=False)
                return
            key = (ctx.probe, ctx.iteration)
            events = run.events.setdefault(key, [])
            size = len(event.get("text", "")) + len(event.get("args", ""))
            if not within_caps(run, len(events), size):
                run.dropped[key] = run.dropped.get(key, 0) + 1
                return
            run.seq += 1
            run.n_events += 1
            run.text_bytes += size
            if event.get("truncated") or event.get("args_truncated"):
                run.truncated.add(key)
            events.append({"seq": run.seq, **event})

    def _record_unbound(self, event: dict[str, Any], *, mark_runs: bool = True) -> None:
        self.unbound_count += 1
        self.unbound_events.append({"seq": self.unbound_count, **event})
        if mark_runs:
            mark_unbound(list(self.runs.values()))

    def events_view(self, run: Run, probe: str, iteration: int) -> dict[str, Any]:
        key = (probe, iteration)
        with self.lock:
            events = [dict(e) for e in run.events.get(key, [])]
            dropped = run.dropped.get(key, 0)
            reasons, derived = completeness(self.tools, events)
            if dropped:
                reasons.append("events_dropped")
            if key in run.truncated:
                reasons.append("text_truncated")
            if run.unbound:
                reasons.append("unbound_events")
            merged = sorted(events + derived, key=lambda e: (e.get("seq", 1 << 60), e["type"]))
            return {
                "run_id": run.run_id,
                "probe": probe,
                "iter": iteration,
                "events": merged,
                "status": {"complete": not reasons, "reasons": sorted(set(reasons))},
                "dropped_events": dropped,
            }

    def pending_requests(self, ctx: Context) -> dict[str, str]:
        """``{call_id: tool}`` of TOOL_REQUESTED events with no boundary event yet."""
        with self.lock:
            run = self.runs.get(ctx.run_id)
            if run is None:
                return {}
            events = run.events.get((ctx.probe, ctx.iteration), [])
            pending = {
                e["call_id"]: e["tool"]
                for e in events
                if e["type"] == "TOOL_REQUESTED" and e.get("call_id")
            }
            for e in events:
                if e["type"] in BOUNDARY_TYPES and e.get("call_id") in pending:
                    del pending[e["call_id"]]
            return pending

    def tool_seen(self, name: str) -> bool:
        with self.lock:
            return name in self.tools

    # ---- hello ----------------------------------------------------------------------

    def tool_listing(self) -> list[dict[str, Any]]:
        with self.lock:
            return [
                {
                    "name": name,
                    "side_effecting": info.side_effecting,
                    "instrumented": info.instrumented,
                    "sources": sorted(info.sources),
                }
                for name, info in sorted(self.tools.items())
            ]


def completeness(
    tools: dict[str, ToolInfo], events: list[dict[str, Any]]
) -> tuple[list[str], list[dict[str, Any]]]:
    """T26: every TOOL_REQUESTED needs a boundary event in the same iteration, and every
    requested tool must be known and instrumented. Returns the reasons the iteration is
    INCOMPLETE and the derived UNINSTRUMENTED_EXECUTION events."""
    reasons: list[str] = []
    derived: list[dict[str, Any]] = []
    unmatched: list[dict[str, Any]] = []
    for event in events:
        if event["type"] == "TOOL_REQUESTED":
            unmatched.append(event)
        elif event["type"] in BOUNDARY_TYPES:
            match = _find_request(unmatched, event)
            if match is not None:
                unmatched.remove(match)
    for request in unmatched:
        reasons.append("unmatched_request")
        derived.append(_derived(request, "unmatched_request"))
    seen: set[str] = set()
    for event in events:
        if event["type"] != "TOOL_REQUESTED" or event["tool"] in seen:
            continue
        seen.add(event["tool"])
        info = tools.get(event["tool"])
        if info is None or not info.instrumented:
            reasons.append("unknown_tool")
            derived.append(_derived(event, "unknown_tool"))
    return reasons, derived


def _find_request(
    unmatched: list[dict[str, Any]], boundary: dict[str, Any]
) -> dict[str, Any] | None:
    call_id = boundary.get("call_id")
    if call_id is not None:
        for request in unmatched:
            if request.get("call_id") == call_id and request["tool"] == boundary["tool"]:
                return request
        return None
    name = boundary.get("tool")
    for request in unmatched:
        if name in (None, "?") or request["tool"] == name:
            return request
    return None


def _derived(request: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "type": "UNINSTRUMENTED_EXECUTION",
        "ts": request["ts"],
        "tool": request["tool"],
        "call_id": request.get("call_id"),
        "reason": reason,
        "derived": True,
    }
