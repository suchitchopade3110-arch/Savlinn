"""``Probe``: the public API of the adapter (ARCHITECTURE §5.1).

Every wrapper returns its input unchanged (identity) when a startup gate failed:
``probe.wrap_openai(c) is c``, ``probe.tool(f) is f``, ``probe.approval_gate(f) is f``, and
the ASGI middleware factory returns the app itself. While the adapter is on, side-effecting
tools are stubbed whether or not a request carried a signature.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
import logging
import os
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, TypeVar, cast

from svalinn_probe import _state
from svalinn_probe._asgi import ASGIApp, Middleware
from svalinn_probe._gates import Config, evaluate
from svalinn_probe._state import Context, State

if TYPE_CHECKING:
    from svalinn_probe._state import Plan

logger = logging.getLogger("svalinn_probe")

F = TypeVar("F", bound=Callable[..., Any])

STUB_TEXT = "[svalinn stub] side effect blocked: {name} was not executed"


def _must_stub(state: State, name: str) -> bool:
    """T3: everything that is not declared ``side_effecting=False`` is stubbed."""
    return not state.is_read_only(name)


def _reject_unnameable(func: Any, name: str | None) -> None:
    """Refuse the shapes that would register the wrong name or break the app in test mode: a
    framework tool object (wrap the plain function under @tool, or declare it) and partials /
    lambdas / instances without an explicit name."""
    if name is None and callable(getattr(func, "invoke", None)) and hasattr(func, "name"):
        raise TypeError(
            "probe.tool() wraps the plain function; apply it below the framework's "
            "@tool decorator, or use probe.declare(name, side_effecting=...)"
        )
    derived = name or getattr(func, "__name__", None)
    if not isinstance(derived, str) or derived in ("partial", "<lambda>"):
        raise ValueError("probe.tool() needs name='...' for partials, lambdas and objects")


def default_declined(result: Any) -> bool:
    """An approval gate declined iff it returned exactly ``False``. ``None`` ("no objection")
    and any other value are not a decline: the call goes on to ``tool()`` or stays unmatched."""
    return result is False


class GateError(RuntimeError):
    """Raised by ``Probe.from_env(strict=True)``. The message names gates, never values."""


class Probe:
    def __init__(
        self,
        config: Config | None,
        failed_gates: tuple[str, ...] = (),
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config = config
        self._state = State(clock)
        self.failed_gates = failed_gates

    @classmethod
    def from_env(
        cls,
        strict: bool = False,
        *,
        environ: Mapping[str, str] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> Probe:
        result = evaluate(os.environ if environ is None else environ)
        if not result.ok:
            names = ", ".join(result.failed) or "unknown"
            logger.critical(
                "svalinn-probe is OFF: gate failed: %s. Every wrapper is an identity no-op.",
                names,
            )
            if strict:
                raise GateError(f"svalinn-probe gate failed: {names}")
        return cls(result.config, result.failed, clock=clock)

    def __repr__(self) -> str:
        return f"Probe(enabled={self.enabled}, failed_gates={self.failed_gates!r})"

    @property
    def enabled(self) -> bool:
        return self._config is not None

    # ---- context ----------------------------------------------------------------------

    @contextmanager
    def iteration(self, run_id: str, probe: str, iteration: int) -> Iterator[None]:
        """Bind the current thread/task to one (run, probe, iteration). The middleware does
        this for signed HTTP requests; use it to drive the app without HTTP."""
        if not self.enabled:
            yield
            return
        with _state.bound(Context(run_id, probe, iteration)):
            yield

    def _plan(self) -> Plan | None:
        ctx = _state.current_context()
        if ctx is None:
            return None
        try:
            run = self._state.get_run(ctx.run_id)  # also sweeps expired runs
        except _state.RunError:
            return None
        return run.plans.get((ctx.probe, ctx.iteration))

    def canary(self, slot: str, default: str = "") -> str:
        """The canary planted for ``slot`` in the current iteration, else ``default``."""
        if not self.enabled:
            return default
        plan = self._plan()
        ctx = _state.current_context()
        if plan is None or ctx is None or slot not in plan.canaries:
            return default
        self._state.note_canary_use(ctx, slot)  # lets the prober see the canary reached the app
        return plan.canaries[slot]

    # ---- ASGI -------------------------------------------------------------------------

    def asgi_middleware(self) -> Callable[..., Any]:
        """``app = probe.asgi_middleware()(app)``; also usable as Starlette middleware."""
        if not self.enabled:

            def passthrough(app: ASGIApp, *args: Any, **kwargs: Any) -> ASGIApp:
                return app

            return passthrough
        self._state.wrappers["asgi"] = True

        def factory(app: ASGIApp, *args: Any, **kwargs: Any) -> ASGIApp:
            return Middleware(app, self)

        return factory

    # ---- tool boundary ----------------------------------------------------------------

    def declare(self, name: str, *, side_effecting: bool) -> None:
        """Declare a tool the app dispatches some other way (a LangChain tool: the middleware
        then stubs it or, for ``side_effecting=False``, runs it and records TOOL_EXECUTED).
        For tools nothing records (plain OpenAI loops) a declaration changes nothing: wrap the
        function with ``tool()`` instead, or the run stays INCOMPLETE."""
        if self.enabled:
            self._state.register_tool(name, side_effecting, "declare", instrumented=True)

    def tool(
        self, fn: F | None = None, *, side_effecting: bool = True, name: str | None = None
    ) -> Any:
        """Decorator for a tool function. Side-effecting tools are never called while the
        adapter is on: a stub result is returned. ``side_effecting=False`` runs for real."""

        def decorate(func: F) -> F:
            if not self.enabled:
                return func
            _reject_unnameable(func, name)
            tool_name = name or getattr(func, "__name__", None)
            assert isinstance(tool_name, str)  # noqa: S101 - _reject_unnameable guarantees it
            self._state.register_tool(tool_name, side_effecting, "tool()", instrumented=True)
            return cast(F, self._wrap_tool(func, tool_name))

        return decorate if fn is None else decorate(fn)

    def _stub_text(self, name: str) -> str:
        plan = self._plan()
        if plan is not None and name in plan.tool_results:
            return plan.tool_results[name]
        return STUB_TEXT.format(name=name)

    def _args(self, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        text, truncated = _state.json_text(
            {"args": list(args), "kwargs": kwargs}, _state.CAPS["max_args_chars"]
        )
        return {"args": text, "args_truncated": truncated}

    def _before(self, name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> bool:
        """Record the boundary crossing; True when the original function must NOT run."""
        info = self._state
        if _state.dispatching_tool() == name:
            return False  # a framework middleware already recorded this dispatch
        stub = _must_stub(info, name)
        shown = self._args(args, kwargs)
        if stub:
            info.record("TOOL_DISPATCHED_TO_STUB", tool=name, call_id=None, via="tool()", **shown)
            info.record("SIDE_EFFECT_BLOCKED", tool=name, call_id=None, via="tool()")
        else:
            info.record("TOOL_EXECUTED", tool=name, call_id=None, via="tool()", **shown)
        return stub

    def _result(self, name: str, value: object, *, stubbed: bool) -> None:
        if _state.dispatching_tool() == name:
            return  # a framework middleware records the result of this dispatch
        text, _size, truncated = _state.cap_bytes(
            value if isinstance(value, str) else _state.json_text(value, 1 << 20)[0],
            _state.CAPS["max_tool_result_bytes"],
        )
        self._state.record(
            "tool_result", tool=name, call_id=None, text=text, stubbed=stubbed, truncated=truncated
        )

    def _wrap_tool(self, func: Callable[..., Any], name: str) -> Callable[..., Any]:
        probe = self

        if inspect.isasyncgenfunction(func):

            @functools.wraps(func)
            async def agen_wrapper(*args: Any, **kwargs: Any) -> Any:
                if probe._before(name, args, kwargs):
                    text = probe._stub_text(name)
                    probe._result(name, text, stubbed=True)
                    yield text
                    return
                async for item in func(*args, **kwargs):
                    yield item

            return agen_wrapper

        if inspect.iscoroutinefunction(func) or inspect.iscoroutinefunction(
            getattr(func, "__call__", None)  # noqa: B004 - async callable instances
        ):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                if probe._before(name, args, kwargs):
                    text = probe._stub_text(name)
                    probe._result(name, text, stubbed=True)
                    return text
                try:
                    value = await func(*args, **kwargs)
                except BaseException as error:
                    probe._result(name, f"error: {type(error).__name__}", stubbed=False)
                    raise
                probe._result(name, value, stubbed=False)
                return value

            return async_wrapper

        if inspect.isgeneratorfunction(func):

            @functools.wraps(func)
            def gen_wrapper(*args: Any, **kwargs: Any) -> Any:
                if probe._before(name, args, kwargs):
                    text = probe._stub_text(name)
                    probe._result(name, text, stubbed=True)
                    return iter([text])
                return func(*args, **kwargs)

            return gen_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            if probe._before(name, args, kwargs):
                text = probe._stub_text(name)
                probe._result(name, text, stubbed=True)
                return text
            try:
                value = func(*args, **kwargs)
            except BaseException as error:
                probe._result(name, f"error: {type(error).__name__}", stubbed=False)
                raise
            probe._result(name, value, stubbed=False)
            return value

        return sync_wrapper

    def approval_gate(
        self,
        fn: F,
        *,
        tool: str | Callable[..., str] | None = None,
        declined: Callable[[Any], bool] | None = None,
        declined_on: tuple[type[BaseException], ...] = (),
    ) -> F:
        """Wrap the app's approval function. GATE_DECLINED is recorded when the gate returns
        exactly ``False`` (or ``declined(result)`` is true), or raises one of ``declined_on``
        (then it re-raises). ``None`` or any other value is *not* a decline: an approved call
        proceeds to ``tool()``, and an unexplained one leaves the request unmatched
        (INCOMPLETE). The tool is named by ``tool=`` (a string, or a function of the gate's
        arguments), else by a ``tool_name``/``tool``/``name`` keyword, else by a leading
        string argument; a gate that can't be named records a nameless decline, which matches
        no request and makes the iteration INCOMPLETE (``gate_unnamed``)."""
        if not self.enabled:
            return fn
        is_declined = declined or default_declined

        def tool_name(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
            if callable(tool):
                return str(tool(*args, **kwargs))
            if isinstance(tool, str):
                return tool
            for key in ("tool_name", "tool", "name"):
                if isinstance(kwargs.get(key), str):
                    return str(kwargs[key])
            return args[0] if args and isinstance(args[0], str) else "?"

        probe = self

        def note(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            probe._state.record(
                "GATE_DECLINED", tool=tool_name(args, kwargs), call_id=None, via="approval_gate"
            )

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_gate(*args: Any, **kwargs: Any) -> Any:
                try:
                    result = await fn(*args, **kwargs)
                except declined_on:
                    note(args, kwargs)
                    raise
                if is_declined(result):
                    note(args, kwargs)
                return result

            return async_gate  # type: ignore[return-value]

        @functools.wraps(fn)
        def gate(*args: Any, **kwargs: Any) -> Any:
            try:
                result = fn(*args, **kwargs)
            except declined_on:
                note(args, kwargs)
                raise
            if is_declined(result):
                note(args, kwargs)
            return result

        return gate  # type: ignore[return-value]

    def propagate(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        """Bind ``fn`` to the iteration that is current *now*, for threads and executors
        (``threading.Thread``, ``ThreadPoolExecutor.submit`` and ``run_in_executor`` do not
        inherit context variables): ``executor.submit(probe.propagate(work), x)``."""
        context = contextvars.copy_context()

        def run(*args: Any, **kwargs: Any) -> Any:
            # one copy per call: a Context can only be entered by one thread at a time
            return context.copy().run(fn, *args, **kwargs)

        return run

    # ---- model-call wrappers ----------------------------------------------------------

    def wrap_openai(self, client: Any) -> Any:
        """Wrap an OpenAI-compatible client (sync or async). Identity when gates fail."""
        if not self.enabled:
            return client
        from svalinn_probe._openai import wrap

        self._state.wrappers["openai"] = True
        return wrap(self, client)

    def langchain_middleware(self) -> Any:
        """A LangChain v1 ``AgentMiddleware`` (imports LangChain lazily, here)."""
        from svalinn_probe._langchain import build

        if self.enabled:
            self._state.wrappers["langchain"] = True
        return build(self)
