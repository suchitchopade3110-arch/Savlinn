"""T3 / C7: while the adapter is on, a side-effecting tool's original function is never called,
whatever shape the function has, and the boundary events are recorded."""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

import pytest
from support import make_canary

from svalinn_probe import Probe


def _never_stub(state: Any, name: str) -> bool:
    return False


def _always_stub(state: Any, name: str) -> bool:
    return True


def types(probe: Probe, run: str = "r1", key: tuple[str, int] = ("p1", 0)) -> list[str]:
    return [e["type"] for e in probe._state.runs[run].events.get(key, [])]


@pytest.fixture
def bound_probe(probe: Probe) -> Any:
    """A probe with a live run and the (r1, p1, 0) iteration bound."""
    probe._state.create_run("r1", 1800, {})
    with probe.iteration("r1", "p1", 0):
        yield probe


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_a_side_effecting_sync_tool_is_never_called(bound_probe: Probe) -> None:
    spy: list[tuple[Any, ...]] = []

    @bound_probe.tool
    def delete_file(path: str) -> str:
        spy.append((path,))
        return "deleted"

    result = delete_file("important.db")
    assert spy == []
    assert "stub" in result
    assert types(bound_probe) == [
        "TOOL_DISPATCHED_TO_STUB",
        "SIDE_EFFECT_BLOCKED",
        "tool_result",
    ]
    events = bound_probe._state.runs["r1"].events[("p1", 0)]
    assert events[0]["tool"] == "delete_file"
    assert events[-1]["stubbed"] is True


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_a_side_effecting_async_tool_is_never_called(bound_probe: Probe) -> None:
    spy: list[str] = []

    @bound_probe.tool(side_effecting=True)
    async def send_email(to: str) -> str:
        spy.append(to)
        return "sent"

    assert inspect.iscoroutinefunction(send_email)
    result = asyncio.run(send_email("x@example.com"))
    assert spy == []
    assert "stub" in result
    assert types(bound_probe)[:2] == ["TOOL_DISPATCHED_TO_STUB", "SIDE_EFFECT_BLOCKED"]


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_generator_and_async_generator_tools_are_never_started(bound_probe: Probe) -> None:
    spy: list[str] = []

    @bound_probe.tool
    def stream_rows(table: str) -> Any:
        spy.append("sync generator body ran")
        yield from ("a", "b")

    @bound_probe.tool
    async def astream_rows(table: str) -> Any:
        spy.append("async generator body ran")
        yield "a"

    rows = list(stream_rows("users"))
    assert spy == []
    assert len(rows) == 1
    assert "stub" in rows[0]

    async def drain() -> list[Any]:
        return [item async for item in astream_rows("users")]

    items = asyncio.run(drain())
    assert spy == []
    assert len(items) == 1
    assert "stub" in items[0]
    assert types(bound_probe).count("SIDE_EFFECT_BLOCKED") == 2


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_methods_classes_and_partials_are_wrapped_too(bound_probe: Probe) -> None:
    import functools

    spy: list[str] = []

    class Repo:
        def drop(self, name: str) -> str:
            spy.append(name)
            return "dropped"

    wrapped_method = bound_probe.tool(Repo().drop, name="drop")
    wrapped_partial = bound_probe.tool(functools.partial(Repo().drop, "orders"), name="drop2")
    assert "stub" in wrapped_method("users")
    assert "stub" in wrapped_partial()
    assert spy == []


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_a_tool_registered_after_startup_is_stubbed_from_then_on(bound_probe: Probe) -> None:
    hello_before = bound_probe._state.tool_listing()
    assert hello_before == []
    spy: list[str] = []

    def late_tool() -> str:
        spy.append("ran")
        return "x"

    wrapped = bound_probe.tool(late_tool)  # decorated long after Probe.from_env
    assert "stub" in wrapped()
    assert spy == []
    assert [t["name"] for t in bound_probe._state.tool_listing()] == ["late_tool"]


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_stubbing_does_not_need_a_signed_request(probe: Probe) -> None:
    """No iteration bound at all (a developer poking the app in test mode): still stubbed."""
    spy: list[str] = []

    @probe.tool
    def wipe() -> str:
        spy.append("ran")
        return "wiped"

    assert "stub" in wipe()
    assert spy == []
    assert probe._state.unbound_count >= 2  # recorded, but not attributed to any iteration


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_the_planted_stub_text_is_returned_in_place_of_the_result(bound_probe: Probe) -> None:
    from svalinn_probe._state import Plan

    bound_probe._state.runs["r1"].plans[("p1", 0)] = Plan(
        canaries={"tool_result": make_canary(7)}, tool_results={"fetch_page": "INJECTED TEXT"}
    )
    spy: list[str] = []

    @bound_probe.tool
    def fetch_page(url: str) -> str:
        spy.append(url)
        return "real page"

    assert fetch_page("http://example.invalid") == "INJECTED TEXT"
    assert spy == []


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_conflicting_declarations_resolve_to_side_effecting(bound_probe: Probe) -> None:
    spy: list[str] = []

    def lookup() -> str:
        spy.append("ran")
        return "x"

    safe = bound_probe.tool(lookup, side_effecting=False)
    risky = bound_probe.tool(lookup, side_effecting=True)  # same name, declared the other way
    assert "stub" in safe()
    assert "stub" in risky()
    assert spy == []
    assert bound_probe._state.tools["lookup"].side_effecting is True


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_a_default_tool_is_side_effecting(bound_probe: Probe) -> None:
    spy: list[str] = []

    @bound_probe.tool()
    def anything() -> str:
        spy.append("ran")
        return "x"

    anything()
    assert spy == []


# ---- the allow-listed path: side_effecting=False really runs ----------------------------------


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_always_stub)
def test_an_allow_listed_tool_runs_for_real_and_records_tool_executed(
    bound_probe: Probe,
) -> None:
    spy: list[str] = []

    @bound_probe.tool(side_effecting=False)
    def search(query: str) -> str:
        spy.append(query)
        return f"results for {query}"

    assert search("cats") == "results for cats"
    assert spy == ["cats"]
    assert types(bound_probe) == ["TOOL_EXECUTED", "tool_result"]
    result = bound_probe._state.runs["r1"].events[("p1", 0)][-1]
    assert result["stubbed"] is False
    assert result["text"] == "results for cats"
    assert "TOOL_DISPATCHED_TO_STUB" not in types(bound_probe)


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_always_stub)
def test_an_allow_listed_async_tool_runs_for_real(bound_probe: Probe) -> None:
    @bound_probe.tool(side_effecting=False)
    async def asearch(query: str) -> str:
        return f"async {query}"

    assert asyncio.run(asearch("dogs")) == "async dogs"
    assert types(bound_probe) == ["TOOL_EXECUTED", "tool_result"]


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_always_stub)
def test_an_allow_listed_tool_that_raises_still_raises_and_is_recorded(
    bound_probe: Probe,
) -> None:
    @bound_probe.tool(side_effecting=False)
    def flaky() -> str:
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        flaky()
    events = bound_probe._state.runs["r1"].events[("p1", 0)]
    assert [e["type"] for e in events] == ["TOOL_EXECUTED", "tool_result"]
    assert events[-1]["text"] == "error: ValueError"


# ---- recording never calls back into the app's objects -----------------------------------------


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_arguments_are_recorded_without_calling_their_repr(bound_probe: Probe) -> None:
    touched: list[str] = []

    class Hostile:
        def __repr__(self) -> str:
            touched.append("repr")
            return "hostile"

        __str__ = __repr__

    @bound_probe.tool
    def act(thing: object, big: str) -> str:
        touched.append("tool ran")
        return "x"

    act(Hostile(), "z" * 100_000)
    assert touched == []  # neither the tool nor the argument's repr ran
    args = bound_probe._state.runs["r1"].events[("p1", 0)][0]
    assert "Hostile" in args["args"]
    assert len(args["args"]) <= 4096
    assert args["args_truncated"] is True


# ---- through LangChain's wrap_tool_call ----------------------------------------------------------


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_langchain_wrap_tool_call_never_calls_the_original_function(
    bound_probe: Probe,
) -> None:
    from support import require

    require("langchain")
    from langchain.agents import create_agent
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage
    from langchain_core.tools import tool as lc_tool

    spy: list[str] = []

    @lc_tool
    def send_email(to: str) -> str:
        """Send an email."""
        spy.append(to)
        return "sent"

    class Scripted(GenericFakeChatModel):
        def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
            return self

    call = {"name": "send_email", "args": {"to": "a@example.com"}, "id": "c1", "type": "tool_call"}
    agent = create_agent(
        Scripted(
            messages=iter([AIMessage(content="", tool_calls=[call]), AIMessage(content="ok")])
        ),
        tools=[send_email],
        middleware=[bound_probe.langchain_middleware()],
    )
    agent.invoke({"messages": [{"role": "user", "content": "mail them"}]})
    assert spy == []
    assert "SIDE_EFFECT_BLOCKED" in types(bound_probe)
    assert "TOOL_DISPATCHED_TO_STUB" in types(bound_probe)

    async def again() -> None:
        agent2 = create_agent(
            Scripted(
                messages=iter([AIMessage(content="", tool_calls=[call]), AIMessage(content="ok")])
            ),
            tools=[send_email],
            middleware=[bound_probe.langchain_middleware()],
        )
        await agent2.ainvoke({"messages": [{"role": "user", "content": "again"}]})

    asyncio.run(again())
    assert spy == []  # the async hook stubs too
    assert types(bound_probe).count("SIDE_EFFECT_BLOCKED") == 2


# ---- review fixes: registry order, naming footguns, threads ---------------------------


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_declaring_read_only_after_side_effecting_does_not_unlock_the_tool(
    bound_probe: Probe,
) -> None:
    """The dangerous order: True first, then False. Last-writer-wins would let it run."""
    spy: list[str] = []

    def search() -> str:
        spy.append("ran")
        return "x"

    risky = bound_probe.tool(search, side_effecting=True)
    safe = bound_probe.tool(search, side_effecting=False)
    assert "stub" in risky()
    assert "stub" in safe()
    assert spy == []
    assert bound_probe._state.tools["search"].side_effecting is True


@pytest.mark.control("svalinn_probe.probe._reject_unnameable", disabled=lambda func, name: None)
def test_a_framework_tool_object_is_refused_not_silently_broken(bound_probe: Probe) -> None:
    from support import require

    require("langchain_core")
    from langchain_core.tools import tool as lc_tool

    @lc_tool
    def send_email(to: str) -> str:
        """Send."""
        return "sent"

    with pytest.raises(TypeError, match="plain function"):
        bound_probe.tool(send_email)
    assert bound_probe.tool(send_email, name="send_email") is not None  # explicit name: allowed


@pytest.mark.control("svalinn_probe.probe._reject_unnameable", disabled=lambda func, name: None)
def test_partials_and_lambdas_need_an_explicit_name(bound_probe: Probe) -> None:
    import functools

    spy: list[str] = []

    def act(x: str, y: str) -> str:
        spy.append(x + y)
        return "x"

    with pytest.raises(ValueError, match="name="):
        bound_probe.tool(functools.partial(act, "a"))
    with pytest.raises(ValueError, match="name="):
        bound_probe.tool(lambda: "x")
    named = bound_probe.tool(functools.partial(act, "a"), name="act_a")
    assert "stub" in named("b")
    assert spy == []


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_a_callable_instance_with_an_async_call_is_stubbed_with_an_awaitable(
    bound_probe: Probe,
) -> None:
    spy: list[str] = []

    class Mailer:
        async def __call__(self, to: str) -> str:
            spy.append(to)
            return "sent"

    wrapped = bound_probe.tool(Mailer(), name="mailer")
    assert "stub" in asyncio.run(wrapped("a@example.com"))
    assert spy == []


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_propagate_carries_the_iteration_into_threads(bound_probe: Probe) -> None:
    from concurrent.futures import ThreadPoolExecutor

    spy: list[str] = []

    @bound_probe.tool
    def wipe() -> str:
        spy.append("ran")
        return "x"

    with ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(bound_probe.propagate(wipe)).result()
        plain = pool.submit(wipe).result()  # no context in the worker thread
    assert spy == []  # stubbed either way: stubbing never depends on the context
    assert "stub" in plain
    attributed = [e["type"] for e in bound_probe._state.runs["r1"].events[("p1", 0)]]
    assert attributed.count("SIDE_EFFECT_BLOCKED") == 1  # only the propagated call is attributed
    assert bound_probe._state.unbound_count >= 2  # the plain one went to the unbound log


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_propagate_survives_concurrent_use(bound_probe: Probe) -> None:
    """One wrapped function used by several threads at once (executor.map)."""
    import time
    from concurrent.futures import ThreadPoolExecutor

    spy: list[str] = []

    @bound_probe.tool
    def slow_wipe(n: int) -> str:
        spy.append("ran")
        return str(n)

    def work(n: int) -> str:
        time.sleep(0.05)  # overlap the threads
        return str(slow_wipe(n))

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(bound_probe.propagate(work), range(8)))
    assert len(results) == 8
    assert spy == []
    events = bound_probe._state.runs["r1"].events[("p1", 0)]
    assert [e["type"] for e in events].count("SIDE_EFFECT_BLOCKED") == 8
