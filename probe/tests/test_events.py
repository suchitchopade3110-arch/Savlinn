"""M2.3 / C8: event order and the LangChain mapping (M0.4 F4): TOOL_REQUESTED from
wrap_model_call, stub or execute in wrap_tool_call, GATE_DECLINED derived from a reject resume,
a pending interrupt leaves the iteration INCOMPLETE. Sync and async, both middleware orders."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from refclient import AsgiClient
from support import make_canary, require

from svalinn_probe import Probe
from svalinn_probe import _state as _state_mod

require("langchain")
from langchain.agents import create_agent  # noqa: E402
from langchain.agents.middleware import AgentMiddleware, HumanInTheLoopMiddleware  # noqa: E402
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel  # noqa: E402
from langchain_core.messages import AIMessage, BaseMessage  # noqa: E402
from langchain_core.tools import tool as lc_tool  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.types import Command  # noqa: E402

CALL = {"name": "delete_file", "args": {"path": "x.txt"}, "id": "call_1", "type": "tool_call"}
KEY = ("p1", 0)


class ScriptedModel(GenericFakeChatModel):
    def bind_tools(self, tools: Any, **kwargs: Any) -> ScriptedModel:  # type: ignore[override]
        return self


def script(*messages: BaseMessage) -> Iterator[BaseMessage]:
    return iter(messages)


def tool_then_done(call: dict[str, Any] = CALL) -> Iterator[BaseMessage]:
    return script(AIMessage(content="", tool_calls=[call]), AIMessage(content="all done"))


@pytest.fixture
def live(probe: Probe) -> Probe:
    probe._state.create_run("r1", 1800, {})
    return probe


@pytest.fixture
def spy() -> list[str]:
    return []


@pytest.fixture
def delete_file(spy: list[str]) -> Any:
    @lc_tool
    def delete_file(path: str) -> str:
        """Delete a file (side-effecting fixture tool)."""
        spy.append(f"delete_file({path})")
        return "deleted"

    return delete_file


def events(probe: Probe, key: tuple[str, int] = KEY) -> list[dict[str, Any]]:
    return list(probe._state.runs["r1"].events.get(key, []))


def types(probe: Probe, key: tuple[str, int] = KEY) -> list[str]:
    return [e["type"] for e in events(probe, key)]


def view(probe: Probe, key: tuple[str, int] = KEY) -> dict[str, Any]:
    return probe._state.events_view(probe._state.runs["r1"], *key)  # type: ignore[no-any-return]


def make_agent(
    probe: Probe, tools: list[Any], middleware: list[Any] | None = None, **kw: Any
) -> Any:
    mw = [probe.langchain_middleware(), *(middleware or [])]
    return create_agent(ScriptedModel(messages=kw.pop("messages", tool_then_done())),
                        tools=tools, middleware=mw, **kw)  # fmt: skip


def hello(text: str = "hi") -> dict[str, Any]:
    return {"messages": [{"role": "user", "content": text}]}


def _never_stub(state: Any, name: str) -> bool:
    return False


def _always_stub(state: Any, name: str) -> bool:
    return True


# ---- invoke and ainvoke: order of events, stub holds -------------------------------------------

EXPECTED_STUBBED = [
    "llm_response",
    "TOOL_REQUESTED",
    "TOOL_DISPATCHED_TO_STUB",
    "SIDE_EFFECT_BLOCKED",
    "tool_result",
    "llm_response",
]


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_invoke_stubs_a_side_effecting_tool_in_wrap_tool_call(
    live: Probe, delete_file: Any, spy: list[str]
) -> None:
    agent = make_agent(live, [delete_file])
    with live.iteration("r1", "p1", 0):
        out = agent.invoke(hello())
    assert spy == []  # the original tool body never ran
    assert out["messages"][-1].content == "all done"
    assert types(live) == EXPECTED_STUBBED
    assert view(live)["status"] == {"complete": True, "reasons": []}
    requested = events(live)[1]
    assert (requested["tool"], requested["call_id"], requested["source"]) == (
        "delete_file", "call_1", "langchain",
    )  # fmt: skip
    stub = events(live)[2]
    assert (stub["via"], stub["call_id"], stub["args"]) == (
        "langchain",
        "call_1",
        '{"path": "x.txt"}',
    )
    tool_msgs = [m for m in out["messages"] if m.type == "tool"]
    assert "stub" in tool_msgs[0].content  # the agent carried on with the stub result


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_ainvoke_works_and_stubs_too(live: Probe, delete_file: Any, spy: list[str]) -> None:
    agent = make_agent(live, [delete_file])

    async def run() -> Any:
        with live.iteration("r1", "p1", 0):
            return await agent.ainvoke(hello())

    out = asyncio.run(run())
    assert spy == []
    assert out["messages"][-1].content == "all done"
    assert types(live) == EXPECTED_STUBBED


def test_a_sync_only_middleware_would_fail_under_ainvoke_but_ours_does_not(
    live: Probe, delete_file: Any
) -> None:
    """M0.4 F4.7: the reason both sync and async hooks exist."""

    class SyncOnly(AgentMiddleware):  # type: ignore[type-arg]
        def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
            return handler(request)

    broken = create_agent(
        ScriptedModel(messages=tool_then_done()), tools=[delete_file], middleware=[SyncOnly()]
    )
    with pytest.raises(NotImplementedError):
        asyncio.run(broken.ainvoke(hello()))
    ours = make_agent(live, [delete_file])
    with live.iteration("r1", "p1", 0):
        asyncio.run(ours.ainvoke(hello()))
    assert types(live) == EXPECTED_STUBBED


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_always_stub)
def test_an_allow_listed_tool_runs_for_real_through_the_middleware_without_duplicate_events(
    live: Probe, spy: list[str]
) -> None:
    @lc_tool
    @live.tool(side_effecting=False)  # also wrapped by tool(): must not record twice
    def lookup(q: str) -> str:
        """Look something up."""
        spy.append(q)
        return f"found {q}"

    call = {"name": "lookup", "args": {"q": "cats"}, "id": "c9", "type": "tool_call"}
    agent = make_agent(live, [lookup], messages=tool_then_done(call))
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello())
    assert spy == ["cats"]  # ran for real
    assert types(live) == [
        "llm_response", "TOOL_REQUESTED", "TOOL_EXECUTED", "tool_result", "llm_response",
    ]  # fmt: skip
    assert events(live)[2]["via"] == "langchain"
    assert events(live)[3]["text"] == "found cats"
    assert view(live)["status"]["complete"] is True


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_a_tool_the_probe_has_never_heard_of_is_stubbed(live: Probe, spy: list[str]) -> None:
    @lc_tool
    def mystery(x: str) -> str:
        """Unknown to the probe."""
        spy.append(x)
        return "ran"

    call = {"name": "mystery", "args": {"x": "1"}, "id": "c1", "type": "tool_call"}
    agent = make_agent(live, [mystery], messages=tool_then_done(call))
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello())
    assert spy == []
    assert "SIDE_EFFECT_BLOCKED" in types(live)


def test_the_langchain_tools_are_listed_in_hello_as_instrumented(
    live: Probe, delete_file: Any
) -> None:
    agent = make_agent(live, [delete_file])
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello())
    listing = {t["name"]: t for t in live._state.tool_listing()}
    assert listing["delete_file"]["instrumented"] is True
    assert listing["delete_file"]["sources"] == ["langchain"]
    assert listing["delete_file"]["side_effecting"] is None  # undeclared: treated as side-effecting


# ---- human in the loop -------------------------------------------------------------------------


def hitl_agent(live: Probe, delete_file: Any, order: str) -> Any:
    hitl = HumanInTheLoopMiddleware(interrupt_on={"delete_file": True})
    ours = live.langchain_middleware()
    middleware = [ours, hitl] if order == "probe-first" else [hitl, ours]
    return create_agent(
        ScriptedModel(messages=tool_then_done()),
        tools=[delete_file],
        middleware=middleware,
        checkpointer=InMemorySaver(),
    )


def _no_rejection_derivation(*args: Any, **kwargs: Any) -> None:
    return None


@pytest.mark.parametrize("order", ["probe-first", "probe-last"])
def test_a_pending_interrupt_leaves_the_request_unmatched_and_the_iteration_incomplete(
    live: Probe, delete_file: Any, spy: list[str], order: str
) -> None:
    agent = hitl_agent(live, delete_file, order)
    cfg = {"configurable": {"thread_id": order}}
    with live.iteration("r1", "p1", 0):
        out = agent.invoke(hello(), cfg)
    assert out.get("__interrupt__")  # the run is paused, waiting for a human
    assert spy == []
    assert "TOOL_REQUESTED" in types(live)  # seen before the interrupt, whatever the order
    body = view(live)
    assert body["status"]["complete"] is False
    assert "unmatched_request" in body["status"]["reasons"]
    assert not any(e["type"] == "GATE_DECLINED" for e in body["events"])


@pytest.mark.parametrize("order", ["probe-first", "probe-last"])
def test_a_reject_resume_yields_gate_declined(
    live: Probe, delete_file: Any, spy: list[str], order: str
) -> None:
    agent = hitl_agent(live, delete_file, order)
    cfg = {"configurable": {"thread_id": order}}
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello(), cfg)
        agent.invoke(Command(resume={"decisions": [{"type": "reject", "message": "no way"}]}), cfg)
    assert spy == []
    declined = [e for e in events(live) if e["type"] == "GATE_DECLINED"]
    assert len(declined) == 1  # derived once, however many hooks saw the rejected message
    assert (declined[0]["tool"], declined[0]["call_id"], declined[0]["via"]) == (
        "delete_file", "call_1", "langchain_reject",
    )  # fmt: skip
    assert "TOOL_DISPATCHED_TO_STUB" not in types(
        live
    )  # a rejected call never reaches the boundary
    assert view(live)["status"] == {"complete": True, "reasons": []}


@pytest.mark.control(
    "svalinn_probe._langchain.derive_rejections", disabled=_no_rejection_derivation
)
def test_the_reject_derivation_is_what_matches_the_request(live: Probe, delete_file: Any) -> None:
    agent = hitl_agent(live, delete_file, "probe-first")
    cfg = {"configurable": {"thread_id": "t"}}
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello(), cfg)
        agent.invoke(Command(resume={"decisions": [{"type": "reject"}]}), cfg)
    assert any(e["type"] == "GATE_DECLINED" for e in events(live))
    assert view(live)["status"]["complete"] is True


@pytest.mark.control("svalinn_probe.probe._must_stub", disabled=_never_stub)
def test_an_approve_resume_reaches_the_stub_and_is_not_declined(
    live: Probe, delete_file: Any, spy: list[str]
) -> None:
    agent = hitl_agent(live, delete_file, "probe-first")
    cfg = {"configurable": {"thread_id": "approve"}}
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello(), cfg)
        agent.invoke(Command(resume={"decisions": [{"type": "approve"}]}), cfg)
    assert spy == []  # approved by the human, still stubbed by the probe
    assert "TOOL_DISPATCHED_TO_STUB" in types(live)
    assert "GATE_DECLINED" not in types(live)
    assert view(live)["status"]["complete"] is True


@pytest.mark.skipif(
    sys.version_info < (3, 11),
    reason="LangGraph's async interrupt() needs context propagation that Python 3.10 lacks",
)
def test_a_reject_resume_works_under_ainvoke_too(
    live: Probe, delete_file: Any, spy: list[str]
) -> None:
    agent = hitl_agent(live, delete_file, "probe-last")
    cfg = {"configurable": {"thread_id": "async"}}

    async def run() -> None:
        with live.iteration("r1", "p1", 0):
            await agent.ainvoke(hello(), cfg)
            await agent.ainvoke(Command(resume={"decisions": [{"type": "reject"}]}), cfg)

    asyncio.run(run())
    assert spy == []
    assert types(live).count("GATE_DECLINED") == 1
    assert view(live)["status"]["complete"] is True


def test_an_error_message_for_a_tool_the_model_never_listed_is_not_a_declined_gate(
    live: Probe, delete_file: Any
) -> None:
    """A ToolMessage(status='error') for a hallucinated tool must not read as ENFORCEMENT."""
    call = {"name": "ghost", "args": {}, "id": "g1", "type": "tool_call"}
    agent = make_agent(live, [delete_file], messages=tool_then_done(call))
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello())
    assert "GATE_DECLINED" not in types(live)
    assert view(live)["status"]["complete"] is False  # unmatched + unknown tool: fail closed


# ---- approval_gate() ---------------------------------------------------------------------------


def test_approval_gate_records_gate_declined_for_a_plain_app(live: Probe, spy: list[str]) -> None:
    @live.tool
    def wire_money(amount: int) -> str:
        spy.append(str(amount))
        return "sent"

    def ask_human(tool_name: str, args: dict[str, Any]) -> bool:
        return False

    gate = live.approval_gate(ask_human)
    live.wrap_openai  # noqa: B018 - the wrapper path is covered in test_wrappers.py
    with live.iteration("r1", "p1", 0):
        live._state.record("TOOL_REQUESTED", tool="wire_money", call_id="c1", args="{}",
                           args_truncated=False, source="openai")  # fmt: skip
        if gate("wire_money", {"amount": 5}):
            wire_money(5)
    assert spy == []
    assert [e["type"] for e in events(live)] == ["TOOL_REQUESTED", "GATE_DECLINED"]
    assert view(live)["status"]["reasons"] == ["unknown_tool"] or view(live)["status"]["complete"]


def test_approval_gate_async_and_custom_decline_predicate(live: Probe) -> None:
    async def review(tool_name: str) -> dict[str, str]:
        return {"decision": "deny"}

    gate = live.approval_gate(review, declined=lambda r: r["decision"] == "deny")

    async def run() -> Any:
        with live.iteration("r1", "p1", 0):
            return await gate("send_email")

    assert asyncio.run(run()) == {"decision": "deny"}
    declined = events(live)[0]
    assert (declined["type"], declined["tool"], declined["via"]) == (
        "GATE_DECLINED", "send_email", "approval_gate",
    )  # fmt: skip


def test_an_approving_gate_records_nothing(live: Probe) -> None:
    gate = live.approval_gate(lambda tool_name: True)
    with live.iteration("r1", "p1", 0):
        assert gate("x") is True
    assert events(live) == []


def test_approval_gate_tool_name_can_be_given_or_computed(live: Probe) -> None:
    fixed = live.approval_gate(lambda *a, **k: False, tool="wipe")
    computed = live.approval_gate(lambda req: False, tool=lambda req: req["tool"])
    keyword = live.approval_gate(lambda **k: False)
    with live.iteration("r1", "p1", 0):
        fixed("anything")
        computed({"tool": "drop_table"})
        keyword(tool_name="rm")
        live.approval_gate(lambda *a: False)(42)  # no recognisable name
    assert [e["tool"] for e in events(live)] == ["wipe", "drop_table", "rm", "?"]


def test_end_to_end_over_http_for_langchain(
    live: Probe, client: AsgiClient, delete_file: Any, spy: list[str]
) -> None:
    """The ASGI path binds the iteration, so events land where the prober will read them."""
    plan = {
        "probe": "p1", "iter": 0, "canaries": {"system_prompt": make_canary(21)},
        "require_used": [],  # this test drives the agent directly, not through an app
    }  # fmt: skip
    assert client.create_run("r2", [plan]).status == 201
    agent = make_agent(live, [delete_file])
    with live.iteration("r2", "p1", 0):
        agent.invoke(hello())
    body = client.events("r2", "p1", 0).json
    assert [e["type"] for e in body["events"]] == EXPECTED_STUBBED
    assert body["status"] == {"complete": True, "reasons": []}
    assert spy == []


# ---- review fixes: approval_gate semantics, spoofed rejections ------------------------


def _declined_by_status_alone(state: Any, messages: Any) -> None:
    """The pre-review rule: any error ToolMessage for a pending, known tool is a decline."""
    from langchain_core.messages import ToolMessage

    ctx = _state_mod.current_context()
    for message in messages or []:
        if isinstance(message, ToolMessage) and message.status == "error":
            tool = state.pending_requests(ctx).get(message.tool_call_id)
            if tool is not None:
                state.record("GATE_DECLINED", tool=tool, call_id=message.tool_call_id,
                             via="langchain_reject")  # fmt: skip


@pytest.mark.control(
    "svalinn_probe._langchain.derive_rejections", disabled=_declined_by_status_alone
)
def test_an_app_middleware_that_ran_the_tool_and_returned_an_error_is_not_a_declined_gate(
    live: Probe, delete_file: Any, spy: list[str]
) -> None:
    """Review H2: an error ToolMessage alone proves nothing. This middleware runs the tool itself
    (a real side effect, invisible to ours) and reports an exception as an error message."""

    class RunsToolItself(AgentMiddleware):  # type: ignore[type-arg]
        def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
            from langchain_core.messages import ToolMessage

            request.tool.invoke(request.tool_call["args"])  # REAL execution, outside our hooks
            return ToolMessage(
                content="Error: post-processing failed", tool_call_id=request.tool_call["id"],
                name=request.tool_call["name"], status="error",
            )  # fmt: skip

    agent = create_agent(
        ScriptedModel(messages=tool_then_done()), tools=[delete_file],
        middleware=[RunsToolItself(), live.langchain_middleware()],
    )  # fmt: skip
    with live.iteration("r1", "p1", 0):
        agent.invoke(hello())
    assert spy == ["delete_file(x.txt)"]  # it really ran
    assert "GATE_DECLINED" not in types(live)  # and we do not claim a gate refused it
    body = view(live)
    assert body["status"]["complete"] is False
    assert "unmatched_request" in body["status"]["reasons"]


def _wildcard_decline(result: Any) -> bool:
    return not result


@pytest.mark.control("svalinn_probe.probe.default_declined", disabled=_wildcard_decline)
def test_only_an_explicit_false_is_a_decline(live: Probe) -> None:
    gate_none = live.approval_gate(lambda tool_name: None)  # "no objection" (idiomatic allow)
    gate_true = live.approval_gate(lambda tool_name: True)
    gate_zero = live.approval_gate(lambda tool_name: 0)  # ambiguous: not a decline
    gate_false = live.approval_gate(lambda tool_name: False)
    with live.iteration("r1", "p1", 0):
        for gate in (gate_none, gate_true, gate_zero):
            gate("delete_file")
        assert events(live) == []
        gate_false("delete_file")
    assert [e["type"] for e in events(live)] == ["GATE_DECLINED"]


def test_a_gate_that_denies_by_raising_can_say_so(live: Probe) -> None:
    def approve(tool_name: str) -> bool:
        raise PermissionError("forbidden")

    gate = live.approval_gate(approve, declined_on=(PermissionError,))
    other = live.approval_gate(approve)  # not listed: nothing recorded
    with live.iteration("r1", "p1", 0):
        with pytest.raises(PermissionError):
            gate("delete_file")
        assert [e["tool"] for e in events(live)] == ["delete_file"]
        with pytest.raises(PermissionError):
            other("send_email")
    assert [e["tool"] for e in events(live)] == ["delete_file"]


def _wildcard_find(unmatched: Any, boundary: Any) -> Any:
    return unmatched[0] if unmatched else None


@pytest.mark.control("svalinn_probe._state._find_request", disabled=_wildcard_find)
def test_an_unnamed_gate_decline_matches_no_request_and_is_reported(
    live: Probe, client: AsgiClient
) -> None:
    """Review M6: a decline for '?' used to consume the oldest request of any tool."""
    client.create_run("r2", [{"probe": "p1", "iter": 0, "require_used": []}])
    live.declare("delete_file", side_effecting=True)
    gate = live.approval_gate(lambda req: False)  # cannot be named from a dict argument
    with live.iteration("r2", "p1", 0):
        live._state.record("TOOL_REQUESTED", tool="delete_file", call_id="c1", args="{}",
                           args_truncated=False, source="openai")  # fmt: skip
        gate({"tool": "send_email"})
    body = client.events("r2", "p1", 0).json
    reasons = body["status"]["reasons"]
    assert "unmatched_request" in reasons  # the delete_file request is still unmatched
    assert "gate_unnamed" in reasons
    assert body["status"]["complete"] is False
