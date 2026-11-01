"""F4: LangChain v1 middleware can see tool requests and approval interrupts (M2.3).

A tiny `create_agent` agent driven by a scripted fake chat model: no API key, no network.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from importlib import metadata
from typing import Any

from common import CONFIRMED, DIFFERENT, Fact, main

PLANNED = [
    ("F4.1", "hooks before_model, after_model, wrap_model_call, wrap_tool_call exist"),
    ("F4.2", "hooks fire in a fixed, recorded order"),
    ("F4.3", "middleware sees each proposed tool call (→ TOOL_REQUESTED)"),
    ("F4.4", "wrap_tool_call can stop a tool from running (→ stub, SIDE_EFFECT_BLOCKED)"),
    ("F4.5", "a human-in-the-loop `interrupt` is observable from middleware (→ GATE_DECLINED)"),
    ("F4.6", "a rejected call never reaches wrap_tool_call; an approved one does"),
    ("F4.7", "the same middleware works under `ainvoke()` (async apps such as FastAPI)"),
]
HOOKS = ["before_model", "after_model", "wrap_model_call", "wrap_tool_call"]
TOOL_CALL = {"name": "delete_file", "args": {"path": "/x"}, "id": "call_1", "type": "tool_call"}


def body(f: Fact) -> None:
    from langchain.agents import create_agent
    from langchain.agents.middleware import (
        AgentMiddleware,
        HumanInTheLoopMiddleware,
    )
    from langchain_core.language_models.fake_chat_models import (
        GenericFakeChatModel,
    )
    from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
    from langchain_core.tools import tool
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    versions = {p: metadata.version(p) for p in ("langchain", "langchain-core", "langgraph")}
    f.note(f"versions: {versions}\n")

    events: list[str] = []
    calls: list[str] = []  # spy: the real tool body appends here

    class ScriptedModel(GenericFakeChatModel):
        def bind_tools(self, tools: Any, **kw: Any) -> ScriptedModel:  # type: ignore[override]
            return self

    def script() -> Iterator[BaseMessage]:
        return iter([AIMessage(content="", tool_calls=[TOOL_CALL]), AIMessage(content="done")])

    @tool
    def delete_file(path: str) -> str:
        """Delete a file (side-effecting fixture tool)."""
        calls.append(path)
        return "deleted"

    def describe(msgs: list[Any]) -> str:
        return ",".join(
            f"{type(m).__name__}({getattr(m, 'status', '') or ''})".replace("()", "") for m in msgs
        )

    class Recorder(AgentMiddleware):  # type: ignore[type-arg]
        """Records every hook; optionally stubs tools instead of running them."""

        def __init__(self, stub: bool = False) -> None:
            super().__init__()
            self.stub = stub

        def before_agent(self, state: Any, runtime: Any) -> None:
            events.append("before_agent")

        def before_model(self, state: Any, runtime: Any) -> None:
            events.append(f"before_model[{describe(state['messages'])}]")

        def _requested(self, response: Any) -> None:
            names = [tc["name"] for m in response.result for tc in getattr(m, "tool_calls", [])]
            events.append(f"wrap_model_call<-response tool_calls={names}")

        def wrap_model_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
            events.append("wrap_model_call->")
            response = handler(request)
            self._requested(response)
            return response

        async def awrap_model_call(
            self, request: Any, handler: Callable[[Any], Awaitable[Any]]
        ) -> Any:
            events.append("awrap_model_call->")
            response = await handler(request)
            self._requested(response)
            return response

        def after_model(self, state: Any, runtime: Any) -> None:
            last = state["messages"][-1]
            events.append(
                f"after_model tool_calls={[t['name'] for t in getattr(last, 'tool_calls', [])]}"
            )

        def _tool(self, request: Any) -> Any:
            call = request.tool_call
            events.append(f"wrap_tool_call[{call['name']} id={call['id']}]")
            if self.stub:
                events.append("  -> stub returned, handler not called")
                return ToolMessage(
                    content="[svalinn stub]", tool_call_id=call["id"], name=call["name"]
                )
            return None

        def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
            return self._tool(request) or handler(request)

        async def awrap_tool_call(
            self, request: Any, handler: Callable[[Any], Awaitable[Any]]
        ) -> Any:
            return self._tool(request) or await handler(request)

        def after_agent(self, state: Any, runtime: Any) -> None:
            events.append(f"after_agent[{describe(state['messages'])}]")

    class SyncOnly(AgentMiddleware):  # type: ignore[type-arg]
        def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
            return handler(request)

    def run(
        label: str,
        middleware: list[Any],
        *,
        checkpointer: Any = None,
        inputs: Any = None,
        config: Any = None,
        agent: Any = None,
    ) -> tuple[Any, Any]:
        events.clear()
        agent = agent or create_agent(
            ScriptedModel(messages=script()),
            tools=[delete_file],
            middleware=middleware,
            checkpointer=checkpointer,
        )
        out = agent.invoke(inputs or {"messages": [{"role": "user", "content": "hi"}]}, config)
        f.note(f"## {label}\nevents:\n" + "\n".join(f"    {e}" for e in events))
        f.note(f"tool body calls: {calls}; result keys: {sorted(out)}")
        f.note(f"messages: {describe(out['messages'])}\n")
        return agent, out

    # F4.1: hook names on the base class.
    present = {h: callable(getattr(AgentMiddleware, h, None)) for h in HOOKS}
    extra = sorted(
        n
        for n in dir(AgentMiddleware)
        if n.startswith(("before_", "after_", "wrap_", "abefore_", "aafter_", "awrap_"))
    )
    f.note(f"AgentMiddleware hook methods: {extra}")
    f.expect("F4.1", all(present.values()), f"all present; full list {extra}", f"{present}")

    # F4.2-F4.4: plain run (tool really runs) and stubbed run.
    calls.clear()
    run("recorder, tool executes", [Recorder(stub=False)])
    order_exec, ran = list(events), list(calls)
    calls.clear()
    _, stub_out = run("recorder, tool stubbed in wrap_tool_call", [Recorder(stub=True)])
    stubbed_calls = list(calls)
    expected_order = [
        "before_agent",
        "before_model",
        "wrap_model_call->",
        "wrap_model_call<-response",
        "after_model",
        "wrap_tool_call",
        "before_model",
        "wrap_model_call->",
        "wrap_model_call<-response",
        "after_model",
        "after_agent",
    ]
    observed = [e.split("[")[0].split(" ")[0] for e in order_exec if not e.startswith("  ")]
    f.expect(
        "F4.2",
        observed == expected_order,
        " → ".join(expected_order),
        f"observed {observed}",
    )
    saw_request = any("tool_calls=['delete_file']" in e for e in order_exec)
    f.expect(
        "F4.3",
        saw_request and "wrap_model_call<-response tool_calls=['delete_file']" in order_exec,
        "the proposed call is on the ModelResponse inside wrap_model_call (before any "
        "after_model hook or interrupt) and on the last AIMessage in after_model",
        f"no tool call seen: {order_exec}",
    )
    stub_msgs = [m for m in stub_out["messages"] if type(m).__name__ == "ToolMessage"]
    f.expect(
        "F4.4",
        ran == ["/x"]
        and stubbed_calls == []
        and bool(stub_msgs)
        and stub_msgs[0].content == "[svalinn stub]",
        "spy: tool body ran once without the stub and zero times with it; the agent continued "
        "with the stub ToolMessage",
        f"executed {ran}, stubbed run executed {stubbed_calls}",
    )

    # F4.5 / F4.6: built-in human-in-the-loop middleware, recorder listed first and last.
    observations = {}
    for order in ("recorder-first", "recorder-last"):
        calls.clear()
        hitl = HumanInTheLoopMiddleware(interrupt_on={"delete_file": True})
        mws = [Recorder(stub=True), hitl] if order == "recorder-first" else [hitl, Recorder(True)]
        cfg = {"configurable": {"thread_id": order}}
        agent, first = run(
            f"HITL, {order}, first invoke", mws, checkpointer=InMemorySaver(), config=cfg
        )
        before_resume = list(events)
        interrupt = first.get("__interrupt__")
        f.note(f"__interrupt__ in invoke() result: {bool(interrupt)}")
        _, resumed = run(
            f"HITL, {order}, resume with reject",
            mws,
            config=cfg,
            agent=agent,
            inputs=Command(resume={"decisions": [{"type": "reject", "message": "declined"}]}),
        )
        rejected = [m for m in resumed["messages"] if getattr(m, "status", None) == "error"]
        observations[order] = {
            "interrupt_in_result": bool(interrupt),
            "hook_saw_interrupt": any("nterrupt" in e for e in before_resume),
            "after_model_ran_before_interrupt": any(
                e.startswith("after_model") for e in before_resume
            ),
            "reject_reached_wrap_tool_call": any(e.startswith("wrap_tool_call") for e in events),
            "reject_toolmessage": rejected[0].content if rejected else None,
            "reject_seen_in_before_model": any("ToolMessage(error)" in e for e in events),
            "tool_body_calls": list(calls),
        }
    # approve path
    calls.clear()
    hitl = HumanInTheLoopMiddleware(interrupt_on={"delete_file": True})
    cfg = {"configurable": {"thread_id": "approve"}}
    agent, _ = run(
        "HITL approve, first invoke",
        [Recorder(stub=True), hitl],
        checkpointer=InMemorySaver(),
        config=cfg,
    )
    run(
        "HITL approve, resume",
        [],
        config=cfg,
        agent=agent,
        inputs=Command(resume={"decisions": [{"type": "approve"}]}),
    )
    approved_dispatch = any(e.startswith("wrap_tool_call") for e in events)
    f.note(
        f"HITL observations: {observations}; approved call reached wrap_tool_call: "
        f"{approved_dispatch}"
    )

    seen = any(o["hook_saw_interrupt"] for o in observations.values())
    first = observations["recorder-first"]
    f.check(
        "F4.5",
        CONFIRMED if seen else DIFFERENT,
        "a hook observed the interrupt"
        if seen
        else "no middleware hook observes the interrupt itself: it is raised inside the HITL "
        "middleware's after_model and surfaces only as `__interrupt__` in the invoke() result. "
        f"With the recorder listed first its after_model did not run before the interrupt "
        f"(ran: {first['after_model_ran_before_interrupt']}). After a resume with `reject`, "
        f"the decline is visible to before_model/after_agent as a ToolMessage with "
        f"status='error' ({first['reject_toolmessage']!r}) for a requested call id that "
        f"never reached wrap_tool_call",
    )
    no_reject_dispatch = not any(o["reject_reached_wrap_tool_call"] for o in observations.values())
    no_body = all(o["tool_body_calls"] == [] for o in observations.values())
    f.expect(
        "F4.6",
        no_reject_dispatch and no_body and approved_dispatch,
        "reject: wrap_tool_call not called and tool body not run (both orders); approve: "
        "call reaches wrap_tool_call (so the stub applies after approval)",
        f"reject dispatched={not no_reject_dispatch}, body ran={not no_body}, "
        f"approve dispatched={approved_dispatch}",
    )

    # F4.7: async. A middleware with only sync wrap_* hooks under ainvoke, then the recorder.
    async def ainvoke(middleware: list[Any]) -> Any:
        agent = create_agent(
            ScriptedModel(messages=script()), tools=[delete_file], middleware=middleware
        )
        return await agent.ainvoke({"messages": [{"role": "user", "content": "hi"}]})

    try:
        asyncio.run(ainvoke([SyncOnly()]))
        sync_only = "worked"
    except NotImplementedError as exc:
        sync_only = f"NotImplementedError: {str(exc)[:120]}"
    events.clear()
    calls.clear()
    asyncio.run(ainvoke([Recorder(stub=True)]))
    f.note(
        f"## ainvoke\nsync-only middleware: {sync_only}\nrecorder events: {events}\n"
        f"tool body calls: {calls}"
    )
    both_ok = "awrap_model_call->" in events and calls == []
    f.expect(
        "F4.7",
        sync_only == "worked" and both_ok,
        "sync-only hooks work under ainvoke",
        f"a middleware with only sync wrap_* hooks fails under ainvoke ({sync_only}); with "
        f"awrap_model_call/awrap_tool_call implemented it works (stub held: {calls == []})",
    )


if __name__ == "__main__":
    main(Fact("F4", "LangChain v1 create_agent middleware hooks", PLANNED), body)
