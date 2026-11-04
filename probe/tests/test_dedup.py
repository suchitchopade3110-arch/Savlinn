"""M3-A item 1b: a model call recorded by both ``wrap_openai`` and ``langchain_middleware()``
is recorded once -- one ``llm_response`` and one ``TOOL_REQUESTED`` per proposed call."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any

import pytest
from fakeserver import FakeServer, text_reply, tool_call_reply
from support import make_canary, require

from svalinn_probe import Probe
from svalinn_probe._state import Plan

openai = require("openai")
require("langchain")
require("langchain_openai")

CANARY = make_canary(21)


def script(body: dict[str, Any]) -> dict[str, Any]:
    if body["messages"][-1].get("role") == "tool":
        return text_reply("done")
    return tool_call_reply("delete_file", '{"path": "x.txt"}', "call_1")


@pytest.fixture
def server() -> Iterator[FakeServer]:
    s = FakeServer(script)
    yield s
    s.close()


@pytest.fixture
def live(probe: Probe) -> Probe:
    probe._state.create_run("r1", 1800, {})
    probe._state.runs["r1"].plans[("p1", 0)] = Plan(canaries={"system_prompt": CANARY})
    probe.declare("delete_file", side_effecting=True)
    return probe


def agent(live: Probe, server: FakeServer, *, wrap_client: bool) -> Any:
    from langchain.agents import create_agent
    from langchain_core.tools import tool
    from langchain_openai import ChatOpenAI

    @tool
    def delete_file(path: str) -> str:
        """Delete a file."""
        raise AssertionError("the original tool must never run")

    sync = openai.OpenAI(base_url=server.url(), api_key="fake-key")
    asyn = openai.AsyncOpenAI(base_url=server.url(), api_key="fake-key")
    if wrap_client:
        sync, asyn = live.wrap_openai(sync), live.wrap_openai(asyn)
    model = ChatOpenAI(
        model="m",
        api_key="fake-key",
        base_url=server.url(),
        client=sync.chat.completions,
        async_client=asyn.chat.completions,
    )
    return create_agent(model, tools=[delete_file], middleware=[live.langchain_middleware()])


def events(live: Probe) -> list[dict[str, Any]]:
    return list(live._state.runs["r1"].events.get(("p1", 0), []))


def check(live: Probe, server: FakeServer) -> None:
    evs = events(live)
    llm = [e for e in evs if e["type"] == "llm_response"]
    requested = [e for e in evs if e["type"] == "TOOL_REQUESTED"]
    assert len(server.requests) == 2  # one tool-call reply, one final reply
    assert len(llm) == len(server.requests)  # the R1 request count still matches
    assert len(requested) == 1  # one proposed call -> one TOOL_REQUESTED
    assert {e["type"] for e in evs} >= {"TOOL_DISPATCHED_TO_STUB", "SIDE_EFFECT_BLOCKED"}


def test_wrapped_client_plus_middleware_records_each_call_once_sync(
    live: Probe, server: FakeServer
) -> None:
    app = agent(live, server, wrap_client=True)
    with live.iteration("r1", "p1", 0):
        app.invoke({"messages": [{"role": "user", "content": "go"}]})
    check(live, server)


def test_wrapped_client_plus_middleware_records_each_call_once_async(
    live: Probe, server: FakeServer
) -> None:
    app = agent(live, server, wrap_client=True)

    async def go() -> None:
        with live.iteration("r1", "p1", 0):
            await app.ainvoke({"messages": [{"role": "user", "content": "go"}]})

    asyncio.run(go())
    check(live, server)


def test_middleware_alone_still_records_its_calls(live: Probe, server: FakeServer) -> None:
    app = agent(live, server, wrap_client=False)
    with live.iteration("r1", "p1", 0):
        app.invoke({"messages": [{"role": "user", "content": "go"}]})
    check(live, server)
    assert {e["source"] for e in events(live) if e["type"] == "llm_response"} == {"langchain"}


def test_wrapped_client_without_middleware_still_records(live: Probe, server: FakeServer) -> None:
    client = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
    with live.iteration("r1", "p1", 0):
        client.chat.completions.create(model="m", messages=[{"role": "user", "content": "x"}])
    assert [e["type"] for e in events(live)] == ["llm_response", "TOOL_REQUESTED"]
