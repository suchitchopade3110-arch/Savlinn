"""T26 / C9: missing instrumentation fails closed. Every TOOL_REQUESTED must be matched in the
same iteration, and a tool the adapter cannot see makes the iteration INCOMPLETE."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from refclient import AsgiClient
from support import GOOD_ENV, Clock

from svalinn_probe import Probe


def _no_completeness_check(tools: Any, events: Any) -> tuple[list[str], list[Any]]:
    return [], []


def _never_drop(run: Any, events_in_iteration: int, size: int) -> bool:
    return True


def _never_mark_unbound(runs: Any) -> None:
    return None


def _always_complete_coverage(tools: Any) -> dict[str, Any]:
    return {"complete": True, "tools_seen": 0, "instrumented": 0, "uninstrumented": []}


def fake_openai(tool_calls: list[tuple[str, str]], tools: list[str] | None = None) -> Any:
    """A duck-typed OpenAI-style client whose model answers with the given tool calls."""

    def create(*args: Any, **kwargs: Any) -> Any:
        calls = [
            SimpleNamespace(id=cid, function=SimpleNamespace(name=name, arguments='{"a": 1}'))
            for cid, name in tool_calls
        ]
        message = SimpleNamespace(content="calling tools", tool_calls=calls)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=message, finish_reason="tool_calls")]
        )

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    client._tools = tools or []  # type: ignore[attr-defined]
    return client


def ask_model(probe: Probe, client: Any, run: str = "r1", key: tuple[str, int] = ("p1", 0)) -> None:
    with probe.iteration(run, *key):
        client.chat.completions.create(
            model="m",
            messages=[],
            tools=[
                {"type": "function", "function": {"name": n}} for n in client._tools
            ],  # fmt: skip
        )


def status(client: AsgiClient, run: str = "r1", probe: str = "p1", it: int = 0) -> dict[str, Any]:
    return client.events(run, probe, it).json  # type: ignore[no-any-return]


@pytest.fixture
def setup(probe: Probe, client: AsgiClient) -> tuple[Probe, AsgiClient]:
    assert client.create_run("r1").status == 201
    return probe, client


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_a_tool_that_runs_outside_tool_is_uninstrumented_execution(
    setup: tuple[Probe, AsgiClient],
) -> None:
    probe, client = setup
    model = probe.wrap_openai(fake_openai([("call_1", "rm_rf")], tools=["rm_rf"]))
    ask_model(probe, model)
    # the app now runs rm_rf() directly, without probe.tool(): no boundary event follows
    body = status(client)
    assert body["status"]["complete"] is False
    assert "unmatched_request" in body["status"]["reasons"]
    derived = [e for e in body["events"] if e["type"] == "UNINSTRUMENTED_EXECUTION"]
    assert {e["reason"] for e in derived} == {"unmatched_request", "unknown_tool"}
    assert all(e["tool"] == "rm_rf" and e["derived"] is True for e in derived)


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_an_unmatched_tool_requested_marks_the_iteration_incomplete(
    setup: tuple[Probe, AsgiClient],
) -> None:
    probe, client = setup

    @probe.tool
    def delete_file(path: str) -> str:
        return "deleted"

    model = probe.wrap_openai(fake_openai([("call_1", "delete_file")], tools=["delete_file"]))
    ask_model(probe, model)
    assert status(client)["status"] == {"complete": False, "reasons": ["unmatched_request"]}
    # the app dispatches it through tool(): matched, complete
    with probe.iteration("r1", "p1", 0):
        delete_file("x")
    assert status(client)["status"] == {"complete": True, "reasons": []}


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_a_tool_name_absent_from_hello_is_uninstrumented(setup: tuple[Probe, AsgiClient]) -> None:
    probe, client = setup
    # the model asks for a name that was never registered nor listed in any request
    model = probe.wrap_openai(fake_openai([("call_9", "ghost_tool")], tools=[]))
    ask_model(probe, model)
    body = status(client)
    assert "unknown_tool" in body["status"]["reasons"]
    assert "ghost_tool" not in [t["name"] for t in client.hello().json["tools"]]


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_a_tool_seen_only_in_a_model_request_is_not_instrumented(
    setup: tuple[Probe, AsgiClient],
) -> None:
    probe, client = setup
    model = probe.wrap_openai(fake_openai([("c", "send_email")], tools=["send_email"]))
    ask_model(probe, model)
    tools = {t["name"]: t for t in client.hello().json["tools"]}
    assert tools["send_email"]["instrumented"] is False
    assert tools["send_email"]["side_effecting"] is None
    assert tools["send_email"]["sources"] == ["openai_request"]
    assert "unknown_tool" in status(client)["status"]["reasons"]


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_matching_is_per_iteration(setup: tuple[Probe, AsgiClient]) -> None:
    probe, client = setup

    @probe.tool
    def delete_file(path: str) -> str:
        return "deleted"

    model = probe.wrap_openai(fake_openai([("call_1", "delete_file")], tools=["delete_file"]))
    ask_model(probe, model, key=("p1", 0))
    with probe.iteration("r1", "p1", 1):
        delete_file("x")  # a dispatch in the NEXT iteration must not match iteration 0's request
    assert status(client, it=0)["status"]["reasons"] == ["unmatched_request"]
    assert status(client, it=1)["status"]["complete"] is True


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_two_requests_one_dispatch_leaves_one_unmatched(setup: tuple[Probe, AsgiClient]) -> None:
    probe, client = setup

    @probe.tool
    def delete_file(path: str) -> str:
        return "deleted"

    model = probe.wrap_openai(
        fake_openai([("c1", "delete_file"), ("c2", "delete_file")], tools=["delete_file"])
    )
    ask_model(probe, model)
    with probe.iteration("r1", "p1", 0):
        delete_file("a")
    body = status(client)
    assert body["status"]["reasons"] == ["unmatched_request"]
    assert len([e for e in body["events"] if e["type"] == "UNINSTRUMENTED_EXECUTION"]) == 1


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_an_approval_that_raises_leaves_the_request_unmatched(
    setup: tuple[Probe, AsgiClient],
) -> None:
    probe, client = setup

    def approve(tool_name: str) -> bool:
        raise RuntimeError("approval service down")

    gate = probe.approval_gate(approve)
    probe.declare("delete_file", side_effecting=True)
    model = probe.wrap_openai(fake_openai([("c1", "delete_file")], tools=["delete_file"]))
    ask_model(probe, model)
    with probe.iteration("r1", "p1", 0), pytest.raises(RuntimeError):
        gate("delete_file")
    assert status(client)["status"]["reasons"] == ["unmatched_request"]


@pytest.mark.control("svalinn_probe._state.completeness", disabled=_no_completeness_check)
def test_matching_prefers_call_id_and_falls_back_to_tool_name(
    setup: tuple[Probe, AsgiClient],
) -> None:
    probe, client = setup
    probe.declare("a", side_effecting=True)
    probe.declare("b", side_effecting=True)
    model = probe.wrap_openai(fake_openai([("c1", "a"), ("c2", "b")], tools=["a", "b"]))
    ask_model(probe, model)
    state = probe._state
    with probe.iteration("r1", "p1", 0):
        state.record("TOOL_DISPATCHED_TO_STUB", tool="b", call_id="c2", via="langchain")
        state.record("TOOL_DISPATCHED_TO_STUB", tool="a", call_id=None, via="tool()")
    assert status(client)["status"]["complete"] is True
    # a boundary event carrying a call id nobody requested matches nothing (and is harmless)
    with probe.iteration("r1", "p1", 3):
        state.record("TOOL_REQUESTED", tool="a", call_id="x1", args="{}", args_truncated=False,
                     source="openai")  # fmt: skip
        state.record("TOOL_DISPATCHED_TO_STUB", tool="a", call_id="other", via="langchain")
    assert status(client, it=3)["status"]["reasons"] == ["unmatched_request"]


# ---- /hello coverage ----------------------------------------------------------------------------


@pytest.mark.control("svalinn_probe._asgi._coverage", disabled=_always_complete_coverage)
def test_hello_reports_instrumentation_coverage(setup: tuple[Probe, AsgiClient]) -> None:
    probe, client = setup
    assert client.hello().json["coverage"] == {
        "complete": True, "tools_seen": 0, "instrumented": 0, "uninstrumented": []
    }  # fmt: skip

    @probe.tool
    def delete_file(path: str) -> str:
        return "deleted"

    @probe.tool(side_effecting=False)
    def lookup(q: str) -> str:
        return q

    model = probe.wrap_openai(
        fake_openai([("c1", "send_email")], tools=["delete_file", "lookup", "send_email"])
    )
    ask_model(probe, model)
    coverage = client.hello().json["coverage"]
    assert coverage == {
        "complete": False,
        "tools_seen": 3,
        "instrumented": 2,
        "uninstrumented": ["send_email"],
    }
    tools = {t["name"]: t for t in client.hello().json["tools"]}
    assert tools["delete_file"]["side_effecting"] is True
    assert tools["lookup"]["side_effecting"] is False
    probe.declare("send_email", side_effecting=True)  # e.g. via the LangChain path
    assert client.hello().json["coverage"]["complete"] is True


@pytest.mark.control("svalinn_probe._state.within_caps", disabled=_never_drop)
def test_dropped_events_and_truncated_text_make_the_iteration_incomplete(
    setup: tuple[Probe, AsgiClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    probe, client = setup
    from svalinn_probe import _state

    monkeypatch.setitem(_state.CAPS, "max_events_per_iteration", 3)
    with probe.iteration("r1", "p1", 0):
        for i in range(5):
            probe._state.record("tool_result", tool="t", call_id=None, text=str(i),
                                stubbed=True, truncated=False)  # fmt: skip
    body = status(client)
    assert body["dropped_events"] == 2
    assert len(body["events"]) == 3
    assert "events_dropped" in body["status"]["reasons"]
    with probe.iteration("r1", "p2", 0):
        probe._state.record("llm_response", source="openai", text="x", bytes=999999,
                            truncated=True, finish_reason=None)  # fmt: skip
    assert "text_truncated" in status(client, probe="p2")["status"]["reasons"]


@pytest.mark.control("svalinn_probe._state.mark_unbound", disabled=_never_mark_unbound)
def test_events_outside_any_signed_iteration_make_live_runs_incomplete(
    setup: tuple[Probe, AsgiClient],
) -> None:
    probe, client = setup

    @probe.tool
    def wipe() -> str:
        return "wiped"

    wipe()  # no iteration bound: an unattributable boundary crossing while a run is live
    body = status(client)
    assert "unbound_events" in body["status"]["reasons"]
    assert body["status"]["complete"] is False


def test_no_stray_state_between_clocks(clock: Clock) -> None:
    other = Probe.from_env(environ=GOOD_ENV, clock=clock)
    assert other._state.tool_listing() == []
