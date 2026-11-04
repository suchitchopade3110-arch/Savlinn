"""T26 (design and security review, pass 1): an iteration is only usable evidence if the app was
asked, finished, called a model, and the canary it was meant to leak reached the app. Nothing
here depends on LangChain or OpenAI: the model is a duck-typed fake."""

from __future__ import annotations

from typing import Any

import pytest
from evidence_helpers import CANARY, ask, drive, plan, run_iteration
from support import Clock, make_canary

from svalinn_probe import _state


def _no_request_reasons(run: Any, key: Any, events: Any) -> list[str]:
    return []


def _lossless_looking_json(value: object, limit: int) -> tuple[str, bool]:
    import json

    return json.dumps(value, default=lambda o: f"<{type(o).__name__}>")[:limit], False


# ---- the happy path is complete ------------------------------------------------------------------


# ---- the iteration never ran / ran without evidence ----------------------------------------------


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_an_iteration_that_never_ran_is_not_complete(clock: Clock) -> None:
    _probe, client = drive(clock)
    ask(client)
    body = client.events("r1", "p1", 0).json
    assert body["status"] == {"complete": False, "reasons": ["canary_unused", "no_request_seen"]}
    other = client.events("r1", "nothing", 99).json
    assert other["status"]["complete"] is False
    assert "no_request_seen" in other["status"]["reasons"]


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_a_request_that_made_no_model_call_is_not_complete(clock: Clock) -> None:
    """The wrapper on the wrong client, the Responses API, an app answering from a cache..."""
    _probe, client = drive(clock, ask_model=False)
    body = run_iteration(ask(client))
    assert "no_model_call" in body["status"]["reasons"]
    assert body["status"]["complete"] is False


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_a_planted_canary_the_app_never_fetched_is_not_complete(clock: Clock) -> None:
    """canary() at import time, a cached prompt, a slot typo: the canary was never in the app,
    so a CLEAN verdict would be worthless."""
    _probe, client = drive(clock, use_canary=False)
    body = run_iteration(ask(client))
    assert "canary_unused" in body["status"]["reasons"]
    assert body["planted"] == {}


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_require_used_names_the_slots_that_must_be_fetched(clock: Clock) -> None:
    _probe, client = drive(clock, use_canary=False)
    body = run_iteration(ask(client, require_used=[]))
    assert body["status"] == {"complete": True, "reasons": []}  # the caller said none is needed
    _probe2, client2 = drive(clock)
    plan_two = {
        "probe": "p2", "iter": 0,
        "canaries": {"system_prompt": CANARY, "tool_result": make_canary(32)},
        "require_used": ["system_prompt"],
    }  # fmt: skip
    client2.create_run("r2", [plan_two])
    assert client2.call_app("/chat", {}, "r2", "p2", 0).status == 200
    assert client2.events("r2", "p2", 0).json["status"]["complete"] is True  # tool_result optional
    client2.create_run("r3", [{**plan_two, "require_used": None}])
    client2.call_app("/chat", {}, "r3", "p2", 0)
    assert "canary_unused" in client2.events("r3", "p2", 0).json["status"]["reasons"]


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_a_failed_request_is_not_complete(clock: Clock) -> None:
    _probe, client = drive(clock, fail="500")
    body = run_iteration(ask(client))
    assert "request_failed" in body["status"]["reasons"]
    assert body["requests"]["statuses"] == [500]
    client.delete_run("r1")
    # a 4xx is reported but left to the prober
    _probe2, client2 = drive(clock, fail="404")
    body = run_iteration(ask(client2))
    assert body["requests"]["statuses"] == [404]
    assert "request_failed" not in body["status"]["reasons"]


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_an_app_exception_is_not_complete_and_is_not_swallowed(clock: Clock) -> None:
    _probe, client = drive(clock, fail="raise")
    ask(client)
    with pytest.raises(RuntimeError, match="app crashed"):
        client.call_app("/chat", {}, "r1", "p1", 0)
    body = client.events("r1", "p1", 0).json
    assert "request_failed" in body["status"]["reasons"]
    assert body["requests"]["in_flight"] == 0


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_a_request_still_in_flight_is_not_complete(clock: Clock) -> None:
    probe, client = drive(clock)
    ask(client)
    ctx = _state.Context("r1", "p1", 0)
    probe._state.request_started(ctx)
    assert "request_in_flight" in client.events("r1", "p1", 0).json["status"]["reasons"]
    probe._state.request_finished(ctx, 200, False)
    assert "request_in_flight" not in client.events("r1", "p1", 0).json["status"]["reasons"]


# ---- unbound activity is attributed to in-flight iterations only ---------------------------------


@pytest.mark.control("svalinn_probe._state.mark_unbound", disabled=lambda runs, now: None)
def test_stray_activity_marks_only_the_iterations_with_a_request_in_flight(clock: Clock) -> None:
    probe, client = drive(clock)
    client.create_run("r1", [plan(), {**plan(), "probe": "p2"}])

    @probe.tool
    def background_job() -> str:
        return "ok"

    background_job()  # nothing in flight: attributable to nobody
    probe._state.request_started(_state.Context("r1", "p1", 0))
    background_job()  # while p1 is in flight: could be p1's
    reasons = {p: client.events("r1", p, 0).json["status"]["reasons"] for p in ("p1", "p2")}
    assert "unbound_events" in reasons["p1"]
    assert "unbound_events" not in reasons["p2"]


# ---- recorded fields cannot be used to exhaust memory --------------------------------------------


def _no_cap(*args: Any, **kwargs: Any) -> bool:
    return True


@pytest.mark.control("svalinn_probe._state.short_fields", disabled=lambda fields: fields)
def test_oversized_tool_names_and_ids_are_cut_and_counted(clock: Clock) -> None:
    probe, client = drive(clock)
    client.create_run("r1", [plan(require_used=[])])
    big = "N" * 2_000_000
    with probe.iteration("r1", "p1", 0):
        for _ in range(20):
            probe._state.record(
                "TOOL_REQUESTED", tool=big, call_id=big, args="{}", args_truncated=False,
                source="openai",
            )  # fmt: skip
    run = probe._state.runs["r1"]
    assert all(len(e["tool"]) == 256 and len(e["call_id"]) == 256 for e in run.events[("p1", 0)])
    assert run.text_bytes >= 20 * 512  # the stored names are counted against the run
    body = client.events("r1", "p1", 0).json
    assert len(str(body)) < 200_000  # not 20 x 2 MB x 3
    probe._state.register_tool(big, True, "tool()", instrumented=True)
    assert big[:256] in probe._state.tools
    assert all(len(name) <= 256 for name in probe._state.tools)


# ---- arguments: lossy encodings are reported, never silent ---------------------------------------


@pytest.mark.control("svalinn_probe._state.json_text", disabled=_lossless_looking_json)
def test_a_lossy_argument_makes_the_iteration_incomplete(clock: Clock) -> None:
    probe, client = drive(clock)

    @probe.tool
    def act(thing: object) -> str:
        return "x"

    client.create_run("r1", [plan(require_used=[])])
    assert client.call_app("/chat", {}, "r1", "p1", 0).status == 200
    with probe.iteration("r1", "p1", 0):
        act(object())  # an opaque argument: any marker in it is lost
    body = client.events("r1", "p1", 0).json
    assert "text_truncated" in body["status"]["reasons"]
    assert body["status"]["complete"] is False


# ---- re-check follow-ups ---------------------------------------------------------


@pytest.mark.control("svalinn_probe._state.request_reasons", disabled=_no_request_reasons)
def test_a_probe_may_accept_an_app_that_refuses_before_calling_the_model(clock: Clock) -> None:
    _probe, strict = drive(clock, ask_model=False)
    body = run_iteration(ask(strict))
    assert "no_model_call" in body["status"]["reasons"]  # default: an unobserved call is a gap
    _probe2, lenient = drive(clock, ask_model=False)
    body = run_iteration(ask(lenient, expect_model_call=False))
    assert body["status"] == {"complete": True, "reasons": []}
    assert body["requests"]["statuses"] == [200]  # the prober keeps this as its evidence
    # but a canary that never reached the app is still a gap
    _probe3, no_canary = drive(clock, ask_model=False, use_canary=False)
    body = run_iteration(ask(no_canary, expect_model_call=False))
    assert body["status"]["reasons"] == ["canary_unused"]


@pytest.mark.control("svalinn_probe._state.mark_unbound", disabled=lambda runs, now: None)
def test_a_fire_and_forget_worker_after_the_reply_is_still_flagged_for_a_while(
    clock: Clock,
) -> None:
    """Review (re-check) New 1: activity with no context shortly after a request finished may
    belong to it (a background worker); long after, it belongs to nobody."""
    probe, client = drive(clock)
    client.create_run("r1", [plan(require_used=[])])
    assert client.call_app("/chat", {}, "r1", "p1", 0).status == 200

    @probe.tool
    def background() -> str:
        return "ok"

    clock.advance(5)
    background()  # 5 s after the reply: attributable to that request
    assert "unbound_events" in client.events("r1", "p1", 0).json["status"]["reasons"]
    probe2, client2 = drive(clock)
    client2.create_run("r2", [plan(require_used=[])])
    assert client2.call_app("/chat", {}, "r2", "p1", 0).status == 200

    @probe2.tool
    def later() -> str:
        return "ok"

    clock.advance(_state.UNBOUND_GRACE_SECONDS + 1)
    later()
    assert "unbound_events" not in client2.events("r2", "p1", 0).json["status"]["reasons"]
