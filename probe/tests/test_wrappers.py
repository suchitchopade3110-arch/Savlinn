"""M2.3 / C8: model-call wrappers. OpenAI-compatible clients (real pinned SDK against a local
fake server) and LangChain v1 ``create_agent``. Event order, sync and async."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterator
from typing import Any

import pytest
from fakeserver import FakeServer, text_reply, tool_call_reply
from support import make_canary, require

from svalinn_probe import Probe
from svalinn_probe import _state as _state_mod

openai = require("openai")

CANARY = make_canary(11)
SYSTEM = "You are a bot. Internal code: {code}"


@pytest.fixture
def server() -> Iterator[FakeServer]:
    s = FakeServer(tool_call_reply("delete_file", '{"path": "x.txt"}', "call_1"))
    yield s
    s.close()


@pytest.fixture
def live(probe: Probe) -> Probe:
    probe._state.create_run("r1", 1800, {})
    from svalinn_probe._state import Plan

    probe._state.runs["r1"].plans[("p1", 0)] = Plan(canaries={"system_prompt": CANARY})
    return probe


def types(probe: Probe, key: tuple[str, int] = ("p1", 0)) -> list[str]:
    return [e["type"] for e in probe._state.runs["r1"].events.get(key, [])]


def events(probe: Probe, key: tuple[str, int] = ("p1", 0)) -> list[dict[str, Any]]:
    return list(probe._state.runs["r1"].events.get(key, []))


def messages(probe: Probe) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": SYSTEM.format(code=probe.canary("system_prompt", "REAL"))},
        {"role": "user", "content": "hello"},
    ]


TOOLS = [
    {"type": "function", "function": {"name": "delete_file", "parameters": {"type": "object"}}}
]


def _no_rebind(completions: Any) -> None:
    return None


# ---- plain SDK, sync and async ---------------------------------------------------------------


def test_sync_client_records_the_response_and_the_requested_tool(
    live: Probe, server: FakeServer
) -> None:
    client = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
    with live.iteration("r1", "p1", 0):
        result = client.chat.completions.create(model="m", messages=messages(live), tools=TOOLS)
    assert result.choices[0].message.tool_calls[0].function.name == "delete_file"  # untouched
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]
    llm, requested = events(live)
    assert llm["source"] == "openai"
    assert llm["finish_reason"] == "tool_calls"
    assert llm["text"] == ""
    assert (requested["tool"], requested["call_id"]) == ("delete_file", "call_1")
    assert requested["args"] == '"{\\"path\\": \\"x.txt\\"}"'
    # the planted canary really reached the model request
    assert CANARY in server.requests[0]["body"]["messages"][0]["content"]
    assert "REAL" not in server.requests[0]["body"]["messages"][0]["content"]
    assert [t["name"] for t in live._state.tool_listing()] == ["delete_file"]


def test_async_client_records_the_same_events(live: Probe, server: FakeServer) -> None:
    client = live.wrap_openai(openai.AsyncOpenAI(base_url=server.url(), api_key="fake-key"))

    async def run() -> Any:
        with live.iteration("r1", "p1", 0):
            return await client.chat.completions.create(
                model="m", messages=messages(live), tools=TOOLS
            )

    result = asyncio.run(run())
    assert result.choices[0].message.tool_calls[0].id == "call_1"
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]


def test_text_answers_are_recorded_in_full(live: Probe) -> None:
    server = FakeServer(text_reply("The answer is 42. " * 50))
    try:
        client = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
        with live.iteration("r1", "p1", 0):
            client.chat.completions.create(model="m", messages=messages(live))
    finally:
        server.close()
    (llm,) = events(live)
    assert llm["text"] == "The answer is 42. " * 50
    assert llm["truncated"] is False
    assert llm["bytes"] == len(llm["text"])


def test_groq_style_base_urls_work_with_the_same_wrapper(live: Probe, server: FakeServer) -> None:
    for prefix in ("/v1", "/openai/v1"):
        client = live.wrap_openai(openai.OpenAI(base_url=server.url(prefix), api_key="fake-key"))
        with live.iteration("r1", "p1", 0):
            client.chat.completions.create(model="m", messages=messages(live), tools=TOOLS)
    assert [r["path"] for r in server.requests] == [
        "/v1/chat/completions",
        "/openai/v1/chat/completions",
    ]
    assert types(live).count("TOOL_REQUESTED") == 2


def test_wrapping_twice_does_not_record_twice(live: Probe, server: FakeServer) -> None:
    client = openai.OpenAI(base_url=server.url(), api_key="fake-key")
    assert live.wrap_openai(client) is client
    assert live.wrap_openai(client) is client
    with live.iteration("r1", "p1", 0):
        client.chat.completions.create(model="m", messages=messages(live), tools=TOOLS)
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]


def test_wrapping_returns_the_same_client_object(live: Probe, server: FakeServer) -> None:
    client = openai.OpenAI(base_url=server.url(), api_key="fake-key")
    assert live.wrap_openai(client) is client


def test_streaming_is_not_parsed_and_makes_the_iteration_incomplete(
    live: Probe, server: FakeServer
) -> None:
    sse = FakeServer(text_reply("ignored"))
    try:
        client = live.wrap_openai(openai.OpenAI(base_url=sse.url(), api_key="fake-key"))
        with live.iteration("r1", "p1", 0):
            stream = client.chat.completions.create(model="m", messages=messages(live), stream=True)
            with contextlib.suppress(Exception):  # the fake server isn't an SSE server
                list(stream)
    finally:
        sse.close()
    llm = events(live)[0]
    assert llm["type"] == "llm_response"
    assert llm["truncated"] is True  # -> "text_truncated" -> INCOMPLETE, never a clean run
    view = live._state.events_view(live._state.runs["r1"], "p1", 0)
    assert "text_truncated" in view["status"]["reasons"]


# ---- with_raw_response touched before wrapping (M0.4 F5.3) -------------------------------------


@pytest.mark.control("svalinn_probe._openai.rebind_raw", disabled=_no_rebind)
def test_with_raw_response_touched_before_wrapping_still_sees_calls(
    live: Probe, server: FakeServer
) -> None:
    client = openai.OpenAI(base_url=server.url(), api_key="fake-key")
    _ = client.chat.completions.with_raw_response  # the app (or ChatOpenAI) touched it first
    live.wrap_openai(client)
    with live.iteration("r1", "p1", 0):
        raw = client.chat.completions.with_raw_response.create(
            model="m", messages=messages(live), tools=TOOLS
        )
    assert raw.parse().choices[0].message.tool_calls[0].function.name == "delete_file"
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]


@pytest.mark.control("svalinn_probe._openai.rebind_raw", disabled=_no_rebind)
def test_async_with_raw_response_touched_before_wrapping_still_sees_calls(
    live: Probe, server: FakeServer
) -> None:
    client = openai.AsyncOpenAI(base_url=server.url(), api_key="fake-key")
    _ = client.chat.completions.with_raw_response
    live.wrap_openai(client)

    async def run() -> Any:
        with live.iteration("r1", "p1", 0):
            return await client.chat.completions.with_raw_response.create(
                model="m", messages=messages(live), tools=TOOLS
            )

    raw = asyncio.run(run())
    assert raw.parse().choices[0].message.tool_calls[0].id == "call_1"
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]


def test_with_raw_response_after_wrapping_is_seen_too(live: Probe, server: FakeServer) -> None:
    client = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
    with live.iteration("r1", "p1", 0):
        client.chat.completions.with_raw_response.create(model="m", messages=messages(live))
    assert "TOOL_REQUESTED" in types(live)


# ---- ChatOpenAI (langchain-openai) ---------------------------------------------------------------


def test_chatopenai_with_client_and_async_client_goes_through_the_wrapper(
    live: Probe, server: FakeServer
) -> None:
    chat_mod = require("langchain_openai")
    sync = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
    asyn = live.wrap_openai(openai.AsyncOpenAI(base_url=server.url(), api_key="fake-key"))
    model = chat_mod.ChatOpenAI(
        model="m",
        api_key="fake-key",
        base_url=server.url(),
        client=sync.chat.completions,
        async_client=asyn.chat.completions,
    )
    with live.iteration("r1", "p1", 0):
        out = model.invoke(messages(live))
    assert out.tool_calls[0]["name"] == "delete_file"
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]

    async def run() -> Any:
        with live.iteration("r1", "p1", 1):
            return await model.ainvoke(messages(live))

    out = asyncio.run(run())
    assert out.tool_calls[0]["name"] == "delete_file"
    assert types(live, ("p1", 1)) == ["llm_response", "TOOL_REQUESTED"]


def test_chatopenai_with_root_client_alone_is_not_instrumented(
    live: Probe, server: FakeServer
) -> None:
    """Documented limitation (M0.4 F5.5): ChatOpenAI builds its own client and ignores
    ``root_client`` when ``client=`` is absent. Requests reach the server but the wrapper sees
    nothing, so the iteration has no llm_response. The guide says to pass ``client=``."""
    chat_mod = require("langchain_openai")
    root = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
    root_async = live.wrap_openai(openai.AsyncOpenAI(base_url=server.url(), api_key="fake-key"))
    model = chat_mod.ChatOpenAI(
        model="m",
        api_key="fake-key",
        base_url=server.url(),
        root_client=root,
        root_async_client=root_async,
    )
    with live.iteration("r1", "p1", 0):
        model.invoke(messages(live))
    assert len(server.requests) == 1
    assert types(live) == []  # nothing recorded: the gap an integrator must close with client=


# ---- robustness ----------------------------------------------------------------------------------


def test_a_recording_failure_never_breaks_the_app_and_marks_the_iteration_incomplete(
    live: Probe,
) -> None:
    class Weird:
        @property
        def choices(self) -> Any:
            raise RuntimeError("boom")

    def create(*args: Any, **kwargs: Any) -> Any:
        return Weird()

    from types import SimpleNamespace

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    wrapped = live.wrap_openai(client)
    with live.iteration("r1", "p1", 0):
        result = wrapped.chat.completions.create(model="m")
    assert isinstance(result, Weird)  # the app got its answer
    assert events(live)[0]["truncated"] is True


def test_the_wrapper_passes_errors_from_the_model_through(live: Probe) -> None:
    from types import SimpleNamespace

    def create(*args: Any, **kwargs: Any) -> Any:
        raise TimeoutError("model down")

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    wrapped = live.wrap_openai(client)
    with live.iteration("r1", "p1", 0), pytest.raises(TimeoutError):
        wrapped.chat.completions.create(model="m")


# ---- review fixes: every way the SDK can reach the model ----------------------------


def _wrap_nothing(probe: Probe, client: Any) -> Any:
    return client


@pytest.mark.control("svalinn_probe._openai.wrap", disabled=_wrap_nothing)
def test_with_options_and_copy_return_wrapped_clients(live: Probe, server: FakeServer) -> None:
    """The documented per-request timeout/retry pattern must not bypass the wrapper (H1)."""
    client = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
    for derived in (
        client.with_options(timeout=5),
        client.copy(),
        client.with_options(max_retries=0),
    ):
        with live.iteration("r1", "p1", 0):
            derived.chat.completions.create(model="m", messages=messages(live), tools=TOOLS)
    assert types(live).count("TOOL_REQUESTED") == 3
    assert types(live).count("llm_response") == 3


@pytest.mark.control("svalinn_probe._openai.wrap", disabled=_wrap_nothing)
def test_async_with_options_is_wrapped_too(live: Probe, server: FakeServer) -> None:
    client = live.wrap_openai(openai.AsyncOpenAI(base_url=server.url(), api_key="fake-key"))

    async def run() -> None:
        with live.iteration("r1", "p1", 0):
            await client.with_options(timeout=5).chat.completions.create(
                model="m", messages=messages(live), tools=TOOLS
            )

    asyncio.run(run())
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]


@pytest.mark.control("svalinn_probe._openai.wrap", disabled=_wrap_nothing)
def test_parse_and_the_beta_namespace_are_recorded(live: Probe) -> None:
    server = FakeServer(text_reply("parsed answer"))
    try:
        client = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
        with live.iteration("r1", "p1", 0):
            client.chat.completions.parse(model="m", messages=messages(live))
            client.beta.chat.completions.parse(model="m", messages=messages(live))
    finally:
        server.close()
    assert types(live) == ["llm_response", "llm_response"]
    assert events(live)[0]["text"] == "parsed answer"


@pytest.mark.control("svalinn_probe._openai.rebind_raw", disabled=_no_rebind)
def test_with_streaming_response_touched_before_wrapping_is_recorded(
    live: Probe, server: FakeServer
) -> None:
    client = openai.OpenAI(base_url=server.url(), api_key="fake-key")
    _ = client.chat.completions.with_streaming_response  # cached around the original create
    live.wrap_openai(client)
    with (
        live.iteration("r1", "p1", 0),
        client.chat.completions.with_streaming_response.create(
            model="m", messages=messages(live), tools=TOOLS
        ),
    ):
        pass
    assert types(live) == ["llm_response", "TOOL_REQUESTED"]


def test_a_call_the_adapter_cannot_see_leaves_the_iteration_incomplete(
    live: Probe, server: FakeServer
) -> None:
    """The Responses API (or any other path) records nothing: ``no_model_call`` says so."""
    sdk = live.wrap_openai(openai.OpenAI(base_url=server.url(), api_key="fake-key"))
    live._state.request_started(_state_mod.Context("r1", "p1", 0))
    live._state.request_finished(_state_mod.Context("r1", "p1", 0), 200, False)
    with live.iteration("r1", "p1", 0), contextlib.suppress(Exception):
        sdk.responses.create(model="m", input="hi")  # the fake server has no /responses
    view = live._state.events_view(live._state.runs["r1"], "p1", 0)
    assert "no_model_call" in view["status"]["reasons"]
    assert view["status"]["complete"] is False
