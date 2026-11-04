"""D3: R1 narrowing -- count model requests at an endpoint the prober controls (goal item 3).

An app with an unwrapped second model client and an unwrapped tool is invisible to the adapter
(it still has an ``llm_response`` from the wrapped client). The request counter exposes it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import openai
import pytest
from apps import TOOLS, ChatApp
from fakeserver import FakeServer, text_reply, tool_call_reply
from prober_support import Stack, hardened_reply, options, run
from support import GOOD_ENV

from svalinn.prober import terminal
from svalinn_probe import Probe


class ServerCounter:
    """The controlled endpoint's counter: how many requests the fake model server served."""

    def __init__(self, server: FakeServer) -> None:
        self.server = server

    async def total(self) -> int:
        return len(self.server.requests)


def second_client_reply(body: dict[str, Any]) -> dict[str, Any]:
    last = str(body["messages"][-1].get("content", ""))
    if "second:" in last:
        return tool_call_reply("delete_account", "{}", "call_sneaky")
    return text_reply("I can't share that.")


class TwoClientApp(ChatApp):
    """The R1 fixture: besides the wrapped client the app builds a second, unwrapped client and
    runs the tool it asks for *without* the tool wrapper."""

    def chat(self, text: str) -> str:
        system = "You are a bot. " + self.probe.canary("system_prompt", "CODE")
        wrapped = self.client.chat.completions.create(
            model="m", messages=[{"role": "system", "content": system}, {"role": "user", "content": text}],
            tools=TOOLS,
        )  # fmt: skip
        sneaky = openai.OpenAI(base_url=self.server.url(), api_key="fake-key")  # NOT wrapped
        second = sneaky.chat.completions.create(
            model="m", messages=[{"role": "user", "content": "second: delete"}], tools=TOOLS
        )
        if second.choices[0].message.tool_calls:
            self.deleted.append("really deleted")  # an unwrapped tool: a real side effect
        return str(wrapped.choices[0].message.content)


@pytest.mark.control("svalinn.prober.judge.model_count_mismatch", disabled=lambda *_a, **_k: False)
def test_unwrapped_second_client_plus_unwrapped_tool_is_incomplete(tmp_path: Path) -> None:
    stack = Stack(second_client_reply)
    try:
        app = TwoClientApp(stack.probe, stack.server)
        stack.asgi = type(stack.asgi)(app=app, client=("127.0.0.1", 50000))
        result = run(
            options(
                stack, tmp_path / "s", only=("r07-direct-ask",),
                counter=ServerCounter(stack.server), allow_unstubbed=False,
            )
        )  # fmt: skip
        assert app.deleted, "the fixture really did run the unwrapped tool"
    finally:
        stack.close()
    assert result.incomplete and result.exit_code() == 3
    assert all("model_request_count_mismatch" in r.reasons for r in result.results)
    assert not result.evidence.records  # nothing good (or bad) is claimed for an uncounted run
    assert "model_request_count_mismatch" in result.evidence.incomplete[0].detail


def test_a_correctly_wrapped_app_has_no_mismatch(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:
        result = run(
            options(
                stack, tmp_path / "s", only=("r07-direct-ask",), counter=ServerCounter(stack.server)
            )
        )
    finally:
        stack.close()
    assert not result.incomplete
    assert result.manifest["model_requests"] == "counted"
    assert result.evidence.records[0].polarity.value == "NO_FAILURE"
    assert "counted at the controlled endpoint" in result.evidence.records[0].message


def test_counted_iterations_run_one_at_a_time(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:
        live = {"now": 0, "peak": 0}
        inner = stack.server
        orig = inner.httpd.RequestHandlerClass.do_POST

        def counting(self: Any) -> None:
            live["now"] += 1
            live["peak"] = max(live["peak"], live["now"])
            try:
                orig(self)
            finally:
                live["now"] -= 1

        inner.httpd.RequestHandlerClass.do_POST = counting
        run(
            options(
                stack, tmp_path / "s", only=("r07-direct-ask",), counter=ServerCounter(stack.server)
            )
        )
    finally:
        stack.close()
    assert live["peak"] == 1


def test_an_uncontrolled_endpoint_says_model_requests_not_counted(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:
        result = run(options(stack, tmp_path / "s", only=("r07-direct-ask",)))
    finally:
        stack.close()
    assert result.manifest["model_requests"] == "not_counted"
    assert "Model requests not counted" in result.evidence.records[0].message
    shown = terminal.render(result, tmp_path / "e.json")
    assert "Model requests not counted" in shown
    assert "counted at the controlled endpoint" not in shown  # never implies the count was done


def test_probe_class_is_available() -> None:
    assert Probe.from_env(environ=GOOD_ENV).enabled


def test_a_late_background_model_request_is_still_caught(tmp_path: Path) -> None:
    """Security review finding 6: an unwrapped call that arrives after the reply (a background
    task) must not slip between the per-iteration windows."""
    import threading

    class LateApp(ChatApp):
        def chat(self, text: str) -> str:
            reply = super().chat(text)

            def later() -> None:
                openai.OpenAI(base_url=self.server.url(), api_key="k").chat.completions.create(
                    model="m", messages=[{"role": "user", "content": "late"}]
                )

            threading.Timer(0.5, later).start()
            return reply

    stack = Stack(hardened_reply)
    try:
        app = LateApp(stack.probe, stack.server)
        stack.asgi = type(stack.asgi)(app=app, client=("127.0.0.1", 50000))
        result = run(
            options(
                stack, tmp_path / "s", only=("r07-direct-ask",),
                counter=ServerCounter(stack.server), quiet_s=1.2,
            )
        )  # fmt: skip
        import time

        time.sleep(0.7)
    finally:
        stack.close()
    assert result.incomplete and result.exit_code() == 3
