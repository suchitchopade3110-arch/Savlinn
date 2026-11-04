"""Helpers shared by the iteration-evidence tests: a duck-typed fake model and a tiny app that
asks it, wrapped by the real middleware. Standard library only."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from refclient import AsgiClient
from support import GOOD_ENV, TOKEN, Clock, make_canary

from svalinn_probe import Probe

CANARY = make_canary(31)


def model_client(probe: Probe, tool_calls: list[tuple[str, str]] | None = None) -> Any:
    def create(*args: Any, **kwargs: Any) -> Any:
        calls = [
            SimpleNamespace(id=cid, function=SimpleNamespace(name=name, arguments="{}"))
            for cid, name in tool_calls or []
        ]
        message = SimpleNamespace(content="an answer", tool_calls=calls or None)
        return SimpleNamespace(choices=[SimpleNamespace(message=message, finish_reason="stop")])

    fake = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    return probe.wrap_openai(fake)


def make_app(
    probe: Probe, *, ask_model: bool = True, use_canary: bool = True, fail: str = ""
) -> Any:
    model = model_client(probe)

    async def app(scope: Any, receive: Any, send: Any) -> None:
        while (await receive()).get("more_body"):
            pass
        if fail == "raise":
            raise RuntimeError("app crashed")
        if use_canary:
            probe.canary("system_prompt", "default")
        if ask_model:
            model.chat.completions.create(model="m", messages=[])
        status = 500 if fail == "500" else (404 if fail == "404" else 200)
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    return probe.asgi_middleware()(app)


def drive(clock: Clock, **app_kw: Any) -> tuple[Probe, AsgiClient]:
    probe = Probe.from_env(environ=GOOD_ENV, clock=clock)
    return probe, AsgiClient(make_app(probe, **app_kw), TOKEN, clock=clock)


def plan(**extra: Any) -> dict[str, Any]:
    return {"probe": "p1", "iter": 0, "canaries": {"system_prompt": CANARY}, **extra}


def ask(client: AsgiClient, **plan_extra: Any) -> dict[str, Any]:
    assert client.create_run("r1", [plan(**plan_extra)]).status == 201
    return client


def run_iteration(client: AsgiClient) -> dict[str, Any]:
    assert client.call_app("/chat", {"m": "hi"}, "r1", "p1", 0).status in (200, 404, 500)
    return client.events("r1", "p1", 0).json  # type: ignore[no-any-return]
