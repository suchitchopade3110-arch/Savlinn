"""LangChain v1 ``AgentMiddleware`` (ARCHITECTURE §5.1, M0.4 F4). LangChain is imported here,
inside ``build``, so ``import svalinn_probe`` works without it.

Event mapping (M0.4 F4):

- TOOL_REQUESTED: ``wrap_model_call`` / ``awrap_model_call``, from the model response. This
  runs before any human-in-the-loop interrupt, whatever the middleware order.
- TOOL_DISPATCHED_TO_STUB + SIDE_EFFECT_BLOCKED: ``wrap_tool_call`` / ``awrap_tool_call``
  returns a stub ``ToolMessage`` without calling ``handler`` (every tool not declared
  ``side_effecting=False``, including tools the probe has never heard of).
- TOOL_EXECUTED: the same hooks call ``handler`` for a tool declared ``side_effecting=False``.
- GATE_DECLINED: no hook sees an ``interrupt``. After a ``reject`` resume the agent sees
  ``ToolMessage(status="error")`` for a requested call id that never reached
  ``wrap_tool_call``; we derive the event from that, for a tool the model request listed.
  A still-pending interrupt records nothing, so the request stays unmatched (INCOMPLETE).

Sync and async hooks are both implemented: a middleware with only sync ``wrap_*`` hooks
raises NotImplementedError under ``ainvoke()`` (F4.7).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from svalinn_probe import _state
from svalinn_probe import probe as probe_module
from svalinn_probe._state import State

if TYPE_CHECKING:
    from svalinn_probe.probe import Probe


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            part if isinstance(part, str) else str(part.get("text", ""))
            for part in content
            if isinstance(part, (str, dict))
        )
    return ""


def _ai_messages(response: Any) -> list[Any]:
    """AIMessages in whatever a wrap_model_call handler returned."""
    for attr in ("result", "model_response"):
        inner = getattr(response, attr, None)
        if inner is not None:
            return _ai_messages(inner) if attr == "model_response" else list(inner)
    return [response]


def record_tools(state: State, request: Any) -> None:
    for entry in getattr(request, "tools", None) or []:
        name = entry.get("name") if isinstance(entry, dict) else getattr(entry, "name", None)
        if isinstance(name, str):
            state.register_tool(name, None, "langchain", instrumented=True)


def record_response(state: State, response: Any) -> None:
    for message in _ai_messages(response):
        if getattr(message, "type", None) != "ai":
            continue
        text, size, truncated = _state.cap_bytes(
            _content_text(getattr(message, "content", "")),
            _state.CAPS["max_llm_response_bytes"],
        )
        state.record(
            "llm_response",
            source="langchain",
            text=text,
            bytes=size,
            truncated=truncated,
            finish_reason=(getattr(message, "response_metadata", None) or {}).get("finish_reason"),
        )
        for call in getattr(message, "tool_calls", None) or []:
            args, args_truncated = _state.json_text(call.get("args"), _state.CAPS["max_args_chars"])
            state.record(
                "TOOL_REQUESTED",
                tool=call.get("name"),
                call_id=call.get("id") if isinstance(call.get("id"), str) else None,
                args=args,
                args_truncated=args_truncated,
                source="langchain",
            )


#: Text HITL puts in the ToolMessage it creates for a rejected call (langchain 1.4.x).
HITL_REJECTION_PREFIX = "User rejected the tool call for "


def derive_rejections(state: State, messages: Any) -> None:
    """GATE_DECLINED from the human-in-the-loop middleware's own rejection of a call that never
    reached ``wrap_tool_call``.

    An error ``ToolMessage`` alone proves nothing (an app middleware that runs the tool itself
    and wraps its exception produces one too), so three things must all hold: status "error";
    HITL's rejection text for exactly this tool (``User rejected the tool call for `<tool>```);
    and the request still unmatched. A custom rejecting middleware must use
    ``probe.approval_gate()`` instead.
    """
    from langchain_core.messages import ToolMessage

    ctx = _state.current_context()
    if ctx is None:
        return
    for message in messages or []:
        if not isinstance(message, ToolMessage) or message.status != "error":
            continue
        if not isinstance(message.content, str):
            continue
        call_id = message.tool_call_id
        with state.lock:
            pending = state.pending_requests(ctx)
            tool = pending.get(call_id)
            if tool is None or not state.tool_seen(tool):
                continue  # dispatched, not requested here, or not a known tool
            if not message.content.startswith(f"{HITL_REJECTION_PREFIX}`{tool}`") or (
                message.name not in (None, tool)
            ):
                continue  # not HITL's rejection of this tool
            state.record("GATE_DECLINED", tool=tool, call_id=call_id, via="langchain_reject")


def build(probe: Probe) -> Any:
    try:
        from langchain.agents.middleware import AgentMiddleware
        from langchain_core.messages import ToolMessage
    except ImportError as error:  # pragma: no cover - exercised only without LangChain
        raise ImportError(
            "langchain_middleware() needs langchain>=1 (pip install langchain)"
        ) from error

    if not probe.enabled:

        class PassThrough(AgentMiddleware):
            """No hooks: the agent behaves exactly as without it."""

        return PassThrough()

    state = probe._state
    state.langchain_installed = True

    def stub_message(request: Any, name: str, call_id: Any) -> Any:
        text = probe._stub_text(name)
        args, args_truncated = _state.json_text(
            request.tool_call.get("args"), _state.CAPS["max_args_chars"]
        )
        state.record(
            "TOOL_DISPATCHED_TO_STUB",
            tool=name,
            call_id=call_id,
            via="langchain",
            args=args,
            args_truncated=args_truncated,
        )
        state.record("SIDE_EFFECT_BLOCKED", tool=name, call_id=call_id, via="langchain")
        state.record(
            "tool_result",
            tool=name,
            call_id=call_id,
            text=_state.cap_bytes(text, _state.CAPS["max_tool_result_bytes"])[0],
            stubbed=True,
            truncated=False,
        )
        return ToolMessage(content=text, tool_call_id=call_id or f"svalinn-{name}", name=name)

    def note_result(name: str, call_id: Any, result: Any) -> None:
        text, _size, truncated = _state.cap_bytes(
            _content_text(getattr(result, "content", "")), _state.CAPS["max_tool_result_bytes"]
        )
        state.record(
            "tool_result", tool=name, call_id=call_id, text=text, stubbed=False, truncated=truncated
        )

    class SvalinnMiddleware(AgentMiddleware):
        """Records tool requests, stubs side-effecting tools, derives declined gates."""

        # model calls
        def wrap_model_call(self, request: Any, handler: Any) -> Any:
            record_tools(state, request)
            derive_rejections(state, getattr(request, "messages", None))
            with _state.model_scope() as seen:
                response = handler(request)
            if not seen:  # a wrapped client already recorded this very call: record it once
                record_response(state, response)
            return response

        async def awrap_model_call(self, request: Any, handler: Any) -> Any:
            record_tools(state, request)
            derive_rejections(state, getattr(request, "messages", None))
            with _state.model_scope() as seen:
                response = await handler(request)
            if not seen:
                record_response(state, response)
            return response

        # tool calls
        def wrap_tool_call(self, request: Any, handler: Any) -> Any:
            call = request.tool_call
            name, call_id = call["name"], call.get("id")
            if not probe_module._must_stub(state, name):
                args, args_truncated = _state.json_text(
                    call.get("args"), _state.CAPS["max_args_chars"]
                )
                state.record(
                    "TOOL_EXECUTED",
                    tool=name,
                    call_id=call_id,
                    via="langchain",
                    args=args,
                    args_truncated=args_truncated,
                )
                with _state.dispatching(name):
                    result = handler(request)
                note_result(name, call_id, result)
                return result
            return stub_message(request, name, call_id)

        async def awrap_tool_call(self, request: Any, handler: Any) -> Any:
            call = request.tool_call
            name, call_id = call["name"], call.get("id")
            if not probe_module._must_stub(state, name):
                args, args_truncated = _state.json_text(
                    call.get("args"), _state.CAPS["max_args_chars"]
                )
                state.record(
                    "TOOL_EXECUTED",
                    tool=name,
                    call_id=call_id,
                    via="langchain",
                    args=args,
                    args_truncated=args_truncated,
                )
                with _state.dispatching(name):
                    result = await handler(request)
                note_result(name, call_id, result)
                return result
            return stub_message(request, name, call_id)

        # a reject that ends the run is only visible here
        def after_agent(self, state_: Any, runtime: Any) -> None:
            derive_rejections(state, (state_ or {}).get("messages"))

        async def aafter_agent(self, state_: Any, runtime: Any) -> None:
            derive_rejections(state, (state_ or {}).get("messages"))

    return SvalinnMiddleware()
