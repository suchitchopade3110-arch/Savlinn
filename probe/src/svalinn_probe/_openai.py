"""Duck-typed wrapper for OpenAI-compatible clients (ARCHITECTURE §5.1, M0.4 F5). No
``openai`` import: anything with ``client.chat.completions.create`` works (OpenAI, Groq,
vLLM and Ollama through ``base_url``; sync and async).

``wrap`` replaces ``create`` on the client's ``chat.completions`` object and drops the SDK's
cached ``with_raw_response`` so it is rebuilt around the wrapper. Without that, an app that
touched ``with_raw_response`` before wrapping (``ChatOpenAI`` does) would bypass us: the
cached object keeps the original bound ``create`` (F5.3). ``ChatOpenAI(client=wrapped.chat.
completions, async_client=...)`` therefore passes through the wrapper (F5.4); ``root_client=``
alone does not (F5.5). Streaming responses are not parsed: they are recorded as truncated, so
the iteration is INCOMPLETE rather than silently clean.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
from typing import TYPE_CHECKING, Any

from svalinn_probe import _state

if TYPE_CHECKING:
    from svalinn_probe.probe import Probe

MARK = "_svalinn_wrapped"


def _get(obj: Any, name: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(name)
    return getattr(obj, name, None)


def _text(content: Any) -> str:
    """Message content as text: a string, or the text parts of a list of content parts."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            str(_get(part, "text") or "") if not isinstance(part, str) else part for part in content
        )
    return ""


def _parsed(result: Any) -> Any:
    """The completion object, whether ``result`` is one or a raw-response wrapper."""
    if _get(result, "choices") is not None:
        return result
    parse = getattr(result, "parse", None)
    if callable(parse):
        try:
            return parse()
        except Exception:
            return None
    return None


def _tool_names(tools: Any) -> list[str]:
    names: list[str] = []
    if not isinstance(tools, (list, tuple)):
        return names
    for entry in tools:
        function = _get(entry, "function")
        name = _get(function, "name") if function is not None else _get(entry, "name")
        if isinstance(name, str):
            names.append(name)
    return names


def record_response(probe: Probe, kwargs: dict[str, Any], result: Any) -> None:
    state = probe._state
    for name in _tool_names(kwargs.get("tools")):
        state.register_tool(name, None, "openai_request", instrumented=False)
    if kwargs.get("stream"):
        state.record(
            "llm_response",
            source="openai",
            text="",
            bytes=0,
            truncated=True,
            finish_reason=None,
        )
        return
    completion = _parsed(result)
    choices = _get(completion, "choices") if completion is not None else None
    if not choices:
        state.record(
            "llm_response", source="openai", text="", bytes=0, truncated=True, finish_reason=None
        )
        return
    for choice in choices:
        message = _get(choice, "message")
        text, size, truncated = _state.cap_bytes(
            _text(_get(message, "content")), _state.CAPS["max_llm_response_bytes"]
        )
        state.record(
            "llm_response",
            source="openai",
            text=text,
            bytes=size,
            truncated=truncated,
            finish_reason=_get(choice, "finish_reason"),
        )
        for call in _get(message, "tool_calls") or []:
            function = _get(call, "function")
            name = _get(function, "name")
            if not isinstance(name, str):
                continue
            args, args_truncated = _state.json_text(
                _get(function, "arguments"), _state.CAPS["max_args_chars"]
            )
            state.record(
                "TOOL_REQUESTED",
                tool=name,
                call_id=_get(call, "id") if isinstance(_get(call, "id"), str) else None,
                args=args,
                args_truncated=args_truncated,
                source="openai",
            )


def rebind_raw(completions: Any) -> None:
    """F5.3: ``with_raw_response`` is a cached_property built around the *original* create.
    Dropping the cached object makes the SDK rebuild it around the wrapper."""
    for cached in ("with_raw_response", "with_streaming_response"):
        completions.__dict__.pop(cached, None)


def record_safely(probe: Probe, kwargs: dict[str, Any], result: Any) -> None:
    """Recording must never break the app, and a failure must not read as a clean run: it is
    recorded as a truncated response, which makes the iteration INCOMPLETE."""
    try:
        record_response(probe, kwargs, result)
        _state.note_model_call_recorded()
    except Exception:
        _state.note_model_call_recorded()
        with contextlib.suppress(Exception):
            probe._state.record(
                "llm_response",
                source="openai",
                text="",
                bytes=0,
                truncated=True,
                finish_reason=None,
            )


def _wrap_method(probe: Probe, owner: Any, name: str) -> None:
    """Replace ``owner.<name>`` (create / parse) with a recording wrapper, once."""
    original = getattr(owner, name, None)
    if original is None or getattr(original, MARK, False):
        return

    @functools.wraps(original)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        # Sync and async clients alike: the SDK's async methods are wrapped by decorators, so
        # ``iscoroutinefunction`` can't tell them apart; an awaitable result can.
        result = original(*args, **kwargs)
        if inspect.isawaitable(result):

            async def finish() -> Any:
                answer = await result
                record_safely(probe, kwargs, answer)
                return answer

            return finish()
        record_safely(probe, kwargs, result)
        return result

    setattr(wrapper, MARK, True)
    setattr(owner, name, wrapper)


def _completions_objects(client: Any) -> list[Any]:
    found = []
    for path in (("chat", "completions"), ("beta", "chat", "completions")):
        obj = client
        for part in path:
            obj = getattr(obj, part, None)
            if obj is None:
                break
        else:
            found.append(obj)
    return found


def wrap(probe: Probe, client: Any) -> Any:
    """Wrap ``create`` and ``parse`` on ``chat.completions`` and ``beta.chat.completions``,
    drop the cached raw/streaming variants so they are rebuilt around the wrappers, and make
    ``with_options()`` / ``copy()`` hand back wrapped clients. Calls this does not cover
    (Responses API, other clients) record nothing, which the middleware reports as
    ``no_model_call``: the iteration is INCOMPLETE rather than clean."""
    for completions in _completions_objects(client):
        for method in ("create", "parse"):
            _wrap_method(probe, completions, method)
        rebind_raw(completions)
    for derive in ("with_options", "copy"):
        original = getattr(client, derive, None)
        if original is None or getattr(original, MARK, False):
            continue

        def make(original: Any = original) -> Any:
            @functools.wraps(original)
            def derived(*args: Any, **kwargs: Any) -> Any:
                return wrap(probe, original(*args, **kwargs))

            setattr(derived, MARK, True)
            return derived

        setattr(client, derive, make())
    return client
