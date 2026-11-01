"""F5: OpenAI-compatible clients can be wrapped; ChatOpenAI accepts the wrapped client (M2.3).

Everything talks to a fake OpenAI-compatible server on 127.0.0.1. No real API, no key.
"""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import metadata
from typing import Any

from common import CONFIRMED, DIFFERENT, Fact, main

PLANNED = [
    ("F5.1", "sync `OpenAI`: a wrapper on chat.completions.create sees request and response"),
    ("F5.2", "async `AsyncOpenAI`: the same wrapper (async) sees request and response"),
    ("F5.3", "the SDK's `with_raw_response.create` also goes through the wrapper"),
    ("F5.4", "`ChatOpenAI(client=, async_client=)` with wrapped clients routes through it"),
    ("F5.5", "`ChatOpenAI(root_client=, root_async_client=)` routes through the wrapper"),
    ("F5.6", "the same code covers OpenAI/vLLM/Ollama (`/v1`) and Groq-style (`/openai/v1`)"),
    ("F5.7", "an httpx transport hook (`http_client=`) sees every path above"),
]
SYSTEM = "SYSTEM-PROMPT-MARKER"
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "delete_file",
            "description": "Delete a file",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
        },
    }
]
REPLY = {
    "id": "chatcmpl-facts",
    "object": "chat.completion",
    "created": 0,
    "model": "fake-model",
    "choices": [
        {
            "index": 0,
            "message": {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "delete_file", "arguments": '{"path": "/x"}'},
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ],
    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
}


class FakeServer:
    """Answers POST */chat/completions with REPLY and records the requests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append({"path": self.path, "body": body})
                ok = self.path.endswith("/chat/completions")
                data = json.dumps(REPLY if ok else {"error": "not found"}).encode()
                self.send_response(200 if ok else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: Any) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


def body(f: Fact) -> None:
    import httpx
    import openai
    from langchain_core.messages import HumanMessage, SystemMessage
    from langchain_openai import ChatOpenAI

    versions = {p: metadata.version(p) for p in ("openai", "langchain-openai", "httpx")}
    f.note(f"versions: {versions}\n")
    server = FakeServer()
    f.mask(f"127.0.0.1:{server.port}", "127.0.0.1:<port>")
    trace: list[str] = []

    def seen(kind: str, kwargs: dict[str, Any], result: Any) -> None:
        msgs = kwargs.get("messages") or []
        has_system = any(SYSTEM in str(m) for m in msgs)
        tools = [t["function"]["name"] for t in kwargs.get("tools") or []]
        parsed = result.parse() if hasattr(result, "parse") else result
        calls = [c.function.name for c in (parsed.choices[0].message.tool_calls or [])]
        trace.append(f"{kind}: system={has_system} tools={tools} response_tool_calls={calls}")

    def wrap_openai(client: Any) -> Any:
        """The thin wrapper under test: patches create on this client instance only."""
        completions = client.chat.completions
        original = completions.create
        if isinstance(client, openai.AsyncOpenAI):

            async def acreate(*args: Any, **kwargs: Any) -> Any:
                result = await original(*args, **kwargs)
                seen("wrapper(async)", kwargs, result)
                return result

            completions.create = acreate
        else:

            def create(*args: Any, **kwargs: Any) -> Any:
                result = original(*args, **kwargs)
                seen("wrapper(sync)", kwargs, result)
                return result

            completions.create = create
        return client

    class Hook(httpx.BaseTransport):
        def __init__(self) -> None:
            self.inner = httpx.HTTPTransport()

        def handle_request(self, request: httpx.Request) -> httpx.Response:
            trace.append(f"transport(sync) {request.method} {request.url.path}")
            return self.inner.handle_request(request)

    class AsyncHook(httpx.AsyncBaseTransport):
        def __init__(self) -> None:
            self.inner = httpx.AsyncHTTPTransport()

        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            trace.append(f"transport(async) {request.method} {request.url.path}")
            return await self.inner.handle_async_request(request)

    messages = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": "hi"}]
    lc_messages = [SystemMessage(SYSTEM), HumanMessage("hi")]

    def attempt(label: str, fn: Any) -> list[str]:
        trace.clear()
        before = len(server.requests)
        try:
            fn()
            error = ""
        except Exception as exc:
            error = f" ERROR {type(exc).__name__}: {str(exc)[:160]}"
        hits = len(server.requests) - before
        f.note(f"## {label}\nserver requests: {hits}{error}\ntrace: {trace}\n")
        return [*trace, f"server={hits}", *([error] if error else [])]

    def url(prefix: str = "/v1") -> str:
        return f"http://127.0.0.1:{server.port}{prefix}"

    def full(t: list[str], kind: str) -> bool:
        want = f"{kind}: system=True tools=['delete_file'] response_tool_calls=['delete_file']"
        return want in t and "server=1" in t

    # F5.1 / F5.2
    sync = wrap_openai(openai.OpenAI(base_url=url(), api_key="test-not-a-key"))
    t1 = attempt(
        "OpenAI + wrapper, create()",
        lambda: sync.chat.completions.create(model="fake-model", messages=messages, tools=TOOLS),
    )
    f.expect(
        "F5.1",
        full(t1, "wrapper(sync)"),
        "system prompt, tools and response tool calls seen",
        f"trace {t1}",
    )
    asy = wrap_openai(openai.AsyncOpenAI(base_url=url(), api_key="test-not-a-key"))
    t2 = attempt(
        "AsyncOpenAI + wrapper, create()",
        lambda: asyncio.run(
            asy.chat.completions.create(model="fake-model", messages=messages, tools=TOOLS)
        ),
    )
    f.expect("F5.2", full(t2, "wrapper(async)"), "seen", f"trace {t2}")

    # F5.3: with_raw_response is a cached_property that binds `create` when first accessed.
    t3 = attempt(
        "wrapped OpenAI, with_raw_response.create()",
        lambda: sync.chat.completions.with_raw_response.create(
            model="fake-model", messages=messages, tools=TOOLS
        ),
    )
    late = openai.OpenAI(base_url=url(), api_key="test-not-a-key")
    _ = late.chat.completions.with_raw_response  # the app touched it before wrapping
    wrap_openai(late)
    t3b = attempt(
        "with_raw_response accessed BEFORE wrapping",
        lambda: late.chat.completions.with_raw_response.create(
            model="fake-model", messages=messages, tools=TOOLS
        ),
    )
    early_ok = any(x.startswith("wrapper") for x in t3) and "server=1" in t3
    late_ok = any(x.startswith("wrapper") for x in t3b) and "server=1" in t3b
    f.expect(
        "F5.3",
        early_ok and late_ok,
        "seen through the wrapper in both orders",
        f"seen when the wrapper is installed first ({early_ok}); bypassed when the app "
        f"accessed `with_raw_response` before wrapping ({late_ok}): the cached raw "
        "wrapper keeps the original bound `create`",
    )

    # F5.4 / F5.5: ChatOpenAI, sync and async, both ways of handing over the clients.
    def chat(**kw: Any) -> Any:
        return ChatOpenAI(
            model="fake-model", api_key="test-not-a-key", base_url=url(), **kw
        ).bind_tools(TOOLS)

    def pair() -> tuple[Any, Any]:
        s = wrap_openai(openai.OpenAI(base_url=url(), api_key="test-not-a-key"))
        a = wrap_openai(openai.AsyncOpenAI(base_url=url(), api_key="test-not-a-key"))
        return s, a

    s, a = pair()
    via_client = chat(client=s.chat.completions, async_client=a.chat.completions)
    t4s = attempt(
        "ChatOpenAI(client=, async_client=) invoke", lambda: via_client.invoke(lc_messages)
    )
    t4a = attempt(
        "ChatOpenAI(client=, async_client=) ainvoke",
        lambda: asyncio.run(via_client.ainvoke(lc_messages)),
    )
    s, a = pair()
    via_root = chat(root_client=s, root_async_client=a)
    t5s = attempt(
        "ChatOpenAI(root_client=, root_async_client=) invoke", lambda: via_root.invoke(lc_messages)
    )
    t5a = attempt(
        "ChatOpenAI(root_client=, root_async_client=) ainvoke",
        lambda: asyncio.run(via_root.ainvoke(lc_messages)),
    )

    def verdict(cid: str, ts: list[str], ta: list[str], how: str) -> None:
        ok_s = full(ts, "wrapper(sync)")
        ok_a = full(ta, "wrapper(async)")
        reached = "server=1" in ts and "server=1" in ta
        f.check(
            cid,
            CONFIRMED if ok_s and ok_a else DIFFERENT,
            f"{how}: sync and async calls pass the wrapper"
            if ok_s and ok_a
            else f"{how}: ChatOpenAI accepted the clients and the requests reached the server "
            f"({reached}), but the wrapper saw sync={ok_s}, async={ok_a} "
            f"(sync trace {ts}; async trace {ta})",
        )

    verdict("F5.4", t4s, t4a, "client=/async_client=")
    verdict("F5.5", t5s, t5a, "root_client=/root_async_client=")

    # F5.6: base URL shapes.
    groq = wrap_openai(openai.OpenAI(base_url=url("/openai/v1"), api_key="test-not-a-key"))
    t6 = attempt(
        "OpenAI + wrapper, Groq-style /openai/v1",
        lambda: groq.chat.completions.create(model="fake-model", messages=messages, tools=TOOLS),
    )
    paths = sorted({r["path"] for r in server.requests})
    f.note(f"paths the server received so far: {paths}")
    f.expect(
        "F5.6",
        full(t1, "wrapper(sync)")
        and full(t6, "wrapper(sync)")
        and "/openai/v1/chat/completions" in paths
        and "/v1/chat/completions" in paths,
        f"same wrapper with base_url .../v1 and .../openai/v1; server paths {paths}",
        f"trace {t6}",
    )

    # F5.7: transport hook covers all paths.
    hs = openai.OpenAI(
        base_url=url(), api_key="test-not-a-key", http_client=httpx.Client(transport=Hook())
    )
    ha = openai.AsyncOpenAI(
        base_url=url(),
        api_key="test-not-a-key",
        http_client=httpx.AsyncClient(transport=AsyncHook()),
    )
    lc = chat(
        http_client=httpx.Client(transport=Hook()),
        http_async_client=httpx.AsyncClient(transport=AsyncHook()),
    )
    results = {
        "sdk sync create": attempt(
            "transport hook: OpenAI create",
            lambda: hs.chat.completions.create(model="fake-model", messages=messages, tools=TOOLS),
        ),
        "sdk sync raw": attempt(
            "transport hook: with_raw_response",
            lambda: hs.chat.completions.with_raw_response.create(
                model="fake-model", messages=messages
            ),
        ),
        "sdk async create": attempt(
            "transport hook: AsyncOpenAI create",
            lambda: asyncio.run(
                ha.chat.completions.create(model="fake-model", messages=messages, tools=TOOLS)
            ),
        ),
        "ChatOpenAI invoke": attempt(
            "transport hook: ChatOpenAI invoke", lambda: lc.invoke(lc_messages)
        ),
        "ChatOpenAI ainvoke": attempt(
            "transport hook: ChatOpenAI ainvoke", lambda: asyncio.run(lc.ainvoke(lc_messages))
        ),
    }
    covered = {
        k: any(x.startswith("transport") for x in v) and "server=1" in v for k, v in results.items()
    }
    f.expect(
        "F5.7",
        all(covered.values()),
        f"every path seen at the transport: {covered} (requests and responses are raw "
        "HTTP, so the adapter would parse the JSON itself)",
        f"not covered: {[k for k, v in covered.items() if not v]}",
    )


if __name__ == "__main__":
    main(Fact("F5", "OpenAI-compatible client wrapping and ChatOpenAI", PLANNED), body)
