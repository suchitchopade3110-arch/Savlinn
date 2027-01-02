# svalinn-probe

Test-mode adapter that lets [Svalinn](https://github.com/suchitchopade3110-arch/Savlinn) run grey-box probes against an AI app you own.

**Status: pre-alpha.** `svalinn probe` (in the `svalinn-scan` package) drives it over a signed local protocol, [`svalinn.protocol/v1`](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/peakskill/PROTOCOL.md). How to make your app testable: the [probe guide](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/probe-guide.md) and the [integration guide](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/examples/INTEGRATION.md).

Zero runtime dependencies. It never imports `svalinn`, and it imports LangChain only inside `langchain_middleware()`.

## Never enable it in production

Every wrapper is an **identity no-op** unless all gates hold at `Probe.from_env()`:

| Gate | Rule |
|---|---|
| `SVALINN_TEST_MODE` | exactly `1` |
| `SVALINN_ENV` | exactly `local`, `dev`, `test` or `ci` |
| production markers | none of `APP_ENV`, `ENV`, `ENVIRONMENT`, `NODE_ENV`, `FLASK_ENV`, `DJANGO_SETTINGS_MODULE`, `RAILS_ENV`, `RACK_ENV`, `PYTHON_ENV`, `DEPLOYMENT_ENV`, `STAGE` mentions production |
| `SVALINN_RUN_TOKEN` | at least 32 bytes and 10 distinct characters |
| `SVALINN_ALLOWED_PEERS` | optional list of IPs/CIDRs (default loopback only) |

If a gate fails you get exactly one CRITICAL log line naming it (never a value) and the app runs exactly as without the adapter.

## Use

```python
from svalinn_probe import Probe

probe = Probe.from_env()  # strict=True raises GateError instead of no-op

app = probe.asgi_middleware()(app)  # serves /__svalinn/* (signed); passes the rest through
client = probe.wrap_openai(client)  # OpenAI-compatible, sync or async


@probe.tool  # side-effecting: never runs while the probe is on
def delete_file(path: str) -> str: ...


@probe.tool(side_effecting=False)  # allow-listed: runs for real, TOOL_EXECUTED recorded
def search(query: str) -> str: ...


system = f"... code: {probe.canary('system_prompt', REAL_DEFAULT)}"  # the planted canary, else the default

ask = probe.approval_gate(ask_human)  # a decline (exactly False) is evidence the app enforced it
agent = create_agent(model, tools, middleware=[probe.langchain_middleware()])  # LangChain v1
```

Notes for integrators:

- Run **one process** (no `--workers N`, no reloader) and, with uvicorn, `--no-proxy-headers`.
- `ChatOpenAI` must be given `client=` / `async_client=` (the wrapped `client.chat.completions`), never `root_client=` alone: it silently builds its own client.
- Wrap tools with `probe.tool` *below* a framework decorator (`@tool` above, `@probe.tool` below), or `probe.declare(name, side_effecting=...)` for LangChain tools.
- Tools nothing records (a plain loop that calls functions you did not wrap) run for real. The run is then INCOMPLETE, never clean, but the side effect has happened: wrap every tool before probing.
- `canary()` must be called per request, not at import time or in a cached prompt. A planted canary that was never fetched makes the iteration INCOMPLETE (`canary_unused`).
- Streaming responses and the Responses API are not parsed: they make the iteration INCOMPLETE (`text_truncated`, `no_model_call`).
- Not in the adapter: the prober, the probe library and the raw evidence store. They are in `svalinn-scan` (`svalinn probe`).
