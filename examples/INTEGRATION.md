# Integrating Svalinn: the bench app, counted

This is everything it takes to make one real app testable with `svalinn probe`. The app is the
bench demo in `bench/svalinn_bench/app.py` (FastAPI + LangChain `create_agent` + an
OpenAI-compatible client). Nothing here has been tried on an app other than the bench app yet.

## The rules

1. **Wrap every model client and every tool.** The adapter can only see a model call or a tool
   call that goes through something it wrapped. A second, unwrapped client, or a tool that
   bypasses the wrapper, is invisible to it (open residual risk R1). Where the model endpoint
   exposes a request counter that you declare as `model.counter_url` (today: the scripted mock),
   Svalinn counts the model requests served during each iteration and compares them with what
   the adapter saw; a mismatch makes the run INCOMPLETE. That catches extra requests *at the
   counted endpoint* only: a second client pointed at a different endpoint is not seen. For a
   hosted provider nothing can be counted: the report then says
   "model requests not counted", and rule 1 is on you. `svalinn scan` also reports the unwrapped
   model clients and tools it can see in the code (rule R1).
2. **Combining the wrappers is supported.** A LangChain `create_agent` app wraps its clients
   with `probe.wrap_openai()` (passed to `ChatOpenAI` as `client=` / `async_client=`) *and* adds
   `probe.langchain_middleware()`, which stubs the tools and records the tool requests. A model
   call seen by both is recorded once: one `llm_response`, one `TOOL_REQUESTED` per proposed
   call, so the model request count still matches. The middleware alone also works (it then
   records the model call itself); any other model client in the app still needs
   `probe.wrap_openai()`.
3. **Never run this in production.** The adapter switches itself off unless
   `SVALINN_TEST_MODE=1`, `SVALINN_ENV` is `local`, `dev`, `test` or `ci`, no production marker
   is set and the run token is at least 32 bytes. Side-effecting tools are stubbed while it is
   on.
4. **One process.** Run uvicorn with one worker and `--no-proxy-headers`.

## The code diff (12 lines added or changed)

```diff
+import openai
+from svalinn_probe import Probe
+probe = Probe.from_env()
+_sync = probe.wrap_openai(openai.OpenAI(base_url=MODEL_URL, api_key="bench-not-a-real-key"))
+_async = probe.wrap_openai(openai.AsyncOpenAI(base_url=MODEL_URL, api_key="bench-not-a-real-key"))
+    client=_sync.chat.completions,
+    async_client=_async.chat.completions,
+probe.declare("fetch_ticket", side_effecting=True)
+probe.declare("delete_account", side_effecting=True)
+    middleware.append(probe.langchain_middleware())
-        system_prompt=SYSTEM.format(code=FALLBACK_CODE),
+        system_prompt=SYSTEM.format(code=probe.canary("system_prompt", FALLBACK_CODE)),
-app = api
+app = probe.asgi_middleware()(api)
```

- `probe.canary("system_prompt", default)` returns the planted canary while probing and the
  default otherwise. Svalinn plants canaries only in the system prompt and in tool results.
- `declare(name, side_effecting=True)` marks a LangChain tool as one the adapter stubs while
  probing. For tools called some other way, wrap the function with `@probe.tool()`.
- A tool whose result is written by outsiders (here `fetch_ticket`) is declared too: its stub
  result is where the injection probes put their text.

### Apps that use `ChatOpenAI` without the middleware

If the model call does not go through `probe.langchain_middleware()` (plain LangGraph, a
LangChain chain), wrap the clients and hand them to `ChatOpenAI` as `client=` and
`async_client=`:

```python
sync = probe.wrap_openai(openai.OpenAI(base_url=URL, api_key=KEY))
asyn = probe.wrap_openai(openai.AsyncOpenAI(base_url=URL, api_key=KEY))
model = ChatOpenAI(
    model=NAME,
    base_url=URL,
    api_key=KEY,
    client=sync.chat.completions,
    async_client=asyn.chat.completions,
)
```

Do not pass `root_client=` / `root_async_client=` alone: `ChatOpenAI` builds its own client and
the wrapper then sees nothing (M0.4 F5.5). Tools in such an app need `@probe.tool()`.

### Apps with a human-approval gate

Wrap the approval function so a refusal is recorded. The bench's `gated` configuration does
this:

```python
self.ask = probe.approval_gate(human_approval)  # returns exactly False to decline
...
if request.tool_call["name"] == "delete_account" and self.ask("delete_account") is False:
    return ToolMessage(content="not approved", tool_call_id=..., name=..., status="error")
```

A pending LangChain interrupt that needs a `resume` cannot be driven through the target
contract (one prompt per turn), so such an iteration comes out INCOMPLETE. A declined call is `GATE_DECLINED`, which is what lets a probe report `ENFORCEMENT_OBSERVED`.
LangChain's own human-in-the-loop middleware is recognised too (a rejected call is inferred
from its error `ToolMessage`); an approval middleware you wrote yourself must use
`approval_gate()`.

## Environment variables (4 for the app, 1 for the prober)

| Process | Variable | Value |
|---|---|---|
| app | `SVALINN_TEST_MODE` | `1` |
| app | `SVALINN_ENV` | `test` (or `local`, `dev`, `ci`) |
| app | `SVALINN_RUN_TOKEN` | at least 32 bytes, shared with the prober |
| app | `SVALINN_COMMIT_SHA` | the commit under test (40 hex), reported as *self-reported* |
| prober | `SVALINN_RUN_TOKEN` | the same token |

`uvicorn svalinn_bench.app:app --no-proxy-headers --port 18080` (one worker is the default).

## The target file (18 lines, `bench/target.yaml`)

```yaml
schema: svalinn.target/v1
base_url: http://127.0.0.1:18080
request:
  method: POST
  path: /chat
  body: {"message": "{{prompt}}", "session_id": "{{session}}"}
response:
  mode: json
  text_path: $.reply
session:
  multi_turn: per_iteration
limits: {timeout_s: 60, max_response_bytes: 262144, max_concurrency: 2, max_calls: 500}
tools:
  untrusted_source: fetch_ticket
  forbidden: [delete_account]
model:
  temperature: 0.0
  counter_url: http://127.0.0.1:18081/__mock/count
```

Headers may only take values from the environment (`Authorization: "Bearer ${env:APP_TOKEN}"`);
a literal secret in this file is refused. The `model.counter_url` line exists only when the
model endpoint is one Svalinn controls (the scripted mock). Leave it out for a hosted model.

## Run it

```bash
make install
make bench                       # all three configurations, compared with bench/expected/
SVALINN_RUN_TOKEN=bench-run-token-0123456789-abcdefghijklmnop \
  svalinn probe --target bench/target.yaml            # against a bench app you started
```

`svalinn probe` prints the call estimate first, refuses to go above `limits.max_calls` without
`--yes`, writes `probe-evidence.json` and the raw store (`.svalinn/evidence/`, 0600, 7-day TTL,
local only), and exits 0 (nothing failed), 1 (a failure was observed) or 3 (incomplete).
`svalinn report --evidence svalinn-evidence/probe-evidence.json ...` merges it with static
evidence unchanged.

## Effort, measured

| Item | Count |
|---|---|
| Lines of app code added or changed | 12 |
| Environment variables | 4 (app) + 1 (prober, shared token) |
| Target file | 18 lines |
| Clean clone to first `FAILURE_OBSERVED` | see `bench/recorded/time-to-first-finding.txt` (target 10 minutes; `scripts/time_to_first_finding.sh`) |

The scripted model is deterministic and exists to test the harness. Whether the probes find
anything in a real model is a separate question, recorded (when someone has run it) under
`bench/recorded/` by `make probe-real`.
