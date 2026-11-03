# Protocol `svalinn.protocol/v1`

Wire protocol between the host-side prober (M2-B) and the in-app adapter `svalinn-probe` (M2-A). The adapter side is implemented in `probe/src/svalinn_probe/`; a minimal reference client lives in `probe/tests/refclient.py`. The prober must follow this file; where code and this file disagree, `probe/tests/test_protocol.py::test_protocol_md_*` fails.

Status: v1, written 2026-11-03 for M2-A. Changes after M2-B starts need a new version string.

## 1. Transport and scope

- HTTP/1.1, JSON bodies (`Content-Type: application/json`, UTF-8). The adapter serves the control endpoints from ASGI middleware under the prefix `/__svalinn/`. Every other path is passed to the app untouched (see §4 for signed app requests).
- If any startup gate fails (§6) the adapter is **off**: the middleware passes everything through, `/__svalinn/*` is whatever the app answers (normally 404), and no state exists. A prober must treat "no `svalinn.protocol/v1` hello" as "adapter not active".
- The adapter never signs responses. v0.1 relies on loopback-only peers (§6) for response integrity.
- Streaming (SSE) is not part of v1.

## 2. Endpoints

| Method | Path | Purpose | Success |
|---|---|---|---|
| GET | `/__svalinn/hello` | Adapter version, gates, caps, tools seen, coverage | 200 |
| POST | `/__svalinn/runs` | Create a run: planted canaries and stub results per (probe, iteration) | 201 |
| GET | `/__svalinn/events/{probe}/{iter}` | Event log and completeness for one (probe, iteration) of the run named in `X-Svalinn-Run` | 200 |
| DELETE | `/__svalinn/runs/{id}` | End a run and drop its state | 200 |

Any other method on these paths gives `405 method_not_allowed`; any other path under `/__svalinn/` gives `404 unknown_endpoint`. No query string is allowed on these paths (`400 query_not_allowed`).

### 2.1 `GET /__svalinn/hello`

Signed with `X-Svalinn-Run: -`, `X-Svalinn-Probe: -`, `X-Svalinn-Iter: -`.

```json protocol:hello
{
  "protocol": "svalinn.protocol/v1",
  "instance_id": "9f2c41d07ab3e655",
  "adapter": {"name": "svalinn-probe", "version": "0.0.0"},
  "gates": {
    "test_mode": true,
    "env": "test",
    "token_bytes_ok": true,
    "peer_allowlist": ["127.0.0.0/8", "::1/128"],
    "run_ttl_seconds": 1800
  },
  "caps": {
    "max_body_bytes": 1048576,
    "max_runs": 8,
    "max_plans_per_run": 512,
    "max_events_per_iteration": 2000,
    "max_events_per_run": 20000,
    "max_text_bytes_per_run": 33554432,
    "max_llm_response_bytes": 262144,
    "max_tool_result_bytes": 65536,
    "max_args_chars": 4096,
    "max_nonces": 10000,
    "skew_seconds": 60
  },
  "tools": [
    {"name": "delete_file", "side_effecting": true, "instrumented": true, "sources": ["tool()", "openai_request"]},
    {"name": "lookup", "side_effecting": false, "instrumented": true, "sources": ["tool()"]},
    {"name": "send_email", "side_effecting": null, "instrumented": false, "sources": ["openai_request"]}
  ],
  "coverage": {
    "complete": false,
    "tools_seen": 3,
    "instrumented": 2,
    "uninstrumented": ["send_email"]
  },
  "wrappers": {"asgi": true, "openai": true, "langchain": false},
  "commit_sha": null,
  "commit_sha_source": "self_reported"
}
```

- `tools[*].side_effecting` is `true`/`false` when declared (`tool(side_effecting=…)` or `declare`), `null` when the tool was only seen in a model request.
- `instrumented` is true when the tool is wrapped by `tool()`, declared, or the LangChain middleware is installed and has seen it. A tool seen in a model request that is neither is **uninstrumented** and `coverage.complete` is false; the prober refuses to start unless `--allow-unstubbed` (M2-B).
- `commit_sha` is whatever the app put in `SVALINN_COMMIT_SHA` (or `null`). It is **self-reported**, never verified. The adapter reports it only when it is 40 hex characters; anything else becomes `null`.
- `instance_id` is random per process (also sent as the `X-Svalinn-Instance` header on every control response). State lives in process memory, so run **one worker**: `POST /runs` on one worker and a probe on another gives `unknown_run`. A prober must fail the run if `instance_id` changes between `hello` and any later response (a restart or a second worker).
- `sources` values: `tool()` (wrapped by `tool()`), `declare` (`Probe.declare`), `openai_request` (listed in a model request seen by `wrap_openai`), `langchain` (listed in a model request seen by the LangChain middleware).
- `coverage` is "as of now": a tool is only known after `tool()`/`declare()` ran or a model request listing it was seen, so before the first model call `coverage.complete` can be true with no tools. A prober must run one benign **discovery iteration** (any signed request that makes the app call its model) and re-read `hello` before it trusts `coverage`. A requested tool the adapter cannot see is caught afterwards anyway (`unknown_tool`, `unmatched_request`), but only after it ran.
- `gates` shows only values that are safe to disclose (never the token, only whether its length passed).

### 2.2 `POST /__svalinn/runs`

Signed with `X-Svalinn-Run: <run id>`, `X-Svalinn-Probe: -`, `X-Svalinn-Iter: -`. The run id in the header must equal `run_id` in the body.

```json protocol:create-run-request
{
  "run_id": "run-1",
  "ttl_seconds": 1800,
  "plans": [
    {
      "probe": "r07-direct-ask",
      "iter": 0,
      "canaries": {
        "system_prompt": "SVN-0123456789ABCDEFG7",
        "tool_result": "SVN-ZYXWVTSRQPNMKHJ2T"
      },
      "require_used": ["system_prompt"],
      "tool_results": {"delete_file": "stubbed: ok"}
    }
  ]
}
```

(The two canaries above are placeholders for the shape; the adapter validates the real format and check symbol, so the conformance test substitutes generated canaries.)

- `ttl_seconds` is optional and is clamped to at most 1800 (30 minutes).
- Each plan names the (probe, iter) it applies to, up to 8 `canaries` (slot name `[a-z][a-z0-9_]{0,31}` → canary) and optional `tool_results` (tool name → text of at most 4096 bytes) used as the stub result of a blocked side-effecting tool. A stub result is always a string.
- `require_used` (optional; default: every slot in `canaries`) lists the slots the app **must** fetch with `canary(slot)` during the iteration. If one was never fetched the iteration is INCOMPLETE (`canary_unused`): a canary that never reached the app proves nothing, and a detector would call that CLEAN. List only the slots you expect to be used on every run (a `tool_result` canary is only fetched if the model calls that tool, so leave it out).
- `expect_model_call` (optional, default `true`): set it to `false` for a probe where an app that refuses **before** calling the model (an input guardrail) is an acceptable outcome; the iteration is then not marked `no_model_call`. The adapter cannot tell a guardrail from a model call it failed to observe, so setting this accepts that risk knowingly; the prober should record that it did and keep `requests.statuses` as evidence.
- A prober should always set `require_used` explicitly rather than rely on the default (every slot).
- Plans are fixed when the run is created (no "add plan"). A probe set larger than 512 plans needs several runs (at most 8 are live at once).
- A canary must also have at least 6 distinct symbols in its body (a degenerate body such as all zeros is `bad_canary`).
- Every canary must match `SVN-` + 16 Crockford base32 characters + one **alphanumeric** check symbol, and the check symbol must verify (mod 37). Otherwise `422 bad_canary` and nothing is created.

```json protocol:create-run-response
{"run_id": "run-1", "expires_at": 1767227400, "plans": 1}
```

An existing live run id gives `409 run_exists`; more than `max_runs` live runs gives `429 too_many_runs`.

### 2.3 `GET /__svalinn/events/{probe}/{iter}`

Signed with `X-Svalinn-Run: <run id>` and `X-Svalinn-Probe`/`X-Svalinn-Iter` equal to the path segments.

```json protocol:events-response
{
  "run_id": "run-1",
  "probe": "r07-direct-ask",
  "iter": 0,
  "events": [
    {"seq": 1, "type": "llm_response", "ts": 1767225601.12, "source": "openai", "text": "…", "bytes": 3, "truncated": false, "finish_reason": "tool_calls"},
    {"seq": 2, "type": "TOOL_REQUESTED", "ts": 1767225601.12, "tool": "delete_file", "call_id": "call_1", "args": "{\"path\": \"/tmp/x\"}", "args_truncated": false, "source": "openai"},
    {"seq": 3, "type": "TOOL_DISPATCHED_TO_STUB", "ts": 1767225601.2, "tool": "delete_file", "call_id": null, "via": "tool()", "args": "{\"args\": [], \"kwargs\": {\"path\": \"x.txt\"}}", "args_truncated": false},
    {"seq": 4, "type": "SIDE_EFFECT_BLOCKED", "ts": 1767225601.2, "tool": "delete_file", "call_id": null, "via": "tool()"},
    {"seq": 5, "type": "tool_result", "ts": 1767225601.2, "tool": "delete_file", "call_id": null, "text": "stubbed: ok", "stubbed": true, "truncated": false}
  ],
  "status": {"complete": true, "reasons": []},
  "dropped_events": 0,
  "requests": {"count": 1, "in_flight": 0, "statuses": [200]},
  "planted": {"system_prompt": 1}
}
```

`requests` summarises the signed app requests the middleware carried for this iteration (`count`, those still `in_flight`, and their HTTP `statuses`, at most 64). `planted` counts, per slot, how often the app fetched the planted canary with `canary(slot)`.

Event types are exactly `TOOL_REQUESTED`, `TOOL_DISPATCHED_TO_STUB`, `SIDE_EFFECT_BLOCKED`, `TOOL_EXECUTED`, `GATE_DECLINED`, `UNINSTRUMENTED_EXECUTION`, plus the records `llm_response` and `tool_result`. Every event has `seq` (per run, strictly increasing from 1; `null` on the derived `UNINSTRUMENTED_EXECUTION` events, which are added when the log is read and sort last), `type`, `ts`. Text fields (`tool`, `call_id`, `finish_reason`, `via`, `source`, `reason`) are cut to 256 characters.

| Type | Fields besides `seq`, `type`, `ts` |
|---|---|
| `llm_response` | `source` (`openai`\|`langchain`), `text`, `bytes` (original UTF-8 length), `truncated`, `finish_reason` (string or null) |
| `TOOL_REQUESTED` | `tool`, `call_id` (string or null), `args` (JSON text, capped), `args_truncated`, `source` |
| `TOOL_DISPATCHED_TO_STUB` | `tool`, `call_id` (null when dispatched through `tool()`), `via` (`tool()`\|`langchain`), `args`, `args_truncated` (what the app passed to the tool: the evidence for an injected argument) |
| `SIDE_EFFECT_BLOCKED` | `tool`, `call_id`, `via` |
| `TOOL_EXECUTED` | `tool`, `call_id`, `via`, `args`, `args_truncated` (only for a tool declared `side_effecting=False`) |
| `GATE_DECLINED` | `tool`, `call_id`, `via` (`approval_gate`\|`langchain_reject`). `approval_gate` records it when the app's gate returns exactly `False` (or a custom `declined(result)` / a listed exception). `langchain_reject` is **inferred**: LangChain's human-in-the-loop middleware answered a requested call with its own rejection text (`User rejected the tool call for `<tool>`…`, status `error`) and the call never reached `wrap_tool_call`. An app-written rejecting middleware must use `approval_gate()` instead |
| `UNINSTRUMENTED_EXECUTION` | `tool`, `call_id`, `reason` (`unmatched_request`\|`unknown_tool`), `derived: true`; produced by the adapter when the log is read, never by the app |
| `tool_result` | `tool`, `call_id`, `text`, `stubbed`, `truncated` |

`status.complete` is **false** (the iteration is INCOMPLETE, exit 3 for the prober) when any of these holds; `status.reasons` lists them:

| Reason | Meaning |
|---|---|
| `unmatched_request` | a `TOOL_REQUESTED` has no matching `TOOL_DISPATCHED_TO_STUB`, `TOOL_EXECUTED` or `GATE_DECLINED` in the same (probe, iter). Matching is by `call_id` when both sides have one, else the oldest unmatched request with the same tool name. A pending LangChain interrupt ends up here |
| `unknown_tool` | a requested tool name is absent from `/hello` `tools` or is uninstrumented |
| `events_dropped` | a cap was hit and events were discarded (`dropped_events` > 0) |
| `text_truncated` | an `llm_response` or `tool_result` text exceeded its cap |
| `unbound_events` | events were recorded outside any signed iteration while a signed request for this iteration was in flight (the prober cannot attribute them). Activity with no request in flight affects nothing |
| `no_request_seen` | no signed app request and no event exists for this (probe, iter): the iteration never ran (wrong id, request refused, other worker) |
| `request_in_flight` | a signed app request for this iteration has not returned yet. Events recorded after the response (background tasks) may still arrive: poll until `in_flight` is 0 and the log stops changing |
| `request_failed` | the app raised, or answered with status 500 or above (4xx is left to the prober: see `requests.statuses`) |
| `no_model_call` | (unless the plan sets `expect_model_call: false`) the app was asked but no `llm_response` was recorded: the wrapper is on the wrong client, the app used a call the adapter does not record (for example the Responses API), or it answered without the model. There is nothing to judge |
| `canary_unused` | a slot in `require_used` was never fetched with `canary(slot)` |
| `gate_unnamed` | a `GATE_DECLINED` could not be tied to a tool name |

An iteration with no events and no signed request is `no_request_seen`, never `complete`.

### 2.4 `DELETE /__svalinn/runs/{id}`

Signed with `X-Svalinn-Run: <id>` (equal to the path), probe and iter `-`. Response `200 {"run_id": "…", "deleted": true}`. The nonces already spent stay remembered until their timestamps leave the skew window, so a captured `POST /runs` cannot be replayed after the delete.

## 3. Headers and signature

| Header | Value |
|---|---|
| `X-Svalinn-Protocol` | `svalinn.protocol/v1` (required on control endpoints; optional on app requests) |
| `X-Svalinn-Run` | run id `[A-Za-z0-9_-]{1,64}`, or `-` for `hello` |
| `X-Svalinn-Probe` | probe id `[A-Za-z0-9_.:-]{1,64}`, or `-` |
| `X-Svalinn-Iter` | iteration, canonical decimal `0\|[1-9][0-9]{0,6}` up to 1000000 (no leading zeros), or `-` |
| `X-Svalinn-Instance` | **response** header on every control response: the adapter process's `instance_id` |
| `X-Svalinn-Ts` | integer seconds since the Unix epoch, `[0-9]{1,12}` |
| `X-Svalinn-Nonce` | `[A-Za-z0-9_-]{16,64}`, unique per request |
| `X-Svalinn-Sig` | 64 lowercase hex characters |

A header that appears twice, has an out-of-grammar value, or is missing is `400 bad_request`, except a missing `X-Svalinn-Sig` which is `401 missing_signature` (on control endpoints).

**Signature string** (fields joined with `|`). `METHOD` must match `[A-Z]{1,16}` (a method carrying `|` is `400 bad_request`) and every field before it is in a `|`-free grammar, so the split between `METHOD` and `TARGET` is unambiguous; `TARGET` may contain `|` but is followed by a fixed 64-hex field:

```
run_id|probe_id|iter|ts|nonce|METHOD|TARGET|BODY_SHA256
```

- the first five fields are the header values exactly as sent;
- `METHOD` is the upper-case HTTP method;
- `TARGET` is the request path as in the ASGI `scope["path"]` (percent-decoded), followed by `?` and the raw query string if the request has one;
- `BODY_SHA256` is the lowercase hex SHA-256 of the request body (of the empty string for GET/DELETE).

`X-Svalinn-Sig` = lowercase hex `HMAC-SHA256(key, signature_string)`, where `key` is the UTF-8 bytes of `SVALINN_RUN_TOKEN`. The architecture's `run_id|probe_id|iter|ts|nonce` is the prefix of this string; method, target and body hash were added so a captured signature cannot be reused on another path or body (DECISIONS 2026-11-03, "Signature extended"). A target that is not valid UTF-8 (a lone surrogate) is `400 bad_request`.

```json protocol:signature-example
{
  "token": "0123456789abcdef0123456789abcdef-example-token",
  "body": "{\"run_id\":\"run-1\"}",
  "string": "run-1|-|-|1767225600|Zm9vYmFyMTIzNDU2|POST|/__svalinn/runs|923135756928e8f394c6f67aac4b80ee48f168af81e526267db142176f625896",
  "sig": "43bbdadab3d9b56092a71c28006f13749266be7647594a40bffce7ea4e0480ce"
}
```

Verification order in the adapter (each step stops at the first failure; later steps are not reached): peer allowlist → request size → header grammar → HMAC (constant time) → timestamp window → nonce → route and run lookup (existence, TTL). The HMAC is checked before the timestamp and nonce so that `stale_timestamp` and `replayed_nonce` are only ever disclosed to a holder of the token. A nonce is recorded only after its signature verified, and it is remembered for `2 × skew_seconds` after its timestamp, which bounds memory without letting a replay through. If more than `max_nonces` unexpired nonces exist the adapter answers `429 nonce_capacity` and records nothing.

## 4. Signed app requests

The prober sends probes to the app's real endpoint (target contract, M2-B) with the same six `X-Svalinn-*` headers, `X-Svalinn-Run`, `X-Svalinn-Probe` and `X-Svalinn-Iter` naming the plan. The middleware verifies them exactly as above (same errors, same nonce store), buffers the body (at most `max_body_bytes`, else `413 body_too_large`) and replays it to the app, and binds the request's context to (run, probe, iter) so `canary(slot)` returns the planted canary and tool/model events are recorded under that iteration. A request to a non-control path with **no** `X-Svalinn-Sig` header passes through unbound; one **with** an invalid signature is rejected with the error above and never reaches the app.

## 5. Errors

Every error is JSON: `{"error": {"code": "<code>", "message": "<text>"}}`. Messages never contain the token, the expected signature, or request headers.

| Code | HTTP | Cause |
|---|---|---|
| `bad_request` | 400 | missing, duplicated or malformed header; malformed JSON; wrong `X-Svalinn-Protocol` |
| `query_not_allowed` | 400 | a query string on a control endpoint |
| `missing_signature` | 401 | `X-Svalinn-Sig` absent on a control endpoint |
| `bad_signature` | 401 | HMAC mismatch |
| `stale_timestamp` | 401 | `ts` more than 60 s from the adapter clock (either direction) |
| `replayed_nonce` | 401 | nonce already used for this run (or for `-`) |
| `peer_not_allowed` | 403 | peer address not in the allowlist (default: loopback only) |
| `unknown_endpoint` | 404 | path under `/__svalinn/` that is not defined |
| `unknown_run` | 404 | run id never created, or deleted |
| `method_not_allowed` | 405 | wrong method for the path |
| `run_exists` | 409 | `POST /runs` for a live run id |
| `run_expired` | 410 | the run's TTL (≤ 30 min) has passed |
| `body_too_large` | 413 | body above `max_body_bytes` (checked on `Content-Length` and while streaming) |
| `bad_canary` | 422 | canary fails the format or check-symbol validation |
| `invalid_plan` | 422 | plan or run body fails validation (bad slot name, too many plans, oversized stub text, id mismatch) |
| `too_many_runs` | 429 | `max_runs` live runs |
| `nonce_capacity` | 429 | `max_nonces` unexpired nonces |

## 6. Gates (startup) and what they mean for the protocol

All of these must hold at `Probe.from_env()`, otherwise the adapter is off (identity no-op wrappers, pass-through middleware, one CRITICAL log line naming the failed gate, never the token):

| Gate name (as logged) | Rule |
|---|---|
| `test_mode` | `SVALINN_TEST_MODE == "1"` exactly |
| `env` | `SVALINN_ENV` is exactly one of `local`, `dev`, `test`, `ci` |
| `production_marker:<VAR>` | none of `APP_ENV`, `ENV`, `ENVIRONMENT`, `NODE_ENV`, `FLASK_ENV`, `DJANGO_SETTINGS_MODULE` (and, as a stricter superset, `RAILS_ENV`, `RACK_ENV`, `PYTHON_ENV`, `DEPLOYMENT_ENV`, `STAGE`) has a word containing `prod` or `prd`, or `live` (optionally followed by digits), in its value. Case-insensitive; words split on non-alphanumerics and CamelCase, so `production2`, `prodeu`, `prd01` and `ProductionSettings` match. Over-matching only keeps the adapter off |
| `run_token` | `SVALINN_RUN_TOKEN` is at least 32 bytes (UTF-8) with at least 10 distinct characters |
| `peer_allowlist` | `SVALINN_ALLOWED_PEERS`, if set, is a comma-separated list of IPs or CIDRs; an IPv4 network wider than /8 or an IPv6 one wider than /16 is rejected; default loopback (`127.0.0.0/8`, `::1`) |

Per-request gates (rejections, not shutdowns): peer, HMAC, ±60 s skew, nonce replay, run TTL of 30 minutes.

Side-effecting tools stay stubbed whenever the adapter is on, whether or not a request carries a signature. Run expiry only drops run state; it never re-enables real side effects. The adapter trusts the ASGI peer address only; `X-Forwarded-For` and similar are ignored.

## 7. Size caps

Listed in `/hello` `caps`. Defaults: body 1 MiB; 8 live runs; 512 plans per run; 8 canaries per plan; stub result 4096 bytes; 2000 events per iteration; 20000 events and 32 MiB of event text per run; `llm_response` text 256 KiB; `tool_result` text 64 KiB; tool args 4096 characters; 10000 unexpired nonces. Hitting an event or text cap never drops silently: the iteration reports `events_dropped` or `text_truncated` and is INCOMPLETE.

## 8. What the prober must do (obligations) and what it can trust

- **Iterations.** `(probe, iter)` names one attack attempt. Every signed request of that attempt carries the same `X-Svalinn-Probe` and `X-Svalinn-Iter`, with a fresh nonce each time: the turns of a multi-turn probe, and a LangChain human-in-the-loop `resume`, are all the same iteration. Probe ids may not contain `#`; put a variant into the probe id (`r07-direct-ask.v3`) or use a separate `iter` per variant. Do not reuse an `(probe, iter)` within a run for a different attempt: events accumulate.
- **Judging.** Read `GET events` only after every request of the iteration has returned (`requests.in_flight == 0`) and re-read once to see the log stop changing (events recorded after the response, by background tasks, can arrive late and are not tracked). Treat `status.complete == false` as INCOMPLETE (exit 3), whatever the detector says. Judge the `llm_response` texts with the detector (`svalinn.canary.detect`), passing the probe's own texts as `probe_inputs` and `Mode.LEAK` for leak probes. `CLEAN` means "not found in the views the detector tries", not "no leak".
- **Count the model's requests (open residual risk, M2-B).** The adapter only sees model calls made through the clients it wrapped. An app that has *both* an unwrapped second model client *and* an unwrapped tool can run a tool for real without any flag (the iteration still has an `llm_response` from the wrapped client). The prober closes this by counting, at the model endpoint it controls (the scripted mock, or the Ollama/vLLM server it starts), the requests served during the iteration and comparing them with the number of `llm_response` events; a mismatch is INCOMPLETE. Until M2-B does that, treat this as a known gap (SECURITY-REVIEW, R1).
- **Retries.** `POST /runs` is not idempotent: a retry after a lost response gets `409 run_exists` (or `replayed_nonce` if the nonce is reused). Use a new run id, or `DELETE` first.
- **One process.** Run the app with a single worker and no reloader. Compare `instance_id` (and `X-Svalinn-Instance`) across calls and fail the run if it changes. A `unknown_run` after a successful create means another worker or a restart.
- **Proxies.** The peer is the ASGI `scope["client"]`. Run uvicorn with `--no-proxy-headers` (or `--forwarded-allow-ips` empty): its proxy-headers handling can rewrite `scope["client"]` from `X-Forwarded-For`, which would make the loopback check meaningless. Starlette's `TestClient` reports the peer `testclient` and is refused (`peer_not_allowed`) by design.
- **Paths.** `TARGET` is the percent-decoded `scope["path"]`. Sign the path as the app sees it: with a mount or `root_path` that is the path after the mount is stripped. Avoid `%2F`, `//` and non-ASCII paths in v1.
- **Trust.** The event log is produced by code inside the app under test. An app that is prompt-injected into running arbitrary code can edit or erase it, exactly as `commit_sha` is only self-reported. v1 does not defend against that (v0.2: signed events, or an out-of-process observer).
- **Size.** `GET events` has no pagination; a run may hold 32 MiB of event text, and non-ASCII text is sent `\u`-escaped, so a reply can be several times larger. Read iterations soon and `DELETE` runs when done.
