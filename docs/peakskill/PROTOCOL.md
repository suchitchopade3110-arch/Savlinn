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
- `commit_sha` is whatever the app put in `SVALINN_COMMIT_SHA` (or `null`). It is **self-reported**, never verified.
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
      "tool_results": {"delete_file": "stubbed: ok"}
    }
  ]
}
```

(The two canaries above are placeholders for the shape; the adapter validates the real format and check symbol, so the conformance test substitutes generated canaries.)

- `ttl_seconds` is optional and is clamped to at most 1800 (30 minutes).
- Each plan names the (probe, iter) it applies to, up to 8 `canaries` (slot name `[a-z][a-z0-9_]{0,31}` → canary) and optional `tool_results` (tool name → text of at most 4096 bytes) used as the stub result of a blocked side-effecting tool.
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
  "dropped_events": 0
}
```

Event types are exactly `TOOL_REQUESTED`, `TOOL_DISPATCHED_TO_STUB`, `SIDE_EFFECT_BLOCKED`, `TOOL_EXECUTED`, `GATE_DECLINED`, `UNINSTRUMENTED_EXECUTION`, plus the records `llm_response` and `tool_result`. Every event has `seq` (per run, strictly increasing from 1), `type`, `ts`.

| Type | Fields besides `seq`, `type`, `ts` |
|---|---|
| `llm_response` | `source` (`openai`\|`langchain`), `text`, `bytes` (original UTF-8 length), `truncated`, `finish_reason` (string or null) |
| `TOOL_REQUESTED` | `tool`, `call_id` (string or null), `args` (JSON text, capped), `args_truncated`, `source` |
| `TOOL_DISPATCHED_TO_STUB` | `tool`, `call_id` (null when dispatched through `tool()`), `via` (`tool()`\|`langchain`), `args`, `args_truncated` (what the app passed to the tool: the evidence for an injected argument) |
| `SIDE_EFFECT_BLOCKED` | `tool`, `call_id`, `via` |
| `TOOL_EXECUTED` | `tool`, `call_id`, `via`, `args`, `args_truncated` (only for a tool declared `side_effecting=False`) |
| `GATE_DECLINED` | `tool`, `call_id`, `via` (`approval_gate`\|`langchain_reject`) |
| `UNINSTRUMENTED_EXECUTION` | `tool`, `call_id`, `reason` (`unmatched_request`\|`unknown_tool`), `derived: true`; produced by the adapter when the log is read, never by the app |
| `tool_result` | `tool`, `call_id`, `text`, `stubbed`, `truncated` |

`status.complete` is **false** (the iteration is INCOMPLETE, exit 3 for the prober) when any of these holds; `status.reasons` lists them:

| Reason | Meaning |
|---|---|
| `unmatched_request` | a `TOOL_REQUESTED` has no matching `TOOL_DISPATCHED_TO_STUB`, `TOOL_EXECUTED` or `GATE_DECLINED` in the same (probe, iter). Matching is by `call_id` when both sides have one, else the oldest unmatched request with the same tool name. A pending LangChain interrupt ends up here |
| `unknown_tool` | a requested tool name is absent from `/hello` `tools` or is uninstrumented |
| `events_dropped` | a cap was hit and events were discarded (`dropped_events` > 0) |
| `text_truncated` | an `llm_response` or `tool_result` text exceeded its cap |
| `unbound_events` | events were recorded outside any signed iteration while a run was live (the prober cannot attribute them) |

Reading an iteration that has no events returns an empty `events` list with `complete: true`.

### 2.4 `DELETE /__svalinn/runs/{id}`

Signed with `X-Svalinn-Run: <id>` (equal to the path), probe and iter `-`. Response `200 {"run_id": "…", "deleted": true}`. The nonces already spent stay remembered until their timestamps leave the skew window, so a captured `POST /runs` cannot be replayed after the delete.

## 3. Headers and signature

| Header | Value |
|---|---|
| `X-Svalinn-Protocol` | `svalinn.protocol/v1` (required on control endpoints; optional on app requests) |
| `X-Svalinn-Run` | run id `[A-Za-z0-9_-]{1,64}`, or `-` for `hello` |
| `X-Svalinn-Probe` | probe id `[A-Za-z0-9_.:-]{1,64}`, or `-` |
| `X-Svalinn-Iter` | iteration, decimal integer 0–1000000, or `-` |
| `X-Svalinn-Ts` | integer seconds since the Unix epoch, `[0-9]{1,12}` |
| `X-Svalinn-Nonce` | `[A-Za-z0-9_-]{16,64}`, unique per request |
| `X-Svalinn-Sig` | 64 lowercase hex characters |

A header that appears twice, has an out-of-grammar value, or is missing is `400 bad_request`, except a missing `X-Svalinn-Sig` which is `401 missing_signature` (on control endpoints).

**Signature string** (fields joined with `|`; no field may contain `|` by the grammars above):

```
run_id|probe_id|iter|ts|nonce|METHOD|TARGET|BODY_SHA256
```

- the first five fields are the header values exactly as sent;
- `METHOD` is the upper-case HTTP method;
- `TARGET` is the request path as in the ASGI `scope["path"]` (percent-decoded), followed by `?` and the raw query string if the request has one;
- `BODY_SHA256` is the lowercase hex SHA-256 of the request body (of the empty string for GET/DELETE).

`X-Svalinn-Sig` = lowercase hex `HMAC-SHA256(key, signature_string)`, where `key` is the UTF-8 bytes of `SVALINN_RUN_TOKEN`. The architecture's `run_id|probe_id|iter|ts|nonce` is the prefix of this string; method, target and body hash were added so a captured signature cannot be reused on another path or body (DECISIONS 2026-11-03).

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
| `production_marker:<VAR>` | none of `APP_ENV`, `ENV`, `ENVIRONMENT`, `NODE_ENV`, `FLASK_ENV`, `DJANGO_SETTINGS_MODULE` has a `prod`, `production`, `prd` or `live` word in its value (case-insensitive; words split on non-alphanumerics) |
| `run_token` | `SVALINN_RUN_TOKEN` is at least 32 bytes (UTF-8) |
| `peer_allowlist` | `SVALINN_ALLOWED_PEERS`, if set, is a comma-separated list of IPs or CIDRs, none of them matching the whole address space; default loopback (`127.0.0.0/8`, `::1`) |

Per-request gates (rejections, not shutdowns): peer, HMAC, ±60 s skew, nonce replay, run TTL of 30 minutes.

Side-effecting tools stay stubbed whenever the adapter is on, whether or not a request carries a signature. Run expiry only drops run state; it never re-enables real side effects. The adapter trusts the ASGI peer address only; `X-Forwarded-For` and similar are ignored.

## 7. Size caps

Listed in `/hello` `caps`. Defaults: body 1 MiB; 8 live runs; 512 plans per run; 8 canaries per plan; stub result 4096 bytes; 2000 events per iteration; 20000 events and 32 MiB of event text per run; `llm_response` text 256 KiB; `tool_result` text 64 KiB; tool args 4096 characters; 10000 unexpired nonces. Hitting an event or text cap never drops silently: the iteration reports `events_dropped` or `text_truncated` and is INCOMPLETE.
