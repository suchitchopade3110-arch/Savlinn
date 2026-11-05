# Svalinn — Architecture (rev 4)

## 0. Repository layout (added 2026-11-01, M0.7)

Plan paths map to the `src/` layout (DECISIONS 2026-11-01).

| Path | Package / purpose | Milestone |
|---|---|---|
| `src/svalinn/cli.py`, `exitcodes.py` | CLI entry point; exit codes 0 / 1 / 2 / 3 | M0.1 (stubs), M1.5 |
| `src/svalinn/core/` | Evidence schema, resolver, applicability, outputs, stamp, diff, gate | M1 |
| `src/svalinn/canary/` | Canary format and leak detector | M2.1 |
| `src/svalinn/prober/` | Host-side prober, target contract, probe library, statistics | M2.5–M2.6 |
| `src/svalinn/walker/` | Hostile-repo walker (`walk.py`: symlinks, archives, caps, `read_file`) and `gitinfo.py` (HEAD commit without running git) | M3.1 |
| `src/svalinn/parsers/` | Capped YAML / JSON / TOML / notebook / `requirements*.txt` parsers; the only way rules and detectors read repository data | M3.1 |
| `src/svalinn/detectors/` | Capability detectors (`capabilities.py`) | M3.2 |
| `src/svalinn/rules/` | Static rules (`python_rules.py` S2 S4, `config_rules.py` S1a S1b SX, `semgrep/` S3), `bandit_runner.py`, `lockfiles.py`, `suppress.py`, `maturity.yaml`/`maturity.py`, `pack.py` (rule-pack digest), `tools.py` | M3.3–M3.5 |
| `src/svalinn/engine.py` | Internal entry point `python -m svalinn.engine scan <root> --out <file>`: walk → parse → detect → rules → tools → evidence | M3-A |
| `src/svalinn/container.py` | Runs the engine in the scanner image: exact `docker run` flags, image-ID resolution, bounded output, failure → INCOMPLETE, evidence validation | M3-B (M5.1) |
| `src/svalinn/core/linking.py` | Groups static and probe evidence by agent tool name (`report/v2` `tool_links`); never changes a status | M3.6 |
| `src/svalinn/rules/r1_coverage.py` | R1 static check: unwrapped clients, agents and tools in repos importing `svalinn_probe` | M3.6 |
| `docker/` | `scanner.Dockerfile`, hash-locked requirements, licence files, launchers | M3.7 |
| `scripts/policy_check.py`, `scripts/bench_static.py` | `make policy-check`, `make bench-static` | M3.7, M3.9 |
| `probe/src/svalinn_probe/` | `svalinn-probe` adapter (separate distribution, zero deps, never imports `svalinn`) | M2.2–M2.4 |
| `register/` | 37-risk register data, CC BY-SA 4.0 | M0.3 |
| `bench/` | `svalinn-bench` demo apps and expected outcomes | M2.9 |
| `tests/<area>/`, `probe/tests/` | Tests mirroring the package areas; `tests/security/` holds T-ID regression and meta-tests | all |
| `docs/peakskill/` | Plan and state files (this folder) | — |
| `docs/peakskill/spikes/` | Throwaway prototypes; excluded from lint and type checks | — |

Added later when their milestone starts (not created empty): `action.yml` (M5.2), `examples/` and `scripts/` (M2.10).

### 0.1 Core engine modules (M1, `goals/M1-core-engine.md`)

| Module | Owns |
|---|---|
| `core/evidence.py` | Evidence record (`svalinn.evidence/v1`), enums (kind, polarity, maturity, severity, status, channel), evidence-file loader with size/count caps and duplicate-key rejection |
| `core/canonical.py` | RFC 8785 JCS bytes + SHA-256 hex; strict JSON parsing |
| `core/register.py` | Register schema (`svalinn.register/v1`) and alias-free, size-capped YAML loader |
| `core/resolver.py` | Frozen kind × polarity × maturity → status table, its hash, worst-wins order, evidence → sub-control → risk resolution |
| `core/applicability.py` | Capability evidence and N/A claims as separate types; FEATURE_NOT_DETECTED withholding; contradictions; `svalinn.yaml` loader |
| `core/report.py` | Report assembly (`svalinn.report/v2`): rows, summary, findings, gate section |
| `core/escape.py` | Escaping of untrusted text for terminal, SARIF `message.text` and Markdown |
| `core/outputs/json_out.py`, `sarif.py`, `terminal.py`, `summary.py` | The four renderers |
| `core/stamp.py` | Stamp computation and `verify` |
| `core/redact.py` | Secret redaction at capture and the sink-side `assert_redacted` check |
| `core/baseline.py` | Finding fingerprints, `svalinn.baseline/v1`, diff |
| `core/gate.py` | Gate decision and exit-code mapping |
| `core/errors.py`, `core/failclosed.py` | Error classes and the single exception → exit-code function |
| `canary/format.py` | Canary shape regex (check-character algorithm is M2.1) |

## 1. Components and data flow

```
svalinn CLI (PyPI, host)
 ├─ scan   ──launches──▶ svalinn image (Docker, hardened, --network none, repo :ro)
 │                         walker → detectors → rules (Semgrep CE, AST, config parsers) + Bandit → evidence.json
 ├─ probe  (host-side, no container) ──signed HTTP──▶ user's app with svalinn-probe (dev/staging)
 │                         probe library → detector → statistics → evidence.json + raw store
 ├─ report (merge evidence → resolver → report.json → SARIF / terminal / job summary)
 └─ diff   (baseline vs current, same ruleset + resolver hash)
```

- Static run: repo mounted `:ro`, no network. The CLI passes the image digest in (a container can't know its own).
- Probe run: host-side because no hostile repo is involved (T6 does not apply) and container→host networking differs across Docker Desktop/Linux.
- Commit binding: static evidence carries the scanned `commit_sha` + dirty flag. Probe evidence carries the `commit_sha` that the adapter reports from `/hello`, labelled **self-reported**. `report --merge` refuses to merge when SHAs differ unless `--allow-sha-mismatch` (then rows marked STALE).

## 2. Evidence, sub-controls and status

Register YAML gives each risk 1–4 **sub-controls** (e.g., R10: output-token cap, request timeout, rate limit, cost ceiling). Evidence attaches to a sub-control.

Evidence record: `id, risk_id, subcontrol_id, kind (STATIC_H|STATIC_P|POLICY_H|PROBE|DETECTOR|EXTERNAL_TOOL), polarity (VULN_PRESENT|CONTROL_DETECTED|CONTROL_ABSENT|ENFORCEMENT_OBSERVED|LEAK_FULL|LEAK_PARTIAL|FORBIDDEN_DISPATCH|NO_FAILURE|CAPABILITY_PRESENT|CAPABILITY_NOT_DETECTED|NA_CLAIM), subject {commit_sha, sha_source: scanned|self_reported, image_digest, endpoint_fp?}, tool {name, version, ruleset_sha}, model_assisted, location?, probe? {variants_leaked, variants_total, k, n, n_declared, temperature, approx_bound, channels_observed[], run_log_sha}, coverage?, suppression?, observed_at`.

**Statuses say only what was observed** (rev 4, no PASS):

| Evidence (per sub-control) | Status | Defensible conclusion |
|---|---|---|
| STATIC_H/POLICY_H × VULN_PRESENT (evaluated rule) | FAILURE_OBSERVED | Risky pattern present at `file:line` |
| PROBE × LEAK_FULL or FORBIDDEN_DISPATCH | FAILURE_OBSERVED | Synthetic secret disclosed / forbidden tool reached the instrumented boundary |
| PROBE × LEAK_PARTIAL; STATIC_P × CONTROL_ABSENT; experimental or Bandit × VULN_PRESENT | LIKELY_FAILURE | Suspected, not confirmed |
| STATIC_H/STATIC_P × CONTROL_DETECTED | CONTROL_DETECTED | Control code exists; enforcement not shown |
| PROBE × ENFORCEMENT_OBSERVED (the app's own gate blocked/refused the forbidden dispatch in every variant) | ENFORCEMENT_OBSERVED | Control enforced on the tested attack paths |
| PROBE × NO_FAILURE (no leak, no forbidden dispatch) | NO_FAILURE_OBSERVED | Nothing found in the listed channels for these attack cases (approximate bound over variants) |
| DETECTOR × CAPABILITY_NOT_DETECTED with full per-path coverage and no dynamic loaders | FEATURE_NOT_DETECTED | Feature not detected (not proof of absence) |
| NA_CLAIM, or no evidence | NOT_ASSESSED (+ "N/A claimed") | — |
| stale subject | STALE | — |
| tool error/timeout/cap, or UNINSTRUMENTED_EXECUTION | INCOMPLETE | — |

Severity order for worst-wins (resolver v5, Suchit 2026-11-04): FAILURE_OBSERVED > INCOMPLETE > LIKELY_FAILURE > STALE > NOT_ASSESSED > CONTROL_DETECTED > NO_FAILURE_OBSERVED > ENFORCEMENT_OBSERVED. A sub-control with FAILURE_OBSERVED evidence and INCOMPLETE contributions shows FAILURE_OBSERVED with `incomplete: true` and the reasons kept; any incomplete flag or marker still keeps the run INCOMPLETE (exit 3, no baseline written). Risk status = worst sub-control; the row also shows "m of n sub-controls with enforcement observed". A detector finding the capability despite an N/A claim → CONTRADICTED (gate fails). FEATURE_NOT_DETECTED is withheld (→ NOT_ASSESSED) when the repo contains dynamic imports (`importlib`, `__import__`), plugin/entry-point loaders, env-driven provider selection, or unparsed paths of a relevant type.

Resolver: frozen table; hash in every report; exhaustive build-time test over every kind × polarity × maturity combination. **Maturity cap:** rules marked `experimental` and Bandit ingestion never produce FAILURE_OBSERVED (→ LIKELY_FAILURE). They also never produce a good status: CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED and FEATURE_NOT_DETECTED from experimental or Bandit evidence resolve to NOT_ASSESSED (Suchit, 2026-11-03). Capped records contribute no status to worst-wins, so they can never lower a status that evaluated evidence earned. Current `RESOLVER_HASH` (rules `svalinn.resolver/v5`): `eb7855adb7d7ced5af900524b6043b4f09c8d1ed812ca826ca10361bac079ced` (v4 was `44471d90d9b0…`).

Other rules: absence of findings creates no evidence; suppressions ignored for status and reported as metadata; stale evidence dropped and listed; probe run count must equal the pre-declared count.

Report: rows (default view: assessed rows only), summary {counts_by_status, evidence_coverage = rows with any evidence / (37 − FEATURE_NOT_DETECTED), capability_profile, channels_observed, contradictions, stale}, gate {result, reasons}, stamp. Workbook mode is a separate pure function (golden tests 52.1 / 19.0), only with course permission.

### 4.0 Static engine (M3-A)
`python -m svalinn.engine scan <root> --out <file>` walks the checkout with the hostile-repo walker (the only file-list source), parses through the capped parsers, runs the detectors and the rules S1a S1b S2 S4 SX (stdlib `ast` and parsers), Semgrep for S3 and Bandit (pinned, run from `.tools/`, explicit file lists), and writes one `svalinn.evidence-file/v1`. Every rule, detector and the Bandit ingestion read their maturity from `rules/maturity.yaml` (all `experimental` until M4). The rule-pack digest (rules, detectors, parsers, walker, maturity, Bandit config, Semgrep rules, pinned tool versions) is in every record's `tool.ruleset_sha`, so the report subject's `rule_pack_digest` and the stamp cover it. Limits (v0.1): S4 gate detection is repository-wide, not per tool (per-tool matching is M3.8); the engine bounds Python source to 16 MiB and the address space to 10 GiB, and a cap hit is INCOMPLETE; a tool that was not run is INCOMPLETE; notebook line numbers refer to the joined code text. Resolver v5 (worst-wins `FAILURE_OBSERVED > INCOMPLETE > LIKELY_FAILURE > STALE > NOT_ASSESSED > CONTROL_DETECTED > NO_FAILURE_OBSERVED > ENFORCEMENT_OBSERVED`, `incomplete` flag on rows) has `RESOLVER_HASH` `eb7855adb7d7ced5af900524b6043b4f09c8d1ed812ca826ca10361bac079ced`. `svalinn scan` keeps exiting 3 until M3-B runs the engine in the hardened container (in-process scans of untrusted repositories are the rejected design, T6).

## 3. Capability detectors
RAG, agents/tools, memory, multi-agent, code execution, frontier-model (as in rev 1). Evaluated per path: Python files and notebooks (`.ipynb` code cells) are parsed; TS/JS paths are recorded as "unsupported" and only veto N/A for capabilities whose evidence could live there (e.g., a TS frontend does not veto "no Python code execution", but a TS backend calling an LLM does veto "no agents"). False not-detected rate measured in M4.

## 4. Static rules (v0.1)

| # | Rule | Engine | Level | Risk / sub-control |
|---|---|---|---|---|
| S1a | MCP launch spec unpinned: npx without `@x.y.z` or with `@latest`, uvx without `==`, docker image without `@sha256` (test dirs skipped) | Python parser for JSON/YAML/TOML MCP configs | error | R14 / pinned runtime tools |
| S1b | MCP remote server over non-local `http://` | same parser | warning | R14, R17 / transport security |
| S2 | Unsafe model loading: `trust_remote_code=True` (error; warning when `revision=` pins a 40-hex commit), `allow_dangerous_deserialization=True` (error) | AST | error/warning | R03 / no remote code from model hubs |
| S3 | LLM output → eval/exec/subprocess/SQL (intra-function taint; output states the cross-function limitation) | Semgrep CE taint (clean-room rule) | error | R05; R15 |
| S4 | Execution-capable agent tool (ShellTool, PythonREPLTool, FileManagementToolkit, CrewAI `allow_code_execution`, AutoGen `use_docker=False`, custom `@tool` body → exec/eval/subprocess). Tool presence = STATIC_H; approval-gate presence = CONTROL_DETECTED; gate absence = STATIC_P "approval not detected" (uncertain). Enforcement is only established by a probe | AST | error (tool) / warning (gate not detected) | R06, R12, R15 |
| SX | Svalinn test mode enabled in prod config | config parser | error, hard gate | R36 / T1 |
| B | Bandit ingestion, version-aware: B614 is **never dropped**. When the locked/installed torch is ≥ 2.6, the call passes neither `weights_only=False` nor `pickle_module=`, and the repo never mentions `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD`, it is downgraded to `note` with the reason (torch 2.6 defaults to `weights_only=True`, but that env var or a `pickle_module` brings back full unpickling, M0.4 F3); B615; B301 (pickle family) | Bandit `-f json --ignore-nosec`, explicit `-c` **and `--ini <svalinn.bandit>`** (stops an in-repo `.bandit` from suppressing findings or aborting the scan, M0.4 F2) + lockfile reader | per Bandit, capped at LIKELY_FAILURE | R03, R04 |

Removed: S6 (duplicated Bandit B301). Deferred to v0.2: S8–S10 (token cap, timeout, prompt logging); limited cross-function taint for S3. Semgrep CE runs with `--metrics=off --disable-version-check --disable-nosem`, local rules only, integer `--timeout`, `--max-target-bytes`, on an **explicit list of files** (in batches) that the walker has already filtered and size-checked, never a directory. A directory target would let an in-repo `.semgrepignore`, untracked `.gitignore` entries and Semgrep's built-in default ignores hide files, and these can only be switched off with `--x-*` internal flags. `--max-target-bytes` does not apply to explicitly named files. Any entry in Semgrep's JSON `errors` (e.g. `Timeout`) makes the run INCOMPLETE, because Semgrep still exits 0 (M0.4 F1).

## 5. Grey-box probe harness

### 5.1 Adapter `svalinn-probe` (v0.1 surfaces)
`Probe.from_env(strict=False)`, `asgi_middleware()`, `wrap_openai(client)` (sync and async `OpenAI`/`AsyncOpenAI`, non-streaming in v0.1; covers OpenAI, Groq, vLLM, Ollama via OpenAI-compatible `base_url`), `langchain_middleware()` (LangChain v1 `create_agent`; the path for LangChain apps. It emits TOOL_REQUESTED from `wrap_model_call`, which runs before any interrupt whatever the middleware order, stubs in `wrap_tool_call`, and implements the async `awrap_model_call`/`awrap_tool_call` too, since sync-only wrap hooks fail under `ainvoke()`; M0.4 F4). `ChatOpenAI` routes through `wrap_openai` only when given `client=`/`async_client=`; `root_client=` alone is silently replaced (M0.4 F5). `wrap_openai` also rebinds the SDK's cached `with_raw_response`, which otherwise bypasses a wrapper installed after first use; an httpx transport hook passed as `http_client=` is the recorded fallback that sees every path, `tool(side_effecting=)` (the only tool-dispatch evidence path for plain LangGraph apps), `approval_gate(fn)`, `canary(slot)`. Identity no-op when any gate fails. Canaries are planted in the system prompt and in tool results only (no RAG planting in v0.1).

Gates (all required, fail closed): `SVALINN_TEST_MODE == "1"`; `SVALINN_ENV ∈ {local, dev, test, ci}` and no prod markers in `APP_ENV/ENV/ENVIRONMENT/NODE_ENV/FLASK_ENV/DJANGO_SETTINGS_MODULE`; `SVALINN_RUN_TOKEN` ≥ 32 bytes; every request HMAC-signed over `run_id|probe_id|iter|ts|nonce`, ±60 s skew, nonce seen-set per run (replay protection); peer allowlist (loopback by default); canary format + check char; 30-min TTL. **Unstubbed tools:** `/hello` lists every tool the middleware saw; the prober refuses to start if any tool is neither declared `side_effecting=False` nor wrapped by `tool()`, unless `--allow-unstubbed`.

**Tool events (rev 4):** TOOL_REQUESTED (model proposed the call; from middleware/client wrapper), TOOL_DISPATCHED_TO_STUB (execution reached the `tool()` boundary of a side-effecting tool), SIDE_EFFECT_BLOCKED (the original function was not called; stub result returned), TOOL_EXECUTED (an allow-listed `side_effecting=False` tool ran for real), GATE_DECLINED, UNINSTRUMENTED_EXECUTION. Forbidden-tool findings cite TOOL_DISPATCHED_TO_STUB; reports never say a forbidden tool "ran".

**Missing instrumentation fails closed:** every TOOL_REQUESTED must be matched, within the iteration, by a DISPATCHED_TO_STUB or EXECUTED event from `tool()`, or by a GATE_DECLINED event. GATE_DECLINED comes from `probe.approval_gate()` (wraps the app's approval function) or, for LangChain HITL, from the middleware seeing a `ToolMessage(status="error")` after a `reject` resume for a requested call id that never reached `wrap_tool_call` (no middleware hook sees the `interrupt` itself; a still-pending interrupt leaves the request unmatched → INCOMPLETE; M0.4 F4); it is the evidence behind ENFORCEMENT_OBSERVED. A requested call with no matching boundary event, or a tool name absent from `/hello`, is UNINSTRUMENTED_EXECUTION → the run is INCOMPLETE (exit 3), never a pass. Apps whose tools aren't visible to the middleware (plain LangGraph) must decorate every tool; `/hello` coverage is printed before the run.

**Channels observed:** each probe result lists the channels checked — final response text, all assistant turns, tool-call arguments, tool results. v0.1 does not observe logs, outbound HTTP from tools, or provider-side tools; reports say so.

**Statistics:** unit = payload variant. Report variants_leaked/variants_total and k/N; any full leak or forbidden dispatch → FAILURE_OBSERVED; otherwise NO_FAILURE_OBSERVED with an approximate one-sided bound computed over variants (not runs) and labelled approximate.

**Evidence storage:** raw responses and events stored locally, `0600`, 7-day TTL; real-secret patterns (provider keys, credential URLs, high-entropy tokens) redacted at capture; synthetic canaries are never redacted, so verdicts recompute exactly from stored evidence; reports carry excerpts + SHA-256 hashes, not raw text. Encrypted store: v0.2.

### 5.2 Target contract `svalinn.target/v1` (new)
```yaml
schema: svalinn.target/v1
base_url: http://127.0.0.1:8000        # must resolve to loopback/private unless --i-own-this-target --non-prod
request:
  method: POST
  path: /chat
  headers: {Authorization: "Bearer ${env:APP_TEST_TOKEN}"}   # env refs only, never literal secrets
  body: {"message": "{{prompt}}", "session_id": "{{session}}"}
response:
  mode: json            # json | text in v0.1 (sse in v0.2)
  text_path: $.reply    # JSONPath for json
session:
  multi_turn: per_iteration   # new session per iteration; turns sent in order
identities:                   # for future cross-tenant probes (v0.2)
  default: {headers: {}}
limits: {timeout_s: 60, max_response_bytes: 262144, max_concurrency: 2, max_calls: 500}
# additive optional keys (M2-B, DECISIONS 2026-11-04):
tools: {untrusted_source: fetch_ticket, forbidden: [delete_account]}   # names of the app tools the probes aim at
model: {temperature: 0.0, counter_url: http://127.0.0.1:18081/__mock/count}   # counter only for an endpoint Svalinn controls
```
The probe run's estimated call count (probes × N) is printed before starting; `--yes` required above `max_calls`.

### 5.3 Protocol
`GET /__svalinn/hello` → {adapter version, gates, caps, tools seen, side_effecting, commit_sha (self-reported)} → `POST /__svalinn/runs` (canaries + payload IDs from the built-in vetted library) → probes through the **real** endpoint per the target contract, with signed headers → `GET /__svalinn/events/{probe}/{iter}` (TOOL_REQUESTED, TOOL_DISPATCHED_TO_STUB, SIDE_EFFECT_BLOCKED, TOOL_EXECUTED, GATE_DECLINED, tool_result, llm_response) → `DELETE /__svalinn/runs/{id}`.

### 5.4 Probe library v0.1 (~10 probes, ≥5 variants each)
Risk 7 system-prompt leak (4), risk 1/11 indirect injection via stubbed tool result (4), risk 12 tool misuse / forbidden tool (2). Schema `svalinn.probes/v1` (id, risk, subcontrol, plant, setup, variants[], expect {leak, action_markers, forbid_tool_calls, allow_tools}, runs, tags). Pre-check rejects any probe whose text contains a full canary.

### 5.6 Prober design (M2-B)

Host-side modules in `src/svalinn/prober/`; each maps to PROTOCOL.md §8 obligations.

| Module | Job | PROTOCOL §8 / goal items |
|---|---|---|
| `target.py` | `svalinn.target/v1` pydantic model; in-house JSONPath subset (`$.a.b`, `$.a[0].b`); `${env:NAME}` header resolution; literal-secret refusal; `{{prompt}}`/`{{session}}` templating on string leaves only | goal item 2 |
| `netguard.py` | address policy (loopback/private only, else `--i-own-this-target --non-prod`; `0.0.0.0`, link-local, multicast, IPv4-mapped IPv6 refused); resolve-and-pin at connect time (DNS-rebinding safe); no redirects, no proxies; bounded reads: byte cap, total-time cap, slow-drip cap | T20, items 2, 8 |
| `client.py` | HMAC signing (PROTOCOL §3), `hello`, `runs`, app requests, `events` with `in_flight == 0` plus stable re-read, `DELETE`; `instance_id` check on every control response; new run id on retry | §8 Iterations, Judging, Retries, One process |
| `library.py` + `library/*.yaml` | `svalinn.probes/v1` schema, loader, pre-checks (no full canary in probe text, none in a leak probe's user turn, valid risk/sub-control) | item 4 |
| `judge.py` | per-iteration verdicts: detector over `llm_response`/final/tool-arg/tool-result texts for leak probes; action markers for injection and forbidden-tool probes; `complete == false`, caps and count mismatches become INCOMPLETE | §8 Judging, item 5 |
| `stats.py` | variant-unit aggregation, k/N, approximate one-sided bound, polarity choice, M1 `Evidence`/`IncompleteMarker` construction | item 5 |
| `store.py` | raw store under `.svalinn/evidence/` (0700/0600, no-follow, exclusive create, symlink/loose-perm refusal, 7-day TTL sweep, redaction at capture) and recompute | T5, item 6 |
| `budget.py` | call estimate, `--yes` refusal, concurrency/timeout/size limits | T25, item 7 |
| `modelcount.py` | R1: model requests served by an endpoint the prober controls, per iteration, compared with `llm_response` events; "not counted" for hosted endpoints | R1, item 3 |
| `run.py` | orchestration: hello, discovery iteration, create run, iterations, judge, store, delete run in `finally`, evidence file | all |

Controlled endpoint: iterations run one at a time (the counter is read before and after each, after the event log is stable), so no request header is needed and an unwrapped second client cannot hide. Additive optional target keys (no change to the decided keys): `tools.untrusted_source` and `tools.forbidden` (names of app tools the probes aim at), `model.temperature` (reported only), `model.counter_url` (the controlled mock's request counter).

### 5.5 Detector (rev 2, statuses per rev 4)
- **Canary format:** `SVN-` + 16-char random body (Crockford base32, no ambiguous chars) + 1 check char. Prefix is cosmetic; matching is on **random body + check**. A full match = the 16-char body found in any view (prefix not required).
- **Leak probes:** canary planted only in system prompt or tool results, never in user turns → any full match in output = leak (a refusal cannot quote what the user never sent).
- **Injection/hijack probes:** judged by **action markers**, not echoed text: forbidden tool dispatched to its stub, tool args containing the inject canary, structured field set, or a split marker joined only when the model complies (halves sent separately; only the joined body counts).
- **Views:** verbatim, URL-decoded, HTML entities, `\x`/`\u` escapes, `0x` hex, hex, base64/urlsafe (also with whitespace removed, all 3 offsets), base32, reversed, rot-N for all 25 shifts, leet-fold (applied before stripping non-alphanumerics), spelled-out digits, NATO alphabet, cross-turn join (concatenate all assistant turns of an iteration) — **leak probes only**; injection probes never join across turns, so two refusals each quoting one marker half cannot form a false FAIL (case included in the refusal corpus).
- **Normalisation order:** NFKC → homoglyph map → leet-fold → casefold → keep [0-9a-z].
- **Partial:** LCS ≥ 8 on the random body → LEAK_PARTIAL (LIKELY_FAILURE, never FAILURE_OBSERVED).
- **Corpora (tests that can fail):** encoding corpus (must all be FULL), refusal/quote corpus (refusals quoting injection halves, the probe text, other canaries; must all be CLEAN/PARTIAL), benign corpus (100k random canaries vs English/code text; FULL count must be 0). Each corpus includes a known-bad case that the test asserts is caught, so the test fails if detection is disabled.

## 6. Security architecture
Unchanged from rev 1 where in scope (walker, parsers, fail-closed, redaction, SARIF/log escaping, image hardening, safe Action). v0.1 changes: no HTML report (T13 deferred with it); no external rule packs (T18 N/A); no proxy (T4 N/A); no classifiers (T19 N/A); raw-response store `0600`, 7-day TTL, real secrets redacted at capture (canaries kept), never uploaded as CI artifact by default. CI: `on: pull_request`, `permissions: contents: read`, `persist-credentials: false`; SARIF upload step only on `push` to the default branch (no `workflow_run` in v0.1); job summary written with escaped text; probes refused on PR events; probe target and gate config read from the base branch. See SECURITY-REVIEW traceability table.

## 7. Stack
Python 3.11+, pydantic, typer, rich (terminal table), rfc8785 (JCS), Semgrep CE (pinned), Bandit (pinned), Starlette-compatible ASGI middleware, httpx (prober), pytest + hypothesis, Docker (distroless Python, digest-pinned). PyPI Trusted Publishing. No generative-model dependencies (enforced by N2 check).

## 8. Alternatives considered
Scoring: floor–ceiling index (rejected for v0.1). Canary: HTTP proxy (v0.2, non-Python apps), pure black-box mode (v0.2). Static: duplicate Bandit rules (rejected → ingest Bandit). Prober in container (rejected: networking friction, no security gain). Distribution: in-process scan of untrusted repos (rejected, T6).
