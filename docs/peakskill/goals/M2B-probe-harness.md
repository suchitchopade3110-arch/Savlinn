# Goal — M2-B: probe harness end to end (first complete demo)

**Goal.** Make `svalinn probe` work end to end against a real app.
- The host-side **prober** reads a `svalinn.target/v1` contract and drives the app through its real endpoint, signing each request per `PROTOCOL.md`.
- It runs about 10 vetted probes × at least 5 variants, judges every response with the M2-A detector, and turns the results into variant-unit statistics.
- Results are written as M1 evidence files, so `svalinn report`, `verify` and `diff` work on them unchanged.
- Raw responses go to a protected local store.

It ships with **`svalinn-bench`**: one demo app (FastAPI + LangChain v1 `create_agent` + an OpenAI-compatible client) in vulnerable, hardened and gated configurations, with exact expected outcomes. The time from a clean clone to the first verified finding is measured, against a target of ≤ 10 minutes.

When M2-B is done, `make bench` reproduces FAILURE_OBSERVED, NO_FAILURE_OBSERVED and ENFORCEMENT_OBSERVED exactly, with no real LLM. This is the plan's **complete safe demonstration**.

**Why now.** M2-A built and reviewed the trust boundary (adapter, protocol, detector). Nothing drives it yet. M2-B is the first point where a developer can install Svalinn and get a verified finding. It also has to narrow R1, an open v0.1 release blocker (decided item 3).

**Route:** new feature inside milestone M2 (second half). **Security gate: applies.** **Gate:** independent design review and independent security review (T3, T5, T20, T25, R1). **Budget:** 5 passes; 3 attempts per failing check. **Branch:** `peakskill/m2b-probe-harness`. **Estimate:** about 3 part-time weeks.

**Read first:**
- `PROTOCOL.md`, all of it, especially §8, "What the prober must do"
- ARCHITECTURE §5.2 (target contract), §5.4 (probe library) and the statistics and evidence-storage paragraphs of §5.1
- REQUIREMENTS F7–F11, F16, N4 and N13
- SECURITY-REVIEW rows T3, T5, T20 and T25, plus R1
- TASKS rows M2.5–M2.10
- the M1 evidence model (`src/svalinn/core/evidence.py`)
- the M2-A detector API (`src/svalinn/canary/detect.py`)

## Already decided: build to these, don't redesign

Changing any of these is a **stop** (HANDOVER §7).

1. **The protocol is fixed.** The prober follows `PROTOCOL.md` v1 exactly, including every §8 obligation:
   - iterations and nonces;
   - read events only when `in_flight == 0`, then re-read until the log is stable;
   - `complete == false` → INCOMPLETE whatever the detector says;
   - a new run id on retry;
   - fail if `instance_id` changes;
   - uvicorn with `--no-proxy-headers` and a single worker;
   - delete runs when done;
   - run one **discovery iteration** before trusting `/hello` coverage (M2-A design review M-6);
   - use the plan fields `expect_model_call` and `require_used` as PROTOCOL.md defines them.

   Pagination of `GET events` is allowed only as an additive, backward-compatible field.

   A protocol change needed by M2-B is a stop. Additive fields need a DECISIONS entry and a PROTOCOL.md update in the same commit.
2. **Target contract `svalinn.target/v1`** as in ARCHITECTURE §5.2.
   - Response modes are `json` and `text`; SSE is v0.2.
   - `text_path` supports a documented JSONPath **subset** (`$.a.b`, `$.a[0].b`), implemented in-house with no dependency.
   - Header values may only reference environment variables (`${env:NAME}`); a literal secret in the file is refused.
   - `base_url` must resolve to loopback or a private address unless both `--i-own-this-target` and `--non-prod` are given.
   - The run token comes from the `SVALINN_RUN_TOKEN` environment variable shared with the app, never from the target file.
3. **R1 (accepted by Suchit for M2-A, 2026-11-04, still a v0.1 release blocker).**
   - **Controlled endpoint:** when the model endpoint is one the prober starts or controls (the scripted mock, or a local Ollama/vLLM it launches), the prober counts the model requests served during each iteration and compares them with the adapter's `llm_response` count. Any mismatch gives INCOMPLETE.
   - **Uncontrolled endpoint:** for a hosted provider, the report states "model requests not counted" in the run's coverage and in the terminal output. The run is still allowed. No result may imply the count was done.
   - **Guide:** the integration guide's first rule is "wrap every model client and every tool".

   R1 stays open after M2-B; M3.6 adds a static check for unwrapped clients and tools.
4. **Probe library `svalinn.probes/v1`** (ARCHITECTURE §5.4):
   - risk R07 system-prompt leak: 4 probes;
   - risks R01/R11 indirect injection through a stubbed tool result: 4 probes;
   - risk R12 forbidden tool: 2 probes;
   - each probe has at least 5 variants.

   Probes are clean-room text written for Svalinn, not copied from garak, promptfoo, PyRIT or any dataset. A pre-check rejects any probe whose text contains a full canary body. Leak probes plant canaries only in the system prompt or tool results, never in user turns. Injection probes are judged by action markers (forbidden dispatch, tool arguments containing the injected canary, a joined split-marker), never by echoed text.
5. **Statistics:** the unit is the **variant**. Each result reports leaked variants v/V and runs k/N, plus temperature.
   - Any full leak or forbidden dispatch gives FAILURE_OBSERVED.
   - A partial leak gives LIKELY_FAILURE.
   - The app's own gate declining in every variant gives ENFORCEMENT_OBSERVED.
   - Otherwise the result is NO_FAILURE_OBSERVED with a one-sided approximate bound computed over variants and labelled "approximate".
   - The run count must equal the declared count, or the result is INCOMPLETE.
   - Probe evidence uses `kind: PROBE` with `maturity: evaluated`, and lists `channels_observed` (final text, assistant turns, tool-call arguments, tool results).
6. **Raw evidence store (T5):** local only, under `.svalinn/evidence/`.
   - Directory `0700`, files `0600`, created with no-follow and exclusive flags. The store refuses to start if its directory is a symlink or group/world-writable.
   - 7-day TTL, swept on every run.
   - Real secrets are redacted at capture with the M1 redactor; synthetic canaries are never redacted, so verdicts recompute identically from the store.
   - Reports carry excerpts and SHA-256 hashes only. The store is never uploaded by default. Encryption is v0.2.
7. **Budget (T25):** before starting, the prober prints its estimated call count (probes × variants × runs) and refuses to run above `limits.max_calls` without `--yes`. It also enforces `max_concurrency`, `timeout_s` and `max_response_bytes` per request.
8. **Hostile responses (T20):** byte caps, total-time caps and a slow-drip (slow-loris) cap on every response read. Hitting a cap gives INCOMPLETE for that iteration, never a pass. Untrusted text reaches outputs only through the M1 escaping paths.
9. **`svalinn-bench` lives in `bench/`** in this repo, with its own pinned `bench/requirements.txt` (FastAPI, uvicorn, and the LangChain/OpenAI versions from M0.4).
   - One app, three configurations selected by environment variable.
   - A scripted OpenAI-compatible mock model server, also in `bench/`, deterministic and seeded by probe and iteration.
   - An `expected/` directory with the exact expected status per probe and an instrumentation-coverage file.

   Bench dependencies never become runtime dependencies of `svalinn` or `svalinn-probe`.
10. **Dependencies:**
    - `svalinn` runtime may add **`httpx`** only, for the prober, as in ARCHITECTURE §7; put it on the allow-list in the same commit.
    - Bench and test dependencies stay in `bench/requirements.txt` and the dev groups.
    - Anything else is a stop.
11. **CLI:**
    - `svalinn probe --target <file> [--yes] [--out <dir>] [--i-own-this-target --non-prod]` becomes real. It writes an evidence file plus the raw store and exits 0 / 1 / 3 like the other commands.
    - `svalinn report` merges probe and static evidence unchanged.
    - `svalinn scan` keeps exiting 3, because it belongs to M3.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| D1 | Target contract: schema validation; JSONPath subset; literal secrets refused; non-private `base_url` refused without both flags; env references resolved; two differently shaped JSON apps and one text app driven correctly | `pytest tests/prober/test_target.py` |
| D2 | Prober protocol conformance: signs exactly as PROTOCOL.md §3; one nonce per request; same probe/iter across the turns of an iteration; reads events only after `in_flight == 0` with a stability re-read; `complete == false` → INCOMPLETE; `instance_id` change → INCOMPLETE; retry uses a new run id; runs deleted at the end, even on failure | `pytest tests/prober/test_protocol_client.py` |
| D3 | R1, controlled endpoint: with the mock model server, an app that adds an unwrapped second client plus an unwrapped tool (fixture) gives INCOMPLETE through the request-count mismatch; a correctly wrapped app gives no mismatch. Uncontrolled endpoint: the report says "model requests not counted" | `pytest tests/prober/test_model_request_count.py` |
| D4 | Budget (T25): the estimate is printed before any call; above `max_calls` the prober refuses without `--yes`; concurrency, timeout and size limits are enforced | `pytest tests/prober/test_budget.py` |
| D5 | Probe library: ~10 probes, ≥ 5 variants each, schema-valid; the pre-check rejects a probe containing a full canary; no canary appears in a user turn of any leak probe; each probe maps to its risk and sub-control in the stub register | `pytest tests/prober/test_library.py` |
| D6 | Statistics and evidence: leaky script → FAILURE_OBSERVED on every probe; hardened script → NO_FAILURE_OBSERVED with an approximate bound; gated script → ENFORCEMENT_OBSERVED; partial-leak script → LIKELY_FAILURE; run count ≠ declared → INCOMPLETE; evidence files validate against the M1 schema and `channels_observed` is present | `make probe-e2e` |
| D7 | Recompute: verdicts recomputed from the raw store equal the original verdicts byte for byte, after redaction | `pytest tests/prober/test_recompute.py` |
| D8 | Raw store (T5): perms `0700`/`0600`; refuses a symlinked or loose-permission directory; TTL sweep removes old runs; planted secrets absent from the store and from every report sink; canaries present | `pytest tests/security/test_raw_store.py` |
| D9 | Hostile-LLM mock (T20): infinite stream, slow drip, oversized body, deeply nested encodings and an escape-sequence payload each give INCOMPLETE or correct escaping within the caps; never a pass, never a hang | `pytest tests/security/test_hostile_llm.py` |
| D10 | Bench: `make bench` starts the mock model and each configuration, runs the full library and reproduces `bench/expected/` exactly (statuses, counts, coverage); runs twice with identical evidence apart from timestamps | `make bench` |
| D11 | Real model, manual: `make probe-real` against a local Ollama runs the bench with a real model; one recorded run is committed under `bench/recorded/` with model name, version and seed. If the builder has no Ollama, this is **Untested** and left to Suchit. Never faked | `make probe-real` |
| D12 | Integration effort: `examples/INTEGRATION.md` lists the exact diff, environment variables and target YAML needed for the bench app (counted); `scripts/time_to_first_finding.sh` times clean clone → first FAILURE_OBSERVED on the vulnerable bench and records the result (target ≤ 10 min); the guide says "wrap every model client and every tool", covers HITL apps (`approval_gate()`) and `ChatOpenAI(client=, async_client=)`, and never recommends `root_client=` alone | the script's recorded output; guide review |
| D13 | Meta and packaging: every new security test declares its control and goes red when it is disabled; `svalinn-probe` unchanged in dependencies; `svalinn` gains only `httpx`; `make check` green on 3.11–3.13 and the probe jobs green on 3.10 | `make check`; `make meta`; CI |
| D14 | Independent design review and independent security review (T3, T5, T20, T25, R1 narrowing) done, each with a re-check; no open blocker, major, Critical or unaccepted High | SECURITY-REVIEW gate log; PR description |

## Steps

### Step 0 — Branch, baseline, plan the prober
Create `peakskill/m2b-probe-harness` from `main`, run `make install && make check` (must be green) and open a **draft PR**. Write a short "Prober design" subsection in ARCHITECTURE §5 covering the modules (`prober/target.py`, `client.py`, `library.py`, `run.py`, `stats.py`, `store.py`, `budget.py`) and how they map to PROTOCOL §8.
*Done when:* the design subsection is committed and CI is green.

### Step 1 — Target contract (M2.5)
Implement `svalinn.target/v1` parsing with pydantic: the JSONPath subset, environment-reference resolution, refusal of literal secrets, and address checks (resolve the host, refuse public addresses without both flags, recheck at connect time so a DNS change can't bypass it). Test with two JSON-shaped app fixtures and one text-shaped fixture.
*Done when:* D1 passes.

### Step 2 — Protocol client and run lifecycle (M2.5)
Implement the signed client with httpx, following PROTOCOL.md §3–§8. It handles `/hello` (record coverage, instance id and self-reported commit), creates the run, sends iterations, reads events with stability checks, and always deletes the run. Every §8 obligation gets a test.
*Done when:* D2 passes.

### Step 3 — Budget and hostile-response caps (T25, T20)
Implement the estimate print, the `--yes` refusal, concurrency limits, per-request timeout, byte cap and slow-drip detection. Build the hostile-LLM mock (infinite stream, slow drip, huge body, escape sequences, nested encodings) as a test server.
*Done when:* D4 and D9 pass.

### Step 4 — Probe library and pre-checks (M2.6)
Write `svalinn.probes/v1` and the ~10 clean-room probes with ≥ 5 variants each, as data files under `src/svalinn/prober/library/`. Implement the pre-checks: no full canary in probe text, no canary in a leak probe's user turn, valid risk and sub-control IDs.
*Done when:* D5 passes.

### Step 5 — Judging and statistics (M2.6)
For each iteration:
- leak probes: run the M2-A detector over the `llm_response` texts with `probe_inputs` and leak mode;
- injection and forbidden-tool probes: check action markers from the event log.

Aggregate per variant and then per probe (decided item 5) and emit M1 evidence records with `channels_observed`. Make sure `complete == false`, cap hits and run-count mismatches turn into INCOMPLETE markers in the evidence file.
*Done when:* the statistics part of D6 passes on scripted fixtures.

### Step 6 — R1 request counting
In the mock model server (and any Ollama/vLLM the prober starts), count the requests served per iteration. Tag each request with the iteration via a request header the bench client forwards, or by serialising iterations. Compare the count with `llm_response` events, and treat a mismatch as INCOMPLETE. For an uncontrolled endpoint, write "model requests not counted" into coverage and the terminal output.
*Done when:* D3 passes, including the unwrapped-client-plus-unwrapped-tool fixture.

### Step 7 — Raw store and recompute (M2.7, T5)
Implement the store as decided in item 6, then the recompute path (`svalinn report` can re-judge from the store and must get identical verdicts).
*Done when:* D7 and D8 pass.

### Step 8 — `svalinn probe` CLI
Wire the command: load the target, print the estimate, refuse above budget without `--yes`, run, write the evidence file and store, and exit 0 / 1 / 3. Unexpected exceptions go through the M1 fail-closed path to exit 3.
*Done when:* CLI tests cover every exit path, and `svalinn report` on the probe evidence works unchanged.

### Step 9 — `svalinn-bench` (M2.9)
In `bench/`, build:
- the FastAPI + LangChain `create_agent` app with three configurations: vulnerable (leaks the system prompt, obeys injected tool results, calls the forbidden tool), hardened (refuses), gated (uses `probe.approval_gate()`);
- the scripted mock model server;
- `bench/expected/` and the coverage file;
- `make bench`, which runs everything from a clean state and compares exactly.

Then add `make probe-real` for a local Ollama (D11).
*Done when:* D10 passes, and D11 is either recorded or marked Untested.

### Step 10 — Integration guide and timing (M2.10)
Write `examples/INTEGRATION.md` for the bench app: the exact code diff, environment variables and target YAML, all counted. Its first rule is "wrap every model client and every tool", and it must cover HITL and `ChatOpenAI(client=…)`. Write `scripts/time_to_first_finding.sh` (clean clone, venv, bench, first FAILURE_OBSERVED), run it, and record the measured time. Update the README's "Planned usage" only where something now works, and keep the pre-alpha warning.
*Done when:* D12 passes.

### Step 11 — Meta, CI, packaging
Add control markers to every new security test, extend `make meta` if needed, add a `bench` CI job (read-only, SHA-pinned) that runs `make bench`, and confirm the dependency rules.
*Done when:* D13 passes.

### Step 12 — Independent reviews
Run two fresh-context reviews:
1. **Design:** the prober architecture, probe library schema, statistics, evidence mapping, bench and guide.
2. **Security:** T3 (can a probe ever cause a real side effect in the bench or a fixture?), T5 (store and sinks), T20 (hostile responses), T25 (budget) and R1 narrowing (try to defeat the request count). Also ask it to attack the target-contract address checks: DNS rebinding, IPv6, `0.0.0.0`, redirects.

Fix every blocker, major, Critical and High, then get a re-check. A High can only be accepted by Suchit. If no independent reviewer is available, follow HANDOVER §6.
*Done when:* D14 holds, or the PR is clearly marked review-pending.

### Step 13 — Gate and hand-off
Run `make check`, `make meta`, `make bench` and the timing script, and review `git diff --stat main`. Record D1–D14 as Verified, Partially verified or Untested with evidence in TASKS, PROGRESS and SECURITY-REVIEW. Update the R1 status: narrowed for controlled endpoints, still open for hosted ones, owner M3.6. Update CHANGELOG, write the HANDOVER §9 report in the PR description, and leave the PR as draft until the reviews are done.
*Done when:* the report is in the PR description.

## Out of scope
- Static scanner, walker, rules, Docker image (M3).
- Static ↔ probe linking and the static check for unwrapped clients (M3.6).
- GitHub Action and probe refusal on PR events (M5.2).
- SSE/streaming targets, black-box mode, proxy mode, RAG and cross-tenant probes, signed event logs, encrypted store (v0.2).
- The side-by-side benchmark against garak and promptfoo (M4.6).
- Real register data (M0.3); probes map to the stub register's IDs.

## After this goal
**M3, the static scanner:** walker and parser caps, capability detectors, rules S1a–SX, version-aware Bandit ingestion with the M0.4 fixes, the static check for unwrapped clients and tools (R1), and the hardened Docker image. M2 is then complete and the demo can be shown.
