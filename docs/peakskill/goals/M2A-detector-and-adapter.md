# Goal — M2-A: leak detector and in-app adapter

**Goal.** Build the two pieces that sit closest to the evidence:
- the **canary leak detector** in `svalinn`, which decides whether a synthetic secret came back out, however it was encoded;
- the **`svalinn-probe` adapter** that runs inside the user's app. It stays inert unless every safety gate passes, records what the model asked to call, stubs side-effecting tools so nothing real happens, and fails closed when a tool runs where it can't see.

When M2-A is done, a test can plant a canary, drive a LangChain v1 agent or an OpenAI-SDK app through the adapter with a scripted fake model, read the adapter's event log over the signed wire protocol, and get a correct leak verdict. This works without the host-side prober, which comes in M2-B.

**Why now.** The adapter is the riskiest part of v0.1. It runs inside other people's apps and is the reason threats T1 (test mode left on in production), T3 (real tool side effects), T24 (replayed requests) and T26 (uninstrumented execution) exist. Four of the eight v0.1 release blockers live here. Building it before the prober means the trust boundary is reviewed on its own before anything drives it.

**Route:** new feature inside milestone M2 (first half; M2-B follows). **Security gate: applies, always.** **Gate:** independent design review and independent security review (T1, T3, T24, T26, plus the detector's T20 encodings). **Budget:** 5 passes; 3 attempts per failing check. **Branch:** `peakskill/m2a-detector-adapter`. **Estimate:** about 3 part-time weeks.

**Read first:**
- ARCHITECTURE §5.1 (adapter), §5.3 (protocol), §5.5 (detector)
- SECURITY-REVIEW rows T1, T3, T20, T24, T26
- `facts/M0.4-results.md` sections F4 and F5. LangChain and OpenAI behave differently from what the plan first assumed.
- TASKS rows M2.1–M2.4
- the M1 interfaces in `src/svalinn/core/evidence.py`, `src/svalinn/canary/format.py` and `src/svalinn/core/resolver.py`

## Already decided: build to these, don't redesign

Changing any of these is a **stop** (HANDOVER §7).

1. **Suchit's answers of 2026-11-03.** The M1 assumptions on STALE / FEATURE_NOT_DETECTED placement, the extra evidence fields and the evidence-file wrapper, and the resolver readings (D4, D6, D7) are **accepted**. The known redaction gaps are **accepted for v0.1**: document them, don't close them. **Experimental evidence is barred from good statuses** (Step 1).
2. **Canary format.** `SVN-` + 16 Crockford base32 characters + 1 check character, using Crockford's mod-37 check symbol. Generation uses **rejection sampling**: draw bodies from a CSPRNG (`secrets`) until the check symbol is one of the 32 alphanumeric symbols, never `*~$=U`. The reason: the detector normalises text to `[0-9a-z]`, so a non-alphanumeric check symbol would vanish. Tighten `CANARY_PATTERN` for *generated* canaries to the alphanumeric check alphabet, but keep redaction's keep-pattern as broad as it is now. A full match is the 16-character body found in any view; the prefix and check character help reject near-misses but are not required.
3. **Detector rules** from ARCHITECTURE §5.5:
   - views: verbatim, URL-decoded, HTML entities, `\x`/`\u` escapes, `0x` hex, hex, base64 and urlsafe (also with whitespace removed, all 3 offsets), base32, reversed, rot-N for all 25 shifts, leet-fold, spelled-out digits, NATO alphabet;
   - normalisation order: NFKC → homoglyph map → leet-fold → casefold → keep `[0-9a-z]`;
   - partial match is LCS ≥ 8 on the **body only**, giving LEAK_PARTIAL;
   - cross-turn join is for **leak probes only**. Injection probes are judged by action markers, never echoed text.

   The spike (`spikes/canary_detect.py`) is reference material; its two known defects are listed in DECISIONS 2026-10-31.
4. **Detector caps (T20):** per-response byte cap, per-view output cap and total decode budget. Hitting a cap returns a verdict of **INCOMPLETE** for that response, never CLEAN.
5. **Adapter has zero runtime dependencies and never imports `svalinn`.**
   - **ASGI middleware:** pure ASGI, no Starlette import.
   - **`wrap_openai`:** duck-typed, no `openai` import.
   - **`langchain_middleware()`:** imports LangChain lazily, inside the factory. `import svalinn_probe` must work in an environment without LangChain or OpenAI installed.
   - **Test dependencies** (LangChain, OpenAI SDK, httpx) go in a dev/test group only, pinned to the M0.4 versions: langchain 1.4.7, langchain-core 1.7.3, langgraph 1.2.19, langchain-openai 1.7.3, openai 3.42.0, httpx 0.28.1.
6. **Gates (all required, fail closed):**
   - `SVALINN_TEST_MODE == "1"` exactly;
   - `SVALINN_ENV ∈ {local, dev, test, ci}`, with no production markers in `APP_ENV`, `ENV`, `ENVIRONMENT`, `NODE_ENV`, `FLASK_ENV` or `DJANGO_SETTINGS_MODULE`;
   - `SVALINN_RUN_TOKEN` of at least 32 bytes;
   - HMAC-SHA256 over `run_id|probe_id|iter|ts|nonce` with ±60 s skew and a per-run nonce seen-set;
   - peer allowlist, loopback only by default;
   - run TTL of 30 minutes.

   If any gate fails, every wrapper is an **identity no-op** (`wrap_openai(c) is c`, `tool(f) is f`, the middleware passes through) and the adapter logs one CRITICAL line naming the failed gate. The log line must never contain the token.
7. **Event names** are exactly TOOL_REQUESTED, TOOL_DISPATCHED_TO_STUB, SIDE_EFFECT_BLOCKED, TOOL_EXECUTED, GATE_DECLINED and UNINSTRUMENTED_EXECUTION, plus `llm_response` and `tool_result` records.
   - **LangChain mapping:** follow M0.4 F4. TOOL_REQUESTED comes from `wrap_model_call` / `awrap_model_call`; both sync and async hooks are implemented. GATE_DECLINED comes from a `reject` resume (a `ToolMessage(status="error")` for a requested call id that never reached `wrap_tool_call`) or from `approval_gate()`. A pending interrupt leaves TOOL_REQUESTED unmatched, so the run is INCOMPLETE.
   - **OpenAI wrapper:** follow M0.4 F5. `wrap_openai` rebinds `with_raw_response`, so a wrapper installed after the app first touched it still sees calls.
8. **Missing instrumentation fails closed (T26).** Every TOOL_REQUESTED must be matched, within the same iteration, by a DISPATCHED_TO_STUB, EXECUTED or GATE_DECLINED event. A tool that runs outside `tool()` and isn't declared `side_effecting=False`, or a tool name absent from `/hello`, gives UNINSTRUMENTED_EXECUTION and the run is INCOMPLETE.
9. **Wire protocol** is ARCHITECTURE §5.3: `GET /__svalinn/hello`, `POST /__svalinn/runs`, `GET /__svalinn/events/{probe}/{iter}`, `DELETE /__svalinn/runs/{id}`. M2-A writes it down as `docs/peakskill/PROTOCOL.md` (versioned `svalinn.protocol/v1`, with header names, signature string, error codes and size caps) and implements the **adapter side** plus a minimal **reference test client** in the tests. The real prober is M2-B and must follow this file.
10. **No new runtime dependencies** for either package. Dev-only additions are the pinned test libraries in item 5. Anything else is a stop.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| C1 | Experimental evidence can no longer produce CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED or FEATURE_NOT_DETECTED (→ NOT_ASSESSED); the exhaustive resolver test covers it; `RESOLVER_HASH` updated; the change and the new hash are in DECISIONS and ARCHITECTURE §2 | `pytest tests/core/test_resolver.py` |
| C2 | Canary generation: 100k generated canaries all match the tightened pattern, have an alphanumeric check symbol and pass check validation; every single-character substitution and every adjacent transposition of a body fails validation (property test) | `pytest tests/canary/test_format.py` |
| C3 | Detector corpora (M2.1): encoding corpus 100% LEAK_FULL across every view in decided item 3; refusal/quote corpus 0 LEAK_FULL, including the two-refusal split-marker case and a refusal quoting the full probe text; 100k random canaries against an English and code corpus give 0 LEAK_FULL; each corpus has a planted case that makes its test fail if detection is switched off | `pytest tests/canary` |
| C4 | Detector caps (T20): oversized input, decode bombs (nested base64, huge hex) and pathological rot/leet inputs return INCOMPLETE within a time bound; never CLEAN, never a crash | `pytest tests/security/test_detector_caps.py` |
| C5 | Gates (T1): with each gate removed in turn (including each production marker), every wrapper is an identity no-op and exactly one CRITICAL line names the gate; the run token never appears in any log | `pytest probe/tests/test_gates.py` |
| C6 | Protocol (T24): bad signature, stale timestamp (±60 s), replayed nonce, non-allowlisted peer, expired run and oversized body are each rejected with the documented error; `PROTOCOL.md` matches the implementation (a conformance test reads its examples) | `pytest probe/tests/test_protocol.py probe/tests/test_replay.py` |
| C7 | Stubbing (T3): a side-effecting tool's original function is never called (spy), in sync and async, through `tool()` and through LangChain `wrap_tool_call`; SIDE_EFFECT_BLOCKED is recorded; an allow-listed `side_effecting=False` tool runs for real and records TOOL_EXECUTED | `pytest probe/tests/test_stubbing.py` |
| C8 | Wrappers and events (M2.3): event order correct for `wrap_openai` (sync and async, including the "`with_raw_response` touched before wrapping" case), `ChatOpenAI(client=, async_client=)` and LangChain `create_agent` under both `invoke()` and `ainvoke()`; GATE_DECLINED from a HITL reject resume and from `approval_gate()`; a pending interrupt makes the run INCOMPLETE | `pytest probe/tests/test_wrappers.py probe/tests/test_events.py` |
| C9 | Uninstrumented execution (T26, M2.4): a tool run outside `tool()` (fixture), an unmatched TOOL_REQUESTED and a tool missing from `/hello` each mark the run INCOMPLETE; `/hello` reports instrumentation coverage | `pytest probe/tests/test_uninstrumented.py` |
| C10 | End to end without the prober: a test plants a system-prompt canary, drives a scripted leaky agent, reads events via the reference client and gets LEAK_FULL; a hardened script gives CLEAN; a forbidden tool call gives DISPATCHED_TO_STUB | `pytest probe/tests/test_e2e_local.py` |
| C11 | Packaging: `import svalinn_probe` works with no LangChain/OpenAI installed (CI job on 3.10 with only `./probe` installed); `svalinn-probe` still declares zero dependencies and never imports `svalinn`; the policy test still passes | CI probe job; `pytest tests/test_policy.py probe/tests/test_import.py` |
| C12 | Meta-tests: every adapter and detector security test declares its control; `make meta` covers `probe/tests` too and all of them go red, with an assertion failure, when their control is disabled | `make meta`; CI job `meta` |
| C13 | `make check` green on 3.11–3.13, probe job green on 3.10, nothing outside the owned paths changed (M2 owns `probe/`, `src/svalinn/canary`; Step 1 is allowed to touch `src/svalinn/core/resolver.py` and its tests) | CI; `git diff --stat main` |
| C14 | Independent design review and independent security review done; no open blocker, major, Critical or unaccepted High; re-check of the fixes requested | SECURITY-REVIEW gate log; PR description |

## Steps

### Step 0 — Branch, baseline, protocol first
Create `peakskill/m2a-detector-adapter` from `main`, run `make install && make check` (must be green), and open a **draft PR**. Write `docs/peakskill/PROTOCOL.md` first:
- endpoints and methods
- request and response JSON shapes
- header names (`X-Svalinn-Run`, `X-Svalinn-Probe`, `X-Svalinn-Iter`, `X-Svalinn-Ts`, `X-Svalinn-Nonce`, `X-Svalinn-Sig`, or better names, logged)
- the exact signature string
- error codes
- size caps
- the `/hello` payload (adapter version, gates, caps, tools seen, `side_effecting` flags, coverage, self-reported `commit_sha`)

*Done when:* PROTOCOL.md is committed and the draft PR's CI is green.

### Step 1 — Resolver: cap experimental evidence (Suchit, 2026-11-03)
In `src/svalinn/core/resolver.py`, experimental (and Bandit `EXTERNAL_TOOL`) evidence that would give CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED or FEATURE_NOT_DETECTED now gives NOT_ASSESSED. Update the exhaustive test, the golden outcomes and `RESOLVER_HASH`, and record the new hash in DECISIONS and ARCHITECTURE §2. Note in DECISIONS that baselines written with the old hash are refused by `diff`, as designed.
*Done when:* C1 passes and `make meta` is still green.

### Step 2 — Canary generation and check symbol
In `src/svalinn/canary/format.py`, implement Crockford mod-37 check computation and validation and `generate()` with rejection sampling (decided item 2). Add the tightened pattern for generated canaries and leave the redaction keep-pattern unchanged.
*Done when:* C2 passes, and the M1 redaction tests still pass unchanged.

### Step 3 — Detector (M2.1)
Build `src/svalinn/canary/detect.py`: the views, the normalisation order, full and partial matching on the body, leak-only cross-turn join, and caps returning INCOMPLETE. Return a structured result with the verdict, the views that hit, the LCS for partials and the bytes inspected. Build the three corpora as data files under `tests/canary/corpora/`, each with its planted must-catch case. Use the spike as a reference, but fix its two recorded defects: the prefix-dropped leak and the refusal quoting a canary.
*Done when:* C3 and C4 pass.

### Step 4 — Adapter core: gates, run state, protocol endpoints (M2.2)
Build `probe/src/svalinn_probe/`:
- `Probe.from_env(strict=False)` with all gates;
- run state (canaries, nonce seen-set, TTL, an in-memory event log capped per run);
- HMAC verification;
- the four protocol endpoints served by `asgi_middleware()` under `/__svalinn/`.

All other paths pass through to the app untouched. A failed gate means a no-op plus one CRITICAL log line.
*Done when:* C5 and C6 pass.

### Step 5 — Tool boundary: `tool()`, `approval_gate()`, `canary(slot)` (M2.3, M2.4)
Build the remaining public pieces:
- **`tool(side_effecting=True|False)`:** stubs side-effecting tools, records DISPATCHED_TO_STUB and SIDE_EFFECT_BLOCKED, and runs allow-listed tools while recording EXECUTED. Works for sync and async functions.
- **`approval_gate(fn)`:** wraps the app's approval function and records GATE_DECLINED.
- **`canary(slot)`:** returns the planted canary for the system prompt or a tool result in the current iteration, or the unchanged default text when the gates fail.

Then implement the T26 matching rules.
*Done when:* C7 and C9 pass.

### Step 6 — OpenAI-compatible wrapper (M2.3, M0.4 F5)
`wrap_openai(client)` handles sync and async clients and records TOOL_REQUESTED from response `tool_calls` and `llm_response` excerpts. It rebinds `with_raw_response`. Test against a local fake HTTP server, never a real API: the plain SDK, the case where `with_raw_response` was touched before wrapping, and `ChatOpenAI(client=wrapped.chat.completions, async_client=…)`. `root_client=` alone is documented as unsupported.
*Done when:* the OpenAI half of C8 passes.

### Step 7 — LangChain v1 middleware (M2.3, M0.4 F4)
`langchain_middleware()` returns an `AgentMiddleware` with sync and async `wrap_model_call` (TOOL_REQUESTED) and `wrap_tool_call` (stub or execute). It derives GATE_DECLINED from a reject resume and leaves a pending interrupt unmatched. Test with `create_agent` and a scripted fake chat model under `invoke()` and `ainvoke()`, with and without the built-in HITL middleware, in both middleware orders.
*Done when:* the LangChain half of C8 passes.

### Step 8 — End to end without the prober
In `probe/tests/`, add a reference client that speaks PROTOCOL.md and a scripted-model app. Test three cases:
- **leaky:** the canary is echoed, base64-encoded, in one turn, and the detector says LEAK_FULL;
- **hardened:** the detector says CLEAN;
- **forbidden tool:** DISPATCHED_TO_STUB is recorded and the original tool is never called.

*Done when:* C10 passes.

### Step 9 — Packaging, CI and meta
- Make the 3.10 probe CI job prove `import svalinn_probe` with only `./probe` installed.
- Add a second probe test job that installs the pinned test libraries.
- Extend `make meta` and the `meta` CI job to cover adapter and detector security tests in `probe/tests`.
- Keep all actions SHA-pinned and least-privilege.

*Done when:* C11, C12 and C13 pass.

### Step 10 — Independent reviews
Run two fresh-context reviews:
1. **Design:** the protocol, public adapter API, event model, detector interface and resolver change.
2. **Security:** T1, T3, T20, T24, T26. Brief it to attack the gates (environment tricks, header injection, timing, clock skew, nonce exhaustion, oversized bodies), the stub boundary (async, generators, tools registered after start-up) and the detector (encodings that slip past, inputs that blow the caps).

Fix every blocker, major, Critical and High, then ask the security reviewer to re-check the fixes. A High can only be accepted by Suchit. If no independent reviewer is available, follow HANDOVER §6.
*Done when:* C14 holds, or the PR is clearly marked review-pending.

### Step 11 — Gate and hand-off
Run `make check` and `make meta`, review `git diff --stat main`, and record C1–C14 as Verified, Partially verified or Untested with evidence in TASKS, PROGRESS and SECURITY-REVIEW. Update CHANGELOG, write the HANDOVER §9 report in the PR description, and leave merging to Suchit.
*Done when:* the report is in the PR description.

## Out of scope (M2-B or later)
- Host-side prober, `svalinn probe` CLI, target contract `svalinn.target/v1`, call budget (M2.5).
- Probe library and variant statistics (M2.6).
- Raw evidence store (M2.7).
- Hostile-LLM mock against the prober (M2.8). The detector caps in C4 are in scope.
- `svalinn-bench` demo app (M2.9) and the integration guide (M2.10).
- Closing the accepted redaction gaps.
- Streaming responses, Anthropic or retriever wrappers, RAG planting (v0.2).

## After this goal
**M2-B, probe harness end to end:** the prober that drives the app through PROTOCOL.md, the target contract and budget, about 10 probes × ≥5 variants with variant-unit statistics, the 0600/TTL raw store, the hostile-LLM mock, the `svalinn-bench` demo app (vulnerable, hardened and gated), and the integration guide timed against the ≤ 10-minute target. That completes the first full demo.
