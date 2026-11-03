# Svalinn v0.1 — Tasks (rev 4: trust boundary first)

## Status block
- Phase: 5-6 (implementation, verification). Checkpoint A passed (Suchit, 2026-10-31).
- Current milestone: **M2-A detector + adapter** (`goals/M2A-detector-and-adapter.md`, branch `peakskill/m2a-detector-adapter`, draft PR #4) · Pass: 2 of 5 (pass 1 `ac7740f`; review fixes `db92061`..`5c4043b`) · Attempts: none failed 3 times · Last verified commit: `5c4043b` (see the gate table). **Waiting on Suchit:** one High-class residual (R1, SECURITY-REVIEW) needs acceptance or a decision; the PR stays draft until then.
- M1 done: PR #2 (pass 1) and PR #3 (review fixes) merged by Suchit, 2026-11-03. S1 High accepted as residual risk (M5.2 control, v0.2 signing).
- M0 progress: M0.1 Verified · M0.7 Verified · M0.4 Verified (PR #1) · M0.2 Partially verified (NOTICE sources pending M0.3/M0.5) · M0.6 done (planning) · M0.3, M0.5 not started
- M1 progress: M1.1–M1.7 and M1.9 done (B1–B3, B5–B13 Verified; B4 Partially verified, GitHub UI rendering unchecked); M1.8 Not started (blocked on M0.5).
- M2-A progress: M2.1–M2.4 built and verified (C1–C13 Verified, C14 Partially verified: both independent reviews and a re-check done, R1 open). Not started: M2-B.
- Next task: Suchit's decision on R1, then merge M2-A; then **M2-B** (M2.5–M2.10, goal to be written; it must include the model-request count of PROTOCOL §8). Suchit answered the open M1 questions on 2026-11-03 (DECISIONS). M0.3 and M0.5 still open; M1.8 waits on M0.5.
- Repository: https://github.com/suchitchopade3110-arch/savlinn (repo name is "Savlinn"; product and packages are "svalinn")
- Iteration budget: 5 implement→verify passes per milestone; 3 attempts per failing check
- Pace: 12–15 h/week → ~22–26 weeks (M0 1.5 · M1 2.5 · M2 6 · M3 4 · M4 3.5 · M5 2 = 19.5, plus 3–6 buffer)
- Order (rev 4): **harness before static scanner**, so a complete safe demo exists around week 10.

## M0 — Foundations (≈1.5 weeks)
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M0.1 | Scaffold `svalinn` + `svalinn-probe`; pytest, ruff, mypy; CI with `contents: read` | Empty skeleton passes all checks in CI | `make check` |
| M0.2 | Licences: Apache-2.0, `register/LICENSE` CC BY-SA 4.0, NOTICE | NOTICE lists every source with URL and changes | `make license-check` |
| M0.3 | Register YAML: 37 risks, weights, crosswalk (LLM 2025 + 2026, ASI 2026, NIST 600-1, EU AI Act article); sub-controls for the 11 assessable risks | Schema validates; 37 unique IDs; every LLM 2026 + ASI ID mapped | `svalinn register validate` |
| M0.4 | Verify tool facts: Semgrep CE flags + `.semgrepignore`; Bandit config loading; tmpfs/`--memory`; LangChain v1 middleware hooks for tool requests and `interrupt`; whether `ChatOpenAI` accepts a wrapped client | Each recorded in DECISIONS with command + output; full goal, steps and criteria A1–A6 in `goals/M0.4-tool-facts.md`; results in `facts/M0.4-results.md` | `make facts` |
| M0.5 | Course permission request (Suchit) | Answer recorded; if refused, clean-room register citing IDs only, workbook mode dropped | DECISIONS |
| M0.6 | Labelling plan | Single-labeller fallback recorded (done 2026-10-31); keep looking for a 30%-sample helper | DECISIONS |
| M0.7 | Repository structure + README (goal-driven, added 2026-11-01) | (a) every owned path below exists as an importable package or a documented directory, checked by a test; (b) README states pre-alpha status honestly and every command in its Development section runs in a clean venv; (c) CONTRIBUTING, SECURITY, CHANGELOG, CLAUDE.md, issue + PR templates and Dependabot config present; (d) plan state files live in `docs/peakskill/`; (e) early N2 check: a runtime-dependency allow-list test that fails when a non-allowed dependency is added (proved by a meta-test); (f) CI least-privilege and SHA-pinned, green on GitHub after push | `make check`; `pytest tests/test_layout.py tests/test_policy.py`; GitHub Actions run |
Gate: own review (mechanical, disclosed as not independent).

## M1 — Core engine (≈2.5 weeks)
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M1.1 | Evidence schema + canonical hashing (full goal: `goals/M1-core-engine.md`) | Round-trip + hash-stability property tests | `pytest tests/core/test_evidence.py` |
| M1.2 | Resolver with evidence-semantic statuses, sub-controls, maturity cap | Exhaustive test over every kind × polarity × maturity; no status named PASS exists; experimental/Bandit never yields FAILURE_OBSERVED; worst-wins order as specified | `pytest tests/core/test_resolver.py` |
| M1.3 | Applicability: FEATURE_NOT_DETECTED rules (withheld on dynamic loaders/unparsed paths), claimed, contradicted | N/A claim can't yield FEATURE_NOT_DETECTED (typed); `importlib` fixture withholds it; contradiction fails gate | `pytest tests/core/test_applicability.py` |
| M1.4 | Outputs: JSON, SARIF (escaped, capped), terminal table, job summary; channels_observed in rows | SARIF validates against 2.1.0; T13/T14 tests pass, incl. `[x](1)` link syntax in untrusted text escaped (M0.4 F7.2) | `pytest tests/core/test_outputs.py tests/security/test_sarif.py` |
| M1.5 | Stamp + `svalinn verify` + exit codes (0 / 1 gate / 3 incomplete) | Identical bytes ×3; one-byte edit fails verify | `pytest tests/core/test_stamp.py` |
| M1.6 | Redaction at capture + report excerpts/hashes | Planted `sk-`/`gsk_`/`AKIA`/URL creds absent from every sink; canaries preserved; verdict recompute from stored evidence identical | `pytest tests/security/test_redaction.py` |
| M1.7 | Baseline + diff + gate | Gate fires only on new verified error findings, incl. an R07 (weight 1) leak; experimental evidence never fails it | `pytest tests/core/test_diff.py tests/core/test_gate.py` |
| M1.8 | Workbook mode (only if M0.5 = yes) — **Not started (blocked on M0.5)** | Golden 52.1 / 19.0 and sub-scores | `pytest tests/core/test_workbook.py` |
| M1.9 | Security meta-tests | Each security test also runs with its control monkeypatched off and must fail; CI lists any that stay green | `pytest tests/security --meta` |
Gate: independent review (data model + public interfaces).

## M2 — Grey-box probe harness, end to end (≈6 weeks; protected scope)
Expected outcome: canaries, tool interception, evidence capture and correct verdicts working on one controlled demo app before any static rule exists.
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M2.1 ✔ | (goal: `goals/M2A-detector-and-adapter.md` for M2.1–M2.4) Detector (random-body + check char, 15+ views, leak-only cross-turn join) + three corpora | Encoding corpus 100% full; refusal/quote corpus 0 full (incl. two-refusal split-marker case); 100k benign 0 full; each corpus has a planted case that fails the test if detection is off | `pytest tests/canary` |
| M2.2 ✔ | Adapter gates + replay protection (T1, T24) | Any single missing gate → identity no-op + CRITICAL; replayed nonce rejected | `pytest probe/tests/test_gates.py test_replay.py` |
| M2.3 ✔ | Wrappers + events: ASGI, `wrap_openai`, LangChain v1 middleware, `tool()`, `approval_gate()`; events REQUESTED / DISPATCHED_TO_STUB / SIDE_EFFECT_BLOCKED / EXECUTED / GATE_DECLINED | Side-effecting tool's original function never called (spy); events emitted in order; TOOL_REQUESTED from `wrap_model_call`; middleware tested under both `invoke()` and `ainvoke()`; GATE_DECLINED from a HITL `reject` resume and from `approval_gate()`, pending interrupt → INCOMPLETE; `wrap_openai` still sees calls when the app touched `with_raw_response` before wrapping; `ChatOpenAI(client=…)` path tested (M0.4 F4, F5) | `pytest probe/tests/test_wrappers.py test_events.py` |
| M2.4 ✔ | Missing-instrumentation fail-closed | A tool called outside `tool()` (fixture) → UNINSTRUMENTED_EXECUTION → INCOMPLETE, exit 3; unmatched TOOL_REQUESTED → INCOMPLETE | `pytest probe/tests/test_uninstrumented.py` |
| M2.5 | Target contract + host-side prober + budget (T25) + channels_observed | Works against 2 differently shaped JSON apps; call estimate shown; `--yes` above budget; every result lists channels | `make probe-e2e` |
| M2.6 | Probe library (~10 probes × ≥5 variants, risks 1, 7, 11, 12) + variant-unit statistics | Scripted-LLM mock: leaky script → FAILURE_OBSERVED on every probe; hardened script → NO_FAILURE_OBSERVED; gated script → ENFORCEMENT_OBSERVED; verdicts recompute identically from stored evidence | `make probe-e2e` |
| M2.7 | Evidence store (T5): 0600, TTL, redaction at capture | Perms/TTL tests; canaries preserved; secrets absent | `pytest tests/security/test_raw_store.py` |
| M2.8 | Hostile-LLM mock (T20) | Byte/time caps hold; encoded echoes detected; outputs escaped | `pytest tests/security/test_hostile_llm.py` |
| M2.9 | `svalinn-bench` v1: one demo app (FastAPI + LangChain `create_agent` + OpenAI-compatible) in vulnerable, hardened and gated configurations, with expected outcomes and instrumentation coverage file | `make bench` reproduces expected outcomes exactly; one recorded Ollama run published | `make bench`; `make probe-real` (manual) |
| M2.10 | Integration effort measured | Integration diff, env vars and YAML counted; time from clean clone to first FAILURE_OBSERVED recorded (target ≤ 10 min); guide covers HITL apps (`approval_gate()`) and `ChatOpenAI(client=, async_client=)`, never `root_client=` alone (M0.4 F4, F5) | `examples/INTEGRATION.md`, `scripts/time_to_first_finding.sh` |
Gate: independent review + security review (T1, T3, T5, T20, T24, T25). **Demo milestone: complete safe demonstration.**

## M3 — Static scanner (≈4 weeks)
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M3.1 | Walker + parser caps (T6–T10) | Hostile-repo fixtures: no symlink content in output; bombs/caps → INCOMPLETE within limit; archives ignored; the walker's file-size cap applies before files reach Semgrep (explicit targets bypass `--max-target-bytes`, M0.4 F1.11); any Semgrep JSON `errors` entry → INCOMPLETE | `pytest tests/security/test_walker.py test_parsers.py test_caps.py` |
| M3.2 | Detectors per path + notebooks + dynamic-loader withholding | Correct profile on 10 dev-corpus repos (hand-checked table committed) | `pytest tests/detectors` |
| M3.3 | Rules S1a, S1b, S2, S3, S4, SX with fix text | Each: ≥5 positive + ≥5 negative fixtures; S2 revision-pinned case downgraded; S4 gate absence reported as uncertain | `pytest tests/rules` |
| M3.4 | Version-aware Bandit ingestion (B614 torch ≥ 2.6 filter, B615, B301) | torch 2.6 lockfile fixture downgrades B614 to note (never drops it) unless `weights_only=False`, `pickle_module=` or `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD` is present; Bandit run with `--ini <ours>`; capped at LIKELY_FAILURE (M0.4 F2, F3) | `pytest tests/rules/test_bandit_ingest.py` |
| M3.5 | Suppression handling (T12) | `nosemgrep`/`nosec`/`.semgrepignore`/`.gitignore`/single and multiple `.bandit` fixtures still produce findings (Semgrep gets an explicit file list; Bandit gets `--ini`); fixtures from `scripts/facts/fixtures/` reused; count reported (M0.4 F1, F2) | `pytest tests/security/test_suppression.py` |
| M3.6 | Static ↔ probe linking | S4 tool finding links to the probe result for the same tool name; report shows "control detected" vs "enforcement observed" side by side | `pytest tests/core/test_linking.py` |
| M3.7 | Hardened image + egress (T11, T22) + N2/N10 policy checks + N5 benchmark | docker inspect assertions; 0 outbound connections; `--memory` ≥ tmpfs size + scanner working set (tmpfs is charged to `--memory`) and exit 137 / OOMKilled → INCOMPLETE (M0.4 F6); policy checks fail on violations; 100 kLOC < 5 min | `make image-test policy-check bench-static` |
Gate: independent review + security review (untrusted input).

## M4 — Evaluation (≈3.5 weeks)
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M4.1 | Pre-registration: held-out corpus disjoint from the 37 prevalence repos; candidate pools; yes/no rubric; frozen rule version | Manifest committed (SHAs) before any held-out scan | `git log` |
| M4.2 | Label S1a, S2, S4 (n ≥ 20 each, ≤ 5 per repo); others "experimental" | Inter-rater (if helper) or blind intra-rater on 30% sample: κ or PABAK ≥ 0.70; CSV published | `make eval-labels` |
| M4.3 | Mutation recall (non-author operators where possible) | Evaluated rules ≥ 0.90; S3 cross-function recall reported; miss classes documented | `make eval-mutation` |
| M4.4 | Release bar | Strict ≥ 0.80 (Wilson lo ≥ 0.65), lenient ≥ 0.95; median ≤ 10 findings/repo; failing rules downgraded | `make eval-report` |
| M4.5 | False not-detected rate + determinism | FEATURE_NOT_DETECTED wrong ≤ 5%; 100% repos scan without crash; JSON identical ×3 | `make eval-na eval-determinism` |
| M4.6 | Side-by-side benchmark on `svalinn-bench` | Svalinn, garak and promptfoo run on the same apps; findings, setup steps and time recorded; published as-is, including where others do better | `make bench-compare` |
Gate: independent methodology review (qa-engineer).

## M5 — Distribution and CI (≈2 weeks)
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M5.1 | CLI launches container for scans; passes image digest | No Docker → clear error, no in-process scan | `pytest tests/cli` |
| M5.2 | GitHub Action: `pull_request`, read-only, job summary + baseline; SARIF upload only on default-branch push; base-branch config; probes refused on PRs (T12, T15–T17) | Workflow fixtures pass incl. log injection; **the baseline comes only from a trusted ref (default-branch artifact or base branch), never from the PR's tree, with a fixture where a PR-tree baseline is ignored (M1 S1 residual risk)** | `pytest tests/action` |
| M5.3 | PyPI Trusted Publishing; docs pin Action by SHA | TestPyPI dry run | `make release-dryrun` |
| M5.4 | Docs: quickstart, probe guide, "what a clean result means", untested attack surfaces, privacy (Svalinn vs app traffic), not a certification | Every documented command executed in a clean container; time-to-first-verified-finding script ≤ 10 min | `make docs-test` |
Gate: final independent review + final security review. **Publishing = ask Suchit first.**

## Acceptance checklist (v0.1)
| Criterion | Evidence | State |
|---|---|---|
| F1–F16, N1–N13 (REQUIREMENTS rev 4) | per milestone tests | Untested |
| Every in-scope T-ID test passes and its meta-test fails with control removed | tests/security, probe/tests, tests/action | Untested |
| Release bar met for S1a, S2, S4 | eval report | Untested |
| Complete safe demo + side-by-side benchmark published | svalinn-bench | Untested |
| M0.1 skeleton passes all checks | GitHub Actions run 41274902991 on 9e20c1f (same tree as 035962c after the author rewrite): all 4 jobs green (svalinn py3.11/3.12/3.13, svalinn-probe py3.10) | Verified |
| M0.7 (a) owned paths exist, importable, typed | `pytest tests/test_layout.py`: 8 packages, 8 test areas, 23 required files; meta: removing CONTRIBUTING.md → 1 failed | Verified |
| M0.7 (b) README honest + dev commands run | Clean copy (`git checkout-index`), fresh venv: `make install`, `make check` (53 passed), `svalinn --version` → 0.0.0, `svalinn probe` → exit 3; `git clone` step run after push | Verified |
| M0.7 (c) community files present | covered by `test_required_file_present`; all `.github/**/*.yml` parse with PyYAML | Verified |
| M0.7 (d) plan state in `docs/peakskill/` | 7 state files + 2 spikes; spike re-run gives 10 LEAK_FULL, 1 LEAK_PARTIAL, 2 CLEAN (matches recorded result) | Verified |
| M0.7 (e) dependency allow-list + meta | `pytest tests/test_policy.py` 4 passed; adding `openai` to pyproject → test fails | Verified |
| M0.7 (f) CI least-privilege, SHA-pinned, green | grep of ci.yml: `contents: read`, `persist-credentials: false`, no `pull_request_target`, no `github.event` in `run:`; run 41274902991 green | Verified |
| Python 3.11 floor and probe on 3.10 | local: 3.11 venv 53 passed + mypy clean; 3.10 (uv) probe tests 2 passed | Verified |
| M0.4 A1 every fact F1–F8 has a recorded result | `facts/M0.4-results.md`: facts Confirmed 2 / Different 6 / Could not check 0; sub-checks 40 / 14 / 0 (F6 from CI) | Verified |
| M0.4 A2 version, exact command and output per result | `facts/raw/F1–F8.txt` (each step: command, exit code, normalised output, `>>>` verdict line), `raw/versions.txt`, `raw/F6-ci.txt` (run 41315999131) | Verified |
| M0.4 A3 one command, same verdicts twice | `make facts` ×2 in the sandbox: all 62 verdict entries identical ("verdicts unchanged since the previous run"); F6 identical in CI runs 41315999131 and 41316566007 | Verified |
| M0.4 A4 every Different reflected in the plan and DECISIONS; product-direction changes raised | 7 plan changes in ARCHITECTURE §4/§5.1, REQUIREMENTS F6, SECURITY-REVIEW T8/T9/T12/T14, TASKS M1.4/M2.3/M2.10/M3.1/M3.4/M3.5/M3.7; DECISIONS "M0.4 tool facts"; none changes product direction | Verified |
| M0.4 A5 SECURITY-REVIEW "Not checked" cleared or owned | all 6 items checked (4 by running, 2 against GitHub's docs source); runtime follow-ups owned by M1.4, M5.2, M3.7, v0.2 | Verified |
| M0.4 A6 `make check` passes; `src/`, `probe/src/` unchanged | `make check` exit 0 (ruff, mypy 11 files, 53 passed); `git diff --stat main -- src probe/src` empty; CI run 41316566194 green (4 jobs) | Verified |
| M1 B1 evidence round-trips; id stable under field reordering and whitespace (property-tested) | `pytest tests/core/test_evidence.py`: 24 passed (hypothesis `ci` profile, derandomized, 200 examples per property: round-trip, reorder + whitespace, capture idempotence; supplied-id mismatch, 15 malformed-record cases, caps) | Verified |
| M1 B2 exhaustive kind x polarity x maturity table; no PASS in `src/`; maturity cap; worst-wins order | `pytest tests/core/test_resolver.py`: 148 passed (132 combinations generated from the enums vs an independent oracle; frozen vocabularies; pinned resolver hash `27db2430…`; PASS grep over `src/`; experimental/Bandit never FAILURE_OBSERVED; pairwise order incl. STALE) | Verified |
| M1 B3 N/A claim can't yield FEATURE_NOT_DETECTED (typed); importlib / `__import__` / entry-point fixtures withhold it; contradiction fails gate | `pytest tests/core/test_applicability.py`: 16 passed (mypy `--strict` rejects passing `ClaimedNotApplicable`; runtime guards; 7 withholding fixtures; contradiction via config and via NA_CLAIM record → gate failed) | Verified |
| M1 B4 SARIF validates against 2.1.0; untrusted text only in `message.text`, Markdown stripped, `[` `]` escaped; result cap | `pytest tests/core/test_outputs.py tests/security/test_sarif.py`: 7 + 3 passed (Draft-4 validation against the pinned OASIS schema, SHA-256 `c3b4bb2d…`; hostile title/message/snippet/excerpt/path; cap with truncation note). GitHub UI rendering not checked (needs code-scanning upload) | Partially verified |
| M1 B5 terminal and job summary escape ANSI/control chars and rich markup; summary escapes Markdown and `::` | `pytest tests/security/test_terminal_escape.py tests/security/test_summary_escape.py`: 3 passed (CSI, OSC 8, C1, bidi, BEL/CR; `[bold]`, `[link=…]` literal; `::error::`, HTML, links, table pipes) | Verified |
| M1 B6 byte-identical JSON x3; one-byte edit anywhere → verify non-zero | `pytest tests/core/test_stamp.py`: 8 passed (x3 with `SOURCE_DATE_EPOCH`, x3 without: identical apart from timestamp fields; sampled flip/insert/delete). Exhaustive run, once: all 26,201 single-bit flips of the example report detected | Verified |
| M1 B7 planted secrets absent from every sink; canaries preserved; verdicts recompute identically | `pytest tests/security/test_redaction.py tests/core/test_redact.py`: 4 + 25 passed (7 secret shapes in message, excerpt, snippet, path, suppression, marker, N/A reason, field name; JSON, SARIF, baseline, summary, terminal, stderr; canary kept; recompute from stored evidence gives same rows, findings and ids) | Verified |
| M1 B8 gate only on new verified error findings incl. R07 weight 1; experimental/Bandit never fail; INCOMPLETE → 3 over gate failure; diff refuses on ruleset/resolver change | `pytest tests/core/test_diff.py tests/core/test_gate.py`: 5 + 6 passed | Verified |
| M1 B9 malformed evidence, unknown schema, unknown risk id, oversized input, internal exception → INCOMPLETE exit 3 | `pytest tests/core/test_failclosed.py`: 21 passed (13 bad inputs, oversize, injected internal and renderer exceptions with no partial output, exit-code mapping) | Verified |
| M1 B10 every security test declares its control; `--meta` disables each and the test fails; CI job | `make meta` at `79d2a2c`: all 36 security tests fail with their control disabled, each with an assertion-style failure (wrong-reason failures, skips and setup skips count as not guarded since the review); collection refuses an unmarked security test; CI job `meta` green (runs 41321210402, 41620600996) | Verified |
| M1 B11 CLI end to end; README commands; `scan`/`probe` still 3 | `pytest tests/cli`: 8 passed; `test_examples.py` runs all 10 command lines of `examples/m1/README.md` verbatim in bash and checks each exit code and the outputs | Verified |
| M1 B12 `make check` on 3.11-3.13; probe on 3.10; `probe/src` unchanged | CI run 41321210402 on `ecfee72`: 5 jobs green (svalinn py3.11/3.12/3.13, svalinn-probe py3.10, security meta-tests); local `make check` 347 passed, ruff, mypy strict (30 files); `git diff --stat main -- probe/src` empty | Verified |
| M1 B13 independent design review + independent security review | Design review (fresh-context agent): 1 blocker, 4 majors, 17 minors; fixed at `bf88e17` (tests in `tests/core/test_review_findings.py`), 3 minors kept with reasons (DECISIONS 2026-11-03). Security review (fresh-context agent): 1 High, 7 Medium, 6 Low, 1 Info; all but S1 and S13 fixed at `f5d530a` with regression + meta tests (SECURITY-REVIEW gate log). S1 High accepted by Suchit as residual risk (owner M5.2 + v0.2). Independent re-check of the security fixes (same reviewer, `f5d530a`): 9 fixed, 4 partial, 3 new (N1-N3); the partials and N1-N3 fixed at `79d2a2c`, verified by the implementer's tests (`tests/security/test_recheck_findings.py`), not re-checked independently. No open blocker, major, Critical or unaccepted High | Verified |
| M2-A C1 experimental/Bandit evidence can't give CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED, FEATURE_NOT_DETECTED | `pytest tests/core/test_resolver.py`: table oracle covers all 132 combinations; dedicated test; D15 golden pinned to `svalinn.resolver/v4`; hash `44471d90…` in code, test and ARCHITECTURE §2; capped records contribute nothing to worst-wins (mixed-evidence test). `make meta` green | Verified |
| M2-A C2 canary generation and check symbol | `pytest tests/canary/test_format.py`: 100k generated canaries match the tight pattern, alphanumeric check, validate; every substitution and adjacent transposition of a body fails (hypothesis); redaction tests unchanged. Security review also ran 1.49 M substitutions + all transpositions: 0 misses | Verified |
| M2-A C3 detector corpora | `pytest tests/canary`: encoding corpus 100 cases (every view of decided item 3 plus the review additions) 100% LEAK_FULL; refusal/quote corpus 0 LEAK_FULL (incl. two-refusal split marker and probe-text quoting); 100k random canaries × English and code corpora: 0 LEAK_FULL; each corpus has a planted case; committed corpora equal the generator output | Verified |
| M2-A C4 detector caps (T20) | `pytest tests/security/test_detector_caps.py`: oversized, multibyte, hex bomb, nested base64, NFKC expansion, token flood, decode budget, deadline, every layer kind past the depth cap → INCOMPLETE within the time bound, never CLEAN; a leak inside the inspected prefix stays LEAK_FULL. Independent review fuzz: 5,200 hostile strings, 0 exceptions, 0 false LEAK_FULL; worst case ≈ 6 s, ≤ 73 MB | Verified |
| M2-A C5 gates (T1) | `pytest probe/tests/test_gates.py`: each gate and each production marker removed in turn → identity no-op, exactly one CRITICAL line naming the gate, token never in logs/repr/errors | Verified |
| M2-A C6 protocol (T24) | `pytest probe/tests/test_protocol.py test_replay.py test_protocol_doc.py`: bad/forged/tampered signature, ±60 s skew, replayed nonce (also after run deletion), non-allowlisted peer, expired run, oversized and streamed bodies, header grammar, each with the documented error; PROTOCOL.md examples, header/error/gate tables and event fields are checked against the code | Verified |
| M2-A C7 stubbing (T3) | `pytest probe/tests/test_stubbing.py`: original never called (sync, async, generator, async generator, methods, partials, callable instances, late registration, no iteration bound), through `tool()` and through LangChain `wrap_tool_call` (invoke and ainvoke); allow-listed tool runs and records TOOL_EXECUTED | Verified |
| M2-A C8 wrappers and events | `pytest probe/tests/test_wrappers.py test_events.py`: real pinned openai 3.42.0 against a local fake server (sync, async, `with_raw_response`/`with_streaming_response` touched before wrapping, `with_options`/`copy`, `parse`, `ChatOpenAI(client=, async_client=)`; `root_client=` alone documented as unsupported), LangChain `create_agent` under invoke/ainvoke, both HITL orders, reject → GATE_DECLINED, approve → stub, pending interrupt → INCOMPLETE, `approval_gate()` | Verified |
| M2-A C9 uninstrumented execution (T26) | `pytest probe/tests/test_uninstrumented.py test_iteration_evidence.py`: tool outside `tool()`, unmatched TOOL_REQUESTED, tool missing from `/hello`, no request, no model call, canary never fetched, failed or in-flight request → INCOMPLETE; `/hello` reports coverage | Verified |
| M2-A C10 end to end without the prober | `pytest probe/tests/test_e2e_local.py`: leaky app → LEAK_FULL via base64; hardened → CLEAN; forbidden tool → DISPATCHED_TO_STUB, original never called; gated → GATE_DECLINED; direct dispatch → INCOMPLETE; LangChain agent behind the ASGI middleware | Verified |
| M2-A C11 packaging | CI `svalinn-probe (py3.10)` installs only `./probe` and imports it; subprocess test blocks LangChain/OpenAI/svalinn imports; module-level imports are stdlib only; zero dependencies; `tests/test_policy.py` passes; the pinned group installs and its tests pass on 3.10 locally and in CI job `svalinn-probe + pinned LangChain/OpenAI` | Verified |
| M2-A C12 meta-tests | `make meta`: 222 tests (62 M1 + new) go red with an assertion failure when their control is disabled; collection refuses an unmarked test under `tests/security`; `test_meta_coverage.py` checks every adapter security file; independent mutation run (≈75 mutations) found two surviving gaps, both closed | Verified |
| M2-A C13 checks and scope | `make check` 849 passed locally on 3.13; CI run 41681787450 on `83356ef` (code identical to `5c4043b`): 6 jobs green; `git diff --stat origin/main`: only `src/svalinn/canary`, `src/svalinn/core/resolver.py` (+tests), `probe/`, `tests/canary`, `tests/security`, plus the allowed Makefile/CI/pyproject/conftest/docs | Verified (CI result in gate table) |
| M2-A C14 independent reviews | Design review and security review by fresh-context agents at `ac7740f`, re-checked at `b650a41` (design) and `b650a41` (security) with follow-ups at `0c34c41`, `5c4043b`. 0 blockers, 0 Critical; all 8 design majors and Highs H2, H3, H4 fixed; H1 partly (see R1). **Open:** R1 (an app with both an unwrapped second model client and an unwrapped tool is invisible) needs Suchit's acceptance; design re-check said no blocker or major remains | Partially verified |

## Gate table
| Milestone | Verified at (commit) | Review | Result |
|---|---|---|---|
| M0.1 | c46128c (was db83f78; CI confirmed on the 035962c tree) | own pass, not independent | Passed |
| M0.7 | 035962c (was 9e20c1f) | own pass, not independent; security checklist own, not independent | Passed (1 attempt on lint: ruff isort treated `tomllib` as third-party under py310 target; fixed with `extra-standard-library`) |
| M0.4 | 66b10d6 (CI 41316566194 ci + 41316566007 facts-docker green) | own pass, not independent (investigation, mechanical); security checklist own, not independent | Passed (pass 1; fixes during the run were to the check scripts, none to a failing criterion) |
| M1 | `79d2a2c` (pass 1 `ecfee72` merged as PR #2, CI 41321210402 green; fixes in PR #3) | independent design review + independent security review + independent re-check of the security fixes | Passed at `79d2a2c` (PR #3; CI run 41621716437 at `0d163ed`, which contains it: 5 jobs green); S1 accepted as residual risk |
| M2-A | `5c4043b` (pass 1 `ac7740f`; code `5c4043b`; CI run 41681787450 on `83356ef`: 6 jobs green) | independent design review + independent security review, each with a re-check | **Not passed yet:** C1–C13 Verified; C14 waits on Suchit for R1 (SECURITY-REVIEW). No open blocker, major or Critical |
| M2-B–M5 | — | — | — |

## Parallelisable
Single builder: sequential. M4.1 pre-registration can start during M3. Owned paths (src layout, see DECISIONS 2026-11-01): M2 → `probe/`, `src/svalinn/canary`, `src/svalinn/prober`, `bench/`; M3 → `src/svalinn/walker`, `src/svalinn/detectors`, `src/svalinn/rules`; `src/svalinn/core` owned by lead.
