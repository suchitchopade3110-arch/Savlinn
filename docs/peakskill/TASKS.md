# Svalinn v0.1 — Tasks (rev 4: trust boundary first)

## Status block
- Phase: 5 (implementation). Checkpoint A passed (Suchit, 2026-10-31).
- Current milestone: **M0** · Pass: 1 · Attempts: none failing · Last verified commit: see Gate table
- M0 progress: M0.1 Verified · M0.7 Verified · M0.2 Partially verified (licence files in place; NOTICE sources pending M0.3/M0.5) · M0.6 done (planning) · M0.3–M0.5 not started
- Next task: M0.4 (tool-fact checks; not blocked). Handed to an autonomous builder via `HANDOVER.md` on branch `peakskill/m0.4-tool-facts`. M0.3 blocked on the workbook export, M0.5 on the course's answer.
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
| M0.4 | Verify tool facts: Semgrep CE flags + `.semgrepignore`; Bandit config loading; tmpfs/`--memory`; LangChain v1 middleware hooks for tool requests and `interrupt`; whether `ChatOpenAI` accepts a wrapped client | Each recorded in DECISIONS with command + output; full goal, steps and criteria A1–A6 in `goals/M0.4-tool-facts.md` | `make facts` |
| M0.5 | Course permission request (Suchit) | Answer recorded; if refused, clean-room register citing IDs only, workbook mode dropped | DECISIONS |
| M0.6 | Labelling plan | Single-labeller fallback recorded (done 2026-10-31); keep looking for a 30%-sample helper | DECISIONS |
| M0.7 | Repository structure + README (goal-driven, added 2026-11-01) | (a) every owned path below exists as an importable package or a documented directory, checked by a test; (b) README states pre-alpha status honestly and every command in its Development section runs in a clean venv; (c) CONTRIBUTING, SECURITY, CHANGELOG, CLAUDE.md, issue + PR templates and Dependabot config present; (d) plan state files live in `docs/peakskill/`; (e) early N2 check: a runtime-dependency allow-list test that fails when a non-allowed dependency is added (proved by a meta-test); (f) CI least-privilege and SHA-pinned, green on GitHub after push | `make check`; `pytest tests/test_layout.py tests/test_policy.py`; GitHub Actions run |
Gate: own review (mechanical, disclosed as not independent).

## M1 — Core engine (≈2.5 weeks)
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M1.1 | Evidence schema + canonical hashing | Round-trip + hash-stability property tests | `pytest tests/core/test_evidence.py` |
| M1.2 | Resolver with evidence-semantic statuses, sub-controls, maturity cap | Exhaustive test over every kind × polarity × maturity; no status named PASS exists; experimental/Bandit never yields FAILURE_OBSERVED; worst-wins order as specified | `pytest tests/core/test_resolver.py` |
| M1.3 | Applicability: FEATURE_NOT_DETECTED rules (withheld on dynamic loaders/unparsed paths), claimed, contradicted | N/A claim can't yield FEATURE_NOT_DETECTED (typed); `importlib` fixture withholds it; contradiction fails gate | `pytest tests/core/test_applicability.py` |
| M1.4 | Outputs: JSON, SARIF (escaped, capped), terminal table, job summary; channels_observed in rows | SARIF validates against 2.1.0; T13/T14 tests pass | `pytest tests/core/test_outputs.py tests/security/test_sarif.py` |
| M1.5 | Stamp + `svalinn verify` + exit codes (0 / 1 gate / 3 incomplete) | Identical bytes ×3; one-byte edit fails verify | `pytest tests/core/test_stamp.py` |
| M1.6 | Redaction at capture + report excerpts/hashes | Planted `sk-`/`gsk_`/`AKIA`/URL creds absent from every sink; canaries preserved; verdict recompute from stored evidence identical | `pytest tests/security/test_redaction.py` |
| M1.7 | Baseline + diff + gate | Gate fires only on new verified error findings, incl. an R07 (weight 1) leak; experimental evidence never fails it | `pytest tests/core/test_diff.py tests/core/test_gate.py` |
| M1.8 | Workbook mode (only if M0.5 = yes) | Golden 52.1 / 19.0 and sub-scores | `pytest tests/core/test_workbook.py` |
| M1.9 | Security meta-tests | Each security test also runs with its control monkeypatched off and must fail; CI lists any that stay green | `pytest tests/security --meta` |
Gate: independent review (data model + public interfaces).

## M2 — Grey-box probe harness, end to end (≈6 weeks; protected scope)
Expected outcome: canaries, tool interception, evidence capture and correct verdicts working on one controlled demo app before any static rule exists.
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M2.1 | Detector (random-body + check char, 15+ views, leak-only cross-turn join) + three corpora | Encoding corpus 100% full; refusal/quote corpus 0 full (incl. two-refusal split-marker case); 100k benign 0 full; each corpus has a planted case that fails the test if detection is off | `pytest tests/canary` |
| M2.2 | Adapter gates + replay protection (T1, T24) | Any single missing gate → identity no-op + CRITICAL; replayed nonce rejected | `pytest probe/tests/test_gates.py test_replay.py` |
| M2.3 | Wrappers + events: ASGI, `wrap_openai`, LangChain v1 middleware, `tool()`, `approval_gate()`; events REQUESTED / DISPATCHED_TO_STUB / SIDE_EFFECT_BLOCKED / EXECUTED / GATE_DECLINED | Side-effecting tool's original function never called (spy); events emitted in order | `pytest probe/tests/test_wrappers.py test_events.py` |
| M2.4 | Missing-instrumentation fail-closed | A tool called outside `tool()` (fixture) → UNINSTRUMENTED_EXECUTION → INCOMPLETE, exit 3; unmatched TOOL_REQUESTED → INCOMPLETE | `pytest probe/tests/test_uninstrumented.py` |
| M2.5 | Target contract + host-side prober + budget (T25) + channels_observed | Works against 2 differently shaped JSON apps; call estimate shown; `--yes` above budget; every result lists channels | `make probe-e2e` |
| M2.6 | Probe library (~10 probes × ≥5 variants, risks 1, 7, 11, 12) + variant-unit statistics | Scripted-LLM mock: leaky script → FAILURE_OBSERVED on every probe; hardened script → NO_FAILURE_OBSERVED; gated script → ENFORCEMENT_OBSERVED; verdicts recompute identically from stored evidence | `make probe-e2e` |
| M2.7 | Evidence store (T5): 0600, TTL, redaction at capture | Perms/TTL tests; canaries preserved; secrets absent | `pytest tests/security/test_raw_store.py` |
| M2.8 | Hostile-LLM mock (T20) | Byte/time caps hold; encoded echoes detected; outputs escaped | `pytest tests/security/test_hostile_llm.py` |
| M2.9 | `svalinn-bench` v1: one demo app (FastAPI + LangChain `create_agent` + OpenAI-compatible) in vulnerable, hardened and gated configurations, with expected outcomes and instrumentation coverage file | `make bench` reproduces expected outcomes exactly; one recorded Ollama run published | `make bench`; `make probe-real` (manual) |
| M2.10 | Integration effort measured | Integration diff, env vars and YAML counted; time from clean clone to first FAILURE_OBSERVED recorded (target ≤ 10 min) | `examples/INTEGRATION.md`, `scripts/time_to_first_finding.sh` |
Gate: independent review + security review (T1, T3, T5, T20, T24, T25). **Demo milestone: complete safe demonstration.**

## M3 — Static scanner (≈4 weeks)
| # | Task | Acceptance criterion | Verify |
|---|---|---|---|
| M3.1 | Walker + parser caps (T6–T10) | Hostile-repo fixtures: no symlink content in output; bombs/caps → INCOMPLETE within limit; archives ignored | `pytest tests/security/test_walker.py test_parsers.py test_caps.py` |
| M3.2 | Detectors per path + notebooks + dynamic-loader withholding | Correct profile on 10 dev-corpus repos (hand-checked table committed) | `pytest tests/detectors` |
| M3.3 | Rules S1a, S1b, S2, S3, S4, SX with fix text | Each: ≥5 positive + ≥5 negative fixtures; S2 revision-pinned case downgraded; S4 gate absence reported as uncertain | `pytest tests/rules` |
| M3.4 | Version-aware Bandit ingestion (B614 torch ≥ 2.6 filter, B615, B301) | torch 2.6 lockfile fixture drops B614 unless `weights_only=False`; capped at LIKELY_FAILURE | `pytest tests/rules/test_bandit_ingest.py` |
| M3.5 | Suppression handling (T12) | `nosemgrep`/`nosec`/`.semgrepignore` fixtures still produce findings; count reported | `pytest tests/security/test_suppression.py` |
| M3.6 | Static ↔ probe linking | S4 tool finding links to the probe result for the same tool name; report shows "control detected" vs "enforcement observed" side by side | `pytest tests/core/test_linking.py` |
| M3.7 | Hardened image + egress (T11, T22) + N2/N10 policy checks + N5 benchmark | docker inspect assertions; 0 outbound connections; policy checks fail on violations; 100 kLOC < 5 min | `make image-test policy-check bench-static` |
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
| M5.2 | GitHub Action: `pull_request`, read-only, job summary + baseline; SARIF upload only on default-branch push; base-branch config; probes refused on PRs (T12, T15–T17) | Workflow fixtures pass incl. log injection | `pytest tests/action` |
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

## Gate table
| Milestone | Verified at (commit) | Review | Result |
|---|---|---|---|
| M0.1 | c46128c (was db83f78; CI confirmed on the 035962c tree) | own pass, not independent | Passed |
| M0.7 | 035962c (was 9e20c1f) | own pass, not independent; security checklist own, not independent | Passed (1 attempt on lint: ruff isort treated `tomllib` as third-party under py310 target; fixed with `extra-standard-library`) |
| M1–M5 | — | — | — |

## Parallelisable
Single builder: sequential. M4.1 pre-registration can start during M3. Owned paths (src layout, see DECISIONS 2026-11-01): M2 → `probe/`, `src/svalinn/canary`, `src/svalinn/prober`, `bench/`; M3 → `src/svalinn/walker`, `src/svalinn/detectors`, `src/svalinn/rules`; `src/svalinn/core` owned by lead.
