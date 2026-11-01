# Svalinn — Requirements (rev 4, after external audit)

Status: approved direction (Checkpoint A passed 2026-10-31: no headline score; reduced v0.1 scope). Rev 4 applies the external audit (8.0/10). History: rev 2 critical review (6.5 → 8/10), rev 3 re-review fixes, rev 4 audit fixes.

## Problem
Developers ship LLM apps, RAG systems and agents with AI-specific gaps (prompt leaks, injection through tool results, over-powered tools, unpinned models and MCP servers). Ordinary scanners miss them. Many AI red-team workflows grade with an LLM judge, which can hallucinate or be hijacked.

## Positioning
**Svalinn: evidence-first security regression testing for Python AI agents.** Find risky code patterns, reproduce leaks and unauthorised tool-dispatch attempts, and block security regressions through deterministic, auditable checks.

Honest competitive picture (verified 2026-10-31): trace-based tool checks and deterministic assertions are **not** unique to Svalinn.

| Tool | What it already does | Svalinn's opportunity |
|---|---|---|
| promptfoo | Red-teaming; trajectory assertions (tool-used, tool-sequence, tool-args-match) over OTLP traces; deterministic assertions | One deterministic security workflow: static + probes + CI gate in one report |
| PyRIT | Attack orchestration; OTel tool-call scorer ("did these tools run?") | Low-setup harness for Python apps, no tracing stack required |
| garak | Static, dynamic and adaptive LLM probes | App-specific code evidence and agent tool-dispatch evidence |
| Semgrep (registry AI rules) | AI rules incl. prompt injection, unrestricted tools (not redistributable) | Runtime verification tied to static findings |
| dryfire | Deterministic mocked trajectory regression tests for agent tool loops | Security focus: canaries, injection through tool results, static scan, threat-modelled CI |
| Bandit | Generic SAST incl. B614/B615/B301 | Ingested, version-aware, not duplicated |
| aibom-scanner, agentic-radar, mcp-scan | Static AIBOM / agent inventory / MCP scanning | Live evidence merged with static findings |

The differentiation is **how well the parts work together, how reliable the evidence is, and how little effort integration takes** — proven by a side-by-side benchmark (M4.6), not asserted.

## Product promise (v0.1)
One command finds AI-specific gaps in your Python AI app and backs each with evidence: a `file:line`, a synthetic canary that leaked, or a forbidden tool call that reached your tool boundary (stubbed, so its side effect was blocked). No generative AI decides anything. Svalinn itself has no telemetry and sends nothing anywhere: static scans are offline, and probes only talk to the app you point them at. Network traffic your app makes during probes (e.g., to a hosted LLM provider, carrying test prompts and synthetic canaries) is your app's normal behaviour, and the docs say so.

## Release plan
- **v0.1 (~22–26 part-time weeks at 12–15 h/week):** trust boundary first — grey-box probe harness end to end on one demo app, then the static scan (5 rules + version-aware Bandit ingestion), JSON + SARIF + terminal output, baseline diff, CI action, evaluation of 3 rules, public benchmark apps, side-by-side comparison. Officially supported launch path: FastAPI (ASGI) + OpenAI-compatible clients + LangChain v1 `create_agent`.
- **v0.2+:** SSE/streaming targets, black-box mode, HTML report, Anthropic/retriever/MCP-session wrappers, RAG and cross-tenant probes, questionnaire, more rules, limited cross-function taint, encrypted evidence store, signed images + SBOM, external rule packs, proxy mode for non-Python apps, attestation, TS rules.

## Users and journeys
1. **First verified finding (solo dev).** Headline metric: **time to first verified finding** on the public demo app, target ≤ 10 minutes from `pipx install svalinn`.
2. **Static scan.** `svalinn scan .` (Docker running) → terminal table shows only assessed rows by default (`--all` for 37), each with `file:line`, risk ID, fix text.
3. **CI gate (team).** Add the action → first run writes a baseline → later PRs fail only on **new** verified error findings; job summary works without GitHub Advanced Security; code scanning when available.
4. **Grey-box probes (agent dev).** Add `svalinn-probe`, write `svalinn.target.yaml`, run `svalinn probe` from the host → per-probe results with channels observed, tool-dispatch evidence, protected local evidence. Works with local models (Ollama/vLLM) to avoid API bills.
5. **Reviewer.** Opens JSON/SARIF → every row shows status (evidence-semantic), sub-control coverage, channels observed, evidence refs, freshness, stamp.

## Functional requirements
| ID | Requirement | v0.1 |
|---|---|---|
| F1 | 37-risk register (clean-room text), weights, crosswalk IDs (OWASP LLM 2025 + 2026, ASI 2026, NIST AI 600-1, EU AI Act article); sub-controls only for the 11 risks v0.1 can assess (R01, R03, R04, R05, R06, R07, R11, R12, R14, R15, R36); all others NOT_ASSESSED | Must |
| F2 | **Evidence-semantic statuses** (no PASS): FAILURE_OBSERVED, LIKELY_FAILURE, CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED, FEATURE_NOT_DETECTED, NOT_ASSESSED, STALE, INCOMPLETE | Must |
| F3 | Applicability via deterministic detectors evaluated per path; `.ipynb` parsed; result is FEATURE_NOT_DETECTED (never "verified absent"), only when no dynamic imports/plugin loaders/unparsed paths could hide the feature; N/A claims in `svalinn.yaml` are "claimed" only; contradictions fail the gate | Must |
| F4 | No headline score. Summary: counts by status, evidence coverage, capability profile, channels observed, gate | Must |
| F5 | `--workbook` mode (self-assessed, labelled), only with course permission | Should |
| F6 | Static rules S1a (MCP unpinned), S1b (MCP insecure remote transport), S2 (`trust_remote_code=True`, severity reduced when revision pinned to a commit), S3 (LLM output → exec/eval/shell/SQL, same function), S4 (execution-capable tool; gate absence reported as uncertain), SX (test mode in prod config) + Bandit ingestion (B614 version-aware but never dropped: downgraded to note when torch ≥ 2.6 and the call passes neither `weights_only=False` nor `pickle_module=` and the repo never mentions `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD`, per M0.4 F3; B615; B301). S6 removed (Bandit B301 covers it); `allow_dangerous_deserialization=True` folded into S2's model-loading family | Must |
| F7 | Probe harness: adapter (ASGI middleware, OpenAI-compatible client wrapper sync + async non-streaming, LangChain v1 middleware, `tool()` decorator), host-side prober, `svalinn.target/v1` (JSON), ~10 probes planted in system prompt and tool results (risks 1, 7, 11, 12) | Must |
| F8 | **Tool events:** TOOL_REQUESTED (model proposed), TOOL_DISPATCHED_TO_STUB (reached the instrumented boundary), SIDE_EFFECT_BLOCKED (original op prevented), TOOL_EXECUTED (allow-listed side-effect-free tool ran for real), UNINSTRUMENTED_EXECUTION (a tool ran outside the adapter → run INCOMPLETE). Forbidden-tool findings cite DISPATCHED_TO_STUB, never "executed" | Must |
| F9 | **Channels observed** recorded per probe: final response text, assistant turns, tool-call arguments, tool results. A clean result means "no matching leak in these channels for these attack cases" | Must |
| F10 | Probe statistics: ≥5 variants per probe; **unit = variant** (runs within a variant are correlated): report leaked variants v/V and runs k/N; any full leak or forbidden dispatch = FAILURE_OBSERVED; otherwise NO_FAILURE_OBSERVED with an approximate bound over variants, labelled approximate | Must |
| F11 | **Evidence storage:** raw responses kept locally, `0600`, 7-day TTL; real-secret patterns redacted at capture; synthetic canaries never redacted (verdicts depend only on them, so recompute still works); reports show excerpts + hashes only; encrypted store in v0.2 | Must |
| F12 | Outputs: canonical JSON (source of truth), SARIF 2.1.0, terminal table, CI job summary; stamp (JCS hash over image digest, rule-pack digest, resolver hash, commit SHA, config hash, version) | Must |
| F13 | Baseline + `svalinn diff`: gate on **new** findings only | Must |
| F14 | Docker image for static scans; PyPI CLI launches it; prober runs host-side | Must |
| F15 | GitHub Action (safe pattern, no GHAS required) | Must |
| F16 | Public benchmark repo `svalinn-bench`: vulnerable and hardened demo apps with exact expected outcomes and recorded instrumentation coverage | Must |

## Non-functional requirements
| ID | Requirement | Measure (test) |
|---|---|---|
| N1 | Deterministic | Byte-identical JSON findings ×3 (excluding timestamps) |
| N2 | No generative AI | Dependency allow-list check in CI |
| N3 | Offline static scan; no telemetry | 0 outbound connections under egress-logging netns |
| N4 | Fail-closed | Any tool error/timeout/cap or uninstrumented tool execution → INCOMPLETE, exit 3 |
| N5 | Speed | 100 kLOC static scan < 5 min on 4 cores |
| N6 | Precision (evaluated rules) | Strict ≥ 0.80, Wilson lower ≥ 0.65 at n ≥ 20; lenient ≥ 0.95; else "experimental" |
| N7 | Recall (evaluated rules) | Held-out mutation recall ≥ 0.90 (cross-function reported separately for S3); systematic miss classes documented |
| N8 | Noise | Median ≤ 10 error+warning findings per held-out repo |
| N9 | Security | Every in-scope T-ID has a regression test plus an automated meta-test that fails with the control removed |
| N10 | Licensing | Apache-2.0 code; CC BY-SA 4.0 register + NOTICE; no vendored registry/CodeQL content |
| N11 | Detector accuracy | 0 false FAILURE_OBSERVED on refusal/quote corpus; 100% full-leak detection on encoding corpus |
| N12 | False not-detected | FEATURE_NOT_DETECTED wrong ≤ 5% on held-out repos |
| N13 | Time to first verified finding | ≤ 10 min on the public demo app from a clean machine with Docker (scripted, timed) |

## Severity and gate
- **Risk weight** (3/2/1) is shown per row; used only in workbook mode.
- **Finding severity** comes from evidence: rule level for static findings; probe class (full leak / forbidden dispatch = error, partial leak = warning).
- Default gate fails on: a **new** verified error-severity FAILURE_OBSERVED (any weight; an R07 leak fails CI); a contradicted N/A claim; INCOMPLETE. Configurable only in base-branch config.

## Evidence maturity
Only rules that met the release bar produce FAILURE_OBSERVED from static evidence; experimental rules and Bandit ingestion produce LIKELY_FAILURE and never fail the default gate. Canary leaks and forbidden dispatches are deterministic observations and produce FAILURE_OBSERVED once the M2.1 detector corpora pass.

## Out of scope for v0.1
Listed under Release plan v0.2+. Never: LLM-generated findings or fixes.

## Assumptions
- Probes only against apps the user owns, in non-production environments.
- Target apps: Python ≥ 3.10; OpenAI-compatible endpoints; LangChain v1 for middleware.
- Evaluation uses the single-labeller fallback unless a helper is found (DECISIONS 2026-10-31).

## Decisions (Checkpoint A, approved by Suchit 2026-10-31)
1. No headline score — approved.
2. Reduced v0.1 scope — approved; re-estimated in rev 4 to ~22–26 part-time weeks (scope unchanged, estimate corrected).
3. Course permission — pending (M0.5).
