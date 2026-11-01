# Svalinn — project overview

Last updated: 2026-11-01. Status: **building. M0 (Foundations) in progress.** See `TASKS.md` Status block and `PROGRESS.md`.

## What Svalinn is
Evidence-first security regression testing for Python AI agents. A free, self-hosted (Docker) scanner that finds AI-specific gaps in an app and backs each finding with evidence: a `file:line`, a synthetic canary that leaked, or a forbidden tool call that reached the tool boundary (stubbed, side effect blocked). No generative AI decides anything; Svalinn has no telemetry.

Origin: a course workbook of 37 AI risks, now called the **Svalinn Risk Register** (built from OWASP LLM Top 10 2025, OWASP Agentic Top 10 2026, NIST AI RMF / AI 600-1, MIT AI Risk Repository, EU AI Act, frontier-lab policies). The workbook's 0–100 weighted index is **not** the v0.1 headline; it survives only as an optional, labelled `--workbook` mode.

## Plan and state files (this folder)
| File | What it holds |
|---|---|
| `REQUIREMENTS.md` | Problem, positioning vs competitors, v0.1 scope, F1–F16 / N1–N13, gate rules (rev 4) |
| `ARCHITECTURE.md` | Repo layout (§0), components, evidence-semantic status model, detectors, static rules, probe harness (rev 4) |
| `TASKS.md` | Status block, milestones M0–M5 with acceptance criteria and verify commands, acceptance checklist, gate table |
| `PROGRESS.md` | Done / in progress / next / blockers |
| `SECURITY-REVIEW.md` | Threat model T1–T26, v0.1 traceability table, release blockers, build-time gate log |
| `DECISIONS.md` | Every decision with date and reason, incl. Suchit's approvals and build decisions |
| `spikes/canary_detect.py` | Detector prototype (10/10 encoded leaks caught; known gaps fixed in spec, to implement in M2.1) |
| `spikes/workbook_verify.py` | Recomputes the workbook scores (52.1 chatbot, 19.0 coding agent) from the workbook export; basis for M1.8 golden tests |

This folder is the source of truth (DECISIONS 2026-11-01). The claude.ai project "Savlinn" holds a rev 4 snapshot under `svalinn-plan/`.

## Related artifacts (claude.ai, private)
- Build plan doc (rev 4): https://claude.ai/artifact/NKKTrfeVPP7T71F5xEVRqW
- Research report (prior art, static/dynamic techniques, licensing): https://claude.ai/artifact/Hg5yEQNpCJ14s2dMuj1dES
- Product brief (motive, audience, why devs should use it): https://claude.ai/artifact/UHfrWN388WFfWzzmtAfMVH

## Key decisions (summary; full list in DECISIONS.md)
- Name: Svalinn. GitHub repo is `savlinn` (likely typo, open question).
- No generative AI in the decision path; self-hosted only; audience = developers.
- No headline score in v0.1. Statuses say only what was observed; there is no PASS.
- Reduced v0.1 scope; ~22–26 part-time weeks at 12–15 h/week.
- Harness first (M2), then static scanner (M3); complete safe demo ~week 10.
- Static rules v0.1: S1a, S1b, S2, S3, S4, SX + version-aware Bandit ingestion.
- Evaluation: S1a, S2, S4 at n ≥ 20; single-labeller fallback; side-by-side benchmark vs garak and promptfoo.
- Licensing: code Apache-2.0; register data CC BY-SA 4.0 + NOTICE.

## Review history
- Original plan: 6/10 (Claude critique).
- Critical reviewer: 6.5/10 → 8/10 after rev 2–3 fixes.
- External audit: 8.0/10 plan, 9.0/10 potential → rev 4 applied.

## Open items
1. Course permission for the register text and workbook weights (M0.5). If refused: clean-room register citing IDs only; drop workbook mode.
2. Claim the `svalinn` name on PyPI (unverified whether free).
3. Find a helper to re-label a 30% evaluation sample (optional).
4. Re-attach the workbook export for M0.3 and M1.8; it is not stored in the repo.
5. Repo name `Savlinn` vs product `Svalinn`: rename the repo or confirm it is intended.
6. The claude.ai project description still says "gives it a score you can trust" (outdated).

## How to resume
Read `TASKS.md` (Status block), `PROGRESS.md` and `DECISIONS.md`, verify them against `git log`, then continue the current milestone. Milestone gates require tests, an independent review where marked, and the security meta-tests (M1.9).
