# Progress

Last updated: 2026-11-03 (after the independent reviews).

## Done
- Planning (rev 4), Checkpoint A passed 2026-10-31.
- M0.1 scaffold: two packages, CLI stubs failing closed, ruff + mypy strict + pytest, CI workflow. CI green on GitHub (run 41274902991).
- M0.7 repository structure + README: plan state in `docs/peakskill/`, contributor docs, issue/PR templates, Dependabot, dependency allow-list test. Gate passed at 035962c (was 9e20c1f before the author rewrite).
- M0.6 labelling plan (single-labeller fallback, recorded during planning).
- M0.4 tool facts (PR #1, gate at 66b10d6): `make facts` harness, F1–F8 checked. Facts Confirmed 2 / Different 6 / Could not check 0 (sub-checks 40 / 14 / 0). Results: `facts/M0.4-results.md`.

- M1 core engine, pass 1 (draft PR #2, branch `peakskill/m1-core-engine`): evidence schema and hashing, stub register, resolver, applicability, report, JSON/SARIF/terminal/summary outputs, stamp and `verify`, redaction, baseline/`diff`/gate, fail-closed CLI, security meta-tests and CI job `meta`, hand-written example. B1-B12 recorded in TASKS (11 Verified, B4 Partially verified: GitHub UI rendering not checked).

## In progress
- M1 gate passed at `79d2a2c` (PR #3, awaiting Suchit's merge). Design review: blocker D1 and majors D2-D5 fixed. Security review: Mediums and Lows fixed, S13 kept by design, S1 High accepted by Suchit as residual risk (M5.2 + v0.2). Re-check of the fixes found N1-N3, fixed with tests. PR #2 (pass 1) was merged before the reviews, so `main` lacks these fixes until PR #3 is merged.
- M0.2 licences: Apache-2.0 and CC BY-SA 4.0 texts in place; NOTICE source list waits on M0.3 and M0.5.

## Next
1. Suchit merges PR #3 (review fixes).
2. Suchit: answer the other M1 questions under Blockers before M2 starts.
3. M0.3 register YAML (needs the workbook export re-attached).
4. M0.5 course permission (Suchit).

## Plan changes from M0.4 (DECISIONS 2026-11-01, "M0.4 tool facts")
1. Semgrep gets an explicit, pre-filtered, size-checked file list, never a directory; any JSON `errors` entry → INCOMPLETE (M3.1, M3.5).
2. Bandit gets `--ini <svalinn.bandit>` so an in-repo `.bandit` can't suppress findings or abort the scan (M3.4, M3.5).
3. B614 is downgraded to note on torch ≥ 2.6, never dropped; `pickle_module=` and `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD` block the downgrade (M3.4).
4. LangChain middleware: TOOL_REQUESTED from `wrap_model_call`; async wrap hooks required; GATE_DECLINED derived after a `reject` resume (M2.3, M2.10).
5. `wrap_openai` rebinds `with_raw_response`; guide uses `ChatOpenAI(client=, async_client=)`, never `root_client=` alone (M2.3, M2.10).
6. tmpfs is charged to `--memory`: size the cap for both; exit 137 → INCOMPLETE (M3.7).
7. SARIF escapes `[` `]` in `message.text` (M1.4).

## Blockers
- M0.3: workbook export not in the repo.
- Questions for Suchit from M1 (each assumed and logged in DECISIONS, "M1 core engine"; none blocks merging M1, all should be settled before M2 emits evidence):
  1. STALE ranks between LIKELY_FAILURE and NOT_ASSESSED, and FEATURE_NOT_DETECTED applies only when a risk has no other current evidence (goal item 2). *Recommendation: accept.*
  2. Evidence sub-fields added beyond ARCHITECTURE §2 (`tool.rule_id`, `message`, `excerpt`, `location`, `coverage`, `suppression`, `subject.dirty`) and the evidence-file wrapper with `incomplete` markers. *Recommendation: accept; M2/M3 need them.*
  3. The maturity cap lowers only FAILURE_OBSERVED (as the plan says). Should experimental evidence also be barred from the "good" statuses (CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED, FEATURE_NOT_DETECTED)? *Recommendation: yes, cap them to NOT_ASSESSED in M2 before any experimental probe exists; changes the resolver hash.*
  4. Known redaction gaps after the review fixes (random tokens with fewer than 2 digits or 2 capitals and no provider prefix, 40/64-hex secrets, unlisted formats). *Recommendation: accept for v0.1; revisit with M2.7's raw store.*
  5. ~~S1~~ **Answered 2026-11-03: accepted as M1 residual risk** (M5.2 trusted-ref baseline, v0.2 signing). Original question: **S1 (High): baselines and reports are integrity-checked, not authenticated** (unkeyed digest and stamp; goal item 8 makes local reports unsigned). Whoever can write the baseline can make the gate pass. *Recommendation: accept as M1 residual risk, with M5.2 taking the baseline only from a trusted ref (never the PR tree) and v0.2 signing it.* Only you can accept a High; until then the M1 gate stays open.
  6. ~~Follow-up PR~~ **Answered 2026-11-03: allowed (PR #3).** Original question: **Follow-up PR.** PR #2 was merged at `ecfee72` before the reviews; `main` lacks the blocker fix (D1) and the security fixes. HANDOVER allows one PR per assignment. *Recommendation: allow one follow-up PR from `peakskill/m1-core-engine` (7 commits, `6683e87`..`f5d530a`) so CI runs on the fixes.*
  7. Resolver v2 readings (D4, D6, D7): `STATIC_H`/`POLICY_H × CONTROL_ABSENT` → LIKELY_FAILURE, `POLICY_H × CONTROL_DETECTED` → CONTROL_DETECTED, NA_CLAIM only from POLICY_H, experimental detectors don't decide applicability; all interpreted combinations listed in `INTERPRETED` in `tests/core/test_resolver.py`. *Recommendation: accept.*
- M0.5: waiting on the course's answer.

## Follow-ups for Suchit (repo settings, not code)
- Enable private vulnerability reporting (Settings → Code security) so the SECURITY.md and issue-template link work.
- Repo name `Savlinn` vs product `Svalinn`: rename or confirm.
- Optional: branch protection on `main` requiring the 4 CI jobs.

## Verified / untested summary
| Item | State |
|---|---|
| M0.1 skeleton checks | Verified (CI) |
| M0.7 (a)–(f) | Verified |
| M0.4 A1–A6 | Verified (TASKS acceptance checklist) |
| M0.4 F7.1–F7.3 GitHub UI rendering / real fork PR | Checked against docs source only; runtime check owned by M1.4, M5.2 |
| M0.2 NOTICE sources | Untested (not written yet; F8 licence table ready) |
| M1 B1-B3, B5-B12 | Verified (TASKS acceptance checklist) |
| M1 B4 | Partially verified (schema-valid and escaped; GitHub UI rendering not checked) |
| M1 B13 reviews | Verified (both independent reviews and a re-check done; S1 accepted residual; N1-N3 fixes verified by own tests only) |
| Everything from M2 on | Untested |
