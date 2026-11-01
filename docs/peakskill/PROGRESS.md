# Progress

Last updated: 2026-11-01.

## Done
- Planning (rev 4), Checkpoint A passed 2026-10-31.
- M0.1 scaffold: two packages, CLI stubs failing closed, ruff + mypy strict + pytest, CI workflow. CI green on GitHub (run 41274902991).
- M0.7 repository structure + README: plan state in `docs/peakskill/`, contributor docs, issue/PR templates, Dependabot, dependency allow-list test. Gate passed at 035962c (was 9e20c1f before the author rewrite).
- M0.6 labelling plan (single-labeller fallback, recorded during planning).
- M0.4 tool facts (PR #1, gate at 66b10d6): `make facts` harness, F1–F8 checked. Facts Confirmed 2 / Different 6 / Could not check 0 (sub-checks 40 / 14 / 0). Results: `facts/M0.4-results.md`.

## In progress
- M0.2 licences: Apache-2.0 and CC BY-SA 4.0 texts in place; NOTICE source list waits on M0.3 and M0.5.

## Next
1. **M1 core engine** on a stub register: goal `goals/M1-core-engine.md`, handed over via `HANDOVER.md` (branch `peakskill/m1-core-engine`).
2. Suchit: confirm or override the two status placements assumed in the M1 goal (STALE rank; FEATURE_NOT_DETECTED only without other evidence).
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
| Everything from M1 on | Untested |
