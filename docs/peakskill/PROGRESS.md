# Progress

Last updated: 2026-11-01.

## Done
- Planning (rev 4), Checkpoint A passed 2026-10-31.
- M0.1 scaffold: two packages, CLI stubs failing closed, ruff + mypy strict + pytest, CI workflow. CI green on GitHub (run 41274902991).
- M0.7 repository structure + README: plan state in `docs/peakskill/`, contributor docs, issue/PR templates, Dependabot, dependency allow-list test. Gate passed at 035962c (was 9e20c1f before the author rewrite).
- M0.6 labelling plan (single-labeller fallback, recorded during planning).

## In progress
- M0.2 licences: Apache-2.0 and CC BY-SA 4.0 texts in place; NOTICE source list waits on M0.3 and M0.5.

## Next
1. M0.4 tool-fact checks (Semgrep CE flags and ignore files, Bandit config loading, tmpfs/`--memory`, LangChain v1 middleware hooks, `ChatOpenAI` with a wrapped client). Not blocked.
2. M0.3 register YAML (needs the workbook export re-attached).
3. M0.5 course permission (Suchit).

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
| M0.2 NOTICE sources | Untested (not written yet) |
| Everything from M1 on | Untested |
