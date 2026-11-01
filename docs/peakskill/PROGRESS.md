# Progress

Last updated: 2026-11-01.

## Done
- Planning (rev 4), Checkpoint A passed 2026-10-31.
- M0.1 scaffold: two packages, CLI stubs failing closed, ruff + mypy strict + pytest, CI workflow. Verified locally (`make check`); CI on GitHub pending first push.

## In progress
- M0.7 repository structure + README. Acceptance criteria (a)–(f) in `TASKS.md`.
- M0.2 licences: Apache-2.0 and CC BY-SA 4.0 texts in place; NOTICE source list waits on M0.3 and M0.5.

## Next
1. M0.3 register YAML (needs the workbook export re-attached).
2. M0.4 tool-fact checks (Semgrep CE flags, Bandit config loading, LangChain v1 middleware hooks, `ChatOpenAI` with a wrapped client).
3. M0.5 course permission (Suchit).

## Blockers
- None for M0.7. M0.3 is blocked on the workbook export; M0.5 on the course's answer.

## Verified / untested summary
| Item | State |
|---|---|
| M0.1 skeleton checks | Partially verified (local only) |
| M0.7 (a)–(f) | In progress |
| Everything from M1 on | Untested |
