# Svalinn — notes for coding agents

- Plan and state: `docs/peakskill/` (source of truth). Read `TASKS.md` Status block, `PROGRESS.md` and `DECISIONS.md` before working; update them after each task.
- Setup: `make install` in a venv (Python 3.11+). Checks: `make check` (ruff lint + format, mypy --strict, pytest).
- Layout: `src/svalinn/<area>` (core, canary, prober, walker, detectors, rules); adapter in `probe/src/svalinn_probe`; tests in `tests/<area>/` and `probe/tests/`.
- Invariants (each enforced by a test or a gate):
  - No generative AI in the decision path; runtime deps must be on the allow-list in `tests/test_policy.py`.
  - Fail closed: errors, caps and unbuilt commands exit 3 (INCOMPLETE). Never a pass by default.
  - No status named PASS.
  - `svalinn-probe` has zero dependencies and never imports `svalinn`.
  - Every security control gets a regression test plus a meta-test that fails with the control removed.
- `docs/peakskill/spikes/` is reference code, excluded from lint and type checks.
- Repo is named `savlinn` on GitHub; the product, CLI and packages are `svalinn`.
