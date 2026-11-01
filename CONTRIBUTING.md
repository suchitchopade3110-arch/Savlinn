# Contributing to Svalinn

Svalinn is pre-alpha and built milestone by milestone. The plan, its acceptance criteria and every decision live in [`docs/peakskill/`](docs/peakskill/). Read `TASKS.md` (Status block) before starting anything.

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
make install   # editable installs of svalinn and svalinn-probe, plus ruff, mypy and pytest
make check     # ruff lint + format check, mypy --strict, pytest
```

Python 3.11+ is needed to develop. The `svalinn-probe` adapter itself supports 3.10.

## Rules that are not up for negotiation

These come from the requirements. A PR that breaks one will not be merged, however useful it is otherwise.

1. **No generative AI in the decision path.** No LLM decides, scores, explains or fixes a finding. New runtime dependencies must be added to the allow-list in `tests/test_policy.py` in the same PR.
2. **Fail closed.** Any error, timeout, cap or uninstrumented tool call ends in `INCOMPLETE` (exit 3), never in a pass.
3. **Statuses say only what was observed.** There is no `PASS`. Don't add one, and don't word output as if something was proved safe.
4. **Every security control gets two tests**: a regression test, and a meta-test showing the regression test fails when the control is switched off. The threat IDs (T1–T26) are in `docs/peakskill/SECURITY-REVIEW.md`.
5. **`svalinn-probe` stays dependency-free and never imports `svalinn`.** Tests enforce both.
6. **Clean-room rules only.** Don't copy Semgrep registry rules or CodeQL queries; their licences forbid redistribution.
7. **No secrets anywhere**: not in code, fixtures, logs or commits. Use synthetic canaries and environment variables.

## How work is organised

- Each change belongs to one task row in `docs/peakskill/TASKS.md` (for example `M2.3`). Say which one in the PR.
- Write the acceptance criterion first, then the test, then the code.
- Tests mirror the package layout: `tests/core/`, `tests/canary/`, `tests/security/`, and so on. Adapter tests go in `probe/tests/`.
- A milestone is finished when its gate in `TASKS.md` passes: tests and regression checks green, review done where marked, evidence recorded, state files updated.
- Log decisions in `docs/peakskill/DECISIONS.md` as `date · decision · reason · reversible?`.

## Commits and pull requests

- Keep commits small, and start the subject with the task ID (`M1.2: resolver worst-wins order`).
- CI must be green. Never weaken a test to make it pass.
- Fill in the PR template checklist.

## Reporting problems

- Wrong finding, missed finding or wrong status: open a **Finding accuracy** issue. These reports are how the precision and recall numbers get better.
- Security vulnerabilities in Svalinn itself: see [SECURITY.md](SECURITY.md). Never in a public issue.

## Licence

By contributing you agree that code is licensed under Apache-2.0 and changes under `register/` under CC BY-SA 4.0.
