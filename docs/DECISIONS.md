# Build decisions

The planning decisions (scope, status model, rules, threat model) live in the Svalinn project plan (`svalinn-plan/DECISIONS.md`). This file logs decisions made while building, starting with M0.

Format: date · decision · reason · reversible?

- 2026-11-01 · Single repo holding two packages: `svalinn` (scanner, root `pyproject.toml`) and `svalinn-probe` (adapter, `probe/pyproject.toml`). · The adapter ships to user apps with zero dependencies and must never import the scanner (enforced by `probe/tests/test_import.py`); one repo keeps the protocol in sync. · Reversible.
- 2026-11-01 · `src/` layout: the plan's owned paths map as `svalinn/core` → `src/svalinn/core`, `svalinn/canary` → `src/svalinn/canary`, and so on; `probe/` → `probe/src/svalinn_probe`. · Tests run against the installed package, not the working directory. · Reversible.
- 2026-11-01 · `svalinn` requires Python ≥ 3.11; `svalinn-probe` requires ≥ 3.10 (target apps may run 3.10). CI tests the probe on 3.10 and the scanner on 3.11–3.13. · Per REQUIREMENTS Assumptions and ARCHITECTURE §7. · Reversible.
- 2026-11-01 · Unbuilt CLI commands exit 3 (INCOMPLETE) and name their milestone. · Fail-closed (N4): a CI job wired up early can never pass by accident. · Reversible once commands exist.
- 2026-11-01 · CI actions pinned by commit SHA (`actions/checkout` v7.0.1 `3d3c42e5…`, `actions/setup-python` v7.1.0 `6d4fd22b…`), `permissions: contents: read`, `persist-credentials: false`. · Same pattern the plan requires for the published Action (T16, T23). · Reversible.
