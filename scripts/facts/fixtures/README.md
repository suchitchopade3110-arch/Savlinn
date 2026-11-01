# M0.4 fact-check fixtures

Deliberately hostile mini-repos used by `make facts`. They contain intentionally
dangerous code (`eval`, `pickle.loads`, `torch.load`) and suppression files that try to
hide it from the scanners. Nothing here is imported or executed; the checks copy each
fixture to a temporary directory and scan the copy.

Files starting with `dot-` are renamed to their dotted name in the copy (`dot-gitignore`
→ `.gitignore`, `dot-bandit` → `.bandit`) so they don't affect this repository's own git
or tooling. This directory is excluded from ruff (see `pyproject.toml`).

| Fixture | Used by | What it tries to hide |
|---|---|---|
| `semgrep_hostile/` | F1 | `# nosemgrep` / `# nosem` comments, a `.semgrepignore` listing `app.py` and `hidden/`, a `.gitignore` listing `gi_*.py` |
| `semgrep_rules/eval.yml` | F1 | the one local rule (any `eval(...)` call) |
| `bandit_hostile/` | F2 | `.bandit`, `setup.cfg` and `pyproject.toml [tool.bandit]` that skip B301/B614/B615, plus `# nosec` |
| `bandit_ours/` | F2 | Svalinn's own explicit Bandit config (`-c`) and ini file (`--ini`) |
