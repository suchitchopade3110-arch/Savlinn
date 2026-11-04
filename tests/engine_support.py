"""Helpers for the static-engine tests: build a repository in ``tmp_path`` and scan it."""

from __future__ import annotations

import os
from pathlib import Path

from svalinn.engine import ScanResult, scan

COMMIT = "0123456789abcdef0123456789abcdef01234567"
TOOLS_BIN = Path(__file__).resolve().parents[1] / ".tools" / "bin"


def make_repo(root: Path, files: dict[str, str]) -> Path:
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return repo


def scan_files(
    root: Path,
    files: dict[str, str],
    *,
    tools: bool = False,
    tool_names: frozenset[str] = frozenset({"semgrep", "bandit"}),
    **kw: object,
) -> ScanResult:
    repo = make_repo(root, files)
    os.environ.setdefault("SVALINN_TOOLS_BIN", str(TOOLS_BIN))
    os.environ["SOURCE_DATE_EPOCH"] = "1700000000"
    return scan(repo, commit=COMMIT, run_tools=tools, tools=tool_names, **kw)  # type: ignore[arg-type]


def rule_hits(result: ScanResult, rule: str) -> list[tuple[str, int, str]]:
    """``(path, line, severity)`` of every record produced by ``rule``."""
    return sorted(
        (r.location.path, r.location.line or 0, r.severity.value)
        for r in result.evidence.records
        if r.tool.rule_id == rule and r.location is not None
    )


def require_tools(env: dict[str, str] | None = None) -> None:
    """Raise ``RuntimeError`` unless the pinned Semgrep and Bandit can be found (CI guard)."""
    import shutil

    environ = os.environ if env is None else env
    search = environ.get("SVALINN_TOOLS_BIN") or str(TOOLS_BIN)
    missing = [t for t in ("semgrep", "bandit") if shutil.which(t, path=search) is None]
    if missing:
        raise RuntimeError(
            f"SVALINN_REQUIRE_TOOLS is set but {', '.join(missing)} not found in {search} "
            "(run make install-tools)"
        )
