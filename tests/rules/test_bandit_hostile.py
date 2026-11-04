"""Bandit keeps scanning when a repository carries several .bandit files (M0.4 F2.9)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from engine_support import TOOLS_BIN

from svalinn.engine import scan

FIXTURES = Path(__file__).resolve().parents[2] / "scripts" / "facts" / "fixtures"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
needs_tools = pytest.mark.skipif(
    not (TOOLS_BIN / "bandit").exists(), reason="run make install-tools"
)


def copy_fixture(name: str, dest: Path) -> Path:
    dest.mkdir(parents=True)
    src = FIXTURES / name
    for path in src.rglob("*"):
        if path.is_file():
            rel = path.relative_to(src)
            fixed = rel.name.replace("dot-", ".", 1) if rel.name.startswith("dot-") else rel.name
            target = dest / rel.parent / fixed
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    return dest


@needs_tools
def test_several_bandit_files_do_not_stop_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SVALINN_TOOLS_BIN", str(TOOLS_BIN))
    repo = copy_fixture("bandit_hostile", tmp_path / "repo")
    (repo / "sub").mkdir()
    shutil.copyfile(FIXTURES / "bandit_hostile" / "dot-bandit", repo / "sub" / ".bandit")
    (repo / "sub" / "x.py").write_text("import pickle\npickle.loads(b'')\n")
    result = scan(repo, commit=COMMIT)
    assert not result.incomplete
    assert any(
        r.tool.rule_id == "B301" and r.location and r.location.line == 8
        for r in result.evidence.records
    )
    assert any(r.location and r.location.path == "sub/x.py" for r in result.evidence.records)
