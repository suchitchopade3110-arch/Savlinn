"""G1: the pre-registration is on the remote before anything is collected or scanned. The scripts
that query GitHub or scan a held-out repository call ``require_pushed`` first."""

from __future__ import annotations

import subprocess
from pathlib import Path

import eval_common
import pytest

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]


def run(cwd: Path, *args: str) -> None:
    subprocess.run([*GIT, *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repos(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    remote, work = tmp_path / "remote.git", tmp_path / "work"
    run(tmp_path, "init", "--bare", "-q", "-b", "main", str(remote))
    run(tmp_path, "clone", "-q", str(remote), str(work))
    run(work, "checkout", "-q", "-b", "main")
    (work / "frozen.md").write_text("procedure v1\n")
    run(work, "add", "frozen.md")
    run(work, "commit", "-q", "-m", "freeze")
    run(work, "push", "-q", "-u", "origin", "main")
    monkeypatch.setattr(eval_common, "ROOT", work)
    return work


def test_a_pushed_unchanged_file_is_frozen(repos: Path) -> None:
    assert len(eval_common.require_pushed(["frozen.md"])) == 40


@pytest.mark.control("eval_common.require_pushed", disabled=lambda paths, branch=None: "x")
def test_an_uncommitted_change_is_refused(repos: Path) -> None:
    (repos / "frozen.md").write_text("procedure v2\n")
    with pytest.raises(SystemExit, match="uncommitted"):
        eval_common.require_pushed(["frozen.md"])


@pytest.mark.control("eval_common.require_pushed", disabled=lambda paths, branch=None: "x")
def test_a_committed_but_unpushed_change_is_refused(repos: Path) -> None:
    (repos / "frozen.md").write_text("procedure v2\n")
    run(repos, "commit", "-q", "-am", "edit after the freeze")
    with pytest.raises(SystemExit, match="differ"):
        eval_common.require_pushed(["frozen.md"])


@pytest.mark.control("eval_common.require_pushed", disabled=lambda paths, branch=None: "x")
def test_a_file_that_was_never_pushed_is_refused(repos: Path) -> None:
    (repos / "manifest.json").write_text("{}\n")
    run(repos, "add", "manifest.json")
    run(repos, "commit", "-q", "-m", "manifest, not pushed")
    with pytest.raises(SystemExit, match="not on origin/main"):
        eval_common.require_pushed(["frozen.md", "manifest.json"])


def test_the_scripts_call_the_gate_before_any_work() -> None:
    root = Path(__file__).resolve().parents[2] / "scripts"
    corpus = (root / "eval_corpus.py").read_text(encoding="utf-8")
    scan = (root / "eval_scan.py").read_text(encoding="utf-8")
    assert (
        corpus.index("require_pushed(") < corpus.index("def search(") or "def cmd_collect" in corpus
    )
    collect = corpus[corpus.index("def cmd_collect") :]
    assert collect.index("require_pushed(") < collect.index("search(kind, query, page)")
    assert scan.index("verify_freeze(manifest)") < scan.index("run_worker, p, n, epoch")
    verify = scan[scan.index("def verify_freeze") : scan.index("def capped_total")]
    assert "require_pushed(FROZEN_FILES)" in verify
