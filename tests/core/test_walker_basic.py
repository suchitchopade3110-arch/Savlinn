"""Walker basics that are not themselves security controls (see tests/security/test_walker.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from svalinn.walker.walk import ReadError, WalkError, is_scannable, read_file, walk


def test_root_must_be_a_real_directory(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    file = tmp_path / "f.py"
    file.write_text("x = 1\n")
    for bad in (link, file, tmp_path / "missing"):
        with pytest.raises(WalkError):
            walk(bad)


def test_the_file_list_is_sorted_and_stable(tmp_path: Path) -> None:
    for name in ("b/z.py", "a/y.py", "a.py", "B.py"):
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("x = 1\n")
    first = walk(tmp_path).paths
    assert first == walk(tmp_path).paths == ["B.py", "a.py", "a/y.py", "b/z.py"]


def test_only_scannable_types_are_listed(tmp_path: Path) -> None:
    for name in (
        "a.py",
        "b.ipynb",
        "c.png",
        "model.bin",
        "requirements-dev.txt",
        "Dockerfile",
        "d.ts",
    ):
        (tmp_path / name).write_bytes(b"x")
    result = walk(tmp_path)
    assert result.paths == ["Dockerfile", "a.py", "b.ipynb", "d.ts", "requirements-dev.txt"]
    assert {s.path for s in result.skipped if s.reason == "type"} == {"c.png", "model.bin"}
    assert not is_scannable("weights.safetensors")


def test_no_in_repo_ignore_file_changes_the_file_list(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("print('hi')\n")
    (root / "a.py").write_text("a = 1\n")
    (root / "tests").mkdir()
    (root / "tests" / "t.py").write_text("t = 1\n")
    (root / "vendor").mkdir()
    (root / "vendor" / "v.py").write_text("v = 1\n")
    before = walk(root).paths
    for name in (
        ".gitignore",
        ".semgrepignore",
        ".bandit",
        ".ignore",
        ".dockerignore",
        ".svalinnignore",
    ):
        (root / name).write_text("*\n!.gitignore\n")
    after = walk(root).paths
    assert before == ["a.py", "app.py", "tests/t.py", "vendor/v.py"]
    # `.bandit` is listed (it is read as data for the suppression count); it hides nothing
    assert [p for p in after if p not in (".bandit", ".gitignore", ".semgrepignore")] == before


def test_a_file_replaced_by_a_symlink_after_the_walk_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("print('hi')\n")
    entry = next(f for f in walk(root).files if f.path == "app.py")
    (root / "app.py").unlink()
    (root / "app.py").symlink_to("/etc/passwd")
    with pytest.raises(ReadError, match="cannot open"):
        read_file(root, entry)
