"""E3 / T6, T10: the walker treats every repository as hostile."""

from __future__ import annotations

import os
import signal
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from svalinn.walker.walk import FileEntry, ReadError, WalkLimits, read_file, walk


@contextmanager
def deadline(seconds: int = 10) -> Iterator[None]:
    """A FIFO or a loop must never hang a test (and a disabled control must not either)."""

    def boom(*_a: object) -> None:
        raise TimeoutError("walker hung")

    old = signal.signal(signal.SIGALRM, boom)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text("print('hi')\n")
    return root


def listed(result: object) -> list[str]:
    return [f.path for f in result.files]  # type: ignore[attr-defined]


@pytest.mark.control("svalinn.walker.walk.classify_entry", disabled=lambda *_a: None)
def test_symlinks_are_skipped_and_never_read(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("SECRET = 1\n")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[core]\n")
    root = repo(tmp_path)
    (root / "passwd.py").symlink_to("/etc/passwd")
    (root / "gitconfig.txt").symlink_to("../.git/config")
    (root / "environ.txt").symlink_to("/proc/self/environ")
    (root / "linkdir").symlink_to(outside, target_is_directory=True)
    (root / "dangling.py").symlink_to("/nonexistent/target")
    (root / "sub").mkdir()
    (root / "sub" / "up.py").symlink_to("../app.py")
    with deadline():
        result = walk(root)
    assert listed(result) == ["app.py"]
    reasons = {s.path: s.reason for s in result.skipped}
    for name in (
        "passwd.py",
        "gitconfig.txt",
        "environ.txt",
        "linkdir",
        "dangling.py",
        "sub/up.py",
    ):
        assert reasons.get(name) == "symlink", name
    assert "linkdir/secret.py" not in listed(result)


@pytest.mark.control("svalinn.walker.walk._is_archive", disabled=lambda *_a: False)
def test_archives_and_wheels_are_listed_as_skipped_and_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = repo(tmp_path)
    with zipfile.ZipFile(root / "bundle.zip", "w") as z:
        z.writestr("evil.py", "import os\n")
    (root / "pkg-1.0-py3-none-any.whl").write_bytes(b"PK\x03\x04")
    (root / "data.tar.gz").write_bytes(b"\x1f\x8b")
    (root / "x.tgz").write_bytes(b"\x1f\x8b")
    opened: list[str] = []
    real_open = os.open

    def spy(path: str, *a: object, **kw: object) -> int:
        opened.append(str(path))
        return real_open(path, *a, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", spy)
    result = walk(root)
    for entry in result.files:
        read_file(root, entry)
    reasons = {s.path: s.reason for s in result.skipped}
    for name in ("bundle.zip", "pkg-1.0-py3-none-any.whl", "data.tar.gz", "x.tgz"):
        assert reasons.get(name) == "archive", name
    assert not [p for p in opened if p.endswith((".zip", ".whl", ".gz", ".tgz"))]


@pytest.mark.control("svalinn.walker.walk.classify_entry", disabled=lambda *_a: None)
@pytest.mark.parametrize("name", [".git", ".GIT", ".Git"])
def test_git_directories_are_skipped_at_any_depth_and_case(tmp_path: Path, name: str) -> None:
    root = repo(tmp_path)
    (root / name).mkdir()
    (root / name / "hooks.py").write_text("x = 1\n")
    (root / "sub" / "deep").mkdir(parents=True)
    (root / "sub" / "deep" / name).mkdir()
    (root / "sub" / "deep" / name / "config.txt").write_text("x\n")
    result = walk(root)
    assert listed(result) == ["app.py"]
    assert {s.path for s in result.skipped if s.reason == "git"} == {name, f"sub/deep/{name}"}


@pytest.mark.control("svalinn.walker.walk._file", disabled=lambda *_a: None)
def test_fifos_and_special_files_are_not_opened_and_hard_links_are_reported(
    tmp_path: Path,
) -> None:
    root = repo(tmp_path)
    os.mkfifo(root / "pipe.py")
    (root / "real.py").write_text("x = 1\n")
    os.link(root / "real.py", root / "alias.py")
    with deadline():
        result = walk(root)
        for entry in result.files:
            read_file(root, entry)
    assert listed(result) == ["app.py"]
    reasons = {s.path: s.reason for s in result.skipped}
    assert reasons["pipe.py"] == "special"
    assert reasons["real.py"] == reasons["alias.py"] == "hardlink"
    assert {i.reason for i in result.incomplete} == {"hardlink"}  # reported, never silent


@pytest.mark.control(
    "svalinn.walker.walk._open_dir",
    disabled=lambda name, dir_fd=None: os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd),
)
def test_a_directory_swapped_for_a_symlink_after_the_walk_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app.py").write_text("OUTSIDE = 1\n")
    root = repo(tmp_path)
    (root / "pkg").mkdir()
    (root / "pkg" / "app.py").write_text("INSIDE = 1\n")
    result = walk(root)
    entry = next(f for f in result.files if f.path == "pkg/app.py")
    assert read_file(root, entry) == b"INSIDE = 1\n"
    (root / "pkg" / "app.py").unlink()
    (root / "pkg").rmdir()
    (root / "pkg").symlink_to(outside, target_is_directory=True)  # the race
    with pytest.raises(ReadError, match="cannot open"):
        read_file(root, entry)


@pytest.mark.control("svalinn.walker.walk._same_file", disabled=lambda *_a: True)
def test_a_file_replaced_by_another_inode_after_the_walk_is_refused(tmp_path: Path) -> None:
    root = repo(tmp_path)
    entry = next(f for f in walk(root).files if f.path == "app.py")
    (root / "new.py").write_text("print('hi')\n")  # allocated while the old inode still exists
    (root / "new.py").replace(root / "app.py")
    with pytest.raises(ReadError, match="changed"):
        read_file(root, entry)


@pytest.mark.control("svalinn.walker.walk._file", disabled=lambda *_a: None)
def test_a_sparse_two_gigabyte_file_is_incomplete_and_never_read(tmp_path: Path) -> None:
    root = repo(tmp_path)
    with (root / "huge.py").open("wb") as handle:
        handle.truncate(2 * 1024**3)
    with deadline():
        result = walk(root)
    assert listed(result) == ["app.py"]
    assert [(i.path, i.reason) for i in result.incomplete] == [("huge.py", "cap_file_bytes")]
    with pytest.raises(ReadError):
        read_file(root, FileEntry("huge.py", 2 * 1024**3, 0, 0))


@pytest.mark.control("svalinn.walker.walk._file", disabled=lambda *_a: None)
def test_file_count_total_bytes_and_path_caps_are_incomplete_with_the_path(tmp_path: Path) -> None:
    root = repo(tmp_path)
    for i in range(30):
        (root / f"f{i:02d}.py").write_text("x = 1\n" * 100)
    with deadline():
        by_count = walk(root, WalkLimits(max_files=10))
        by_bytes = walk(root, WalkLimits(max_total_bytes=2000))
    assert len(by_count.files) == 10 and by_count.incomplete[0].reason == "cap_files"
    assert by_bytes.incomplete[0].reason == "cap_total_bytes" and by_bytes.incomplete[
        0
    ].path.startswith("f")
    long_dir = root / ("d" * 60)
    long_dir.mkdir()
    (long_dir / ("n" * 60 + ".py")).write_text("x = 1\n")
    by_path = walk(root, WalkLimits(max_path_chars=80))
    assert any(i.reason == "cap_path" for i in by_path.incomplete)


@pytest.mark.control("svalinn.walker.walk._descend", disabled=lambda *_a: None)
def test_depth_cap_is_incomplete(tmp_path: Path) -> None:
    root = repo(tmp_path)
    deep = root
    for i in range(12):
        deep = deep / f"d{i}"
        deep.mkdir()
    (deep / "deep.py").write_text("x = 1\n")
    result = walk(root, WalkLimits(max_depth=5))
    assert "d0/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/deep.py" not in listed(result)
    assert [i.reason for i in result.incomplete] == ["cap_depth"]


@pytest.mark.control("svalinn.walker.walk._file", disabled=lambda *_a: None)
def test_many_tiny_files_hit_the_entry_cap_quickly(tmp_path: Path) -> None:
    root = repo(tmp_path)
    for d in range(20):
        (root / f"d{d}").mkdir()
        for i in range(100):
            (root / f"d{d}" / f"t{i}.py").write_text("")
    with deadline(20):
        result = walk(root, WalkLimits(max_files=500))
    assert len(result.files) == 500 and result.incomplete[0].reason == "cap_files"


@pytest.mark.control("svalinn.walker.walk._file", disabled=lambda *_a: None)
def test_hostile_names_are_escaped_and_reported(tmp_path: Path) -> None:
    root = repo(tmp_path)
    (root / "new\nline.py").write_text("x = 1\n")
    (root / "back\\slash.py").write_text("x = 1\n")
    (root / "esc\x1b[31m.py").write_text("x = 1\n")
    (root / "ünïcode.py").write_text("x = 1\n")
    result = walk(root)
    assert "ünïcode.py" in listed(result)
    bad = [i for i in result.incomplete if i.reason == "bad_name"]
    assert len(bad) == 3
    for item in bad:
        assert all(ch >= " " and ch != "\x7f" and ch != "\x1b" for ch in item.path)
