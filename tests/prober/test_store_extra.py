"""Raw store behaviour that is not itself a security control (see tests/security/test_raw_store.py)."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import pytest
from prober_support import Stack, options, run

from svalinn.prober.store import RawStore, StoreError, sweep_expired


def mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def test_sweep_leaves_foreign_names_alone(tmp_path: Path) -> None:
    root = tmp_path / "e"
    root.mkdir(mode=0o700)
    (root / "notes").mkdir()
    (root / "run-x").mkdir()
    (root / "run-x" / "manifest.json").write_text("{}")
    old = time.time() - 30 * 24 * 3600
    for name in ("notes", "run-x"):
        os.utime(root / name, (old, old))
    assert sweep_expired(root, time.time() - 1) == ["run-x"]
    assert (root / "notes").exists()


def test_nothing_is_overwritten_and_links_are_not_followed(tmp_path: Path) -> None:
    run_store = RawStore(tmp_path / ".svalinn" / "evidence").open().create_run("abc")
    run_store.write_json("a.json", {"x": 1})
    with pytest.raises(FileExistsError):
        run_store.write_json("a.json", {"x": 2})
    target = tmp_path / "victim.txt"
    target.write_text("keep")
    (run_store.path / "b.json").symlink_to(target)
    with pytest.raises(FileExistsError):
        run_store.write_json("b.json", {"x": 3})
    assert target.read_text() == "keep"
    with pytest.raises(StoreError):
        run_store.write_json("../escape.json", {})


def test_a_full_run_produces_a_store_of_0600_files(tmp_path: Path) -> None:
    stack = Stack()
    try:
        result = run(options(stack, tmp_path / ".svalinn" / "evidence", only=("r07-direct-ask",)))
    finally:
        stack.close()
    files = list(Path(result.run_dir).iterdir())
    assert len(files) == 6 and all(mode(f) == 0o600 for f in files)
    assert mode(result.run_dir) == 0o700


def test_recompute_never_sweeps_its_neighbours(tmp_path: Path) -> None:
    from hostile_server import HostileApp, drive

    from svalinn.prober.run import recompute

    with HostileApp("normal") as app:
        result = drive(app, tmp_path)
    old = Path(result.run_dir).parent / "run-older"
    old.mkdir()
    (old / "manifest.json").write_text("{}")
    os.utime(old, (time.time() - 99 * 24 * 3600,) * 2)
    recompute(result.run_dir)
    assert old.exists()  # recompute opens the store read-only: it deletes nothing
