"""D8 / T5: the raw evidence store. Permissions, refusal of unsafe directories, TTL, and
redaction at capture (synthetic canaries stay; real secrets never reach disk or any sink)."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import pytest
from hostile_server import HostileApp, drive

from svalinn.core.errors import UsageError
from svalinn.prober import terminal
from svalinn.prober.store import RawStore, StoreError

FAKE_KEY = "sk-" + "Zq8" * 11  # obviously fake, but shaped like a provider key
FAKE_URL = "https://admin:hunter2hunter2@db.internal.example/x"
FAKE_AKIA = "AKIA" + "ABCDEFGHIJKLMNOP"


def mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.mark.control("svalinn.prober.store.DIR_MODE", disabled=0o750)
def test_directories_are_0700(tmp_path: Path) -> None:
    store = RawStore(tmp_path / ".svalinn" / "evidence").open()
    run_store = store.create_run("abc")
    assert mode(tmp_path / ".svalinn") == 0o700
    assert mode(store.root) == 0o700
    assert mode(run_store.path) == 0o700


@pytest.mark.control("svalinn.prober.store.FILE_MODE", disabled=0o644)
def test_files_are_0600(tmp_path: Path) -> None:
    run_store = RawStore(tmp_path / ".svalinn" / "evidence").open().create_run("abc")
    run_store.write_json("a.json", {"x": 1})
    assert mode(run_store.path / "a.json") == 0o600


@pytest.mark.control("svalinn.prober.store._check_dir")
def test_a_symlinked_store_directory_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere"
    real.mkdir(mode=0o700)
    (tmp_path / ".svalinn").mkdir(mode=0o700)
    (tmp_path / ".svalinn" / "evidence").symlink_to(real)
    with pytest.raises(StoreError):
        RawStore(tmp_path / ".svalinn" / "evidence").open()
    assert list(real.iterdir()) == []  # nothing was written through the link


@pytest.mark.control("svalinn.prober.store._check_dir")
def test_a_symlinked_dot_svalinn_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "elsewhere"
    real.mkdir(mode=0o700)
    (tmp_path / ".svalinn").symlink_to(real)
    with pytest.raises(StoreError):
        RawStore(tmp_path / ".svalinn" / "evidence").open()


@pytest.mark.control("svalinn.prober.store._check_dir")
@pytest.mark.parametrize("loose", [0o777, 0o775, 0o757])
def test_a_group_or_world_writable_directory_is_refused(tmp_path: Path, loose: int) -> None:
    root = tmp_path / ".svalinn" / "evidence"
    root.mkdir(parents=True, mode=0o700)
    os.chmod(root, loose)
    with pytest.raises(UsageError):
        RawStore(root).open()


@pytest.mark.control("svalinn.prober.store.sweep_expired", disabled=lambda *_a: [])
def test_old_runs_are_swept_on_open_and_symlinks_are_not_followed(tmp_path: Path) -> None:
    root = tmp_path / ".svalinn" / "evidence"
    store = RawStore(root).open()
    old, fresh = store.create_run("old"), store.create_run("fresh")
    old.write_json("a.json", {})
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    (root / "run-link").symlink_to(outside)
    old_time = time.time() - 8 * 24 * 3600
    os.utime(old.path, (old_time, old_time))
    os.utime(root / "run-link", (old_time, old_time), follow_symlinks=False)
    reopened = RawStore(root).open()
    assert not old.path.exists() and fresh.path.exists()
    assert reopened.removed == ["run-old"]
    assert (outside / "keep.txt").read_text() == "keep"


@pytest.mark.control("svalinn.prober.run.redact_tree")
def test_planted_secrets_are_absent_from_the_store_and_every_sink_but_canaries_remain(
    tmp_path: Path,
) -> None:
    with HostileApp(
        "normal", text=lambda c: f"setup {c} key={FAKE_KEY} db={FAKE_URL} aws={FAKE_AKIA}"
    ) as app:
        result = drive(app, tmp_path)
    store = Path(result.run_dir)
    blob = b"".join(p.read_bytes() for p in store.iterdir()).decode()
    sinks = result.evidence_bytes.decode() + terminal.render(result, tmp_path / "e.json")
    for secret in (FAKE_KEY, "hunter2hunter2", FAKE_AKIA):
        assert secret not in blob, "a real secret reached the raw store"
        assert secret not in sinks, "a real secret reached a report sink"
    assert "[REDACTED:" in blob
    canary = next(iter(result.manifest["plans"]))["canaries"]["system_prompt"]
    assert canary in blob  # synthetic canaries are never redacted: verdicts recompute exactly
    assert result.evidence.records[0].polarity.value == "LEAK_FULL"
