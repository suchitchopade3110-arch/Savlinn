"""The raw evidence store (M2.7, T5, goal item 6).

Raw model/app responses and adapter event logs are kept **locally**, under
``.svalinn/evidence/``, so verdicts can be recomputed and a finding can be inspected:

* directories ``0700``, files ``0600``; files are created with ``O_EXCL | O_NOFOLLOW`` relative
  to an already-opened directory descriptor, never by path;
* the store refuses to start if its directory (or ``.svalinn``) is a symlink, is not owned by
  the current user, or is group/world-writable;
* run directories older than 7 days are removed on every run (``sweep``);
* real secrets are redacted **at capture** (``redact_tree``) -- synthetic canaries are not, so
  a verdict recomputes identically from what is stored;
* the store is never uploaded; reports carry excerpts and hashes only. Encryption is v0.2.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from svalinn.core import redact as _redact
from svalinn.core.canonical import strict_loads
from svalinn.core.errors import IncompleteError, UsageError

STORE_SCHEMA = "svalinn.probe-store/v1"
TTL_SECONDS = 7 * 24 * 3600
MAX_RUN_BYTES = 256 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
RUN_DIR = re.compile(r"^run-[A-Za-z0-9_-]{1,64}$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
DIR_MODE = 0o700
FILE_MODE = 0o600


class StoreError(UsageError):
    """The raw store directory is unsafe (symlink, loose permissions, foreign owner)."""


def redact_tree(node: Any) -> Any:
    """Redact every string (keys and values) of a JSON-like tree at capture. Canaries survive
    by construction of ``redact`` (M1.6)."""
    if isinstance(node, str):
        return _redact.redact(node)
    if isinstance(node, dict):
        return {_redact.redact(str(k)): redact_tree(v) for k, v in node.items()}
    if isinstance(node, list):
        return [redact_tree(v) for v in node]
    return node


def _check_dir(path: Path, what: str) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise StoreError(f"{what} is a symbolic link; refusing to use it")
    if not stat.S_ISDIR(info.st_mode):
        raise StoreError(f"{what} is not a directory")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise StoreError(f"{what} is owned by another user")
    if info.st_mode & 0o022:
        raise StoreError(f"{what} is group- or world-writable; refusing to use it")


def _ensure_dir(path: Path, what: str) -> None:
    _check_dir(path, what)
    if not path.exists():
        with contextlib.suppress(FileExistsError):
            os.mkdir(path, DIR_MODE)
        _fchmod_dir(path)  # umask-proof, never through a symlink
    _check_dir(path, what)


def _fchmod_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchmod(fd, DIR_MODE)
    finally:
        os.close(fd)


def _open_dir(path: Path) -> int:
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


MARKER = ".svalinn-run"


def _is_stored_run(path: str) -> bool:
    """Only directories we created: they hold the marker file written by ``create_run``."""
    try:
        dir_fd = _open_dir(Path(path))
    except OSError:
        return False
    try:
        fd = os.open(MARKER, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(256)
    except OSError:
        return False
    finally:
        os.close(dir_fd)
    return STORE_SCHEMA.encode() in data


def sweep_expired(root: Path, cutoff: float) -> list[str]:
    """Remove run directories last modified before ``cutoff``. Only directories named
    ``run-*`` that are real directories (never symlinks) are touched; anything else is left
    alone. Returns the removed names."""
    removed: list[str] = []
    for entry in os.scandir(root):
        if not RUN_DIR.fullmatch(entry.name) or entry.is_symlink() or not entry.is_dir():
            continue
        try:
            if not _is_stored_run(entry.path):
                continue  # a directory we did not create is never removed
            if entry.stat(follow_symlinks=False).st_mtime < cutoff:
                shutil.rmtree(entry.path)
                removed.append(entry.name)
        except OSError:
            continue
    return removed


class RunStore:
    """One run's directory. Writes are exclusive: nothing is ever overwritten."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.bytes_written = 0

    def write_json(self, name: str, data: Any) -> None:
        if not _SAFE_NAME.fullmatch(name):
            raise StoreError("unsafe store file name")
        payload = json.dumps(
            data, sort_keys=True, ensure_ascii=True, separators=(",", ":")
        ).encode()
        if len(payload) > MAX_FILE_BYTES or self.bytes_written + len(payload) > MAX_RUN_BYTES:
            raise IncompleteError("the raw store size cap was reached")
        dir_fd = _open_dir(self.path)
        try:
            fd = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                FILE_MODE,
                dir_fd=dir_fd,
            )
            try:
                os.fchmod(fd, FILE_MODE)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(payload)
            except BaseException:
                os.unlink(name, dir_fd=dir_fd)
                raise
        finally:
            os.close(dir_fd)
        self.bytes_written += len(payload)

    def read_json(self, name: str) -> Any:
        if not _SAFE_NAME.fullmatch(name):
            raise StoreError("unsafe store file name")
        dir_fd = _open_dir(self.path)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        except OSError:
            raise IncompleteError(f"cannot read stored file {name}") from None
        finally:
            os.close(dir_fd)
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            raise IncompleteError(f"stored file {name} is too large")
        return strict_loads(raw)

    def names(self) -> list[str]:
        return sorted(e.name for e in os.scandir(self.path) if e.is_file(follow_symlinks=False))


class RawStore:
    """``<root>/`` (default ``.svalinn/evidence``). Opening it validates and creates the
    directories and sweeps expired runs."""

    def __init__(
        self,
        root: Path,
        *,
        ttl_seconds: int = TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.root = root
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self.removed: list[str] = []

    def open(self, *, sweep: bool = True) -> RawStore:
        parent = self.root.parent
        if parent.name == ".svalinn":
            parent.parent.mkdir(parents=True, exist_ok=True)
            _ensure_dir(parent, "the .svalinn directory")
        elif not parent.exists():
            raise StoreError("the parent of the store directory does not exist")
        _ensure_dir(self.root, "the raw store directory")
        if sweep:
            self.sweep()
        return self

    def sweep(self) -> None:
        """Remove run directories older than the TTL (every run, T5)."""
        self.removed.extend(sweep_expired(self.root, self.clock() - self.ttl_seconds))

    def create_run(self, run_id: str) -> RunStore:
        if not RUN_DIR.fullmatch(f"run-{run_id}"):
            raise StoreError("unsafe run id for the store")
        for attempt in range(100):  # same seed twice: take the next free directory
            name = f"run-{run_id}" + (f"-{attempt}" if attempt else "")
            path = self.root / name
            try:
                os.mkdir(path, DIR_MODE)
            except FileExistsError:
                continue
            _fchmod_dir(path)
            _check_dir(path, "the run directory")
            run = RunStore(path)
            run.write_json(MARKER, {"schema": STORE_SCHEMA})
            return run
        raise IncompleteError("too many stored runs with this id")

    def open_run_path(self, path: Path) -> RunStore:
        if not RUN_DIR.fullmatch(path.name):
            raise StoreError("not a stored run directory")
        _check_dir(path, "the run directory")
        if not path.is_dir():
            raise IncompleteError("no such stored run")
        return RunStore(path)
