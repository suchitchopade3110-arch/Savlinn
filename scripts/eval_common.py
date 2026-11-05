"""Shared helpers for the M4 evaluation scripts: git-based freeze checks and seeded ordering."""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def git(*args: str) -> str:
    done = subprocess.run(
        ["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=120, check=False
    )  # fmt: skip
    if done.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {done.stderr.strip()}")
    return done.stdout.strip()


def seeded_key(seed: str, *parts: str) -> str:
    """Implementation-independent ordering key: sha256 of ``seed:part:part...``."""
    return hashlib.sha256(":".join((seed, *parts)).encode()).hexdigest()


def require_pushed(paths: Iterable[str], *, branch: str | None = None) -> str:
    """Refuse unless every path is committed, unchanged, and present with identical content on the
    remote-tracking ref of ``origin`` after a fresh fetch. Returns the remote commit it checked.

    This is the mechanism behind "the manifest is pushed before any held-out scan": the scripts
    that query GitHub or scan a repository call it first and exit if the freeze is not on the
    remote."""
    branch = branch or git("rev-parse", "--abbrev-ref", "HEAD")
    names = list(paths)
    dirty = git("status", "--porcelain", "--", *names)
    if dirty:
        raise SystemExit(f"not frozen: uncommitted changes in\n{dirty}")
    git("fetch", "--quiet", "origin", branch)
    remote = f"origin/{branch}"
    for name in names:
        try:
            git("cat-file", "-e", f"{remote}:{name}")
        except RuntimeError:
            raise SystemExit(
                f"not frozen: {name} is not on {remote}; commit and push it first"
            ) from None
    changed = git("diff", "--name-only", remote, "HEAD", "--", *names)
    if changed:
        raise SystemExit(f"not frozen: local files differ from {remote}:\n{changed}")
    return git("rev-parse", remote)
