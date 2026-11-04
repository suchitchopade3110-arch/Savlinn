"""The commit a scanned checkout is at, read **without running git** (a hostile repository's
git configuration can execute programs). Reads ``.git/HEAD`` and the one ref it names, with the
same no-follow, size-capped discipline as the walker. Anything unusual gives ``None`` and the
caller asks for ``--commit``."""

from __future__ import annotations

import os
import re

HEX40 = re.compile(r"^[0-9a-f]{40}$")
REF = re.compile(r"^refs/(heads|tags|remotes)/[A-Za-z0-9._/-]{1,200}$")
MAX = 4096


def _read(root_fd: int, parts: list[str]) -> str | None:
    fds: list[int] = []
    try:
        current = root_fd
        for part in parts[:-1]:
            current = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            fds.append(current)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
        try:
            return os.read(fd, MAX).decode("utf-8", "replace")
        finally:
            os.close(fd)
    except OSError:
        return None
    finally:
        for opened in fds:
            os.close(opened)


def head_commit(root: str) -> str | None:
    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        head = _read(root_fd, [".git", "HEAD"])
        if head is None:
            return None
        head = head.strip()
        if HEX40.match(head):
            return head
        if not head.startswith("ref: "):
            return None
        ref = head[5:].strip()
        if not REF.match(ref) or ".." in ref.split("/"):
            return None
        value = _read(root_fd, [".git", *ref.split("/")])
        if value is not None and HEX40.match(value.strip()):
            return value.strip()
        packed = _read(root_fd, [".git", "packed-refs"])
        for line in (packed or "").splitlines():
            parts = line.split(" ")
            if len(parts) == 2 and parts[1] == ref and HEX40.match(parts[0]):
                return parts[0]
        return None
    finally:
        os.close(root_fd)
