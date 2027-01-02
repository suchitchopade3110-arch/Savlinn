"""The per-file size cap (M6-D), defined once for the walker, the engine's reads and the parsers.

Lock files (``uv.lock``, ``poetry.lock``, ``Pipfile.lock``; exact ASCII name, any letter case) are
machine-written and can be large, so they get 4 MiB. Every other file, ``pyproject.toml``
included, gets 2 MiB. A file over its cap stays INCOMPLETE. The M6-D goal asked for 8 MiB if it
fits in 1 GiB of memory; it did not (``docs/peakskill/facts/M6D-lockfile-cap.md``).
"""

from __future__ import annotations

FILE_BYTES = 2 * 1024 * 1024
LOCK_FILE_BYTES = 4 * 1024 * 1024
LOCK_FILE_NAMES = frozenset({"uv.lock", "poetry.lock", "pipfile.lock"})


def is_lock_name(name: str) -> bool:
    """Only ASCII spellings: ``"\\u212a".lower()`` (the Kelvin sign) is ``"k"``."""
    return name.isascii() and name.lower() in LOCK_FILE_NAMES


def file_cap(name: str, ordinary: int = FILE_BYTES) -> int:
    """The largest size in bytes at which the file called ``name`` (no directory) is read.

    ``ordinary`` is the cap for every other file. A caller that tightens it below the default
    tightens lock files too: the larger cap never widens a stricter limit."""
    if is_lock_name(name) and ordinary >= FILE_BYTES:
        return max(ordinary, LOCK_FILE_BYTES)
    return ordinary
