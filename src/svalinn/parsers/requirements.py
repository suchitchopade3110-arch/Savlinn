"""``requirements*.txt`` with ``-r`` / ``-c`` includes confined to the repository (T7).

Includes are resolved against the including file's directory, normalised, and must name a file
the walker listed (so a symlink, an archive or a path outside the repository is never read).
Cycles, a depth cap and a file cap give INCOMPLETE.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass

from svalinn.parsers.safe import ParseLimit

MAX_INCLUDE_DEPTH = 8
MAX_INCLUDE_FILES = 50
MAX_LINES = 20_000
_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_INCLUDE = re.compile(r"^(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)\s*$")


@dataclass(frozen=True)
class Requirement:
    name: str  # normalised (lower case, runs of -_. collapsed to -)
    spec: str  # the version part, e.g. "==2.6.0" or ">=2.0"
    path: str  # the file the line is in
    line: int
    raw: str


def normalise_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _cycle(rel: str, stack: tuple[str, ...]) -> None:
    if rel in stack:
        raise ParseLimit("include_cycle", f"requirements include cycle through {rel!r}")


def _confined(rel: str, target: str) -> str:
    """The repository-relative path an include names, or ``ParseLimit`` if it leaves the repo."""
    if target.startswith("/") or "\\" in target or "://" in target:
        raise ParseLimit("include_outside", f"requirements include {target!r} leaves the repo")
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target))
    if resolved.startswith(("..", "/")):
        raise ParseLimit("include_outside", f"requirements include {target!r} leaves the repo")
    return resolved


def parse_requirements(
    path: str,
    read: Callable[[str], bytes],
    listed: frozenset[str],
    *,
    max_depth: int = MAX_INCLUDE_DEPTH,
) -> tuple[list[Requirement], list[str]]:
    """Parse ``path`` and everything it includes. ``read(rel)`` returns file bytes (the engine
    passes the walker's ``read_file``); ``listed`` is the set of paths the walker returned.
    Returns ``(requirements, files_read)``. Raises ``ParseLimit``."""
    out: list[Requirement] = []
    files: list[str] = []

    def visit(rel: str, stack: tuple[str, ...]) -> None:
        _cycle(rel, stack)
        if len(stack) >= max_depth:
            raise ParseLimit("cap_depth", f"requirements includes nested deeper than {max_depth}")
        if len(files) >= MAX_INCLUDE_FILES:
            raise ParseLimit(
                "cap_files", f"more than {MAX_INCLUDE_FILES} included requirements files"
            )
        if rel not in listed:
            raise ParseLimit(
                "include_outside", f"requirements include {rel!r} is not a scanned file"
            )
        files.append(rel)
        text = read(rel).decode("utf-8", errors="replace")
        lines = text.splitlines()
        if len(lines) > MAX_LINES:
            raise ParseLimit("cap_lines", f"{rel!r} has more than {MAX_LINES} lines")
        joined = ""
        for number, raw in enumerate(lines, start=1):
            line = raw.split(" #", 1)[0].strip() if not raw.lstrip().startswith("#") else ""
            if line.endswith("\\"):
                joined += line[:-1] + " "
                continue
            line = (joined + line).strip()
            joined = ""
            if not line or line.startswith("#"):
                continue
            include = _INCLUDE.match(line)
            if include:
                resolved = _confined(rel, include.group(1))
                visit(resolved, (*stack, rel))
                continue
            if line.startswith("-"):
                continue  # options (-e, --index-url ...) carry no pinned name here
            match = _NAME.match(line)
            if match:
                out.append(
                    Requirement(
                        normalise_name(match.group(1)), match.group(3).strip(), rel, number, line
                    )
                )

    visit(path, ())
    return out, files
