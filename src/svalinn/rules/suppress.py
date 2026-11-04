"""Suppressions are **metadata** (T12, goal item 5 of M1): they never change a status. The
engine runs every tool so that nothing in the scanned repository can hide a finding; this module
only *notices* what the repository tried (``# nosec``, ``# nosemgrep``, ``.semgrepignore``,
``.gitignore``) and attaches it to the finding as ``suppression`` so reports can count it."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import replace

from svalinn.rules.common import Finding
from svalinn.rules.corpus import MAX_LINE_CHARS, Corpus

NOSEC = re.compile(r"#\s*nosec\b[^\n]{0,80}", re.IGNORECASE)
NOSEMGREP = re.compile(r"#\s*nosem(?:grep)?\b[^\n]{0,80}", re.IGNORECASE)


def _patterns(corpus: Corpus, filename: str) -> list[str]:
    out: list[str] = []
    for path, text in corpus.texts.items():
        if path.rsplit("/", 1)[-1] != filename:
            continue
        base = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
        for line in text.lines[:5000]:
            line = line.strip()
            if line and not line.startswith(("#", "!")) and len(line) <= 200:
                out.append(base + line.lstrip("/"))
    return out


def _matches(path: str, pattern: str) -> bool:
    pattern = pattern.rstrip("/")
    name = path.rsplit("/", 1)[-1]
    parts = path.split("/")
    return (
        fnmatch.fnmatchcase(path, pattern)
        or fnmatch.fnmatchcase(name, pattern)
        or any(fnmatch.fnmatchcase(part, pattern) for part in parts[:-1])
        or path.startswith(pattern + "/")
    )


def annotate(findings: list[Finding], corpus: Corpus) -> list[Finding]:
    semgrepignore = _patterns(corpus, ".semgrepignore")
    gitignore = _patterns(corpus, ".gitignore")
    out: list[Finding] = []
    for f in findings:
        mark: tuple[str, str] | None = None
        src = corpus.texts.get(f.path)
        line = src.lines[f.line - 1] if src and 1 <= f.line <= len(src.lines) else ""
        if len(line) <= MAX_LINE_CHARS:
            if match := NOSEC.search(line):
                mark = ("nosec", match.group(0).strip())
            elif match := NOSEMGREP.search(line):
                mark = ("nosemgrep", match.group(0).strip())
        if mark is None and any(_matches(f.path, p) for p in semgrepignore):
            mark = ("semgrepignore", "matched by a .semgrepignore pattern")
        if mark is None and any(_matches(f.path, p) for p in gitignore):
            mark = ("gitignore", "matched by a .gitignore pattern")
        out.append(replace(f, suppression=mark) if mark else f)
    return out
