"""Writing to the Actions log, the job summary and the step outputs without letting untrusted
text act as a workflow command (T15).

Layers, each sufficient against the plain attack and independent of the others:

1. **``::stop-commands::<random>``** wraps every block of untrusted text. The runner ignores
   workflow commands until it sees ``::<random>::``; the token is generated per process, is
   never in the repository and is removed from the text before printing.
2. **M1 escaping** (``svalinn.core.escape.strip_controls``): ANSI/OSC sequences, C0/C1 controls
   (so a file name with ``\\r`` or ``\\n`` cannot start a new log line), bidi and invisible
   characters are removed.
3. **A line prefix** (``| ``): no untrusted line starts with ``::``.

Text the action itself wrote is fixed text; only annotations built from fixed strings are
emitted (``annotate``), with the workflow-command property escaping (``%``, CR, LF).
"""

from __future__ import annotations

import os
import re
import secrets
import sys
from pathlib import Path
from typing import TextIO

from svalinn.core.escape import strip_controls
from svalinn_ci.errors import Incomplete

MAX_LINES = 2000
MAX_LINE_CHARS = 1000
MAX_SUMMARY_BYTES = 512 * 1024
_OUTPUT_VALUE_RE = re.compile(r"[A-Za-z0-9_./:@=+,\-]{0,256}")
_OUTPUT_NAME_RE = re.compile(r"[a-z][a-z0-9\-]{0,63}")
_SUMMARY_BAD = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]")
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")


def clean_line(line: str, token: str = "") -> str:
    """One untrusted line made inert: escape sequences and control characters removed, the
    stop-commands token removed, shortened."""
    cleaned = strip_controls(line)
    if token:
        cleaned = cleaned.replace(token, "")
    if len(cleaned) > MAX_LINE_CHARS:
        cleaned = cleaned[: MAX_LINE_CHARS - 1] + "…"
    return cleaned


def inert_lines(text: str, token: str = "") -> list[str]:
    lines = [clean_line(line, token) for line in text.splitlines()]
    if len(lines) > MAX_LINES:
        extra = len(lines) - MAX_LINES
        lines = [*lines[:MAX_LINES], f"[{extra} more lines not shown]"]
    return [f"| {line}" for line in lines]


def _escape_property(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def bracket(token: str, lines: list[str]) -> list[str]:
    """``::stop-commands::<token>`` ... ``::<token>::``: the runner ignores workflow commands in
    between (layer 1)."""
    return [f"::stop-commands::{token}", *lines, f"::{token}::"]


def render_untrusted(heading: str, text: str, token: str) -> list[str]:
    """Every layer applied: the lines to print for one block of untrusted text."""
    body = [f"| --- {clean_line(heading)} ---", *inert_lines(text, token)]
    return bracket(token, body)


class Log:
    """The action's log. ``text`` is fixed, ``untrusted`` is wrapped and sanitised."""

    def __init__(self, stream: TextIO | None = None, token: str | None = None) -> None:
        self._out = stream if stream is not None else sys.stdout
        self.token = token if token is not None else secrets.token_hex(16)

    def _emit(self, line: str) -> None:
        self._out.write(line + "\n")
        self._out.flush()

    def text(self, message: str) -> None:
        """Fixed text written by this program (never a repository-derived string)."""
        if "\n" in message or "\r" in message:
            raise ValueError("log text must be one line")
        # An accidental leading '::' would be a workflow command; keep fixed text inert too.
        self._emit(message if not message.startswith("::") else f"| {message}")

    def annotate(self, level: str, message: str, title: str = "Svalinn") -> None:
        """A workflow annotation from fixed text only. Never pass repository-derived strings."""
        if level not in ("notice", "warning", "error"):
            raise ValueError("unknown annotation level")
        self._emit(f"::{level} title={_escape_property(title)}::{_escape_property(message)}")

    def untrusted(self, heading: str, text: str) -> None:
        """A block of text that may contain anything (CLI output built from repository data)."""
        if not text.strip():
            return
        for line in render_untrusted(heading, text, self.token):
            self._emit(line)


def sanitize_summary(text: str) -> str:
    """Last check before the summary file: ANSI and control characters other than newline and
    tab removed, size capped. The M1 renderer already escaped everything; this is the backstop."""
    text = _ANSI.sub("", text.replace("\r\n", "\n").replace("\r", "\n"))
    text = _SUMMARY_BAD.sub("", text)
    data = text.encode("utf-8")
    if len(data) > MAX_SUMMARY_BYTES:
        text = data[:MAX_SUMMARY_BYTES].decode("utf-8", "ignore") + "\n\n[summary truncated]\n"
    return text


def write_summary(path: str | os.PathLike[str] | None, text: str) -> None:
    if not path:
        return
    with Path(path).open("a", encoding="utf-8") as handle:
        handle.write(sanitize_summary(text))
        if not text.endswith("\n"):
            handle.write("\n")


def set_output(path: str | os.PathLike[str] | None, name: str, value: str) -> None:
    """One step output. Names and values are validated: a newline in a value would let a
    string forge further outputs in ``$GITHUB_OUTPUT``."""
    if not _OUTPUT_NAME_RE.fullmatch(name) or not _OUTPUT_VALUE_RE.fullmatch(value):
        raise Incomplete(f"refusing to write the step output '{name}': unsafe value")
    if not path:
        return
    with Path(path).open("a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")
