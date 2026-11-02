"""Escaping of untrusted text for each output sink (T13 terminal part, T14, T15 groundwork).

Untrusted text is anything that came from an evidence file, a repository, a model response
or user config: messages, excerpts, snippets, paths, titles, N/A reasons. Each sink has one
function here; renderers must pass every untrusted string through it. Each function also
asserts the text was redacted at capture (``core.redact.assert_redacted``).

- ``terminal_text``: removes ANSI/OSC escape sequences, C0/C1 controls and bidi overrides.
  Rich markup is neutralised separately by rendering the result as ``rich.text.Text``
  (never as markup) in ``core.outputs.terminal.cell``.
- ``sarif_text``: for SARIF ``message.text``: controls removed, newlines collapsed, Markdown
  metacharacters stripped, backslash and ``[`` ``]`` escaped so GitHub can't turn embedded
  ``[text](id)`` into links (M0.4 F7.2), length capped.
- ``markdown_text``: for the CI job summary: controls removed, newlines collapsed, every
  ASCII punctuation character backslash-escaped (CommonMark), which also breaks ``::``
  workflow commands, HTML tags, autolinks, mentions and table pipes.
"""

from __future__ import annotations

import re

from svalinn.core import redact as _redact

# CSI ... final byte, OSC ... BEL/ST, DCS/SOS/PM/APC ... ST, and two-byte ESC sequences.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?"
    r"|\x1b[PX^_][^\x1b]*(?:\x1b\\)?"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
)
# C0 (incl. \t \n \r), DEL, C1, and Unicode bidi / zero-width controls (Trojan Source).
_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")
_SPACES_RE = re.compile(r" {2,}")
_MD_STRIP_RE = re.compile(r"[`*~<>|]")
_MD_PUNCT_RE = re.compile(r"([!-/:-@\[-`{-~])")

SARIF_TEXT_MAX = 1000
TERMINAL_TEXT_MAX = 500
MARKDOWN_TEXT_MAX = 500


def strip_controls(text: str) -> str:
    """Remove escape sequences and control characters; control chars become spaces."""
    text = _ANSI_RE.sub("", text)
    text = _CONTROL_RE.sub(" ", text)
    return _SPACES_RE.sub(" ", text).strip()


def _cap(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def terminal_text(text: str) -> str:
    _redact.assert_redacted(text, "terminal")
    return _cap(strip_controls(text), TERMINAL_TEXT_MAX)


def sarif_text(text: str) -> str:
    _redact.assert_redacted(text, "SARIF")
    text = _cap(_MD_STRIP_RE.sub("", strip_controls(text)).lstrip("#").strip(), SARIF_TEXT_MAX)
    return text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def markdown_text(text: str) -> str:
    _redact.assert_redacted(text, "job summary")
    return _MD_PUNCT_RE.sub(r"\\\1", _cap(strip_controls(text), MARKDOWN_TEXT_MAX))
