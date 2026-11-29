"""Which files can affect a rule or a detector (M5-B, goal item 1).

A scan ends INCOMPLETE when a file a rule could read could not be read. Before M5-B that included
files no rule can read in that state: a Helm template with a ``.yaml`` name that is not YAML, a 13 MB
JSON data dump. This module says exactly when such a file *cannot* matter, so the engine may skip it
(listed, counted, never silent) instead of failing the whole scan.

Nothing here is a guess about file names. Each category is tied to the inputs the rules declare:

* ``S1a`` / ``S1b`` read a parsed JSON/YAML/TOML document only below a key in
  ``config_rules.MCP_KEYS``. A file that holds none of those key words, however it is spelled, has
  nothing for them to find, whether or not it parses.
* ``SX`` reads text files and only acts on a line that mentions ``SVALINN_TEST_MODE``.
* Everything else (S2, S3, S4, R1, the detectors, Bandit) reads Python: ``.py``, ``.pyi``,
  ``.pyw``, notebooks and shebang scripts. They are never skipped here.
* The B614 filter reads lock files, requirements files and ``pyproject.toml`` by name. They are
  never skipped here.

``tests/rules/test_relevance.py`` checks every category against ``RULE_INPUTS`` and against the
rules themselves, and the meta run proves the tests fail when the check is switched off.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from svalinn.rules.config_rules import MCP_KEYS
from svalinn.rules.corpus import CONFIG_SUFFIXES


class SkipCategory(StrEnum):
    """Why a file was skipped although it is scannable. Stable codes (they appear in evidence);
    their report wording is in ``svalinn.core.skipped``."""

    CONFIG_NOT_PARSED = "config_not_parsed_no_rule_keyword"
    OVERSIZE_DATA = "oversize_data_no_rule_keyword"


@dataclass(frozen=True)
class RuleInput:
    """What one rule or check reads. ``keywords is None``: it reads every such file;
    otherwise it can only act on a file whose text holds one of them (case-folded)."""

    rule: str
    suffixes: frozenset[str]
    names: frozenset[str] = frozenset()
    keywords: tuple[str, ...] | None = None


PY_SUFFIXES = frozenset({".py", ".pyi", ".pyw", ".ipynb"})
#: Files whose content the B614 torch filter reads by name (``rules/lockfiles.py``).
LOCK_NAMES = frozenset({"uv.lock", "poetry.lock", "pipfile.lock", "pyproject.toml"})
SX_KEYWORD = "svalinn_test_mode"
MCP_KEYWORDS = tuple(sorted(MCP_KEYS))

#: Every rule, check and detector that reads a file, and which files. The skip categories below
#: may only cover files that appear here solely behind a keyword (tests/rules/test_relevance.py).
RULE_INPUTS: tuple[RuleInput, ...] = (
    RuleInput("S1a", frozenset(CONFIG_SUFFIXES), keywords=MCP_KEYWORDS),
    RuleInput("S1b", frozenset(CONFIG_SUFFIXES), keywords=MCP_KEYWORDS),
    RuleInput("SX", frozenset({"*"}), keywords=(SX_KEYWORD,)),
    RuleInput("S1a/S1b (Python)", PY_SUFFIXES),
    RuleInput("S2", PY_SUFFIXES),
    RuleInput("S3", PY_SUFFIXES),
    RuleInput("S4", PY_SUFFIXES),
    RuleInput("R1", PY_SUFFIXES),
    RuleInput("detectors", PY_SUFFIXES),
    RuleInput("Bandit (B301/B614/B615)", PY_SUFFIXES),
    RuleInput("B614 filter", frozenset({".txt", ".in", ".lock", ".toml"}), names=LOCK_NAMES),
)

#: Case-folded key words that make a configuration file relevant to the rules that read it.
CONFIG_KEYWORDS = (*MCP_KEYWORDS, SX_KEYWORD)

#: A key can be spelled with an escape: ``"\u006dcpServers"`` in JSON, ``"\x6dcp"`` in YAML,
#: ``"\u006dcp"`` in TOML; a quoted YAML key can also be folded over a line end with ``\``.
#: Any escape of an ASCII letter or digit, or a short quoted token folded that way, keeps a file
#: relevant. (A shell line continuation in a block scalar is not a quoted token: it does not.)
_ESCAPE = re.compile(
    rb"\\(?:u00|x|U000000)[4-7][0-9a-fA-F]"  # an escaped ASCII letter or digit
    rb'|"[^"\n]{0,30}\\\r?\n[^"\n]{0,30}"'  # a short quoted token folded over a line end
)
#: Longest keyword and escape, plus slack: the overlap between two chunks of a streamed file.
OVERLAP = max(len(k) for k in CONFIG_KEYWORDS) + 260  # key + quote + a 200-byte comment gap

# An MCP key is a *key*: the key word, not part of a longer word (``workspace-mcp``, ``observers``,
# ``mcppl``), followed, after an optional closing quote, spaces and comments, by the separator
# that makes it a key: ``:`` in JSON and YAML, ``=`` or a dot or ``]`` (dotted key, table header)
# in TOML. S1 only ever reads a dictionary key, so text without such a place has nothing for it.
_KEY_WORDS = (
    rb"(?:"
    + b"|".join(re.escape(k.encode()) for k in sorted(MCP_KEYWORDS, key=len, reverse=True))
    + rb")"
)
_GAP = rb"""["']?(?:\s|/\*[^*]{0,200}\*/)*"""
_KEY_COLON = re.compile(rb"(?<![A-Za-z0-9_-])" + _KEY_WORDS + _GAP + rb":", re.IGNORECASE)
_KEY_TOML = re.compile(rb"(?<![A-Za-z0-9_-])" + _KEY_WORDS + _GAP + rb"[=.\]]", re.IGNORECASE)


def is_config_data(name: str) -> bool:
    """A JSON/YAML/TOML file that no check reads by its name (lock files and ``pyproject.toml``
    are read by the B614 filter and are never skipped)."""
    lower = name.lower()
    return (
        os.path.splitext(lower)[1] in CONFIG_SUFFIXES
        and lower not in LOCK_NAMES
        and not lower.startswith("requirements")
    )


def config_text_matters(text: str | bytes, suffix: str = "") -> bool:
    """Could a rule that reads configuration find something in ``text``? ``True`` when it holds an
    MCP key in key position, ``SVALINN_TEST_MODE``, or an escape that could spell a key.
    ``suffix`` (``.json``, ``.yaml``, ``.toml`` ...) picks the syntax; unknown: every syntax."""
    raw = text if isinstance(text, bytes) else text.encode("utf-8", "surrogatepass")
    if SX_KEYWORD.encode() in raw.lower() or _ESCAPE.search(raw) is not None:
        return True
    toml = suffix == ".toml"
    colon = suffix in (".json", ".jsonc", ".yaml", ".yml")
    if not (toml or colon):
        return _KEY_COLON.search(raw) is not None or _KEY_TOML.search(raw) is not None
    return (_KEY_TOML if toml else _KEY_COLON).search(raw) is not None


def stream_matters(chunks: Iterable[bytes], suffix: str = "") -> bool:
    """``config_text_matters`` for a file read in pieces, with an overlap so a key word or an
    escape split across two pieces is still found. Constant memory. A key and its separator are
    kept together by the overlap, which also covers the longest allowed gap."""
    tail = b""
    for chunk in chunks:
        window = tail + chunk
        if config_text_matters(window, suffix):
            return True
        tail = window[-OVERLAP:]
    return False
