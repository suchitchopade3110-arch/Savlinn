"""Which files can affect a rule or a detector (M5-B, goal item 1).

A scan ends INCOMPLETE when a file a rule could read could not be read. Before M5-B that included
files no rule can read in that state: a Helm template with a ``.yaml`` name that is not YAML, a 13 MB
JSON data dump. This module says exactly when such a file *cannot* matter, so the engine may skip it
(listed, counted, never silent) instead of failing the whole scan.

The test is deliberately simple and one-sided: **a file is irrelevant only if the text holds nothing
any reader of configuration could use**. It never tries to model a syntax (an earlier version looked
for a key *followed by a separator* and was beaten by comments, YAML aliases, explicit keys and
folded strings: the independent security review found six spellings). Instead a file stays relevant
when it holds any of these:

* an MCP key word (``config_rules.MCP_KEYS``, any letter case) as a whole word, or, in JSON, as a
  whole quoted string. S1 reads a dictionary key only, and a key that is spelled out plainly is a
  whole word (or a whole quoted string); a longer word (``workspace-mcp``, ``observers``) is a
  different key;
* ``SVALINN_TEST_MODE`` (SX), or ``NO_WEIGHTS_ONLY_LOAD`` (the B614 downgrade searches every text file
  for the torch override variable);
* an escape that could spell a letter (``\u006d``, ``\x6d``, ``\U0000006d``), or a backslash at a
  line end (a folded quoted YAML key);
* a NUL byte, a UTF-16/32 byte-order mark, or bytes that are not UTF-8: the loaders decode such
  files differently from the byte search, so the search cannot vouch for them.

Python, notebooks, lock files, requirements files and ``pyproject.toml`` are never skipped here.

``tests/rules/test_relevance.py`` checks every category against ``RULE_INPUTS`` and, with Svalinn's
own loaders as the oracle, that every document S1 can read matches. The meta run proves the tests
fail when the check is switched off.
"""

from __future__ import annotations

import codecs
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
TORCH_KEYWORD = "no_weights_only_load"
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
    RuleInput("B614 override check", frozenset({"*"}), keywords=(TORCH_KEYWORD,)),
    RuleInput("B614 filter", frozenset({".txt", ".in", ".lock", ".toml"}), names=LOCK_NAMES),
)

#: Case-folded words that make a configuration file relevant to the readers of configuration.
CONFIG_KEYWORDS = (*MCP_KEYWORDS, SX_KEYWORD, TORCH_KEYWORD)

_BOUNDARY = rb"A-Za-z0-9_-"
_MCP_ALT = b"|".join(re.escape(k.encode()) for k in sorted(MCP_KEYWORDS, key=len, reverse=True))
#: An MCP key word as a whole word: not part of a longer name (``workspace-mcp``, ``observers``).
_WORD = re.compile(
    rb"(?<![" + _BOUNDARY + rb"])(?:" + _MCP_ALT + rb")(?![" + _BOUNDARY + rb"])", re.I
)
#: An MCP key word as a whole quoted string: what a JSON key can look like.
_QUOTED = re.compile(rb"[\"'](?:" + _MCP_ALT + rb")[\"']", re.I)
#: A key can be spelled with an escape (JSON ``\u006d``, YAML ``\x6d``, TOML ``\U0000006d``), or a
#: quoted YAML key can be folded over a line end (``\`` then a line break, including U+0085, U+2028
#: and U+2029). Any such backslash keeps a file relevant.
_ESCAPE = re.compile(
    rb"\\(?:u00|x|U000000)[4-7][0-9a-fA-F]"  # an escaped ASCII letter or digit
    rb"|\\(?:\r\n|\r|\n|\xc2\x85|\xe2\x80[\xa8\xa9])"  # a folded line
)
_OTHER = re.compile(
    rb"(?:" + re.escape(SX_KEYWORD.encode()) + rb"|" + re.escape(TORCH_KEYWORD.encode()) + rb")",
    re.I,
)
_UTF16_32_BOMS = (b"\xff\xfe", b"\xfe\xff")
#: Longest thing searched for (an escape is 10 bytes, a keyword 11) plus the characters around it.
OVERLAP = 64


def is_config_data(name: str) -> bool:
    """A JSON/YAML/TOML file that no check reads by its name. ``pyproject.toml`` and the lock files
    are read by the B614 filter, which reports its own failure, and are never skipped."""
    lower = name.lower()
    return os.path.splitext(lower)[1] in CONFIG_SUFFIXES and lower not in LOCK_NAMES


def _text_matters(raw: bytes, suffix: str) -> bool:
    if _OTHER.search(raw) is not None or _ESCAPE.search(raw) is not None:
        return True
    if suffix in (".json", ".jsonc"):
        return _QUOTED.search(raw) is not None
    return _WORD.search(raw) is not None or _QUOTED.search(raw) is not None


def _not_utf8(raw: bytes) -> bool:
    """NUL, a UTF-16/32 byte-order mark or bytes that are not UTF-8."""
    if b"\x00" in raw or raw.startswith(_UTF16_32_BOMS):
        return True
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def config_text_matters(text: str | bytes, suffix: str = "") -> bool:
    """Could a reader of configuration find something in ``text``? See the module docstring.
    ``suffix`` (``.json``, ``.yaml``, ``.toml`` ...) only decides how a bare key word counts: in JSON
    a key is always a quoted string; in every other syntax a whole word anywhere counts."""
    if isinstance(text, str):
        text = text.encode("utf-8", "surrogatepass")
    return _not_utf8(text) or _text_matters(text, suffix)


def stream_matters(chunks: Iterable[bytes], suffix: str = "") -> bool:
    """``config_text_matters`` for a file read in pieces. Nothing here depends on a gap or a
    separator, so a window of the last ``OVERLAP`` bytes plus the next piece sees every match that
    straddles a boundary; a word cut at the end of a window can only add a false "relevant". The
    UTF-8 check runs on the stream with an incremental decoder. Constant memory."""
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    tail = b""
    first = True
    for chunk in chunks:
        if first:
            first = False
            if chunk.startswith(_UTF16_32_BOMS):
                return True
        if b"\x00" in chunk:
            return True
        try:
            decoder.decode(chunk)
        except UnicodeDecodeError:
            return True
        window = tail + chunk
        if _text_matters(window, suffix):
            return True
        tail = window[-OVERLAP:]
    try:
        decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return True
    return False
