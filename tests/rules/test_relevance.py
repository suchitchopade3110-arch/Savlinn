"""M5-B J2: every skip category is checked against what the rules read.

The category tests in ``tests/security/test_skip_relevance.py`` run the engine. These check the
claim behind them: a file ``is_config_data`` / ``config_text_matters`` call irrelevant cannot be
read by any rule or detector.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from svalinn.engine import TS_SUFFIXES
from svalinn.rules import relevance
from svalinn.rules.config_rules import MCP_KEYS, _walk_specs, rule_sx
from svalinn.rules.corpus import CONFIG_SUFFIXES, Corpus, TextFile
from svalinn.rules.lockfiles import find_torch_versions
from svalinn.rules.relevance import (
    LOCK_NAMES,
    RULE_INPUTS,
    config_text_matters,
    is_config_data,
    stream_matters,
)
from svalinn.walker.walk import FileEntry, is_scannable

# ---- the table of what each rule reads ---------------------------------------------------------


def test_every_rule_input_that_reads_every_file_of_its_type_is_never_config_data() -> None:
    for rule in RULE_INPUTS:
        if rule.keywords is not None:
            continue
        samples = sorted(rule.names) or [f"x{s}" for s in sorted(rule.suffixes)]
        for name in samples:
            assert not is_config_data(name), f"{rule.rule} reads {name} but it may be skipped"
        for name in samples:
            assert not is_config_data(f"requirements{name}")


def test_only_keyword_gated_rules_read_the_config_suffixes() -> None:
    gated = {r.rule for r in RULE_INPUTS if r.keywords is not None}
    for rule in RULE_INPUTS:
        if rule.suffixes & set(CONFIG_SUFFIXES) and not rule.names:
            assert rule.rule in gated, f"{rule.rule} reads configuration files without a keyword"


def test_config_data_is_exactly_the_configuration_suffixes_minus_what_is_read_by_name() -> None:
    for suffix in CONFIG_SUFFIXES:
        assert is_config_data(f"data{suffix}")
        assert is_config_data(f"DATA{suffix.upper()}")
    for name in (*LOCK_NAMES, "Pipfile.lock", "requirements.txt", "requirements-dev.yaml"):
        assert not is_config_data(name)
    for name in ("a.py", "a.ipynb", "a.txt", "a.md", "Makefile", "a.sh", "a.lock", "a"):
        assert not is_config_data(name)


def test_the_torch_filter_reads_no_file_that_may_be_skipped() -> None:
    names = [
        "data.json", "data.yaml", "data.toml", "pyproject.toml", "uv.lock", "poetry.lock",
        "Pipfile.lock", "requirements.txt", "constraints.txt", "x.in", "package.json",
    ]  # fmt: skip
    read: list[str] = []

    def reader(path: str) -> bytes:
        read.append(path)
        return b"torch==2.5.0\n"

    files = [FileEntry(n, 10, 1, i) for i, n in enumerate(names)]
    find_torch_versions(files, reader)
    assert read, "the probe read nothing: the test proves nothing"
    assert not [p for p in read if is_config_data(p)], read


def test_nothing_the_walker_never_reads_is_config_data() -> None:
    for name in ("x.go", "x.rs", "x.png", "x.pdf", "x.csv", "x.bin", "x.tsv"):
        assert not is_scannable(name)
        assert not is_config_data(name)
    for suffix in TS_SUFFIXES:
        assert not is_config_data(f"x{suffix}")


# ---- S1: whatever the file looks like, an MCP key in key position is a keyword -----------------------

NAMES = st.sampled_from(sorted(MCP_KEYS))
CASES = st.sampled_from([str.lower, str.upper, str.title, str.swapcase])
SPEC = st.fixed_dictionaries(
    {"command": st.just("npx"), "args": st.just(["x"])}
) | st.fixed_dictionaries({"url": st.just("http://example.invalid/mcp")})


def _toml_renderings(key: str, spec: dict) -> list[str]:  # type: ignore[type-arg]
    first = "command" if "command" in spec else "url"
    inline = ", ".join(f"{k} = {json.dumps(v)}" for k, v in spec.items())
    return [
        f"[{key}.server]\n" + "\n".join(f"{k} = {json.dumps(v)}" for k, v in spec.items()) + "\n",
        f"{key} = {{ server = {{ {inline} }} }}\n",
        f"[tool]\n[tool.{key}.server]\n"
        + "\n".join(f"{k} = {json.dumps(v)}" for k, v in spec.items()),
        f'"{key}".server = {{ {inline} }}\n',
        f"{key}.server.{first} = {json.dumps(spec[first])}\n",
    ]


@settings(max_examples=150, deadline=None)
@given(
    key=NAMES,
    case=CASES,
    spec=SPEC,
    depth=st.integers(0, 3),
    indent=st.sampled_from([None, 1, 2, 4]),
)
def test_any_document_s1_can_read_holds_a_keyword_in_every_rendering(
    key: str,
    case,  # type: ignore[no-untyped-def]
    spec: dict,  # type: ignore[type-arg]
    depth: int,
    indent: int | None,
) -> None:
    spelled = case(key)
    doc: object = {spelled: {"server": spec}}
    for level in range(depth):
        doc = {f"level{level}": doc}
    assert _walk_specs(doc), "the document is not an MCP config: the strategy is broken"
    renderings = {
        ".json": [
            json.dumps(doc, indent=indent),
            json.dumps(doc, indent=indent, ensure_ascii=False),
            json.dumps(doc, indent=indent, separators=(",", ":")),
            json.dumps(doc, indent=indent).replace('": ', '" : ').replace('":{', '"\n:{'),
        ],
        ".jsonc": [
            "// c\n" + json.dumps(doc, indent=indent) + "\n/* x */",
            json.dumps(doc, indent=indent).replace('": ', '" /* c */ : '),
        ],
        ".yaml": [
            yaml.safe_dump(doc),
            yaml.safe_dump(doc, default_flow_style=True),
            yaml.safe_dump(doc).replace(f"{spelled}:", f"{spelled} :"),
            yaml.safe_dump(doc).replace(f"{spelled}:", f"'{spelled}':"),
            f"? {spelled}\n: {json.dumps(doc[spelled] if depth == 0 else doc)}\n"
            if depth == 0
            else yaml.safe_dump(doc),
        ],
    }
    for suffix, texts in renderings.items():
        for text in texts:
            assert config_text_matters(text, suffix), (suffix, text)
            assert config_text_matters(text.encode(), suffix)
            assert config_text_matters(text), "an unknown suffix must be at least as wide"
            assert stream_matters([text.encode()], suffix)
    if not depth:
        for text in _toml_renderings(spelled, spec):
            assert _walk_specs(tomllib.loads(text)), f"not an MCP config: {text!r}"
            assert config_text_matters(text, ".toml"), text
            assert config_text_matters(text), text


def test_every_mcp_key_is_a_keyword_in_key_position_and_only_there() -> None:
    for key in MCP_KEYS:
        assert config_text_matters(f"{key}:", ".yaml")
        assert config_text_matters(f'"{key.upper()}" :', ".json")
        assert config_text_matters(f"[{key}]", ".toml")
        assert not config_text_matters(key, ".yaml"), "a bare word is not a key"
        assert not config_text_matters(f"x-{key}:", ".yaml"), "a longer name is not the key"
        assert not config_text_matters(f"{key}x:", ".yaml")
        assert not config_text_matters(f"{key}.name", ".yaml"), "a dot is a TOML separator only"
        assert not config_text_matters(f"{key}=", ".json"), "= is a TOML separator only"
    # the key set is what the relevance check is built on: a new key must not slip past
    assert set(relevance.MCP_KEYWORDS) == set(MCP_KEYS)


def test_the_toml_rendering_of_an_mcp_config_matters() -> None:
    text = '[mcp_servers.fs]\ncommand = "npx"\nargs = ["x"]\n'
    assert config_text_matters(text, ".toml")
    assert config_text_matters('[mcp.servers.fs]\nurl = "http://a"\n', ".toml")


def test_no_non_ascii_character_lowercases_into_a_keyword_letter() -> None:
    """S1 compares ``key.lower()``. The byte search lowers ASCII only, so a character outside ASCII
    that lowercases to a letter of a keyword would be missed. There is none."""
    letters = set("".join(relevance.MCP_KEYWORDS))  # SX compares exact text, not .lower()
    bad = [
        hex(cp)
        for cp in range(0x80, sys.maxunicode + 1)
        if not 0xD800 <= cp <= 0xDFFF and set(chr(cp).lower()) & letters
    ]
    assert not bad, bad


def test_the_escape_guard_catches_escaped_ascii_and_ignores_ordinary_unicode_escapes() -> None:
    assert config_text_matters(b'{"\\u006dcp": 1}')
    assert config_text_matters(b'{"\\u004DCP": 1}')
    assert config_text_matters(b"'\\x6dcp': 1")
    assert config_text_matters(b'm = "\\U0000006dcp"')
    assert not config_text_matters(b'{"name": "caf\\u00e9 \\u4e2d\\u6587"}')
    assert not config_text_matters(b'{"x": "\\u0001"}')


# ---- SX: the variable, in any case ----------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    prefix=st.text(alphabet="abc \t=\"':", max_size=12),
    value=st.sampled_from(["1", " 1", "'1'", '"1"']),
    sep=st.sampled_from(["=", ": ", " = ", ":"]),
)
def test_whenever_sx_can_fire_the_file_text_matters(prefix: str, value: str, sep: str) -> None:
    lines = [f"{prefix}SVALINN_TEST_MODE{sep}{value}", "APP_ENV=production"]
    text = "\n".join(lines)
    corpus = Corpus(files=[])
    corpus.texts["deploy/prod.env"] = TextFile("deploy/prod.env", text, text.split("\n"))
    if rule_sx(corpus):
        assert config_text_matters(text)
        assert stream_matters([text.encode()])
    assert config_text_matters(text)  # the variable itself is the keyword, found or not


# ---- the streamed search finds what the whole-file search finds ----------------------------------

KEY_FORMS = [
    (b'"mcpServers": 1', ".json"),
    (b"servers :", ".yaml"),
    (b"'mcp' /* c */ :", ".jsonc"),
    (b"[mcp_servers.x]", ".toml"),
    (b"mcp.servers.x = 1", ".toml"),
    (b"SVALINN_TEST_MODE", ".yaml"),
    (b"\\u006d", ".json"),
    (b"\\x6d", ".yaml"),
]


@settings(max_examples=250, deadline=None)
@given(
    body=st.binary(max_size=300),
    form=st.sampled_from(KEY_FORMS),
    at=st.integers(0, 300),
    size=st.integers(1, 40),
)
def test_a_streamed_search_never_misses_what_a_whole_file_search_finds(
    body: bytes, form: tuple[bytes, str], at: int, size: int
) -> None:
    needle, suffix = form
    clean = re.sub(rb"(?i)mcp|servers|svalinn_test_mode|\\", b"-", body)
    data = clean[:at] + b" " + needle + b"\n" + clean[at:]
    pieces = [data[i : i + size] for i in range(0, len(data), size)]
    assert config_text_matters(data, suffix)
    assert stream_matters(pieces, suffix)


@settings(max_examples=100, deadline=None)
@given(body=st.text(alphabet='abcdefg0123456789 {}[]":,\n', max_size=400), size=st.integers(1, 50))
def test_a_file_without_a_keyword_is_clean_whatever_the_piece_size(body: str, size: int) -> None:
    data = body.encode()
    pieces = [data[i : i + size] for i in range(0, len(data), size)]
    for suffix in ("", ".json", ".yaml", ".toml"):
        assert not config_text_matters(data, suffix)
        assert not stream_matters(pieces, suffix)


def test_the_overlap_covers_the_longest_keyword_and_escape() -> None:
    assert max(len(k) for k in relevance.CONFIG_KEYWORDS) <= relevance.OVERLAP
    assert len("\\U0000006d") <= relevance.OVERLAP


def test_a_skip_category_has_report_words() -> None:
    from svalinn.core import skipped

    for category in relevance.SkipCategory:
        assert category.value in skipped.CATEGORY_TEXT
        assert skipped.describe(category.value) != skipped.describe("unknown_category")


@pytest.mark.parametrize(
    "name", ["mcp.json", ".mcp.json", "claude_desktop_config.json", ".cursor/mcp.json"]
)
def test_the_well_known_mcp_config_names_are_config_data_and_matter_when_they_hold_the_key(
    name: str,
) -> None:
    assert is_config_data(name.rsplit("/", 1)[-1])
    assert config_text_matters('{"mcpServers": {}}')
