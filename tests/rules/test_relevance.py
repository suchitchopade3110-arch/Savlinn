"""M5-B J2: every skip category is checked against what the rules read.

The category tests in ``tests/security/test_skip_relevance.py`` run the engine. These check the
claim behind them: a file ``is_config_data`` / ``config_text_matters`` call irrelevant cannot be
read by any rule or detector.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from svalinn.engine import TS_SUFFIXES
from svalinn.parsers import load_json, load_toml, load_yaml_all
from svalinn.parsers.safe import ParseLimit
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


def test_only_keyword_gated_rules_read_the_config_suffixes() -> None:
    gated = {r.rule for r in RULE_INPUTS if r.keywords is not None}
    for rule in RULE_INPUTS:
        if rule.suffixes & set(CONFIG_SUFFIXES) and not rule.names:
            assert rule.rule in gated, f"{rule.rule} reads configuration files without a keyword"


def test_config_data_is_exactly_the_configuration_suffixes_minus_what_is_read_by_name() -> None:
    for suffix in CONFIG_SUFFIXES:
        assert is_config_data(f"data{suffix}")
        assert is_config_data(f"DATA{suffix.upper()}")
    for name in (*LOCK_NAMES, "Pipfile.lock", "requirements.txt"):
        assert not is_config_data(name)
    assert is_config_data("requirements-x.json"), "S1 parses it: it must not be dropped silently"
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


# ---- S1: whatever the file looks like, the loaders are the oracle -----------------------------------

NAMES = st.sampled_from(sorted(MCP_KEYS))
CASES = st.sampled_from([str.lower, str.upper, str.title, str.swapcase])
SPEC = {"command": "npx", "args": ["x"]}
SPEC_JSON = json.dumps(SPEC)


def _json_variants(k: str, pad: str) -> list[str]:
    body = f'{{"server": {SPEC_JSON}}}'
    return [
        f'{{"{k}": {body}}}',
        f'{{"{k}":{body}}}',
        f'{{\n  "{k}"\n  :\n  {body}\n}}',
        f'{{"{k}" // launch list\n : {body}}}',
        f'{{"{k}" /** doc */ : {body}}}',
        f'{{"{k}" /* {pad} */ : {body}}}',
        f'// c\n{{"{k}": {body}}} // end',
        f'{{"pad{pad}": 1, "{k}": {body}}}',
    ]


def _yaml_variants(k: str, pad: str) -> list[str]:
    body = f"{{server: {SPEC_JSON}}}"
    block = f"\n  server: {SPEC_JSON}\n"
    return [
        f"{k}:{block}",
        f"{k} :{block}",
        f"'{k}':{block}",
        f'"{k}":{block}',
        f"{{{k}: {body}}}",
        f"? {k}\n:{block}",
        f"? {k} # c\n:{block}",
        f"? {k}\n# c\n:{block}",
        f"? {k}\u2028:{block}",
        f"? {k}\u0085:{block}",
        f"name: &a {k}\n*a :{block}",
        f"name: &a '{k}'\n*a :{block}",
        f'? "{k[:2]}\\\n  {k[2:5]}\\\n  {k[5:]}"\n:{block}' if len(k) > 5 else f"{k}:{block}",
        f'? "{k[:2]}\\\n{" " * 40}{k[2:]}"\n:{block}',
        f'"\\x{ord(k[0]):02x}{k[1:]}":{block}',
        f"!!str {k}:{block}",
        f"top: 1\n{pad}: 2\n{k}:{block}",
    ]


def _toml_variants(k: str, pad: str) -> list[str]:
    cmd = 'command = "npx"\nargs = ["x"]\n'
    return [
        f"[{k}.server]\n{cmd}",
        f'{k} = {{ server = {{ command = "npx" }} }}\n',
        f"[tool]\n[tool.{k}.server]\n{cmd}",
        f'"{k}".server = {{ command = "npx" }}\n',
        f"{k}.server.command = 'npx'\n",
        f"[ {k} . server ]\n{cmd}",
        f'["{k}".server]\n{cmd}',
        f'["\\u{ord(k[0]):04x}{k[1:]}".server]\n{cmd}',
        f"# {pad}\n[{k}.server]\n{cmd}",
    ]


def _loaded(text: str, suffix: str) -> Any:
    data = text.encode()
    try:
        if suffix == ".toml":
            return load_toml(data, what="t")
        if suffix in (".yaml", ".yml"):
            docs = load_yaml_all(data, what="t")
            return docs if len(docs) != 1 else docs[0]
        try:
            return load_json(data, what="t")
        except ParseLimit:
            return load_json(data, what="t", jsonc=True)
    except (ParseLimit, ValueError, RecursionError):
        return None


@settings(max_examples=120, deadline=None)
@given(key=NAMES, case=CASES, pad=st.text(alphabet="abc xyz.", min_size=0, max_size=300))
def test_every_document_s1_can_read_matches_in_every_spelling(
    key: str,
    case,  # type: ignore[no-untyped-def]
    pad: str,
) -> None:
    """The oracle is Svalinn's own loaders: whatever they parse into something S1 reads, the text
    check must call relevant (``_walk_specs`` is S1's reader). Includes every spelling the
    independent security review found beating the first design."""
    spelled = case(key)
    read = 0
    for suffix, texts in (
        (".json", _json_variants(spelled, pad)),
        (".jsonc", _json_variants(spelled, pad)),
        (".yaml", _yaml_variants(spelled, pad)),
        (".yml", _yaml_variants(spelled, pad)),
        (".toml", _toml_variants(spelled, pad)),
    ):
        for text in texts:
            parsed = _loaded(text, suffix)
            if parsed is None or not _walk_specs(parsed):
                continue
            read += 1
            assert config_text_matters(text, suffix), (suffix, text)
            assert config_text_matters(text.encode(), suffix)
            assert stream_matters([text.encode()], suffix)
            assert stream_matters([text.encode()[:7], text.encode()[7:]], suffix)
    assert read >= 20, "too few spellings were readable: the oracle is not exercising the check"


def test_the_spellings_the_security_review_found_are_all_readable_by_the_loaders() -> None:
    """Guard for the test above: each of these really is something S1 reads (so the property is not
    vacuous for the cases that mattered)."""
    cases = [
        (".json", f'{{"mcpServers" // c\n : {{"s": {SPEC_JSON}}}}}'),
        (".json", f'{{"mcpServers" /** x */ : {{"s": {SPEC_JSON}}}}}'),
        (".yaml", f'? "mc\\\n  pSer\\\n  vers"\n:\n  s: {SPEC_JSON}\n'),
        (".yaml", f'? "mc\\\n  pSer\\\n  vers"\n:\n  s: {SPEC_JSON}\n'),
        (".yaml", f'? "mc\\\n  pSer\\\n  vers"\n:\n  s: {SPEC_JSON}\n'),
        (".yaml", f'? "mc\\\n  pSer\\\n  vers"\n:\n  s: {SPEC_JSON}\n'),
    ]
    cases += [
        (".yaml", f"name: &a mcpServers\n*a :\n  s: {SPEC_JSON}\n"),
        (".yaml", f"? mcpServers # c\n:\n  s: {SPEC_JSON}\n"),
        (".yaml", f"? mcpServers\n# c\n:\n  s: {SPEC_JSON}\n"),
        (".yaml", f"? mcpServers\u0085:\n  s: {SPEC_JSON}\n"),
        (".yaml", f'? "mc\\\n{" " * 40}pServers"\n:\n  s: {SPEC_JSON}\n'),
        (".yaml", f"!!str mcpServers:\n  s: {SPEC_JSON}\n"),
    ]
    for suffix, text in cases:
        parsed = _loaded(text, suffix)
        assert parsed is not None, (suffix, text)
        assert _walk_specs(parsed), (suffix, text)
        assert config_text_matters(text, suffix), (suffix, text)


def test_whole_words_count_and_longer_names_do_not() -> None:
    for key in MCP_KEYS:
        assert config_text_matters(f"{key}:", ".yaml")
        assert config_text_matters(key.upper(), ".yaml")
        assert config_text_matters(f"[{key}]", ".toml")
        assert config_text_matters(f'"{key.upper()}"', ".json")
        assert config_text_matters(f"'{key}'", ".jsonc")
        assert not config_text_matters(f"x-{key}:", ".yaml"), "a longer name is a different key"
        assert not config_text_matters(f"{key}x:", ".yaml")
        assert not config_text_matters(f"{key}_x", ".toml")
        assert not config_text_matters(f"{key}", ".json"), "a bare word is not a JSON key"
        assert not config_text_matters(f'"{key}x"', ".json")
    assert set(relevance.MCP_KEYWORDS) == set(MCP_KEYS)


def test_the_other_readers_of_text_are_keywords_too() -> None:
    for token in ("SVALINN_TEST_MODE", "svalinn_test_mode", "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD"):
        for suffix in ("", ".json", ".yaml", ".toml"):
            assert config_text_matters(f"x {token} y", suffix), (token, suffix)


def test_a_file_the_search_cannot_vouch_for_is_relevant() -> None:
    plain = b'{"name": "nothing here"}'
    assert not config_text_matters(plain, ".json")
    assert config_text_matters(plain.decode().encode("utf-16"), ".json")  # BOM + NULs
    assert config_text_matters(plain.decode().encode("utf-16-le"), ".json")  # NULs
    assert config_text_matters(plain + b"\xff\xfe", ".json")  # not UTF-8
    assert config_text_matters(b"\xef\xbb\xbf" + plain + b"\xc3\x28", ".json")
    assert not config_text_matters(b"\xef\xbb\xbf" + plain, ".json"), "a UTF-8 BOM is fine"
    assert stream_matters([plain, b"\xff"], ".json")
    assert stream_matters([plain.decode().encode("utf-16")], ".json")
    assert stream_matters([plain, plain.decode().encode("utf-16-le")], ".json")
    assert stream_matters([b'{"a": "\xc3', b'"}'], ".json"), "a UTF-8 sequence cut open at the end"
    assert not stream_matters([b'{"a": "caf\xc3', b'\xa9 nothing"}'], ".json"), "a valid cut"


def test_the_toml_rendering_of_an_mcp_config_matters() -> None:
    assert config_text_matters('[mcp_servers.fs]\ncommand = "npx"\n', ".toml")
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
