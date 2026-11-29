"""M5-B J2: a file is skipped only when no rule can read it as found. Everything a rule could read
stays INCOMPLETE. The meta run switches the relevance checks off (they then say "nothing matters")
and every test here must go red."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from engine_support import scan_files

from svalinn.engine import Budgets, ScanResult
from svalinn.walker.walk import WalkLimits

NOTHING_MATTERS = lambda *_a, **_k: False  # noqa: E731
EVERYTHING_MATTERS = lambda *_a, **_k: True  # noqa: E731

MCP_JSON = json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["some-mcp-server"]}}})
SMALL = WalkLimits(max_file_bytes=4096)


def markers(result: ScanResult) -> list[str]:
    """Markers other than "the tools were not run" (these tests scan without Semgrep/Bandit)."""
    return [m.detail for m in result.evidence.incomplete if "was not run" not in m.detail]


def skipped(result: ScanResult) -> dict[str, list[str]]:
    return {g.category: list(g.paths) for g in result.evidence.skipped}


def padded(body: str, size: int) -> str:
    return body + " " * size


# ---- a configuration file that does not parse -------------------------------------------------


@pytest.mark.control("svalinn.engine.config_text_matters", disabled=NOTHING_MATTERS)
def test_a_broken_config_that_holds_an_mcp_key_is_incomplete_not_skipped(tmp_path: Path) -> None:
    files = {
        "claude_desktop_config.json": '{"mcpServers": {"x": {"command": "npx", "args": ["y"]},',
        "a.py": "x = 1\n",
    }
    result = scan_files(tmp_path, files)
    assert any("claude_desktop_config.json" in m for m in markers(result))
    assert markers(result)
    assert skipped(result) == {}


@pytest.mark.control("svalinn.engine.config_text_matters", disabled=EVERYTHING_MATTERS)
def test_a_helm_template_without_any_rule_keyword_is_skipped_and_listed(tmp_path: Path) -> None:
    template = 'apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: {{ include "x.name" . }}\n'
    result = scan_files(tmp_path, {"chart/templates/sa.yaml": template, "a.py": "x = 1\n"})
    assert not markers(result)
    assert skipped(result) == {"config_not_parsed_no_rule_keyword": ["chart/templates/sa.yaml"]}


@pytest.mark.control("svalinn.engine.config_text_matters", disabled=NOTHING_MATTERS)
@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("values.yaml", "{{ x }}\nservers:\n  a:\n    command: x\n"),  # an MCP key
        ("values.yaml", "{{ x }}\nMCPSERVERS:\n  a: b\n"),  # any case
        ("values.yml", "{{ x }}\n{mcp: {a: {url: 'http://h'}}}\n"),  # flow style
        ("values.yaml", "{{ x }}\n'mcp_servers' :\n  a: b\n"),  # quoted, space before the colon
        ("values.yaml", "{{ x }}\n? mcpServers\n: {a: b}\n"),  # a complex key
        ("values.yaml", "{{ x }}\nmcp: # note\n  a: b\n"),
        ("c.json", '{"mcpServers": {"a": {"command": "x"}}'),  # truncated JSON
        ("c.json", '{"mcpServers" /* c */ : {}'),
        ("c.json", '{\n  "mcp"\n  :\n  {}'),
        ("c.jsonc", "{ 'servers': [ {'name': 'a'} "),
        ("codex.toml", '{{ x }}\n[mcp_servers.fs]\ncommand = "npx"\n'),
        ("codex.toml", "{{ x }}\n[mcp.servers.fs]\nurl = 'http://h'\n"),
        ("codex.toml", "{{ x }}\nmcp.servers.fs.command = 'x'\n"),
        ("codex.toml", "{{ x }}\nmcpServers = { fs = {} }\n"),
        ("codex.toml", "{{ x }}\n[[mcp]]\n"),
        ("values.yaml", "{{ x }}\nSVALINN_TEST_MODE: 1\n"),  # the SX variable
        ("values.yaml", "{{ x }}\nsvalinn_test_mode = 1\n"),
        (
            "c.json",
            '{"\\u006dcpServers": {"a": {"command": "npx"}}',
        ),  # a key spelled with an escape
        ("values.yaml", '{{ "\\x6dcp" }}: 1\n'),  # YAML escape of an ASCII letter
        ("values.yaml", '{{ x }}\n? "mc\\\np"\n: 1\n'),  # a key folded over a line end
    ],
)
def test_every_key_spelling_keeps_a_broken_config_incomplete(
    tmp_path: Path, name: str, text: str
) -> None:
    result = scan_files(tmp_path, {f"deploy/{name}": text, "a.py": "x = 1\n"})
    assert markers(result), "a file that might hold a rule's input was skipped"
    assert skipped(result) == {}


@pytest.mark.control("svalinn.engine.config_text_matters", disabled=EVERYTHING_MATTERS)
@pytest.mark.parametrize(
    ("name", "text"),
    [
        # the words appear, but not as a key: names, prose, longer words
        ("t.yaml", 'name: {{ include "workspace-mcp.fullname" . }}\n'),
        ("t.yaml", "task: {{ x }}\nname: egoschema_mcppl\n"),
        ("t.yaml", "{{ x }}\n- arbitrary_shell_mcp\n- unrestricted_filesystem_mcp\n"),
        ("t.yaml", "{{ x }}\ntext: our servers are in the cloud\nobservers: [a]\n"),
        ("t.json", '{"event": "mcp toolkit integration" '),
        (
            "t.yaml",
            "{{ x }}\ncommand:\n  - |\n    curl -fsS --max-time 10 \\\n      http://h/ \\\n      | head\n",
        ),
        ("t.json", '{"text": "we store it on our servers. Observers may attend", "id": "XMCPH6"'),
        ("t.toml", "{{ x }}\nname = 'a-mcp'\nworkers = ['servers', 'mcp-x']\n"),
    ],
)
def test_mcp_words_that_are_not_keys_do_not_keep_a_broken_config_incomplete(
    tmp_path: Path, name: str, text: str
) -> None:
    result = scan_files(tmp_path, {f"chart/{name}": text, "a.py": "x = 1\n"})
    assert not markers(result), markers(result)
    assert skipped(result) == {"config_not_parsed_no_rule_keyword": [f"chart/{name}"]}


@pytest.mark.control("svalinn.engine.config_text_matters", disabled=NOTHING_MATTERS)
def test_an_alias_bomb_with_a_keyword_is_incomplete_and_one_without_is_skipped(
    tmp_path: Path,
) -> None:
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [{', '.join(f'*a{i - 1}' for _ in range(9))}]" for i in range(1, 10)]
    bomb = "\n".join(lines) + "\n"
    plain = scan_files(tmp_path / "p", {"data.yaml": bomb, "a.py": "x = 1\n"})
    assert skipped(plain) == {"config_not_parsed_no_rule_keyword": ["data.yaml"]}
    assert not markers(plain)
    keyed = scan_files(tmp_path / "k", {"data.yaml": "mcpServers: 1\n" + bomb, "a.py": "x = 1\n"})
    assert any("data.yaml" in m and "more than 20 aliases" in m for m in markers(keyed))


@pytest.mark.control("svalinn.engine.config_text_matters", disabled=NOTHING_MATTERS)
def test_a_config_past_the_total_budget_is_skipped_only_without_keywords(tmp_path: Path) -> None:
    files = {
        "a.json": '{"x": 1}',
        "b.json": '{"y": 2}',
        "c.json": '{"mcpServers": {}}',
        "a.py": "x = 1\n",
    }
    result = scan_files(tmp_path, files, budgets=Budgets(max_structured_bytes=10))
    assert any("configuration files: the rest was not parsed" in m for m in markers(result))
    assert skipped(result) == {"config_not_parsed_no_rule_keyword": ["b.json"]}


# ---- a data file over the per-file cap ---------------------------------------------------------


@pytest.mark.control("svalinn.engine.stream_matters", disabled=EVERYTHING_MATTERS)
def test_an_oversize_json_data_file_is_skipped_and_listed(tmp_path: Path) -> None:
    data = json.dumps({"rows": list(range(3000))})
    assert len(data) > 4096
    result = scan_files(tmp_path, {"data/dump.json": data, "a.py": "x = 1\n"}, limits=SMALL)
    assert not markers(result)
    assert skipped(result) == {"oversize_data_no_rule_keyword": ["data/dump.json"]}


@pytest.mark.control("svalinn.engine.stream_matters", disabled=NOTHING_MATTERS)
@pytest.mark.parametrize(
    "needle",
    ['"mcpServers":', "SERVERS :", "'mcp' :", "SVALINN_TEST_MODE", "\\u006d", "\\x6d"],
)
def test_an_oversize_data_file_with_a_keyword_anywhere_in_it_stays_incomplete(
    tmp_path: Path, needle: str
) -> None:
    for where, body in {
        "start": needle + " " + "x" * 6000,
        "end": "x" * 6000 + " " + needle,
    }.items():
        result = scan_files(tmp_path / where, {"big.json": body, "a.py": "x = 1\n"}, limits=SMALL)
        assert markers(result), f"{needle} at the {where} was skipped"
        assert any("big.json" in m and "keyword" in m for m in markers(result))
        assert skipped(result) == {}


@pytest.mark.control("svalinn.engine.stream_matters", disabled=NOTHING_MATTERS)
def test_a_keyword_split_across_two_pieces_is_still_found(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from svalinn import engine

    real = engine.stream_file

    def tiny_pieces(root, entry, max_bytes, chunk_bytes=0):  # type: ignore[no-untyped-def]
        return real(root, entry, max_bytes, chunk_bytes=7)

    monkeypatch.setattr(engine, "stream_file", tiny_pieces)
    body = "x" * 5000 + '"mcpServers": ' + "y" * 5000
    result = scan_files(tmp_path, {"big.json": body, "a.py": "x = 1\n"}, limits=SMALL)
    assert markers(result)
    assert skipped(result) == {}


# ---- what is never skipped -----------------------------------------------------------------------


@pytest.mark.control("svalinn.engine.is_config_data")
@pytest.mark.parametrize(
    "name",
    [
        "big.py",
        "big.ipynb",
        "uv.lock",
        "poetry.lock",
        "Pipfile.lock",
        "pyproject.toml",
        "requirements.txt",
        "requirements-dev.txt",
        "app/big.py",
    ],
)
def test_files_a_rule_reads_by_type_or_name_stay_incomplete_over_the_cap(
    tmp_path: Path, name: str
) -> None:
    result = scan_files(tmp_path, {name: "# " + "x" * 6000 + "\n", "a.py": "x = 1\n"}, limits=SMALL)
    assert any(name in m for m in markers(result)), f"{name} over the cap was not reported"
    assert skipped(result) == {}
