"""E11: the engine end to end -- schema-valid evidence, the rule-pack digest in every record's
tool, `svalinn report` renders it, two scans are byte-identical, `svalinn scan` still exits 3."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from engine_support import COMMIT, TOOLS_BIN, make_repo, scan_files
from factories import STUB_REGISTER
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core.evidence import parse_evidence_file
from svalinn.rules import pack
from svalinn.rules.tools import PINNED

FIXTURE = {
    "app.py": "import subprocess\nfrom langchain_community.tools import ShellTool\nt = ShellTool()\n"
    "def f(c):\n    r = c.chat.completions.create(model='m', messages=[])\n    subprocess.run(r.choices[0].message.content, shell=True)\n",
    ".mcp.json": '{"mcpServers": {"s": {"command": "uvx", "args": ["tool"]}}}',
    "uv.lock": '[[package]]\nname = "torch"\nversion = "2.6.0"\n',
}
have_tools = (TOOLS_BIN / "semgrep").exists() and (TOOLS_BIN / "bandit").exists()


@pytest.mark.skipif(not have_tools, reason="run make install-tools")
def test_the_same_repository_scanned_twice_gives_identical_bytes(tmp_path: Path) -> None:
    first = scan_files(tmp_path / "a", FIXTURE, tools=True)
    second = scan_files(tmp_path / "b", FIXTURE, tools=True)
    assert first.data == second.data
    assert not first.incomplete
    ids = {r.tool.rule_id for r in first.evidence.records}
    assert {"S1a", "S3", "S4"} <= ids


def test_evidence_is_schema_valid_and_carries_the_rule_pack_digest(tmp_path: Path) -> None:
    result = scan_files(tmp_path, FIXTURE)
    parsed = parse_evidence_file(result.data)
    digest = pack.rule_pack_digest()
    assert parsed.records and all(r.tool.ruleset_sha == digest for r in parsed.records)
    assert all(
        r.subject.commit_sha == COMMIT and r.subject.sha_source.value == "scanned"
        for r in parsed.records
    )


def test_the_digest_covers_rules_maturity_configs_and_pinned_tools() -> None:
    names = {str(p.relative_to(pack.ROOT)) for p in pack.pack_files()}
    for expected in (
        "rules/maturity.yaml", "rules/semgrep/s3-llm-output-to-sink.yaml",
        "rules/bandit/svalinn-bandit.yaml", "rules/bandit/svalinn.bandit",
        "engine.py", "rules/python_rules.py", "detectors/capabilities.py", "walker/walk.py", "parsers/safe.py",
    ):  # fmt: skip
        assert expected in names, expected
    before = pack.rule_pack_digest()
    original = dict(PINNED)
    try:
        PINNED["semgrep"] = "9.9.9"
        assert pack.rule_pack_digest() != before
    finally:
        PINNED.update(original)
    assert pack.rule_pack_digest() == before


def test_report_renders_engine_evidence_and_scan_still_exits_3(tmp_path: Path) -> None:
    out = tmp_path / "evidence.json"
    repo = make_repo(tmp_path, FIXTURE)
    env = dict(os.environ, SOURCE_DATE_EPOCH="1700000000", SVALINN_TOOLS_BIN=str(TOOLS_BIN))
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "svalinn.engine", "scan", str(repo), "--out", str(out), "--commit", COMMIT, "--no-tools"],
        capture_output=True, text=True, env=env, check=False,
    )  # fmt: skip
    # --no-tools leaves S3/Bandit unrun, which is recorded as INCOMPLETE (exit 3), never a clean pass
    assert done.returncode == 3, done.stderr
    runner = CliRunner()
    reported = runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(out),
            "--register",
            str(STUB_REGISTER),
            "--out",
            str(tmp_path / "rep"),
        ],
    )
    assert reported.exit_code == 3, reported.output  # unrun tools -> INCOMPLETE, never a pass
    assert "LIKELY_FAILURE" in reported.output and "FAILURE_OBSERVED" not in reported.output
    assert runner.invoke(app, ["scan"]).exit_code == 3


def test_engine_cli_exit_codes(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    out = tmp_path / "e.json"
    run = lambda *a: subprocess.run(  # noqa: E731, S603
        [sys.executable, "-m", "svalinn.engine", "scan", *a],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run(str(repo), "--out", str(out), "--no-tools").returncode == 2  # no commit known
    assert run(str(repo), "--out", str(out), "--commit", "xyz").returncode == 2
    assert run(str(tmp_path / "missing"), "--out", str(out), "--commit", COMMIT).returncode == 2
    link = tmp_path / "link"
    link.symlink_to(repo, target_is_directory=True)
    assert (
        run(str(link), "--out", str(out), "--commit", COMMIT).returncode == 2
    )  # root is a symlink
    assert not out.exists()


def test_an_incomplete_scan_exits_3_and_still_writes_evidence(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    with (repo / "huge.py").open("wb") as handle:
        handle.truncate(3 * 1024 * 1024)  # over the per-file cap
    out = tmp_path / "e.json"
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "svalinn.engine", "scan", str(repo), "--out", str(out), "--commit", COMMIT, "--no-tools"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 3
    data = json.loads(out.read_text())
    assert any("huge.py" in m["detail"] for m in data["incomplete"])


def test_the_head_commit_is_read_without_running_git(tmp_path: Path) -> None:
    from svalinn.walker.gitinfo import head_commit

    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (repo / ".git" / "refs" / "heads" / "main").write_text(COMMIT + "\n")
    assert head_commit(str(repo)) == COMMIT
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/../../etc/passwd\n")
    assert head_commit(str(repo)) is None
    (repo / ".git" / "HEAD").write_text(COMMIT + "\n")
    assert head_commit(str(repo)) == COMMIT


def test_out_that_is_a_directory_is_a_usage_error_not_a_crash(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    (tmp_path / "outdir").mkdir()
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "svalinn.engine", "scan", str(repo), "--out", str(tmp_path / "outdir"), "--commit", COMMIT, "--no-tools"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 2 and "Traceback" not in done.stderr
