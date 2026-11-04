"""E5 / M0.4 F1: Semgrep runs only on the explicit list, flags are fixed, and every error shape
(a reported Timeout with exit 0, a non-zero exit, garbage) is INCOMPLETE. No network."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from engine_support import TOOLS_BIN, make_repo

from svalinn.rules import semgrep_runner
from svalinn.rules.semgrep_runner import run_semgrep
from svalinn.rules.tools import ToolFailure

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "scripts" / "facts" / "fixtures"
HAVE_SEMGREP = (TOOLS_BIN / "semgrep").exists()


def fake_semgrep(tmp: Path, body: str, version: str = "1.183.0") -> str:
    script = tmp / "semgrep"
    script.write_text(
        f'#!/bin/sh\nif [ "$1" = "--version" ]; then echo {version}; exit 0; fi\n{body}\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


def ok_json(**extra: object) -> str:
    data = {"results": [], "errors": [], **extra}
    return f"echo '{json.dumps(data)}'"


@pytest.mark.control(
    "svalinn.rules.semgrep_runner.semgrep_argv",
    disabled=lambda binary, rules, batch: [binary, "scan", "--json", *batch],
)
def test_the_command_line_has_the_pinned_flags_and_only_files() -> None:
    argv = semgrep_runner.semgrep_argv(
        "/x/semgrep", [Path("/r/s3.yaml")], ["a.py", "pkg/b.py", "-rf.py"]
    )
    for flag in ("--metrics=off", "--disable-version-check", "--disable-nosem", "--json"):
        assert flag in argv
    assert argv[argv.index("--timeout") + 1].isdigit()  # integers only (F1.10)
    targets = argv[argv.index("--config") + 2 :]
    assert targets == ["./a.py", "./pkg/b.py", "./-rf.py"]  # explicit files, never a directory
    assert "." not in targets and not any(t.endswith("/") for t in targets)


@pytest.mark.control("svalinn.rules.semgrep_runner._check_errors")
def test_a_reported_timeout_with_exit_zero_is_incomplete(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    exe = fake_semgrep(tmp_path, 'echo \'{"results": [], "errors": [{"type": "Timeout"}]}\'')
    with pytest.raises(ToolFailure) as caught:
        run_semgrep(str(repo), ["a.py"], binary=exe)
    assert caught.value.reason == "TIMEOUT"


@pytest.mark.control(
    "svalinn.rules.semgrep_runner.load_json", disabled=lambda *_a, **_k: {"results": []}
)
def test_garbage_output_is_incomplete(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    exe = fake_semgrep(tmp_path, "echo 'not json at all'")
    with pytest.raises(ToolFailure):
        run_semgrep(str(repo), ["a.py"], binary=exe)


def test_a_non_zero_exit_and_a_wrong_version_are_incomplete(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    with pytest.raises(ToolFailure, match="exited 2"):
        run_semgrep(str(repo), ["a.py"], binary=fake_semgrep(tmp_path, "exit 2"))
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(ToolFailure, match="pinned"):
        run_semgrep(str(repo), ["a.py"], binary=fake_semgrep(other, ok_json(), version="1.2.3"))
    with pytest.raises(ToolFailure, match="no results"):
        run_semgrep(str(repo), ["a.py"], binary=fake_semgrep(tmp_path, "echo '{\"x\": 1}'"))


def test_a_missing_tool_is_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SVALINN_TOOLS_BIN", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path))
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    with pytest.raises(ToolFailure, match="not installed"):
        run_semgrep(str(repo), ["a.py"])


def test_only_python_files_are_passed_and_batches_are_used(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {f"m{i}.py": "x = 1\n" for i in range(5)})
    log = tmp_path / "calls.log"
    exe = fake_semgrep(tmp_path, f'echo "$#" >> {log}\n{ok_json()}')
    run_semgrep(str(repo), [*(f"m{i}.py" for i in range(5)), "notes.md"], binary=exe, batch_size=2)
    counts = [int(x) for x in log.read_text().split()]
    assert len(counts) == 3 and all(c > 2 for c in counts)  # 5 python files in 3 batches


@pytest.mark.skipif(not HAVE_SEMGREP, reason="semgrep is not installed (make install-tools)")
def test_files_hidden_by_in_repo_ignore_files_are_still_scanned(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    fixture = FIXTURES / "semgrep_hostile"
    for path in fixture.rglob("*"):
        if path.is_file():
            rel = path.relative_to(fixture)
            name = rel.name.replace("dot-", ".") if rel.name.startswith("dot-") else rel.name
            target = repo / rel.parent / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    files = sorted(str(p.relative_to(repo)) for p in repo.rglob("*.py"))
    os.environ["SVALINN_TOOLS_BIN"] = str(TOOLS_BIN)
    hits = run_semgrep(str(repo), files, rules=[FIXTURES / "semgrep_rules" / "eval.yml"])
    # 8 eval() calls: app.py and hidden/ (.semgrepignore), gi_untracked.py (.gitignore) and the
    # nosemgrep/nosem lines all still found
    assert len(hits) == 8, [(h.path, h.line) for h in hits]
    assert {h.path for h in hits} >= {"app.py", "gi_untracked.py", "hidden/h.py"}


@pytest.mark.skipif(
    not HAVE_SEMGREP or subprocess.run(["unshare", "-n", "true"], check=False).returncode != 0,
    reason="needs semgrep and unshare -n",
)
def test_a_scan_runs_without_any_network(tmp_path: Path) -> None:
    repo = make_repo(
        tmp_path,
        {
            "a.py": "import subprocess\ndef f(c, p):\n    r = c.chat.completions.create(model='m')\n    subprocess.run(r.choices[0].message.content)\n"
        },
    )
    code = (
        "import json,sys;from svalinn.rules.semgrep_runner import run_semgrep;"
        f"hits=run_semgrep({str(repo)!r}, ['a.py']);print(json.dumps([h.line for h in hits]))"
    )
    env = dict(os.environ, SVALINN_TOOLS_BIN=str(TOOLS_BIN))
    done = subprocess.run(  # noqa: S603
        ["unshare", "-n", sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == [4]


def test_rule_files_exist_and_are_local() -> None:
    files = semgrep_runner.rule_files()
    assert [f.name for f in files] == ["s3-llm-output-to-sink.yaml"]
