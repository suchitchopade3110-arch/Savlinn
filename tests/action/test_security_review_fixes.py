"""Regression tests for the independent security review of M5-A (SECURITY-REVIEW gate log):
the install step must not run pull-request code (F1), the pattern checker must not be fooled by
the forms the reviewer used (F4), the ``pull_request_target`` guard must see untracked and hidden
files (F5), ``refs/replace`` and the process environment must not influence the trusted read (F6),
and four controls that had no guarding test now have one (F7)."""

from __future__ import annotations

import importlib
import io
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import workflow_check as wc
import yaml
from action_support import (
    GATING,
    NONGATING,
    baseline_listing,
    commit,
    fake_scanner,
    git,
    new_repo,
    pull_request,
)

from svalinn_ci import gitread, logsafe, pipeline
from svalinn_ci.errors import Refused

ROOT = Path(__file__).resolve().parents[2]


def refused(fn: Any) -> bool:
    caught: Exception | None = None
    try:
        fn()
    except Exception as exc:
        caught = exc
    return isinstance(caught, Refused)


# ---- F1: the install step -------------------------------------------------------------------------


def test_python_dash_I_does_not_import_from_the_current_directory(tmp_path: Path) -> None:
    (tmp_path / "venv").mkdir()
    (tmp_path / "venv" / "__init__.py").write_text("")
    (tmp_path / "venv" / "__main__.py").write_text("print('PWNED')\n")
    plain = subprocess.run(
        [sys.executable, "-m", "venv", "--help"], cwd=tmp_path, capture_output=True, text=True
    )
    isolated = subprocess.run(
        [sys.executable, "-I", "-m", "venv", "--help"], cwd=tmp_path, capture_output=True, text=True
    )
    assert "PWNED" in plain.stdout  # the attack is real without -I
    assert "PWNED" not in isolated.stdout


def test_the_install_step_leaves_the_workspace_and_runs_python_isolated() -> None:
    data = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    steps = {s["name"]: s for s in data["runs"]["steps"] if "run" in s}
    for name in ("Install Svalinn", "Build the scanner image"):
        assert 'cd "$RUNNER_TEMP"' in steps[name]["run"], name
    assert '"$PYTHON" -I -m venv' in steps["Install Svalinn"]["run"]
    assert "-I -m pip" in steps["Install Svalinn"]["run"]


@pytest.mark.control("workflow_check.check_action", disabled=lambda data, name: [])
def test_the_checker_flags_python_m_without_isolation_in_a_composite_action() -> None:
    action = {
        "runs": {"using": "composite", "steps": [{"shell": "bash", "run": 'python -m venv "$X"'}]}
    }
    assert "WF-PYTHON-M" in {p.split(":")[0] for p in wc.check_action(action, "action.yml")}
    ok = {
        "runs": {
            "using": "composite",
            "steps": [{"shell": "bash", "run": 'python -I -m venv "$X"'}],
        }
    }
    assert wc.check_action(ok, "action.yml") == []
    var = {
        "runs": {"using": "composite", "steps": [{"shell": "bash", "run": '"$PYTHON" -m pip x'}]}
    }
    assert "WF-PYTHON-M" in {p.split(":")[0] for p in wc.check_action(var, "action.yml")}


# ---- F4: the checker's blind spots -------------------------------------------------------------------


def release_mutant(change: Any) -> list[str]:
    data = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())
    change(data)
    return [p.split(":")[0] for p in wc.check_release(data, "release.yml")]


@pytest.mark.control("workflow_check.check_release", disabled=lambda data, name: [])
def test_a_publish_step_that_runs_on_anything_but_a_tag_push_is_flagged() -> None:
    def change(d: dict[str, Any]) -> None:
        for step in d["jobs"]["publish"]["steps"]:
            if "pypi-publish" in str(step.get("uses")) and "repository-url" not in step.get(
                "with", {}
            ):
                step["if"] = "${{ github.event_name != 'push' }}"

    assert "REL-TARGET" in release_mutant(change)


@pytest.mark.control("workflow_check.check_release", disabled=lambda data, name: [])
def test_secrets_by_bracket_or_inherit_are_flagged() -> None:
    def bracket(d: dict[str, Any]) -> None:
        d["jobs"]["build"]["env"] = {"T": "${{ secrets['PYPI_TOKEN'] }}"}

    def inherit(d: dict[str, Any]) -> None:
        d["jobs"]["extra"] = {"uses": "./.github/workflows/x.yml", "secrets": "inherit"}

    assert "REL-SECRET" in release_mutant(bracket)
    assert "REL-SECRET" in release_mutant(inherit)


@pytest.mark.control("workflow_check.check_release", disabled=lambda data, name: [])
@pytest.mark.parametrize("pattern", ["v[0-9]*", "v[0-9]**", "v*"])
def test_a_loose_tag_filter_is_flagged(pattern: str) -> None:
    def change(d: dict[str, Any]) -> None:
        d[True if True in d else "on"]["push"]["tags"] = [pattern]

    assert "REL-TRIGGER" in release_mutant(change)


@pytest.mark.control("workflow_check.check_workflow", disabled=lambda data, name, policy=None: [])
def test_an_expression_in_a_github_script_script_is_flagged() -> None:
    sha = "a" * 40
    text = (
        "on: pull_request\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: x\n    steps:\n"
        f"      - uses: actions/github-script@{sha}\n        with:\n"
        "          script: console.log('${{ github.event.pull_request.title }}')\n"
    )
    found = wc.check_workflow(yaml.safe_load(text), "x.yml")
    assert "WF-RUN-EXPR" in {p.split(":")[0] for p in found}


def test_duplicate_yaml_keys_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "w.yml"
    path.write_text(
        "on: push\npermissions: {contents: read}\npermissions: {contents: write}\njobs: {}\n"
    )
    with pytest.raises(yaml.YAMLError, match="WF-DUPLICATE"):
        wc.load(path)


# ---- F5: the pull_request_target guard -----------------------------------------------------------------


def prt(tmp_path: Path) -> Any:
    sc = pull_request(tmp_path, {}, {"evil.py": "x = 1\n"}, event="pull_request_target")
    sc.environ["GITHUB_SHA"] = sc.base
    sc.environ["GITHUB_REF"] = "refs/heads/main"
    git(sc.repo, "checkout", "-q", sc.base)
    return sc


def scan(sc: Any, path: Path | None = None) -> Any:
    options = pipeline.ScanOptions(
        path=path or sc.repo, workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan"
    )
    return pipeline.run_scan_job(
        sc.environ, options, logsafe.Log(stream=io.StringIO()), scanner=fake_scanner(NONGATING)
    )


@pytest.mark.control("svalinn_ci.gitread.tracked_tree_is_clean", disabled=lambda repo: True)
def test_untracked_pull_request_files_in_a_prt_checkout_are_refused(tmp_path: Path) -> None:
    sc = prt(tmp_path)
    (sc.repo / "injected.py").write_text("print('from the head')\n")
    assert refused(lambda: scan(sc))


@pytest.mark.control("svalinn_ci.gitread.tracked_tree_is_clean", disabled=lambda repo: True)
def test_a_skip_worktree_file_in_a_prt_checkout_is_refused(tmp_path: Path) -> None:
    sc = prt(tmp_path)
    git(sc.repo, "update-index", "--skip-worktree", "app.py")
    (sc.repo / "app.py").write_text("print('head content hidden from git status')\n")
    assert refused(lambda: scan(sc))


@pytest.mark.control("svalinn_ci.pipeline.guard_pull_request_target", disabled=lambda *a, **k: None)
def test_a_prt_scan_of_an_untracked_subdirectory_is_refused(tmp_path: Path) -> None:
    sc = prt(tmp_path)
    sub = sc.repo / "pr-src"
    sub.mkdir()
    (sub / "x.py").write_text("x = 1\n")
    assert refused(lambda: scan(sc, sub))


def test_a_clean_prt_base_checkout_is_still_allowed(tmp_path: Path) -> None:
    assert scan(prt(tmp_path)).exit_code == 0


# ---- F6: refs/replace and the environment --------------------------------------------------------------


@pytest.mark.control("svalinn_ci.gitread.git_env", disabled=lambda: dict(os.environ))
def test_replace_refs_cannot_swap_the_trusted_baseline(tmp_path: Path) -> None:
    repo = new_repo(tmp_path / "r")
    base = commit(repo, {".svalinn/baseline.json": baseline_listing(GATING)}, "base")
    permissive = commit(repo, {".svalinn/baseline.json": baseline_listing()}, "permissive")
    git(repo, "replace", base, permissive)
    got = gitread.read_blob(repo, base, ".svalinn/baseline.json")
    assert got == baseline_listing(GATING)  # not the replacement's


@pytest.mark.control("svalinn_ci.gitread.git_env", disabled=lambda: dict(os.environ))
def test_the_git_environment_is_fixed_not_inherited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    monkeypatch.setenv("GIT_SSH_COMMAND", "evil")
    monkeypatch.setenv("GIT_CONFIG_PARAMETERS", "'core.pager=evil'")
    env = gitread.git_env()
    assert set(env) <= {
        "PATH", "HOME", "LC_ALL", "GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS",
        "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_NO_REPLACE_OBJECTS",
    }  # fmt: skip
    assert env["GIT_NO_REPLACE_OBJECTS"] == "1"


# ---- F7: controls that had no guarding test ------------------------------------------------------------


@pytest.mark.control("run._workspace_path", disabled=lambda environ, raw: Path(raw))
def test_the_path_input_must_stay_inside_the_workspace(tmp_path: Path) -> None:
    run = importlib.import_module("run")
    env = {"GITHUB_WORKSPACE": str(tmp_path)}
    (tmp_path / "ok").mkdir()
    assert run._workspace_path(env, "ok") == (tmp_path / "ok").resolve()
    outside = tmp_path.parent
    (tmp_path / "link").symlink_to(outside)
    for bad in ("..", str(outside), "link"):
        assert refused(lambda b=bad: run._workspace_path(env, b)), bad


@pytest.mark.control("svalinn_ci.pipeline._fresh_dir", disabled=lambda path: path)
def test_the_work_directory_is_never_a_symlink_and_starts_empty(tmp_path: Path) -> None:
    from svalinn_ci.errors import Incomplete

    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "keep").write_text("x")
    link = tmp_path / "work"
    link.symlink_to(target)
    caught: Exception | None = None
    try:
        pipeline._fresh_dir(link)
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Incomplete)
    assert (target / "keep").exists()  # nothing was deleted through the link
    real = tmp_path / "real"
    real.mkdir()
    (real / "stale").write_text("old")
    fresh = pipeline._fresh_dir(real)
    assert list(fresh.iterdir()) == []
    assert oct(fresh.stat().st_mode & 0o777) == "0o700"


@pytest.mark.control("svalinn_ci.logsafe._escape_property", disabled=lambda value: value)
def test_annotation_messages_cannot_forge_a_second_command() -> None:
    sink = io.StringIO()
    logsafe.Log(stream=sink).annotate("error", "a%b\r\n::error::forged")
    out = sink.getvalue()
    assert out.count("\n") == 1  # one line only
    assert "%250D" not in out
    assert "%0D%0A::error::forged" in out
    assert "a%25b" in out


@pytest.mark.control("svalinn_ci.gitread.tracked_tree_is_clean", disabled=lambda repo: True)
def test_ignored_files_in_a_prt_checkout_are_refused(tmp_path: Path) -> None:
    sc = pull_request(
        tmp_path, {".gitignore": "ignored/\n"}, {"evil.py": "x = 1\n"}, event="pull_request_target"
    )
    sc.environ["GITHUB_SHA"] = sc.base
    sc.environ["GITHUB_REF"] = "refs/heads/main"
    git(sc.repo, "checkout", "-q", sc.base)
    (sc.repo / "ignored").mkdir()
    (sc.repo / "ignored" / "x.py").write_text("print('hidden by .gitignore')\n")
    assert refused(lambda: scan(sc, sc.repo / "ignored"))
    assert refused(lambda: scan(sc))


@pytest.mark.control("workflow_check.check_action", disabled=lambda data, name: [])
@pytest.mark.parametrize(
    "line",
    [
        "python -W ignore -m venv x",
        "python -X dev -m pip list",
        '"$PY" -m venv x',
        '"${PYBIN}" -m pip list',
        "$(which python) -m pip list",
        "py -m pip list",
    ],
)
def test_python_m_forms_the_first_rule_missed_are_flagged(line: str) -> None:
    action = {"runs": {"using": "composite", "steps": [{"shell": "bash", "run": line}]}}
    assert "WF-PYTHON-M" in {p.split(":")[0] for p in wc.check_action(action, "action.yml")}


@pytest.mark.control("workflow_check.check_release", disabled=lambda data, name: [])
def test_a_push_or_true_condition_is_not_a_tag_push_only_condition() -> None:
    def change(d: dict[str, Any]) -> None:
        for step in d["jobs"]["publish"]["steps"]:
            if "pypi-publish" in str(step.get("uses")) and "repository-url" not in step.get(
                "with", {}
            ):
                step["if"] = "${{ github.event_name == 'push' || true }}"

    assert "REL-TARGET" in release_mutant(change)
