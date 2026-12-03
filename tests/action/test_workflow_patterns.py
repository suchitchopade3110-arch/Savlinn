"""H5 / T16 / T15: the safe CI pattern, checked mechanically.

The example workflow, this repository's own workflows and ``action.yml`` must pass
``scripts/workflow_check.py``; a set of deliberately bad workflows must each be flagged for the
right reason (so the checker cannot silently rot); and the action itself refuses
``pull_request_target`` with a head checkout.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
import workflow_check as wc
import yaml
from action_support import fake_scanner, git, pull_request

from svalinn_ci import context, logsafe, pipeline
from svalinn_ci.errors import Refused

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
EXAMPLE = ROOT / "examples" / "ci" / "svalinn.yml"
EXAMPLE_POLICY = wc.Policy({"default-branch": frozenset({"security-events: write"})})
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"


def flagged(text: str, policy: wc.Policy | None = None) -> list[str]:
    return wc.check_workflow(yaml.safe_load(text), "bad.yml", policy)


def codes(problems: list[str]) -> set[str]:
    return {p.split(":", 1)[0] for p in problems}


def test_the_example_workflow_passes_the_pattern_checks() -> None:
    assert wc.check_path(EXAMPLE, EXAMPLE_POLICY) == []


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_workflow_of_this_repository_passes(path: Path) -> None:
    if path.name in wc.RELEASE_JOBS:  # the release workflows have their own, stricter policy
        assert wc.check_release(wc.load(path), path.name) == []
    else:
        assert wc.check_path(path) == []


def test_action_yml_passes() -> None:
    assert wc.check_path(ROOT / "action.yml") == []


def test_the_example_is_read_only_on_pull_requests() -> None:
    data = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    assert wc._triggers(data) == {"pull_request", "push", "workflow_dispatch"}
    assert data["permissions"] == {"contents": "read"}
    pr = data["jobs"]["pull-request"]
    assert pr["permissions"] == {"contents": "read"}
    assert "security-events: write" not in wc._perm_strings(pr["permissions"])


BAD = {
    "WF-PRT": f"on: pull_request_target\npermissions: {{contents: read}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: {CHECKOUT}\n        with: {{persist-credentials: false}}\n",
    "WF-WORKFLOW-RUN": "on:\n  workflow_run:\n    workflows: [x]\npermissions: {contents: read}\njobs: {}\n",
    "WF-PERM-MISSING": "on: pull_request\njobs: {}\n",
    "WF-PERM-WIDE": "on: pull_request\npermissions: write-all\njobs: {}\n",
    "WF-PERM-JOB": "on: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: x\n    permissions: {contents: write}\n    steps: []\n",
    "WF-UNPINNED": "on: pull_request\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/setup-python@v5\n",
    "WF-CREDS": f"on: pull_request\npermissions: {{contents: read}}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: {CHECKOUT}\n",
    "WF-RUN-EXPR": "on: pull_request\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo '${{ github.event.pull_request.title }}'\n",
    "WF-CACHE": f"on: push\npermissions: {{contents: read}}\njobs:\n  a:\n    runs-on: x\n    permissions: {{contents: read, id-token: write}}\n    steps:\n      - uses: actions/cache@{'a' * 40}\n",
}


@pytest.mark.control("workflow_check.check_workflow", disabled=lambda data, name, policy=None: [])
@pytest.mark.parametrize("code", sorted(BAD))
def test_each_unsafe_pattern_is_flagged(code: str) -> None:
    policy = wc.Policy({"a": frozenset({"id-token: write"})}) if code == "WF-CACHE" else None
    assert code in codes(flagged(BAD[code], policy)), flagged(BAD[code], policy)


@pytest.mark.control("workflow_check.check_workflow", disabled=lambda data, name, policy=None: [])
def test_a_pull_request_target_workflow_with_a_head_checkout_is_flagged_as_such() -> None:
    text = (
        "on: pull_request_target\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: x\n"
        f"    steps:\n      - uses: {CHECKOUT}\n        with:\n          persist-credentials: false\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
    )
    assert {"WF-PRT", "WF-HEAD-CHECKOUT"} <= codes(flagged(text))


@pytest.mark.control("workflow_check.check_action", disabled=lambda data, name: [])
def test_an_action_with_an_expression_in_run_is_flagged() -> None:
    data = {
        "runs": {
            "using": "composite",
            "steps": [{"shell": "bash", "run": "echo ${{ github.event.head_commit.message }}"}],
        }
    }
    assert "WF-RUN-EXPR" in codes(wc.check_action(data, "action.yml"))


def test_no_run_script_anywhere_interpolates_an_expression() -> None:
    for path in [*WORKFLOWS, EXAMPLE, ROOT / "action.yml"]:
        text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(text)
        steps = (
            data["runs"]["steps"]
            if path.name == "action.yml"
            else [s for j in data["jobs"].values() for s in j.get("steps", [])]
        )
        for step in steps:
            assert "${{" not in str(step.get("run", "")), (path.name, step.get("name"))
        # the strict form of the same rule: nothing from github.event.* is ever interpolated
        # into a script; it may appear in `if:`/`env:`/`with:` only
        assert "github.event.pull_request.title" not in text
        assert "github.head_ref" not in text


# ---- the action refuses pull_request_target with a head checkout (T16) ------------------------


def prt(tmp_path: Path):  # type: ignore[no-untyped-def]
    # for pull_request_target the runner sets GITHUB_SHA to the base branch tip
    sc = pull_request(tmp_path, {}, {"evil.py": "x = 1\n"}, event="pull_request_target")
    base = sc.base
    sc.environ["GITHUB_SHA"] = base
    sc.environ["GITHUB_REF"] = "refs/heads/main"
    return sc


def run_scan(sc) -> pipeline.JobResult:  # type: ignore[no-untyped-def]
    options = pipeline.ScanOptions(
        path=sc.repo, workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan"
    )
    log = logsafe.Log(stream=io.StringIO())
    return pipeline.run_scan_job(
        sc.environ, options, log, scanner=fake_scanner(__import__("action_support").NONGATING)
    )


@pytest.mark.control(
    "svalinn_ci.pipeline.guard_pull_request_target", disabled=lambda repo, ctx: None
)
def test_pull_request_target_with_the_head_checked_out_is_refused(tmp_path: Path) -> None:
    sc = prt(tmp_path)
    git(sc.repo, "checkout", "-q", sc.head or "")  # `ref: github.event.pull_request.head.sha`
    caught: Exception | None = None
    try:
        run_scan(sc)
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused), caught
    assert "pull_request_target" in str(caught)


@pytest.mark.control(
    "svalinn_ci.pipeline.guard_pull_request_target", disabled=lambda repo, ctx: None
)
def test_pull_request_target_with_the_merge_commit_checked_out_is_refused(tmp_path: Path) -> None:
    sc = prt(tmp_path)  # checkout is the merge commit (refs/pull/N/merge): not the base
    caught: Exception | None = None
    try:
        run_scan(sc)
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused), caught


@pytest.mark.control(
    "svalinn_ci.pipeline.guard_pull_request_target", disabled=lambda repo, ctx: None
)
def test_pull_request_target_with_modified_tracked_files_is_refused(tmp_path: Path) -> None:
    sc = prt(tmp_path)
    git(sc.repo, "checkout", "-q", sc.base)
    (sc.repo / "app.py").write_text("print('head content copied over the base checkout')\n")
    caught: Exception | None = None
    try:
        run_scan(sc)
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused), caught


def test_pull_request_target_with_a_clean_base_checkout_is_allowed(tmp_path: Path) -> None:
    sc = prt(tmp_path)
    git(sc.repo, "checkout", "-q", sc.base)
    assert run_scan(sc).exit_code == 0


@pytest.mark.control("svalinn_ci.context.ensure_scan_event", disabled=lambda ctx: None)
@pytest.mark.parametrize("event", ["workflow_run", "issue_comment", "pull_request_review", "x"])
def test_unsupported_events_are_refused(event: str) -> None:
    ctx = context.Context(event, "refs/heads/x", "a" * 40, "main", None, None)
    caught: Exception | None = None
    try:
        context.ensure_scan_event(ctx)
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused)


def test_the_docs_show_the_example_workflow_verbatim() -> None:
    doc = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
    assert "```yaml\n" + EXAMPLE.read_text(encoding="utf-8").rstrip("\n") + "\n```" in doc


RELEASE_SHA = "a44a51da571b9aec349c1b2636e0cac6bbef3e00"  # v0.1.0
PLACEHOLDER_SHA = "0123456789abcdef0123456789abcdef01234567"


def test_the_docs_pin_the_action_to_the_release_commit() -> None:
    for path in (ROOT / "docs" / "ci.md", EXAMPLE):
        doc = path.read_text(encoding="utf-8")
        assert PLACEHOLDER_SHA not in doc, path
        assert "<release commit SHA>" not in doc, path
        assert f"savlinn@{RELEASE_SHA} # v0.1.0" in doc, path
    assert "full commit SHA, not" in (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
