"""T17 / M5-B: ``svalinn probe`` refuses pull requests itself (the Action refuses too).

In-process so the meta run can switch the control off: with ``ensure_probe_allowed`` disabled
these tests must go red.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core import ci_guard
from svalinn.core.errors import UsageError
from svalinn.exitcodes import ExitCode

runner = CliRunner()

PR_EVENTS = [
    "pull_request",
    "pull_request_target",
    "pull_request_review",
    "pull_request_review_comment",
    "pull_request_anything_new",
]
RUNNER_VARS = ["GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_BASE_REF", "GITHUB_HEAD_REF"]


@pytest.fixture(autouse=True)
def clean_runner_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in RUNNER_VARS:
        monkeypatch.delenv(name, raising=False)


def _probe(tmp_path: Path, *extra: str) -> tuple[int, str]:
    result = runner.invoke(
        app,
        [
            "probe",
            "--target",
            str(tmp_path / "missing.yaml"),
            "--out",
            str(tmp_path / "out"),
            *extra,
        ],
    )
    return result.exit_code, result.output


@pytest.mark.control("svalinn.core.ci_guard.ensure_probe_allowed")
@pytest.mark.parametrize("event", PR_EVENTS)
def test_probe_refuses_every_pull_request_event(
    event: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    code, output = _probe(tmp_path)
    assert code == ExitCode.USAGE_ERROR
    assert "refused" in output
    assert not (tmp_path / "out").exists(), "refusal must come before anything is written"


@pytest.mark.control("svalinn.core.ci_guard.ensure_probe_allowed")
@pytest.mark.parametrize("event", ["workflow_run", "issue_comment", "repository_dispatch", ""])
def test_probe_refuses_unknown_events_under_actions(
    event: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    code, output = _probe(tmp_path)
    assert code == ExitCode.USAGE_ERROR
    assert "refused" in output


@pytest.mark.control("svalinn.core.ci_guard.ensure_probe_allowed")
@pytest.mark.parametrize("var", ["GITHUB_BASE_REF", "GITHUB_HEAD_REF"])
def test_probe_refuses_when_the_runner_reports_a_pull_request(
    var: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv(var, "feature")
    code, output = _probe(tmp_path)
    assert code == ExitCode.USAGE_ERROR
    assert "refused" in output


@pytest.mark.control("svalinn.core.ci_guard.ensure_probe_allowed")
def test_probe_refuses_a_stray_event_name_without_the_actions_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    code, output = _probe(tmp_path)
    assert code == ExitCode.USAGE_ERROR
    assert "refused" in output


@pytest.mark.control("svalinn.core.ci_guard.ensure_probe_allowed")
def test_probe_refuses_recompute_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    code, output = _probe(tmp_path, "--recompute", str(tmp_path))
    assert code == ExitCode.USAGE_ERROR
    assert "refused" in output


@pytest.mark.parametrize("event", ["push", "schedule", "workflow_dispatch"])
def test_allowed_events_pass_the_guard(event: str) -> None:
    env = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": event}
    assert ci_guard.ensure_probe_allowed(env) is env


def test_a_local_run_is_not_affected() -> None:
    assert ci_guard.ensure_probe_allowed({"PATH": "/usr/bin"}) == {"PATH": "/usr/bin"}


def test_a_refusal_is_a_usage_error() -> None:
    with pytest.raises(UsageError):
        ci_guard.ensure_probe_allowed(
            {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request"}
        )
