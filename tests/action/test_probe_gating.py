"""H4 / T17: probes are never run on a pull request.

A pull request controls the probe target file and the app under test, and the probe step holds
the run token and the app's variables. The action refuses before it reads anything. (The CLI
part of H4 needs a change under ``src/``, which the M4 freeze covers; see
``test_cli_refuses_probe_on_pull_request_events`` and PROGRESS "Blockers".)
"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from action_support import pull_request, push_to_default

from svalinn_ci import context, logsafe, probe_job, runner
from svalinn_ci.errors import Refused

PR_EVENTS = [
    "pull_request",
    "pull_request_target",
    "pull_request_review",
    "pull_request_review_comment",
]
ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.control("svalinn_ci.context.ensure_probe_allowed")
@pytest.mark.parametrize("event", PR_EVENTS)
def test_every_pull_request_event_is_refused(event: str) -> None:
    caught: Exception | None = None
    try:
        context.ensure_probe_allowed(event, {})
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused), f"{event} was not refused"
    assert "refused" in str(caught)


@pytest.mark.control("svalinn_ci.context.ensure_probe_allowed")
@pytest.mark.parametrize("event", ["workflow_run", "issue_comment", "repository_dispatch", "x"])
def test_unknown_events_are_refused_too(event: str) -> None:
    caught: Exception | None = None
    try:
        context.ensure_probe_allowed(event, {})
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused)


@pytest.mark.control("svalinn_ci.context.ensure_probe_allowed")
@pytest.mark.parametrize("var", ["GITHUB_BASE_REF", "GITHUB_HEAD_REF"])
def test_the_runner_pull_request_variables_refuse_even_an_innocent_event_name(var: str) -> None:
    caught: Exception | None = None
    try:
        context.ensure_probe_allowed("push", {var: "feature"})
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused)


@pytest.mark.parametrize("event", ["push", "schedule", "workflow_dispatch"])
def test_the_non_pull_request_events_are_allowed(event: str) -> None:
    context.ensure_probe_allowed(event, {})


@pytest.mark.control("svalinn_ci.context.ensure_probe_allowed")
def test_the_action_refuses_a_probe_on_a_pull_request_before_reading_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sc = pull_request(
        tmp_path,
        {"svalinn.target.yaml": "base_url: http://127.0.0.1:1\n"},
        {"svalinn.target.yaml": "base_url: http://attacker.example\n"},
    )
    calls: list[Any] = []
    monkeypatch.setattr(
        runner, "run_cli", lambda *a, **k: calls.append(a) or runner.CliResult(0, "", "")
    )
    # without the refusal the run would reach the token check, so give it one
    env = {**sc.environ, "SVALINN_RUN_TOKEN": "t" * 40}
    caught: Exception | None = None
    try:
        probe_job.run_probe_job(
            env,
            path=sc.repo,
            target="svalinn.target.yaml",
            workdir=tmp_path / "probe",
            allow_env=(),
            log=logsafe.Log(stream=io.StringIO()),
        )
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused)
    assert calls == []  # the CLI was never started
    assert not (tmp_path / "probe").exists()  # nothing was staged


def _load_run_py() -> Any:
    import importlib.util

    spec = importlib.util.spec_from_file_location("svalinn_action_run", ROOT / "action" / "run.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pr_probe_env(tmp_path: Path) -> dict[str, str]:
    sc = pull_request(tmp_path, {}, {})
    return {
        **sc.environ,
        "SVALINN_RUN_TOKEN": "t" * 40,
        "SVALINN_INPUT_PATH": str(sc.repo),
        "SVALINN_INPUT_PROBE_TARGET": "svalinn.target.yaml",
    }


@pytest.mark.control("svalinn_ci.context.ensure_probe_allowed")
def test_run_py_exits_2_with_a_clear_message_on_a_pull_request(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = _pr_probe_env(tmp_path)
    code = _load_run_py().main(["probe"], env)
    out = capsys.readouterr().out
    assert code == 2, out
    assert "svalinn probe is refused on the 'pull_request' event" in out
    assert "gate=incomplete" in Path(env["GITHUB_OUTPUT"]).read_text()


def test_run_py_as_a_real_process_exits_2_on_a_pull_request(tmp_path: Path) -> None:
    env = _pr_probe_env(tmp_path)
    done = subprocess.run(
        [sys.executable, "-I", str(ROOT / "action" / "run.py"), "probe"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert done.returncode == 2, done.stdout + done.stderr
    assert "refused on the 'pull_request' event" in done.stdout


def test_a_probe_on_a_push_does_reach_the_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sc = push_to_default(tmp_path, {"svalinn.target.yaml": "schema: svalinn.target/v1\n"})
    seen: list[Any] = []

    def fake(args: Any, *, env: Any, cwd: Any, timeout: int = 0) -> runner.CliResult:
        seen.append((list(args), dict(env)))
        return runner.CliResult(0, "ok\n", "")

    monkeypatch.setattr(runner, "run_cli", fake)
    result = probe_job.run_probe_job(
        {**sc.environ, "SVALINN_RUN_TOKEN": "t" * 40, "OTHER_SECRET": "s3cret"},
        path=sc.repo,
        target="svalinn.target.yaml",
        workdir=tmp_path / "probe",
        allow_env=(),
        log=logsafe.Log(stream=io.StringIO()),
    )
    assert result.exit_code == 0
    args, env = seen[0]
    assert args[0] == "probe"
    assert "OTHER_SECRET" not in env  # the scanner does not see unrelated job secrets
    assert env["SVALINN_RUN_TOKEN"] == "t" * 40


def test_the_event_payload_is_the_only_pull_request_data_read(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {}, {})
    data = json.loads(sc.event_file.read_text())
    assert "::error::pwn" in data["pull_request"]["title"]  # attacker-controlled, never read
    ctx = context.from_environ(sc.environ)
    assert ctx.pr_base_sha == sc.base
    assert ctx.pr_head_sha == sc.head
    assert "pwn" not in repr(ctx)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "needs a change in src/svalinn/cli.py, which the M4 freeze (engine_diff) covers; "
        "waiting for Suchit's decision, see PROGRESS 'Blockers' and docs/peakskill/RELEASE.md. "
        "strict: when the CLI guard lands this XPASSes and the marker must go."
    ),
)
def test_cli_refuses_probe_on_pull_request_events(tmp_path: Path) -> None:
    env = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "PATH": "/usr/bin:/bin"}
    done = subprocess.run(
        [sys.executable, "-m", "svalinn", "probe", "--target", str(tmp_path / "t.yaml")],
        capture_output=True,
        text=True,
        env={**env, "PYTHONPATH": str(ROOT / "src")},
        check=False,
    )
    assert done.returncode == 2
    assert "refused" in done.stderr
