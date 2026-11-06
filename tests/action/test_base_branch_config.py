"""H3 / T12: the gate configuration is read from the base branch, never from the pull request.

``svalinn.yaml`` holds N/A claims (a claim the capability detectors contradict fails the gate,
and an accepted claim hides a risk). A pull request that edits it, deletes it or adds one must
have no effect on its own run.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from action_support import GATING, NONGATING, fake_scanner, pull_request, push_to_default

from svalinn_ci import logsafe, pipeline, probe_job, runner, trusted
from svalinn_ci.errors import Refused

BASE_CONFIG = "schema: svalinn.config/v1\nnot_applicable: []\n"
PR_CONFIG = (
    "schema: svalinn.config/v1\n"
    "not_applicable:\n  - risk: R11\n    reason: pull request says nothing here applies\n"
)


def working_tree_read(repo: Path, ref: trusted.TrustedRef, path: str) -> trusted.TrustedFile:
    file = repo / path
    return trusted.TrustedFile(file.read_bytes() if file.is_file() else None, path, ref)


def run(sc: Any, seen: dict[str, Any], **opts: Any) -> pipeline.JobResult:
    options = pipeline.ScanOptions(
        path=sc.repo, workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan", **opts
    )
    log = logsafe.Log(stream=open("/dev/null", "w"))  # noqa: SIM115
    return pipeline.run_scan_job(
        sc.environ, options, log, scanner=fake_scanner(NONGATING, seen=seen)
    )


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_a_pull_request_that_edits_the_gate_config_has_no_effect(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {"svalinn.yaml": BASE_CONFIG}, {"svalinn.yaml": PR_CONFIG})
    assert (sc.repo / "svalinn.yaml").read_text() == PR_CONFIG  # the checkout has the edit
    seen: dict[str, Any] = {}
    run(sc, seen)
    assert seen["config"] == BASE_CONFIG.encode()


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_a_pull_request_that_adds_a_config_has_no_effect(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {}, {"svalinn.yaml": PR_CONFIG})
    seen: dict[str, Any] = {}
    run(sc, seen)
    assert seen["config"] is None


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_a_pull_request_that_deletes_the_config_does_not_remove_it(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {"svalinn.yaml": BASE_CONFIG}, {"svalinn.yaml": None})
    seen: dict[str, Any] = {}
    run(sc, seen)
    assert seen["config"] == BASE_CONFIG.encode()


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_a_custom_config_path_is_also_read_from_the_base(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {"ci/gate.yaml": BASE_CONFIG}, {"ci/gate.yaml": PR_CONFIG})
    seen: dict[str, Any] = {}
    run(sc, seen, config_path="ci/gate.yaml")
    assert seen["config"] == BASE_CONFIG.encode()


def test_the_staged_config_is_outside_the_workspace(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {"svalinn.yaml": BASE_CONFIG}, {})
    seen: dict[str, Any] = {}
    run(sc, seen)
    # the scanner got the repository path and the config as separate inputs: the config is not
    # a file of the repository under scan
    assert seen["path"] == sc.repo
    assert not (sc.repo / "svalinn-staged.yaml").exists()


@pytest.mark.control("svalinn_ci.gitread.safe_repo_path")
@pytest.mark.parametrize(
    "bad", ["../etc/passwd", "/etc/passwd", ".git/config", "a/../../b", "-rf", "a b", "x\ny", ""]
)
def test_config_and_baseline_paths_are_plain_repository_paths(tmp_path: Path, bad: str) -> None:
    sc = pull_request(tmp_path, {}, {})
    caught: Exception | None = None
    try:
        run(sc, {}, config_path=bad)
    except Exception as exc:
        caught = exc
    assert isinstance(caught, Refused), f"expected a refusal, got {caught!r}"


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_the_probe_target_is_read_from_the_pushed_commit_not_the_working_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (T17) on a push, a step that rewrote the file in the tree after checkout changes nothing
    committed = "schema: svalinn.target/v1\nbase_url: http://127.0.0.1:18080\n"
    sc = push_to_default(tmp_path, {"svalinn.target.yaml": committed})
    (sc.repo / "svalinn.target.yaml").write_text("base_url: http://attacker.example\n")
    seen: dict[str, Any] = {}

    def fake_cli(args: Any, *, env: Any, cwd: Any, timeout: int = 0) -> runner.CliResult:
        seen["target"] = Path(args[args.index("--target") + 1]).read_text()
        return runner.CliResult(0, "ok\n", "")

    monkeypatch.setattr(runner, "run_cli", fake_cli)
    probe_job.run_probe_job(
        {**sc.environ, "SVALINN_RUN_TOKEN": "t" * 40},
        path=sc.repo,
        target="svalinn.target.yaml",
        workdir=tmp_path / "probe",
        allow_env=(),
        log=logsafe.Log(stream=open("/dev/null", "w")),  # noqa: SIM115
    )
    assert seen["target"] == committed


def test_gating_still_uses_the_trusted_config_end_to_end(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {"svalinn.yaml": BASE_CONFIG}, {"svalinn.yaml": PR_CONFIG})
    options = pipeline.ScanOptions(
        path=sc.repo, workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan"
    )
    log = logsafe.Log(stream=open("/dev/null", "w"))  # noqa: SIM115
    result = pipeline.run_scan_job(sc.environ, options, log, scanner=fake_scanner(GATING))
    assert result.exit_code == 1
