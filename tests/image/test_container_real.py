"""M3-B / F2 with a real daemon: OOM, timeout and a forced engine cap in the real container, and
the image ID recorded for a real run. Needs Docker and the locally built image (``make image``);
run by ``make image-test`` in the CI image job."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from docker_support import docker_ready, image_id, write_git_repo
from typer.testing import CliRunner

from svalinn import container
from svalinn.cli import app
from svalinn.exitcodes import ExitCode

runner = CliRunner()
real_docker = pytest.mark.skipif(not docker_ready(), reason="needs Docker and `make image`")


def scan_cli(repo: Path, out: Path, *extra: str) -> tuple[int, str]:
    result = runner.invoke(app, ["scan", str(repo), "--out", str(out), *extra])
    return result.exit_code, result.output


@real_docker
@pytest.mark.control("svalinn.container._failure", disabled=lambda *_a, **_k: None)
def test_real_oom_is_incomplete_and_names_the_cap(tmp_path: Path) -> None:
    repo = write_git_repo(tmp_path, {"a.py": "x = 1\n"})
    tiny = container.Limits(tmpfs_mib=8, working_set_mib=24)  # python alone needs more than this
    outcome = container.scan_in_container(repo, limits=tiny)
    assert outcome.failure is not None
    assert "memory limit of 32 MiB" in outcome.failure
    assert outcome.evidence is not None
    assert outcome.evidence.incomplete


@real_docker
@pytest.mark.control("svalinn.container._failure", disabled=lambda *_a, **_k: None)
def test_real_timeout_stops_the_container(tmp_path: Path) -> None:
    import subprocess

    def scan_containers() -> set[str]:
        out = subprocess.run(
            ["docker", "ps", "-aq", "--filter", "name=svalinn-scan-"],
            capture_output=True, text=True, check=True,
        )  # fmt: skip
        return set(out.stdout.split())

    before = scan_containers()  # another scan may be running on this machine: compare, don't assume
    repo = write_git_repo(tmp_path, {"a.py": "x = 1\n"})
    outcome = container.scan_in_container(repo, limits=container.Limits(timeout_s=1))
    assert outcome.failure is not None
    assert "1 s limit" in outcome.failure
    assert scan_containers() - before == set()  # the killed container is gone, not left behind


@real_docker
@pytest.mark.control("svalinn.core.report.run_incomplete_reasons", disabled=lambda *_a, **_k: [])
def test_real_forced_cap_in_the_engine_is_incomplete(tmp_path: Path) -> None:
    """A repository that exceeds an engine cap (an oversized Python file) gives an INCOMPLETE
    marker from inside the container, and the report is INCOMPLETE with exit 3."""
    repo = write_git_repo(tmp_path, {"big.py": "x = 1\n" + "# pad\n" * 2_000_000})
    out = tmp_path / "out"
    code, output = scan_cli(repo, out)
    assert code == ExitCode.INCOMPLETE, output
    report = json.loads((out / "report.json").read_text())
    caps = [m for m in report["incomplete"] if m["reason"] == "CAP_EXCEEDED"]
    assert caps, report["incomplete"]
    assert "big.py" in caps[0]["detail"]
    assert "2097152" in caps[0]["detail"]


@real_docker
def test_real_scan_uses_the_resolved_image_id(tmp_path: Path) -> None:
    repo = write_git_repo(tmp_path, {"a.py": "x = 1\n"})
    out = tmp_path / "out"
    code, output = scan_cli(repo, out)
    assert code in (ExitCode.OK, ExitCode.GATE_FAILED), output
    report = json.loads((out / "report.json").read_text())
    assert report["subject"]["image_digest"] == image_id()


@real_docker
@pytest.mark.control("svalinn.container.container_user", disabled=lambda: container.FALLBACK_USER)
def test_a_private_checkout_owned_by_the_invoking_user_is_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression for the GitHub-runner failure: the checkout is 0700 and owned by the invoking
    (non-root) user. A container running as a different fixed uid could not read it ("scanned 0
    files") or have its output read back; running as the invoking uid:gid can. On a root host
    (this sandbox) the checkout is handed to an unknown uid and the host user is patched to it, so
    the same property is tested; on a non-root host (CI) the real user is used."""
    repo = write_git_repo(
        tmp_path,
        {
            "app.py": "from transformers import AutoModel\n"
            "AutoModel.from_pretrained('x', trust_remote_code=True)\n"
        },
    )
    if os.geteuid() == 0:
        uid = gid = 23456
        subprocess.run(["chown", "-R", f"{uid}:{gid}", str(repo)], check=True)
        monkeypatch.setattr(container.os, "getuid", lambda: uid)
        monkeypatch.setattr(container.os, "getgid", lambda: gid)
    subprocess.run(["chmod", "-R", "go-rwx", str(repo)], check=True)
    outcome = container.scan_in_container(repo)
    assert outcome.failure is None, outcome.failure
    assert outcome.evidence is not None
    assert any(r.tool.rule_id == "S2" for r in outcome.evidence.records)
