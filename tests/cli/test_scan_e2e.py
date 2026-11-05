"""M3-B F4: ``svalinn scan`` end to end through the real hardened container (CI image job; skipped
without Docker and the locally built image): evidence and report are written, the image digest in
the subject is the image that ran, ``svalinn verify`` passes, and two runs agree byte for byte
(timestamps pinned with SOURCE_DATE_EPOCH, or compared with timestamps removed)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from docker_support import docker_ready, image_id, write_git_repo
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.exitcodes import ExitCode

pytestmark = pytest.mark.skipif(not docker_ready(), reason="needs Docker and `make image`")
runner = CliRunner()

REPO = {
    "app.py": """\
        import subprocess
        from langchain_core.tools import tool
        from transformers import AutoModel

        model = AutoModel.from_pretrained("some/model", trust_remote_code=True)


        @tool
        def run_shell(cmd: str) -> str:
            return subprocess.check_output(cmd, shell=True)
        """,
    "README.md": "# demo\n",
}


def scan(repo: Path, out: Path) -> int:
    return runner.invoke(app, ["scan", str(repo), "--out", str(out)]).exit_code


def strip_times(report: dict[str, Any]) -> dict[str, Any]:
    clean = json.loads(json.dumps(report))
    clean.pop("generated_at", None)
    clean.pop("stamp", None)
    for record in clean["evidence"]:
        record.pop("observed_at", None)
    return clean  # type: ignore[no-any-return]


def test_scan_writes_evidence_and_a_verified_report(tmp_path: Path) -> None:
    repo = write_git_repo(tmp_path, REPO)
    out = tmp_path / "out"
    assert scan(repo, out) == ExitCode.OK
    assert sorted(p.name for p in out.iterdir()) == [
        "baseline.json", "evidence.json", "report.json", "report.sarif"
    ]  # fmt: skip
    report = json.loads((out / "report.json").read_text())
    assert report["subject"]["image_digest"] == image_id()  # the image that actually ran
    rule_ids = {e["tool"]["rule_id"] for e in report["evidence"]}
    assert {"S2", "S4"} <= rule_ids
    verified = runner.invoke(app, ["verify", str(out / "report.json")])
    assert verified.exit_code == ExitCode.OK, verified.output
    evidence = json.loads((out / "evidence.json").read_text())
    assert all(r["subject"]["image_digest"] == image_id() for r in evidence["records"])
    # linking shows up end to end: the shell tool, "approval not detected", not probed
    (links,) = [r["tool_links"] for r in report["rows"] if r["tool_links"]]
    assert links[0]["tool"] == "run_shell"
    assert links[0]["static"]["label"] == "approval not detected"
    assert links[0]["probe"]["label"] == "not probed"


def test_two_runs_are_byte_identical_with_pinned_timestamps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    repo = write_git_repo(tmp_path, REPO)
    assert scan(repo, tmp_path / "a") == ExitCode.OK
    assert scan(repo, tmp_path / "b") == ExitCode.OK
    for name in ("evidence.json", "report.json", "report.sarif", "baseline.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes(), name


def test_two_runs_agree_apart_from_timestamps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    repo = write_git_repo(tmp_path, REPO)
    assert scan(repo, tmp_path / "a") == ExitCode.OK
    assert scan(repo, tmp_path / "b") == ExitCode.OK
    first = strip_times(json.loads((tmp_path / "a" / "report.json").read_text()))
    second = strip_times(json.loads((tmp_path / "b" / "report.json").read_text()))
    assert first == second


def test_the_repository_is_left_untouched(tmp_path: Path) -> None:
    """The mount is read-only and the output goes elsewhere: scanning changes nothing in the repo."""
    repo = write_git_repo(tmp_path, REPO)

    def snapshot() -> dict[str, tuple[int, bytes]]:
        return {
            str(p.relative_to(repo)): (p.stat().st_mtime_ns, p.read_bytes())
            for p in sorted(repo.rglob("*"))
            if p.is_file()
        }

    before = snapshot()
    assert scan(repo, tmp_path / "out") == ExitCode.OK
    assert snapshot() == before


def test_a_hostile_symlink_in_the_repository_is_not_followed(tmp_path: Path) -> None:
    """A symlink to a host file is not read: its content can't appear in any output."""
    secret = tmp_path / "host-secret.txt"
    secret.write_text("HOST-SECRET-TOKEN-0123456789")
    repo = write_git_repo(tmp_path, REPO)
    (repo / "leak.py").symlink_to(secret)
    (repo / "dir-link").symlink_to(tmp_path)
    out = tmp_path / "out"
    code = scan(repo, out)
    assert code in (ExitCode.OK, ExitCode.GATE_FAILED, ExitCode.INCOMPLETE)
    for path in out.iterdir():
        assert "HOST-SECRET-TOKEN" not in path.read_text()


@pytest.mark.skipif(
    os.geteuid() == 0, reason="a root host runs the container as 65532 (documented)"
)
def test_a_private_0700_checkout_owned_by_the_invoking_user_is_scanned(tmp_path: Path) -> None:
    """The GitHub-runner failure: a checkout only its owner can read ("scanned 0 files") and an
    output directory only the owner can read back. Runs on any non-root host (CI)."""
    repo = write_git_repo(tmp_path, REPO)
    subprocess.run(["chmod", "-R", "go-rwx", str(repo)], check=True)
    out = tmp_path / "out"
    assert scan(repo, out) == ExitCode.OK
    report = json.loads((out / "report.json").read_text())
    assert {"S2", "S4"} <= {e["tool"]["rule_id"] for e in report["evidence"]}
    assert report["subject"]["image_digest"] == image_id()
