"""M3-B step 5 (F1 flags, F2 fail-closed at the container boundary; T6, T9, T11).

Every failure shape of the container run is INCOMPLETE and names its cap; no Docker, or a daemon
that doesn't answer, is a clear message and exit 3 and never an in-process scan. Most cases use
a fake ``docker`` executable (tests/docker_support.py) so they run anywhere; the cases that need a
real daemon and the locally built image (``make image``) are skipped without one and run in the
CI image job.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from docker_support import (
    FAKE_ID,
    OTHER_ID,
    calls,
    install_fake_docker,
)
from engine_support import scan_files
from typer.testing import CliRunner

from svalinn import container
from svalinn.cli import app
from svalinn.core.errors import IncompleteError, UsageError
from svalinn.core.evidence import IncompleteReason
from svalinn.exitcodes import ExitCode

runner = CliRunner()


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A fake docker first on PATH; returns the call log."""
    bin_dir = tmp_path / "bin"
    install_fake_docker(bin_dir)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    log = tmp_path / "docker.log"
    monkeypatch.setenv("FAKE_LOG", str(log))
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    return log


@pytest.fixture
def good_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Evidence a healthy scan would have written, for the image the fake reports."""
    result = scan_files(
        tmp_path / "ev",
        {"app.py": "from langchain_core.tools import tool\n@tool\ndef f(c):\n    return eval(c)\n"},
        image_digest=FAKE_ID,
    )
    path = tmp_path / "evidence.json"
    data = json.loads(result.data)
    data["incomplete"] = []  # the tools were not run for this fixture: a healthy scan has none
    path.write_text(json.dumps(data))
    monkeypatch.setenv("FAKE_EVIDENCE", str(path))
    return path


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "scanme"
    path.mkdir()
    (path / "a.py").write_text("x = 1\n")
    return path


def scan_cli(repo: Path, out: Path, *extra: str) -> tuple[int, str]:
    result = runner.invoke(app, ["scan", str(repo), "--out", str(out), *extra])
    return result.exit_code, result.output


# ---- the run flags (F1, T11) ----------------------------------------------------------------


def spec(tmp_path: Path, **kw: object) -> container.RunSpec:
    repo = tmp_path / "r"
    out = tmp_path / "o"
    repo.mkdir(exist_ok=True)
    out.mkdir(exist_ok=True)
    return container.RunSpec(
        image_id=FAKE_ID,
        repo=repo,
        out_dir=out,
        name="svalinn-scan-test",
        **kw,  # type: ignore[arg-type]
    )


def _flag(args: list[str], name: str) -> str:
    return args[args.index(name) + 1]


@pytest.mark.control(
    "svalinn.container.run_args",
    disabled=lambda spec, docker="docker": [docker, "run", spec.image_id],
)
def test_run_args_carry_every_hardening_flag(tmp_path: Path) -> None:
    s = spec(tmp_path)
    args = container.run_args(s)
    assert args[:3] == ["docker", "run", "--rm"]
    assert _flag(args, "--network") == "none"
    assert "--read-only" in args
    assert _flag(args, "--cap-drop") == "ALL"
    assert _flag(args, "--security-opt") == "no-new-privileges"
    assert _flag(args, "--user") == s.user
    assert _flag(args, "--pull") == "never"
    assert _flag(args, "--log-driver") == "none"  # no unbounded daemon-side copy of the output
    assert int(_flag(args, "--pids-limit")) > 0
    memory = _flag(args, "--memory")
    assert memory == _flag(args, "--memory-swap")  # no swap: the cap is the cap
    tmpfs = _flag(args, "--tmpfs")
    assert tmpfs.startswith("/tmp:")
    assert "size=" in tmpfs
    assert "noexec" in tmpfs
    tmpfs_mib = int(tmpfs.split("size=")[1].rstrip("m"))
    # tmpfs is charged to --memory (M0.4 F6.5): the memory limit must leave the working set
    assert int(memory.rstrip("m")) == tmpfs_mib + container.WORKING_SET_MIB
    mounts = [args[i + 1] for i, a in enumerate(args) if a == "--mount"]
    assert len(mounts) == 2
    (repo_mount,) = [m for m in mounts if "target=/repo" in m]
    (out_mount,) = [m for m in mounts if "target=/out" in m]
    assert repo_mount.endswith(",readonly")
    assert not out_mount.endswith("readonly")
    assert "-v" not in args
    assert "--volume" not in args
    assert "-p" not in args
    assert "--privileged" not in args
    assert "--network=host" not in args


@pytest.mark.control(
    "svalinn.container.run_args",
    disabled=lambda spec, docker="docker": [docker, "run", spec.image_id],
)
def test_the_image_is_run_by_id_and_its_id_is_passed_in(tmp_path: Path) -> None:
    args = container.run_args(spec(tmp_path, commit="a" * 40))
    i = args.index(FAKE_ID)
    assert args[i : i + 3] == [FAKE_ID, "--image-digest", FAKE_ID]
    assert args[-2:] == ["--commit", "a" * 40]
    assert "svalinn-scanner:dev" not in args  # never a movable tag


def test_the_default_image_is_one_config_constant() -> None:
    assert container.DEFAULT_IMAGE_REF == "svalinn-scanner:dev"


@pytest.mark.parametrize("name", ["a,b", 'a"b', "a\nb", "a'b"])
def test_paths_that_could_break_mount_syntax_are_refused(tmp_path: Path, name: str) -> None:
    bad = tmp_path / name
    bad.mkdir()
    with pytest.raises(UsageError, match="comma, quote or control"):
        container.check_path(bad, "the repository path")


def test_scan_sets_the_memory_limit_itself(
    fake: Path, good_evidence: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M3-A open item: RLIMIT_AS is set inside scan(), not only by the command line."""
    from svalinn import engine

    seen: list[bool] = []
    monkeypatch.setattr(engine, "_limit_memory", lambda: seen.append(True))
    engine.scan(repo, commit="0" * 40, run_tools=False)
    assert seen == [True]


# ---- no Docker (F2) -------------------------------------------------------------------------


@pytest.mark.control(
    "svalinn.container.find_docker", disabled=lambda: container.Docker("/bin/true")
)
def test_no_docker_is_a_clear_message_exit_3_and_no_in_process_scan(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from svalinn import engine

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("svalinn scan must never scan in its own process")

    monkeypatch.setattr(engine, "scan", boom)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    code, output = scan_cli(repo, tmp_path / "out")
    assert code == ExitCode.INCOMPLETE
    assert "Docker was not found" in output
    assert "never scans in its own process" in output
    assert not (tmp_path / "out" / "report.json").exists()


@pytest.mark.control(
    "svalinn.container.find_docker", disabled=lambda: container.Docker("/bin/true")
)
def test_a_daemon_that_does_not_answer_is_exit_3(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_MODE", "daemon_down")
    code, output = scan_cli(repo, tmp_path / "out")
    assert code == ExitCode.INCOMPLETE
    assert "daemon is not reachable" in output
    assert not any(c[0] == "run" for c in calls(fake))


def test_a_missing_image_says_how_to_build_it(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_MODE", "no_image")
    code, output = scan_cli(repo, tmp_path / "out")
    assert code == ExitCode.INCOMPLETE
    assert "make image" in output
    assert not any(c[0] == "run" for c in calls(fake))  # nothing was started, nothing pulled
    assert not any(c[0] == "pull" for c in calls(fake))


# ---- every failure shape is INCOMPLETE and names its cap (F2, T9) ---------------------------


def incomplete_report(out: Path) -> dict[str, object]:
    report = json.loads((out / "report.json").read_text())
    assert report["gate"]["result"] == "incomplete"
    return report  # type: ignore[no-any-return]


@pytest.mark.control("svalinn.container._failure", disabled=lambda *_a, **_k: None)
def test_oom_exit_137_is_incomplete_and_names_the_memory_cap(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_MODE", "oom")
    out = tmp_path / "out"
    code, output = scan_cli(repo, out)
    assert code == ExitCode.INCOMPLETE
    cap = container.Limits().memory_mib
    assert f"memory limit of {cap} MiB" in output
    report = incomplete_report(out)
    assert any(f"{cap} MiB" in m["detail"] for m in report["incomplete"])  # type: ignore[attr-defined]
    assert not (out / "baseline.json").exists()  # an INCOMPLETE run is never a baseline


@pytest.mark.control("svalinn.container._failure", disabled=lambda *_a, **_k: None)
@pytest.mark.parametrize(
    ("mode", "needle"),
    [
        ("crash", "exited with code 1"),
        ("cannot_start", "could not start the scan container (exit 125)"),
    ],
)
def test_engine_crash_and_docker_failure_are_incomplete(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch, mode: str, needle: str
) -> None:
    monkeypatch.setenv("FAKE_MODE", mode)
    out = tmp_path / "out"
    code, output = scan_cli(repo, out)
    assert code == ExitCode.INCOMPLETE
    assert needle in output
    assert "\x1b" not in output  # the engine's stderr is shown without its control characters
    incomplete_report(out)


@pytest.mark.control("svalinn.container._failure", disabled=lambda *_a, **_k: None)
def test_a_timeout_kills_the_container_and_names_the_limit(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_MODE", "hang")
    outcome = container.scan_in_container(repo, limits=container.Limits(timeout_s=1))
    assert outcome.failure is not None
    assert "1 s limit" in outcome.failure
    marker = outcome.evidence.incomplete[0]  # type: ignore[union-attr]
    assert marker.reason is IncompleteReason.TIMEOUT
    verbs = [c[0] for c in calls(fake)]
    assert "kill" in verbs
    assert "rm" in verbs


def _accept_anything(data: bytes, _image_id: str) -> object:
    from svalinn.core.evidence import EvidenceFile

    return EvidenceFile.model_validate(
        {"schema": "svalinn.evidence-file/v1", "records": [], "incomplete": []}
    )


def _read_anything(out_dir: Path) -> bytes:
    return (out_dir / "evidence.json").read_bytes()


def _run_bad_output(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch, mode: str, needle: str
) -> None:
    monkeypatch.setenv("FAKE_MODE", mode)
    out = tmp_path / "out"
    code, output = scan_cli(repo, out)
    assert code == ExitCode.INCOMPLETE
    assert needle in output
    assert not (out / "evidence.json").exists()  # nothing unvalidated is passed on
    incomplete_report(out)


@pytest.mark.control("svalinn.container.read_evidence", disabled=lambda *_a, **_k: b"{}")
@pytest.mark.parametrize(
    ("mode", "needle"),
    [
        ("no_output", "no evidence.json"),
        ("oversize", "larger than"),
    ],
)
def test_missing_or_oversized_output_is_incomplete(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch, mode: str, needle: str
) -> None:
    _run_bad_output(fake, tmp_path, repo, monkeypatch, mode, needle)


@pytest.mark.control("svalinn.container.validate_evidence", disabled=_accept_anything)
@pytest.mark.parametrize(
    ("mode", "needle"),
    [("garbage", "invalid JSON"), ("wrong_schema", "not valid svalinn.evidence-file/v1")],
)
def test_unparseable_output_is_incomplete(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch, mode: str, needle: str
) -> None:
    _run_bad_output(fake, tmp_path, repo, monkeypatch, mode, needle)


@pytest.mark.control("svalinn.container.read_evidence", disabled=_read_anything)
def test_a_symlinked_output_is_never_followed(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``evidence.json`` is a symlink to a *valid* evidence file elsewhere: following it would
    give a clean-looking scan, so only refusing to follow keeps this INCOMPLETE."""
    monkeypatch.setenv("FAKE_MODE", "symlink")
    monkeypatch.setenv("FAKE_SECRET", str(good_evidence))
    out = tmp_path / "out"
    code, output = scan_cli(repo, out)
    assert code == ExitCode.INCOMPLETE
    assert "no evidence.json" in output
    assert not (out / "evidence.json").exists()


@pytest.mark.control("svalinn.container.validate_evidence", disabled=_accept_anything)
def test_evidence_for_another_image_is_refused(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Digest substitution: the evidence says it came from a different image than the one run."""
    monkeypatch.setenv(
        "FAKE_ID", OTHER_ID
    )  # the run resolves to OTHER_ID; the evidence names FAKE_ID
    out = tmp_path / "out"
    code, output = scan_cli(repo, out)
    assert code == ExitCode.INCOMPLETE
    assert "different image digest" in output
    assert not (out / "evidence.json").exists()


def test_extra_files_in_the_output_directory_are_ignored(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_MODE", "extra_files")
    out = tmp_path / "out"
    code, _ = scan_cli(repo, out)
    assert code in (ExitCode.OK, ExitCode.GATE_FAILED)
    assert sorted(p.name for p in out.iterdir()) == [
        "baseline.json", "evidence.json", "report.json", "report.sarif"
    ]  # fmt: skip


def test_a_flood_of_output_is_bounded(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_MODE", "flood")
    docker = container.find_docker()
    s = container.RunSpec(image_id=FAKE_ID, repo=repo, out_dir=tmp_path, name="svalinn-scan-flood")
    outcome = container.run_container(docker, s)
    assert len(outcome.stdout) <= container.MAX_CAPTURE_BYTES
    assert len(outcome.stderr) <= container.MAX_CAPTURE_BYTES


# ---- digest handling (T11) ------------------------------------------------------------------


def test_the_container_is_started_from_the_resolved_id_not_the_tag(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path
) -> None:
    code, _ = scan_cli(repo, tmp_path / "out", "--image", "registry.example/scanner:latest")
    assert code in (ExitCode.OK, ExitCode.GATE_FAILED)
    run = next(c for c in calls(fake) if c[0] == "run")
    assert FAKE_ID in run
    assert "registry.example/scanner:latest" not in run
    report = json.loads((tmp_path / "out" / "report.json").read_text())
    assert report["subject"]["image_digest"] == FAKE_ID  # the digest, not the tag, is recorded


@pytest.mark.control("svalinn.container.resolve_image", disabled=lambda _d, _ref: FAKE_ID)
def test_a_digest_reference_that_does_not_match_is_refused(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wrong = "sha256:" + "ef" * 32
    code, output = scan_cli(repo, tmp_path / "out", "--image", f"scanner@{wrong}")
    assert code == ExitCode.INCOMPLETE
    assert "does not have the digest it was requested by" in output
    assert not any(c[0] == "run" for c in calls(fake))


def test_a_digest_reference_that_matches_runs(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_REPO_DIGESTS", json.dumps([f"scanner@{OTHER_ID}"]))
    code, _ = scan_cli(repo, tmp_path / "out", "--image", f"scanner@{OTHER_ID}")
    assert code in (ExitCode.OK, ExitCode.GATE_FAILED)


@pytest.mark.parametrize("ref", ["--privileged", "a b", "x\ny"])
def test_option_like_image_references_are_usage_errors(
    fake: Path, tmp_path: Path, repo: Path, ref: str
) -> None:
    code, _ = scan_cli(repo, tmp_path / "out", "--image", ref)
    assert code in (ExitCode.USAGE_ERROR, ExitCode.INCOMPLETE)
    assert not any(c[0] == "run" for c in calls(fake))


def test_stale_outputs_never_survive_a_failed_run(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out"
    out.mkdir()
    for name in ("evidence.json", "report.json", "report.sarif", "baseline.json"):
        (out / name).write_text("stale")
    monkeypatch.setenv("FAKE_MODE", "no_image")
    code, _ = scan_cli(repo, out)
    assert code == ExitCode.INCOMPLETE
    assert not any((out / n).exists() for n in ("evidence.json", "report.sarif", "baseline.json"))
    assert not (out / "report.json").exists()


def test_a_bad_repository_path_is_a_usage_error(fake: Path, tmp_path: Path) -> None:
    code, output = scan_cli(tmp_path / "does-not-exist", tmp_path / "out")
    assert code == ExitCode.USAGE_ERROR
    assert "does not exist" in output


def test_source_date_epoch_is_forwarded_and_validated(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    scan_cli(repo, tmp_path / "out")
    run = next(c for c in calls(fake) if c[0] == "run")
    assert "SOURCE_DATE_EPOCH=1700000000" in run
    assert run.index("SOURCE_DATE_EPOCH=1700000000") < run.index(FAKE_ID)  # an option, not an arg
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "$(id)")
    code, _ = scan_cli(repo, tmp_path / "out2")
    assert code == ExitCode.USAGE_ERROR


def test_the_scratch_directory_is_removed(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "scratch"))
    (tmp_path / "scratch").mkdir()
    scan_cli(repo, tmp_path / "out")
    assert list((tmp_path / "scratch").iterdir()) == []


def test_scan_with_a_missing_container_runtime_never_imports_the_engine_in_process(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    sys.modules.pop("svalinn.engine", None)
    scan_cli(repo, tmp_path / "out")
    assert "svalinn.engine" not in sys.modules


def test_incomplete_error_is_not_a_usage_error() -> None:
    assert not issubclass(IncompleteError, UsageError)


def test_a_bad_source_date_epoch_leaves_no_scratch_directory(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "scratch"))
    (tmp_path / "scratch").mkdir()
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "abc")
    code, _ = scan_cli(repo, tmp_path / "out")
    assert code == ExitCode.USAGE_ERROR
    assert list((tmp_path / "scratch").iterdir()) == []


@pytest.mark.control("svalinn.container._out_bytes", disabled=lambda _d: 0)
def test_an_engine_that_floods_its_output_directory_is_stopped(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(container, "MAX_OUT_BYTES", 1000)
    monkeypatch.setenv("FAKE_MODE", "bigout")
    code, output = scan_cli(repo, tmp_path / "out")
    assert code == ExitCode.INCOMPLETE
    assert "bytes into its output directory" in output


def test_a_subdirectory_in_the_output_directory_counts_as_over_the_limit(
    fake: Path, tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_MODE", "bigdir")
    code, output = scan_cli(repo, tmp_path / "out")
    assert code == ExitCode.INCOMPLETE
    assert "into its output directory" in output


# ---- the container runs as the invoking user (CI blocker, 2026-11-05) ----------------------


def _as_host_user(monkeypatch: pytest.MonkeyPatch, uid: int, gid: int) -> None:
    monkeypatch.setattr(container.os, "getuid", lambda: uid)
    monkeypatch.setattr(container.os, "getgid", lambda: gid)


@pytest.mark.control("svalinn.container.container_user", disabled=lambda: container.FALLBACK_USER)
@pytest.mark.parametrize(
    ("uid", "gid", "expected"),
    [(1001, 118, "1001:118"), (1000, 0, "1000:1000")],
)
def test_the_container_runs_as_the_invoking_user_never_root(
    monkeypatch: pytest.MonkeyPatch, uid: int, gid: int, expected: str
) -> None:
    _as_host_user(monkeypatch, uid, gid)
    assert container.container_user() == expected
    assert not container.container_user().startswith("0:")


@pytest.mark.parametrize("gid", [0, 5])
def test_a_root_host_falls_back_to_the_unprivileged_user(
    monkeypatch: pytest.MonkeyPatch, gid: int
) -> None:
    _as_host_user(monkeypatch, 0, gid)
    assert container.container_user() == "65532:65532"


@pytest.mark.control("svalinn.container.container_user", disabled=lambda: container.FALLBACK_USER)
def test_the_scan_passes_the_invoking_users_uid_and_gid(
    fake: Path, tmp_path: Path, repo: Path, good_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _as_host_user(monkeypatch, 4242, 4343)
    scan_cli(repo, tmp_path / "out")
    run = next(c for c in calls(fake) if c[0] == "run")
    assert _flag(run, "--user") == "4242:4343"


def test_cleanup_removes_directories_the_engine_made_unenterable(tmp_path: Path) -> None:
    """The engine shares the host uid, so it can leave a mode-000 directory with a file in it."""
    outer = tmp_path / "svalinn-scan-x"
    hostile = outer / "out" / "d"
    hostile.mkdir(parents=True)
    (hostile / "f").write_text("x")
    hostile.chmod(0)
    container._cleanup(outer)
    assert not outer.exists()


def test_cleanup_survives_a_symlink_to_a_directory_in_the_scratch_output(tmp_path: Path) -> None:
    outer = tmp_path / "svalinn-scan-y"
    (outer / "out").mkdir(parents=True)
    (outer / "out" / "link").symlink_to("/etc")
    target = tmp_path / "keep"
    target.mkdir()
    target.chmod(0o755)
    (outer / "out" / "link2").symlink_to(target)
    container._cleanup(outer)
    assert not outer.exists()
    assert target.exists()
    assert oct(target.stat().st_mode & 0o777) == "0o755"  # the link's target was not touched


def test_cleanup_does_not_chmod_through_a_symlink_swapped_in_for_a_directory(
    tmp_path: Path,
) -> None:
    """The chmod is done on a descriptor opened with O_NOFOLLOW, so a symlink in place of a
    directory is never followed (and the link's target keeps its mode)."""
    outer = tmp_path / "svalinn-scan-z"
    (outer / "out").mkdir(parents=True)
    target = tmp_path / "outside"
    target.mkdir()
    target.chmod(0o555)
    (outer / "out" / "d").symlink_to(target)
    container._cleanup(outer)
    assert oct(target.stat().st_mode & 0o777) == "0o555"
