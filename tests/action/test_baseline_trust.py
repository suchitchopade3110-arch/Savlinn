"""H2 / S1 / T16: the baseline comes only from a trusted ref.

A pull request can edit any file in its own tree, including ``.svalinn/baseline.json``. The
gate is only worth something if those edits are never the baseline. Every test here builds a
real git repository shaped like a pull request (``main``, a branch, their merge commit as the
checkout) and runs the action's scan job with a scanner stand-in; ``svalinn diff`` runs for real.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from action_support import (
    GATING,
    NONGATING,
    baseline_listing,
    commit,
    fake_scanner,
    git,
    new_repo,
    pull_request,
    push_to_default,
)

from svalinn.core.canonical import canonical_bytes
from svalinn.core.report import Report, report_to_baseline
from svalinn_ci import gitread, logsafe, pipeline, trusted
from svalinn_ci.errors import Incomplete

BASELINE = ".svalinn/baseline.json"


def run(sc, *records, **opts):  # type: ignore[no-untyped-def]
    log = logsafe.Log(stream=_Sink())
    options = pipeline.ScanOptions(
        path=sc.repo, workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan", **opts
    )
    return pipeline.run_scan_job(sc.environ, options, log, scanner=fake_scanner(*records))


class _Sink:
    def __init__(self) -> None:
        self.text = ""

    def write(self, data: str) -> int:
        self.text += data
        return len(data)

    def flush(self) -> None:
        pass


def working_tree_read(repo: Path, ref: trusted.TrustedRef, path: str) -> trusted.TrustedFile:
    """The control removed: read the baseline from the checkout, as a naive action would."""
    file = repo / path
    return trusted.TrustedFile(file.read_bytes() if file.is_file() else None, path, ref)


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_a_baseline_planted_by_the_pull_request_cannot_make_the_gate_pass(tmp_path: Path) -> None:
    # main has no baseline; the pull request adds one that already "knows" the finding.
    sc = pull_request(tmp_path, {}, {BASELINE: baseline_listing(GATING)})
    assert (sc.repo / BASELINE).is_file()  # it really is in the checked-out tree
    result = run(sc, GATING)
    assert result.exit_code == 1
    assert result.gate == "failed"
    assert result.baseline_source == "none"


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_a_pull_request_that_rewrites_the_baseline_is_compared_with_the_base_version(
    tmp_path: Path,
) -> None:
    other = {**GATING, "tool": {**GATING["tool"], "rule_id": "S9"}}
    trusted_baseline = baseline_listing(other)  # knows a different finding, not GATING
    attacker = baseline_listing(GATING)
    sc = pull_request(tmp_path, {BASELINE: trusted_baseline}, {BASELINE: attacker})
    assert json.loads((sc.repo / BASELINE).read_bytes()) == json.loads(attacker)
    result = run(sc, GATING)
    assert result.exit_code == 1
    assert result.baseline_source == "base-commit"


@pytest.mark.control("svalinn_ci.trusted.read_trusted", disabled=working_tree_read)
def test_a_pull_request_that_deletes_the_baseline_does_not_lose_it(tmp_path: Path) -> None:
    known = baseline_listing(GATING)
    sc = pull_request(tmp_path, {BASELINE: known}, {BASELINE: None})
    assert not (sc.repo / BASELINE).exists()
    result = run(sc, GATING)
    assert result.exit_code == 0  # the finding is known at the base, so it is not new
    assert result.baseline_source == "base-commit"


def test_the_trusted_baseline_still_lets_known_findings_through(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {BASELINE: baseline_listing(GATING)}, {"other.py": "x = 1\n"})
    assert run(sc, GATING).exit_code == 0


def adopt_current_findings(report: Report) -> bytes:
    """The control removed: with no baseline, treat what the scan found as already known."""
    return canonical_bytes(report_to_baseline(report).to_json_dict()) + b"\n"


@pytest.mark.control("svalinn_ci.pipeline.empty_baseline_bytes", disabled=adopt_current_findings)
def test_a_missing_baseline_on_a_pull_request_counts_every_gating_finding_as_new(
    tmp_path: Path,
) -> None:
    sc = pull_request(tmp_path, {}, {"x.py": "x = 1\n"})
    result = run(sc, GATING)
    assert result.exit_code == 1
    assert result.gate == "failed"
    assert result.baseline_written is False
    assert result.new_baseline is None
    summary = Path(sc.environ["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert "No trusted baseline exists" in summary


def test_no_gating_finding_and_no_baseline_passes_a_pull_request(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {}, {"x.py": "x = 1\n"})
    assert run(sc, NONGATING).exit_code == 0


def test_the_first_push_to_the_default_branch_writes_the_baseline(tmp_path: Path) -> None:
    sc = push_to_default(tmp_path, {})
    result = run(sc, GATING)
    assert result.exit_code == 0
    assert result.baseline_written is True
    assert result.new_baseline is not None and result.new_baseline.is_file()
    assert result.upload_sarif is True  # push to the default branch


@pytest.mark.control("svalinn_ci.context.may_write_baseline", disabled=lambda ctx: True)
def test_a_pull_request_never_writes_a_baseline(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {}, {})
    result = run(sc, NONGATING)
    assert result.baseline_written is False
    assert result.outputs()["baseline-artifact-path"] == ""


@pytest.mark.control("svalinn_ci.context.may_upload_sarif", disabled=lambda ctx: True)
def test_a_pull_request_never_uploads_sarif(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {}, {})
    result = run(sc, NONGATING)
    assert result.upload_sarif is False
    assert result.outputs()["upload-sarif"] == "false"


def test_a_later_push_uses_the_committed_baseline_and_writes_nothing(tmp_path: Path) -> None:
    sc = push_to_default(tmp_path, {BASELINE: baseline_listing(GATING)})
    result = run(sc, GATING)
    assert result.exit_code == 0
    assert result.baseline_written is False
    assert result.baseline_source == "default-branch-push"


def test_a_new_finding_after_the_baseline_fails_the_push(tmp_path: Path) -> None:
    sc = push_to_default(tmp_path, {BASELINE: baseline_listing()})
    assert run(sc, GATING).exit_code == 1


@pytest.mark.control("svalinn_ci.trusted.validate_baseline")
def test_a_corrupt_trusted_baseline_is_incomplete_not_missing(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {BASELINE: "not json"}, {})
    with pytest.raises(Incomplete, match=r"trusted baseline .* is unusable"):
        run(sc, GATING)


@pytest.mark.control("svalinn_ci.gitread.read_blob", disabled=lambda *a, **k: None)
def test_a_baseline_that_is_a_symlink_at_the_trusted_commit_is_refused(tmp_path: Path) -> None:
    repo = new_repo(tmp_path / "symlinked")
    (repo / ".svalinn").mkdir()
    (repo / ".svalinn" / "baseline.json").symlink_to("../real.json")
    (repo / "real.json").write_bytes(baseline_listing(GATING))
    sha = commit(repo, {"app.py": "x\n"})
    assert git(repo, "ls-tree", sha, "--", BASELINE).startswith("120000")
    with pytest.raises(Incomplete, match="not a regular file"):
        gitread.read_blob(repo, sha, BASELINE)


@pytest.mark.control("svalinn_ci.gitread.ensure_commit", disabled=lambda repo, sha, **k: sha)
def test_a_base_commit_that_is_not_in_the_checkout_fails_closed(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {BASELINE: baseline_listing(GATING)}, {})
    event = json.loads(sc.event_file.read_text())
    event["pull_request"]["base"]["sha"] = "ab" * 20
    sc.event_file.write_text(json.dumps(event))
    with pytest.raises(Incomplete) as caught:
        run(sc, GATING)
    assert "fetch-depth: 0" in str(caught.value)  # says how to fix it, and did not read the tree


def dispatch_on(tmp_path: Path, ref: str, files: dict[str, str | bytes | None]):  # type: ignore[no-untyped-def]
    sc = push_to_default(tmp_path, files)
    env = {**sc.environ, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": ref}
    sc.environ.update(env)
    return sc


@pytest.mark.control("svalinn_ci.context.may_write_baseline", disabled=lambda ctx: False)
def test_a_manual_run_on_the_default_branch_offers_a_refreshed_baseline(tmp_path: Path) -> None:
    sc = dispatch_on(tmp_path, "refs/heads/main", {BASELINE: baseline_listing(GATING)})
    result = run(sc, GATING)
    assert result.baseline_written is True
    assert result.new_baseline is not None


def test_a_manual_run_on_another_branch_writes_no_baseline(tmp_path: Path) -> None:
    sc = dispatch_on(tmp_path, "refs/heads/feature", {})
    result = run(sc, GATING)
    assert result.baseline_written is False
    assert result.upload_sarif is False


def baseline_from_another_resolver() -> bytes:
    """A well-formed baseline that `svalinn diff` cannot compare (different resolver/register)."""
    from svalinn.core.baseline import make_baseline

    old = make_baseline("a" * 64, "b" * 64, (), set(), "c" * 64)
    return canonical_bytes(old.to_json_dict()) + b"\n"


@pytest.mark.control("svalinn_ci.context.may_write_baseline", disabled=lambda ctx: False)
def test_a_manual_refresh_works_when_the_old_baseline_is_no_longer_comparable(
    tmp_path: Path,
) -> None:
    # after a Svalinn or register upgrade `diff` refuses the old baseline (exit 3); the refresh
    # run must still hand over a new one, or the baseline could never be renewed
    sc = dispatch_on(tmp_path, "refs/heads/main", {BASELINE: baseline_from_another_resolver()})
    result = run(sc, GATING)
    assert result.exit_code == 3
    assert result.baseline_written is True


def test_a_pull_request_against_an_incomparable_baseline_is_incomplete_and_writes_nothing(
    tmp_path: Path,
) -> None:
    sc = pull_request(tmp_path, {BASELINE: baseline_from_another_resolver()}, {})
    result = run(sc, GATING)
    assert result.exit_code == 3
    assert result.baseline_written is False


def test_a_sub_directory_scan_passes_the_commit(tmp_path: Path) -> None:
    from typing import Any

    sc = pull_request(tmp_path, {"svc/app.py": "x = 1\n"}, {})
    seen: dict[str, Any] = {}
    options = pipeline.ScanOptions(
        path=sc.repo / "svc", workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan"
    )
    pipeline.run_scan_job(
        sc.environ, options, logsafe.Log(stream=_Sink()), scanner=fake_scanner(NONGATING, seen=seen)
    )
    assert seen["commit"] == sc.merge
    seen.clear()
    options = pipeline.ScanOptions(
        path=sc.repo, workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan"
    )
    pipeline.run_scan_job(
        sc.environ, options, logsafe.Log(stream=_Sink()), scanner=fake_scanner(NONGATING, seen=seen)
    )
    assert seen["commit"] is None
