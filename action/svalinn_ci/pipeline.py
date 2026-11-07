"""The scan job: scan the checked-out repository, then diff it against a trusted baseline.

Order of events (every decision is made from the event and the trusted commit, not from the
repository under scan):

1. event and checkout checks (T16): unsupported events and ``pull_request_target`` with a head
   checkout are refused;
2. the trusted commit, the baseline and ``svalinn.yaml`` are read from it (S1, T12);
3. ``svalinn scan`` (always in the hardened container) writes evidence, report, SARIF;
4. ``svalinn diff`` compares the report with the trusted baseline, or with an empty one: a pull
   request without a trusted baseline sees every gating finding as new (S1);
5. a push to the default branch with no baseline anywhere writes the first one (artifact only);
6. the job summary and step outputs are written; the log only carries sanitised text (T15).
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from svalinn.core.baseline import make_baseline
from svalinn.core.canonical import canonical_bytes, read_capped
from svalinn.core.outputs import summary as summary_out
from svalinn.core.report import Report, parse_report, report_to_baseline
from svalinn.core.stamp import MAX_REPORT_BYTES
from svalinn_ci import context, gitread, logsafe, runner, trusted
from svalinn_ci.errors import CIError, Incomplete, Refused

OK, GATE_FAILED, USAGE, INCOMPLETE = 0, 1, 2, 3
DEFAULT_IMAGE = "svalinn-scanner:action"


@dataclass(frozen=True)
class ScanOptions:
    path: Path
    workdir: Path
    baseline_path: str = trusted.DEFAULT_BASELINE_PATH
    config_path: str = trusted.DEFAULT_CONFIG_PATH
    image: str = DEFAULT_IMAGE


@dataclass
class JobResult:
    exit_code: int
    gate: str = "incomplete"
    upload_sarif: bool = False
    baseline_written: bool = False
    baseline_source: str = "none"
    report: Path | None = None
    sarif: Path | None = None
    new_baseline: Path | None = None

    def outputs(self) -> dict[str, str]:
        return {
            "gate": self.gate,
            "exit-code": str(self.exit_code),
            "upload-sarif": "true" if self.upload_sarif else "false",
            "baseline-written": "true" if self.baseline_written else "false",
            "baseline-source": self.baseline_source,
            "report-path": str(self.report) if self.report else "",
            "sarif-path": str(self.sarif) if self.sarif else "",
            "baseline-artifact-path": str(self.new_baseline) if self.new_baseline else "",
        }


def guard_pull_request_target(
    repo: Path, ctx: context.Context, options_path: Path | None = None
) -> None:
    """``pull_request_target`` runs with secrets and a write token. Scanning is allowed only when
    the checkout is exactly the base commit (``GITHUB_SHA`` of that event) and nothing tracked has
    been changed; a head checkout, or anything we cannot tell, is refused (T16)."""
    if ctx.event_name != "pull_request_target":
        return
    head = gitread.head_commit(repo)
    reasons = []
    if options_path is not None and options_path.resolve() != repo.resolve():
        reasons.append("the scanned path is not the root of the checkout")
    if head is None:
        reasons.append("the checkout has no readable HEAD")
    elif head != ctx.sha:
        reasons.append("HEAD is not the base commit of this event")
    if head is not None and ctx.pr_head_sha is not None and head == ctx.pr_head_sha:
        reasons.append("HEAD is the pull request's head commit")
    if head is not None and not gitread.tracked_tree_is_clean(repo):
        reasons.append("tracked files differ from HEAD")
    if reasons:
        raise Refused(
            "refusing to run under pull_request_target with a pull-request checkout ("
            + "; ".join(reasons)
            + "). Use the pull_request event; see docs/ci.md."
        )


def _fresh_dir(path: Path) -> Path:
    if path.is_symlink():
        raise Incomplete("the work directory is a symlink; refusing to use it")
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, mode=0o700)
    return path


def empty_baseline_bytes(report: Report) -> bytes:
    """A baseline that knows no finding, for the same resolver, register and tools as ``report``."""
    base = report_to_baseline(report)
    empty = make_baseline(
        base.resolver_hash,
        base.register_digest,
        base.tools,
        set(),
        base.source_stamp or "0" * 64,
    )
    return canonical_bytes(empty.to_json_dict()) + b"\n"


Scanner = Callable[[Path, Path, Path | None, str, str | None, Mapping[str, str]], runner.CliResult]


def docker_scan(
    path: Path,
    out: Path,
    config: Path | None,
    image: str,
    commit: str | None,
    environ: Mapping[str, str],
) -> runner.CliResult:
    args = ["scan", str(path), "--out", str(out), "--image", image]
    if commit is not None:
        args += ["--commit", commit]
    if config is not None:
        args += ["--config", str(config)]
    return runner.run_cli(args, env=runner.cli_env(environ), cwd=out.parent)


def run_scan_job(
    environ: Mapping[str, str],
    options: ScanOptions,
    log: logsafe.Log,
    *,
    scanner: Scanner = docker_scan,
) -> JobResult:
    ctx = context.from_environ(environ)
    context.ensure_scan_event(ctx)
    repo = gitread.repo_root(options.path)
    guard_pull_request_target(repo, ctx, options.path)

    ref = trusted.pick_trusted_ref(repo, ctx)
    baseline = trusted.read_trusted(repo, ref, options.baseline_path)
    config = trusted.read_trusted(repo, ref, options.config_path)
    if baseline.data is not None:
        trusted.validate_baseline(baseline.data, ref.note)
    log.text(f"Trusted ref for the baseline and the configuration: {ref.note}.")

    work = _fresh_dir(options.workdir)
    staging = work / "trusted"
    out = work / "out"
    baseline_file = trusted.stage(baseline, staging, "baseline.json")
    config_file = trusted.stage(config, staging, "svalinn.yaml")
    log.text(
        "Baseline: "
        + ("read from the trusted ref" if baseline.found else "none at the trusted ref")
        + ". Configuration: "
        + ("read from the trusted ref" if config.found else "none at the trusted ref")
        + "."
    )

    # The engine reads HEAD of the directory it is given; for a sub-directory of the checkout the
    # commit is passed explicitly.
    commit = None
    if options.path.resolve() != repo.resolve():
        commit = gitread.head_commit(repo)
    scan = scanner(options.path, out, config_file, options.image, commit, environ)
    log.untrusted("svalinn scan (stdout)", scan.stdout)
    log.untrusted("svalinn scan (stderr)", scan.stderr)
    result = JobResult(INCOMPLETE, baseline_source=ref.source if baseline.found else "none")
    report_path = out / "report.json"
    sarif_path = out / "report.sarif"
    if scan.returncode == USAGE:
        result.exit_code = USAGE
    report: Report | None = None
    if report_path.is_file():
        report = parse_report(read_capped(report_path, MAX_REPORT_BYTES, "report"), "report")
        result.report = report_path
    if sarif_path.is_file():
        result.sarif = sarif_path
    result.upload_sarif = bool(context.may_upload_sarif(ctx) and result.sarif is not None)

    lines = ["## Svalinn", ""]
    lines += _context_lines(ctx, baseline.found, config.found, ref.source)
    if scan.returncode not in (0, 1) or report is None:
        lines += ["", f"**Scan did not complete (exit {scan.returncode}).** The run is INCOMPLETE."]
        logsafe.write_summary(environ.get("GITHUB_STEP_SUMMARY"), "\n".join(lines) + "\n")
        if result.exit_code != USAGE:
            result.exit_code = INCOMPLETE
        return result

    # `svalinn diff` against the trusted baseline; without one, against an empty baseline so that
    # every gating finding counts as new.
    diff_baseline = baseline_file
    if diff_baseline is None:
        diff_baseline = staging / "empty-baseline.json"
        staging.mkdir(parents=True, exist_ok=True)
        diff_baseline.write_bytes(empty_baseline_bytes(report))
    diff_md = work / "diff.md"
    diff = runner.run_cli(
        ["diff", str(report_path), "--baseline", str(diff_baseline), "--summary", str(diff_md)],
        env=runner.cli_env(environ),
        cwd=work,
    )
    log.untrusted("svalinn diff", diff.stdout + diff.stderr)
    code = diff.returncode if diff.returncode in (0, 1, 3) else INCOMPLETE
    result.gate = {0: "ok", 1: "failed", 3: "incomplete"}[code]

    # The default branch defines the baseline: the first push when there is none, or a manual
    # re-run to refresh it. The file is only ever an artifact to commit through review.
    refresh = ctx.is_dispatch_on_default_branch
    defines = context.may_write_baseline(ctx) and (not baseline.found or refresh)
    if defines and not baseline.found and code == GATE_FAILED:
        # No baseline exists anywhere yet: this run defines it. Never on a pull request.
        code = OK
        result.gate = "ok"
    new_baseline = out / "baseline.json"
    # A manual refresh must work exactly when the old baseline is no longer comparable (a new
    # resolver, register or tool version makes `diff` exit 3), so it needs only a completed scan.
    if defines and (code != INCOMPLETE or refresh) and new_baseline.is_file():
        result.baseline_written = True
        result.new_baseline = new_baseline
    result.exit_code = code

    lines += ["", summary_out.render(report).rstrip(), ""]
    lines += _decision_lines(ctx, baseline.found, code, result.baseline_written)
    if diff_md.is_file():
        lines += ["", diff_md.read_text(encoding="utf-8", errors="replace").rstrip()]
    logsafe.write_summary(environ.get("GITHUB_STEP_SUMMARY"), "\n".join(lines) + "\n")
    return result


def _context_lines(
    ctx: context.Context, has_baseline: bool, has_config: bool, source: str
) -> list[str]:
    where = {
        "base-commit": "the pull request's base commit",
        "default-branch-push": "the pushed commit on the default branch",
        "default-branch-ref": "the default branch",
        "none": "no trusted ref",
    }[source]
    return [
        f"- Event: `{ctx.event_name}`",
        f"- Baseline: {'read from ' + where if has_baseline else 'none found at ' + where}"
        " (never from the pull request's files)",
        f"- Configuration (`svalinn.yaml`): {'read from ' + where if has_config else 'none'}",
        "- SARIF upload: "
        + ("yes (push to the default branch)" if context.may_upload_sarif(ctx) else "no"),
    ]


def _decision_lines(ctx: context.Context, has_baseline: bool, code: int, wrote: bool) -> list[str]:
    if wrote and not has_baseline:
        return [
            "**No baseline exists yet, so this run defines it.** The baseline is attached to this "
            "run as the artifact `svalinn-baseline`. Commit it to "
            f"`{trusted.DEFAULT_BASELINE_PATH}` through a reviewed pull request; until then every "
            "gating finding counts as new on pull requests.",
            f"Gate: **{['ok', 'failed', 'usage error', 'incomplete'][code]}**.",
        ]
    if wrote:
        return [
            "A refreshed baseline is attached to this run as the artifact `svalinn-baseline`. "
            "Review it, then commit it through a pull request to accept the current findings.",
            f"Gate: **{['ok', 'failed', 'usage error', 'incomplete'][code]}**.",
        ]
    if not has_baseline and ctx.is_pull_request:
        return [
            "**No trusted baseline exists**, so every gating finding counts as new on this pull "
            "request."
        ]
    return [f"Gate: **{['ok', 'failed', 'usage error', 'incomplete'][code]}**."]


def run_guarded(fn: Callable[[], JobResult], log: logsafe.Log) -> JobResult:
    """Fail closed: a policy refusal or an unreadable input ends the job with exit 2 or 3."""
    try:
        return fn()
    except CIError as exc:
        log.annotate(
            "error", logsafe.clean_line(str(exc).splitlines()[0] if str(exc) else "error")[:500]
        )
        return JobResult(exc.exit_code)
    except Exception as exc:  # fail closed on anything unexpected, no traceback with repo data
        log.annotate("error", f"internal error ({type(exc).__name__}); the run is INCOMPLETE")
        return JobResult(INCOMPLETE)


def write_outputs(environ: Mapping[str, str], result: JobResult) -> None:
    out = environ.get("GITHUB_OUTPUT") or os.devnull
    for name, value in result.outputs().items():
        logsafe.set_output(out, name, value)
