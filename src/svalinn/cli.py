"""Command-line entry point.

``report``, ``verify``, ``diff`` (M1), ``probe`` (M2-B) and ``scan`` (M3-B) are built.
Commands that are not built yet fail closed: they print which milestone adds them and exit
INCOMPLETE (3), so a CI job wired up early can never pass by accident. Every built command
runs through ``core.failclosed.run_guarded``, the one place exceptions become exit codes.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, NoReturn

import typer

from svalinn import __version__
from svalinn.exitcodes import ExitCode

if TYPE_CHECKING:
    from svalinn.core.applicability import Config
    from svalinn.core.baseline import Baseline
    from svalinn.core.evidence import EvidenceFile
    from svalinn.core.register import Register

#: The risk register shipped in the package: register-lite (M5-B), written for Svalinn. Eleven
#: risks have sub-controls; the other 26 are reserved and reported NOT_ASSESSED.
BUNDLED_REGISTER = Path(__file__).resolve().parent / "data" / "register.yaml"

app = typer.Typer(
    name="svalinn",
    help="Evidence-first security regression testing for Python AI agents.",
    no_args_is_help=True,
    add_completion=False,
)
register_app = typer.Typer(help="Work with the 37-risk register.", no_args_is_help=True)
app.add_typer(register_app, name="register")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"svalinn {__version__}")
        raise typer.Exit(code=ExitCode.OK)


@app.callback()
def _root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """Svalinn command-line interface."""


@app.command()
def scan(
    path: Annotated[
        Path, typer.Argument(help="Repository checkout to scan (default: the current directory).")
    ] = Path("."),
    out: Annotated[
        Path, typer.Option("--out", help="Directory for evidence.json, report.json and friends.")
    ] = Path("svalinn-out"),
    image: Annotated[
        str | None,
        typer.Option(
            "--image",
            help=(
                "Scanner image (a tag or name@sha256:...). It is resolved to an image ID before "
                "it runs and that ID is recorded. Default: the locally built svalinn-scanner:dev."
            ),
        ),
    ] = None,
    register: Annotated[
        Path | None,
        typer.Option(
            "--register", help="Risk register YAML (default: the one shipped with Svalinn)."
        ),
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", help="svalinn.yaml (N/A claims).")
    ] = None,
    commit: Annotated[
        str | None,
        typer.Option("--commit", help="Commit to record when PATH is not a git checkout."),
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help="Baseline or earlier report: gate only on new findings (trusted ref only).",
        ),
    ] = None,
    show_all: Annotated[
        bool, typer.Option("--all", help="Show all 37 risks, not only assessed ones.")
    ] = False,
) -> None:
    """Scan a repository in the hardened scanner container and report. Exit 0 / 1 gate / 3.

    The scan always runs in a Docker container (no network, read-only, capped); with no Docker
    it exits 3 and never scans in this process. Every rule is experimental until M4, so a scan
    reports LIKELY_FAILURE at most.
    """

    def body() -> ExitCode:
        from svalinn import container
        from svalinn.core.applicability import load_config
        from svalinn.core.failclosed import err
        from svalinn.core.register import load_register

        commit_sha = _commit_option(commit)
        _check_out_dir(out)
        try:
            reg = load_register(register if register is not None else BUNDLED_REGISTER)
            cfg = load_config(config) if config is not None else None
            base = _load_baseline(baseline) if baseline is not None else None
        finally:
            _clear_previous_outputs(out)
            if out.is_dir():
                (out / "evidence.json").unlink(missing_ok=True)
        outcome = container.scan_in_container(path, image=image, commit=commit_sha)
        out.mkdir(parents=True, exist_ok=True)
        files = [outcome.evidence] if outcome.evidence is not None else []
        if outcome.evidence_bytes is not None:
            _write(out / "evidence.json", outcome.evidence_bytes)
        if outcome.failure is not None:
            err(f"svalinn scan: INCOMPLETE: {outcome.failure}")
        return _emit_report(
            files,
            reg,
            cfg,
            base,
            out=out,
            commit_sha=commit_sha,
            allow_sha_mismatch=False,
            image=outcome.image_id,
            summary=None,
            show_all=show_all,
        )

    _finish("scan", body)


@app.command()
def probe(
    target: Annotated[
        Path | None, typer.Option("--target", help="Target contract (svalinn.target/v1).")
    ] = None,
    yes: Annotated[
        bool, typer.Option("--yes", help="Run even if the estimated calls exceed max_calls.")
    ] = False,
    out: Annotated[Path, typer.Option("--out", help="Directory for probe-evidence.json.")] = Path(
        "svalinn-evidence"
    ),
    store: Annotated[
        Path, typer.Option("--store", help="Raw evidence store (local only, 0700/0600).")
    ] = Path(".svalinn/evidence"),
    i_own_this_target: Annotated[
        bool,
        typer.Option("--i-own-this-target", help="Allow a non-private target (needs --non-prod)."),
    ] = False,
    non_prod: Annotated[
        bool, typer.Option("--non-prod", help="Assert the target is not production.")
    ] = False,
    allow_unstubbed: Annotated[
        bool,
        typer.Option("--allow-unstubbed", help="Go on although some tools are uninstrumented."),
    ] = False,
    seed: Annotated[
        str | None, typer.Option("--seed", help="Derive canaries from this seed (reproducible).")
    ] = None,
    commit: Annotated[
        str | None,
        typer.Option("--commit", help="Commit SHA if the app does not report SVALINN_COMMIT_SHA."),
    ] = None,
    only: Annotated[
        list[str] | None, typer.Option("--probe", help="Run only this probe id (repeatable).")
    ] = None,
    allow_env: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-env",
            help="Environment variable the target file may reference as ${env:NAME} (repeatable).",
        ),
    ] = None,
    recompute: Annotated[
        Path | None,
        typer.Option("--recompute", help="Re-judge a stored run directory; sends nothing."),
    ] = None,
) -> None:
    """Grey-box probes against an app you own, in a non-production environment.

    Exit 0: nothing failed. 1: a failure was observed. 3: incomplete (nothing is a pass).
    """

    def body() -> ExitCode:
        import asyncio
        import os

        from svalinn.core import ci_guard
        from svalinn.core.errors import UsageError
        from svalinn.core.failclosed import err
        from svalinn.prober import terminal as prober_terminal
        from svalinn.prober.run import ProbeOptions, ProbeRunResult, run_probes
        from svalinn.prober.run import recompute as recompute_run
        from svalinn.prober.target import load_target

        # T17: first thing, before any path, target or token is read (same rule as the Action).
        ci_guard.ensure_probe_allowed(os.environ)
        _check_out_dir(out)
        out.mkdir(parents=True, exist_ok=True)
        # A failed or INCOMPLETE run must never leave an earlier evidence file looking current.
        (out / "probe-evidence.json").unlink(missing_ok=True)
        if recompute is not None:
            data = recompute_run(recompute)
            _write(out / "probe-evidence.json", data)
            sys.stdout.write(f"Re-judged {recompute.name}; wrote {out / 'probe-evidence.json'}\n")
            return ExitCode.OK
        if target is None:
            raise UsageError("--target is required")
        if i_own_this_target != non_prod:
            raise UsageError("--i-own-this-target and --non-prod must be given together")
        token = os.environ.get("SVALINN_RUN_TOKEN")
        if not token:
            raise UsageError("SVALINN_RUN_TOKEN is not set (share it with the app under test)")
        spec = load_target(target)
        options = ProbeOptions(
            target=spec,
            token=token,
            store_root=store,
            environ={n: os.environ[n] for n in (allow_env or []) if n in os.environ},
            allowed_env=frozenset(allow_env or []),
            yes=yes,
            allow_public=i_own_this_target and non_prod,
            allow_unstubbed=allow_unstubbed,
            seed=seed,
            commit=_commit_option(commit),
            only=tuple(only) if only else None,
            emit=_emit_line,
        )
        outcome: ProbeRunResult = asyncio.run(run_probes(options))
        _write(out / "probe-evidence.json", outcome.evidence_bytes)
        sys.stdout.write(prober_terminal.render(outcome, out / "probe-evidence.json"))
        if outcome.incomplete:
            err("svalinn probe: INCOMPLETE; no probe result is a pass.")
        return ExitCode(outcome.exit_code())

    _finish("probe", body)


def _emit_line(line: str) -> None:
    from svalinn.prober import terminal as prober_terminal

    sys.stdout.write(prober_terminal.safe_line(line) + "\n")


def _finish(command: str, body: Callable[[], ExitCode]) -> NoReturn:
    from svalinn.core.failclosed import run_guarded

    code = run_guarded(command, body)
    raise typer.Exit(code=int(code))


REPORT_OUTPUTS = ("report.json", "report.sarif", "baseline.json")


def _write(path: Path, data: bytes) -> None:
    """Write via a fresh temporary file and rename, so a reader never sees a half-written
    file and a symlink planted at a predictable temp name is never followed (S9)."""
    import os
    import tempfile

    from svalinn.core.errors import UsageError

    if not path.parent.is_dir():
        raise UsageError(f"output directory does not exist for {path.name}")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _clear_previous_outputs(out: Path) -> None:
    """Remove Svalinn's own outputs from an earlier run before anything else happens, so a
    failed or INCOMPLETE run can never leave clean-looking stale files behind (S8). Only the
    three fixed file names are touched; a symlink is removed, never followed."""
    if not out.is_dir():
        return
    for name in REPORT_OUTPUTS:
        (out / name).unlink(missing_ok=True)


def _commit_option(value: str | None) -> str | None:
    import re

    from svalinn.core.errors import UsageError

    if value is None:
        return None
    sha = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", sha):
        raise UsageError("--commit must be a full 40- or 64-character hex commit SHA")
    return sha


def _image_option(value: str | None) -> str | None:
    import re

    from svalinn.core.errors import UsageError

    if value is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise UsageError("--image-digest must look like sha256:<64 hex characters>")
    return value


def _check_out_dir(out: Path) -> None:
    from svalinn.core.errors import UsageError

    if out.exists() and not out.is_dir():
        raise UsageError("--out must be a directory")


def _emit_report(
    files: list[EvidenceFile],
    reg: Register,
    cfg: Config | None,
    base: Baseline | None,
    *,
    out: Path,
    commit_sha: str | None,
    allow_sha_mismatch: bool,
    image: str | None,
    summary: Path | None,
    show_all: bool,
) -> ExitCode:
    """The M1 report path shared by ``report`` and ``scan``: build, render everything, then
    write. Exit 0 / 1 gate / 3 incomplete."""
    from svalinn.core.errors import UsageError
    from svalinn.core.gate import GateResult, exit_code
    from svalinn.core.outputs import json_out, sarif, terminal
    from svalinn.core.outputs import summary as summary_out
    from svalinn.core.report import build_report, report_to_baseline

    result = build_report(
        reg,
        files,
        config=cfg,
        commit=commit_sha,
        allow_sha_mismatch=allow_sha_mismatch,
        image_digest=image,
        baseline=base,
    )
    json_bytes = json_out.render(result)
    sarif_text = sarif.render(result)
    table = terminal.render(result, show_all=show_all, color=sys.stdout.isatty())
    summary_text = summary_out.render(result) if summary is not None else None
    incomplete = result.gate.result is GateResult.INCOMPLETE
    # Never offer an INCOMPLETE run as a baseline.
    baseline_bytes = None if incomplete else _baseline_bytes(report_to_baseline(result))
    # Everything is rendered before anything is written.
    outputs = [(out / "report.json", json_bytes), (out / "report.sarif", sarif_text.encode())]
    if baseline_bytes is not None:
        outputs.append((out / "baseline.json", baseline_bytes))
    if summary is not None and summary_text is not None:
        outputs.append((summary, summary_text.encode("utf-8")))
    if summary is not None and not summary.parent.is_dir():
        raise UsageError("the directory for --summary does not exist")
    out.mkdir(parents=True, exist_ok=True)
    for path, data in outputs:
        _write(path, data)
    sys.stdout.write(table)
    if incomplete:
        from svalinn.core.failclosed import err

        err("svalinn report: run INCOMPLETE, so no baseline.json was written.")
    return exit_code(result.gate.result)


@app.command()
def report(
    evidence: Annotated[
        list[Path],
        typer.Option(
            "--evidence",
            help="Evidence file (svalinn.evidence-file/v1). Repeat the option for several files.",
        ),
    ],
    out: Annotated[
        Path, typer.Option("--out", help="Directory for report.json, .sarif, baseline.")
    ],
    register: Annotated[
        Path | None,
        typer.Option("--register", help="Risk register YAML (default: the one shipped)."),
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", help="svalinn.yaml (N/A claims).")
    ] = None,
    commit: Annotated[
        str | None, typer.Option("--commit", help="Commit the report is about.")
    ] = None,
    allow_sha_mismatch: Annotated[
        bool,
        typer.Option("--allow-sha-mismatch", help="Mark evidence for other commits STALE."),
    ] = False,
    image_digest: Annotated[
        str | None, typer.Option("--image-digest", help="Scanner image digest (sha256:...).")
    ] = None,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help=(
                "Baseline or earlier report: gate only on new findings. Its digest is not tamper "
                "protection: take it only from a trusted ref, never from the change under review."
            ),
        ),
    ] = None,
    summary: Annotated[
        Path | None, typer.Option("--summary", help="Also write a Markdown job summary here.")
    ] = None,
    show_all: Annotated[
        bool, typer.Option("--all", help="Show all 37 risks, not only assessed ones.")
    ] = False,
) -> None:
    """Merge evidence and render JSON, SARIF and terminal output. Exit 0 / 1 gate / 3."""

    def body() -> ExitCode:
        from svalinn.core.applicability import load_config
        from svalinn.core.evidence import load_evidence_file
        from svalinn.core.register import load_register

        commit_sha = _commit_option(commit)
        image = _image_option(image_digest)
        _check_out_dir(out)
        # Read every input into memory first (a --baseline may live in --out), then clear our
        # own previous outputs whatever happened, so no stale file survives (S8, N2).
        try:
            files = [load_evidence_file(p) for p in evidence]
            reg = load_register(register if register is not None else BUNDLED_REGISTER)
            cfg = load_config(config) if config is not None else None
            base = _load_baseline(baseline) if baseline is not None else None
        finally:
            _clear_previous_outputs(out)
        return _emit_report(
            files,
            reg,
            cfg,
            base,
            out=out,
            commit_sha=commit_sha,
            allow_sha_mismatch=allow_sha_mismatch,
            image=image,
            summary=summary,
            show_all=show_all,
        )

    _finish("report", body)


def _baseline_bytes(baseline: Baseline) -> bytes:
    from svalinn.core.canonical import canonical_bytes

    return canonical_bytes(baseline.to_json_dict()) + b"\n"


def _load_baseline(path: Path) -> Baseline:
    """A baseline file, or an earlier report (its stamp is verified first)."""
    from svalinn.core.baseline import BASELINE_SCHEMA, parse_baseline_bytes
    from svalinn.core.canonical import read_capped, strict_loads
    from svalinn.core.errors import IncompleteError
    from svalinn.core.report import REPORT_SCHEMA, parse_report, report_to_baseline
    from svalinn.core.stamp import MAX_REPORT_BYTES

    raw = read_capped(path, MAX_REPORT_BYTES, "baseline")
    data = strict_loads(raw)
    schema = data.get("schema") if isinstance(data, dict) else None
    if schema == REPORT_SCHEMA:
        return report_to_baseline(parse_report(raw, f"baseline report {path.name}"))
    if schema == BASELINE_SCHEMA:
        return parse_baseline_bytes(raw, f"baseline {path.name}")
    raise IncompleteError(f"baseline {path.name}: not a report or {BASELINE_SCHEMA} file")


@app.command()
def diff(
    new: Annotated[Path, typer.Argument(help="Current report.json.")],
    baseline: Annotated[
        Path,
        typer.Option(
            "--baseline",
            help=(
                "Baseline file or earlier report.json. Not tamper-protected: take it only from "
                "a trusted ref, never from the change under review."
            ),
        ),
    ],
    summary: Annotated[
        Path | None, typer.Option("--summary", help="Write the decision as Markdown here.")
    ] = None,
) -> None:
    """Compare against a baseline; the gate fails only on new findings. Exit 0 / 1 / 3."""

    def body() -> ExitCode:
        from svalinn.core.canonical import read_capped
        from svalinn.core.escape import markdown_text
        from svalinn.core.failclosed import safe_message
        from svalinn.core.report import diff as diff_reports
        from svalinn.core.report import parse_report
        from svalinn.core.stamp import MAX_REPORT_BYTES

        base = _load_baseline(baseline)
        current = parse_report(read_capped(new, MAX_REPORT_BYTES, "report"), f"report {new.name}")
        decision = diff_reports(base, current)
        lines = [f"Gate: {decision.result.value} (against baseline {base.digest})"]
        lines += [f"  - {r}" for r in decision.reasons]
        lines.append(f"New verified error findings: {len(decision.new_findings)}")
        sys.stdout.write("\n".join(safe_message(line) for line in lines) + "\n")
        if summary is not None:
            md = [f"**Svalinn diff: {markdown_text(decision.result.value)}**", ""]
            md += [f"- {markdown_text(r)}" for r in decision.reasons]
            summary.write_text("\n".join(md) + "\n", encoding="utf-8")
        return decision.exit_code

    _finish("diff", body)


@app.command()
def verify(
    report_path: Annotated[Path, typer.Argument(metavar="REPORT", help="report.json to check.")],
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help="Also check that the report's gate was decided against this baseline.",
        ),
    ] = None,
) -> None:
    """Check a report's stamp, canonical form and consistency. Exit 0 / 1 tampered / 3."""

    def body() -> ExitCode:
        from svalinn.core import stamp as _stamp
        from svalinn.core.canonical import read_capped
        from svalinn.core.failclosed import err
        from svalinn.core.report import verify_report

        raw = read_capped(report_path, _stamp.MAX_REPORT_BYTES, "report")
        problems = verify_report(raw)
        if not problems:
            from svalinn.core.canonical import strict_loads
            from svalinn.core.report import Report, baseline_problems

            parsed = Report.model_validate(strict_loads(raw))
            if baseline is not None:
                problems = baseline_problems(parsed, _load_baseline(baseline))
            elif parsed.gate.baseline is not None:
                err(
                    "svalinn verify: note: the gate was decided against baseline "
                    f"{parsed.gate.baseline.digest[:12]}; pass --baseline to check it."
                )
        if problems:
            for problem in problems:
                err(f"svalinn verify: {problem}")
            err("svalinn verify: NOT verified (exit 1).")
            return ExitCode.GATE_FAILED
        sys.stdout.write(
            "svalinn verify: stamp, canonical form and internal consistency verified.\n"
            "This proves integrity, not authenticity: the report is unsigned, so anyone who "
            "can edit it can re-stamp it. Trust it only as much as its source.\n"
        )
        return ExitCode.OK

    _finish("verify", body)


@register_app.command("validate")
def register_validate(
    path: Annotated[
        Path | None, typer.Argument(help="Register YAML (default: the one shipped with Svalinn).")
    ] = None,
) -> None:
    """Validate a risk register file. Exit 0: valid. Exit 1: not valid (the message says why)."""

    def body() -> ExitCode:
        from svalinn.core.errors import IncompleteError
        from svalinn.core.failclosed import err
        from svalinn.core.register import load_register

        target = path if path is not None else BUNDLED_REGISTER
        try:
            reg = load_register(target)
        except IncompleteError as exc:
            err(f"svalinn register validate: {exc}")
            err("svalinn register validate: NOT valid (exit 1).")
            return ExitCode.GATE_FAILED
        assessed = sum(1 for r in reg.risks if r.assessable)
        sys.stdout.write(
            f"svalinn register validate: valid. {len(reg.risks)} risks, {assessed} with "
            f"sub-controls (assessable in this version), {len(reg.risks) - assessed} reserved "
            f"(NOT_ASSESSED).\nDigest: {reg.digest}\n"
        )
        return ExitCode.OK

    _finish("register validate", body)


def main() -> None:
    app()
