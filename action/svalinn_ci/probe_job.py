"""The probe job (T17). Probes are refused on every pull-request event, and the target file is
read from the trusted commit (the pushed commit on a non-pull-request event), not from the
working tree, so a step that edited the tree cannot redirect the harness.

The job holds the run token and the app's own variables, which is why a pull request must never
reach it: the target file names a URL the harness sends signed requests to.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from svalinn_ci import context, gitread, logsafe, runner, trusted
from svalinn_ci.errors import Incomplete
from svalinn_ci.pipeline import INCOMPLETE, JobResult, _fresh_dir


def run_probe_job(
    environ: Mapping[str, str],
    *,
    path: Path,
    target: str,
    workdir: Path,
    allow_env: tuple[str, ...],
    log: logsafe.Log,
) -> JobResult:
    ctx = context.from_environ(environ)
    # First thing, before anything is read: the event decides.
    context.ensure_probe_allowed(ctx.event_name, environ)
    token = environ.get("SVALINN_RUN_TOKEN", "")
    if not token:
        raise Incomplete("SVALINN_RUN_TOKEN is not set in the environment of this step")
    repo = gitread.repo_root(path)
    ref = trusted.TrustedRef(gitread.ensure_commit(repo, ctx.sha, allow_fetch=False), "commit", "")
    blob = trusted.read_trusted(repo, ref, target)
    if blob.data is None:
        raise Incomplete(f"the probe target '{target}' does not exist at commit {ctx.sha[:12]}")
    work = _fresh_dir(workdir)
    staged = trusted.stage(blob, work / "trusted", "svalinn.target.yaml")
    if staged is None:
        raise Incomplete("the probe target could not be staged")
    extra = {"SVALINN_RUN_TOKEN": token}
    names: list[str] = []
    for name in allow_env:
        if name in environ:
            extra[name] = environ[name]
        names += ["--allow-env", name]
    args = [
        "probe", "--target", str(staged), "--out", str(work / "out"),
        "--store", str(work / "store"), *names,
    ]  # fmt: skip
    done = runner.run_cli(args, env=runner.cli_env(environ, extra), cwd=work)
    log.untrusted("svalinn probe (stdout)", done.stdout)
    log.untrusted("svalinn probe (stderr)", done.stderr)
    code = done.returncode if done.returncode in (0, 1, 2, 3) else INCOMPLETE
    gate = {0: "ok", 1: "failed", 2: "incomplete", 3: "incomplete"}[code]
    logsafe.write_summary(
        environ.get("GITHUB_STEP_SUMMARY"),
        "## Svalinn probe\n\n"
        f"- Event: `{ctx.event_name}`\n- Target file read from commit `{ctx.sha[:12]}`\n"
        f"- Result: **{gate}** (exit {code})\n",
    )
    return JobResult(code, gate=gate)
