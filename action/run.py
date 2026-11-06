"""Entry point of the Svalinn GitHub Action: ``python -I run.py scan|probe``.

Everything it needs comes from environment variables the composite action sets from its inputs
(``SVALINN_INPUT_*``) and from the runner's own ``GITHUB_*`` variables; nothing is read from
``${{ github.event.* }}`` expressions (T15, T16). It adds its own directory to ``sys.path``
because ``-I`` does not, and it never adds the workspace.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from svalinn_ci import logsafe, pipeline, probe_job, runner


def _workspace_path(environ: dict[str, str], raw: str) -> Path:
    base = Path(environ.get("GITHUB_WORKSPACE") or ".").resolve()
    target = (base / raw).resolve()
    if base != target and base not in target.parents:
        raise pipeline.Refused("the 'path' input must be inside the workspace")
    return target


def main(argv: list[str], environ: dict[str, str]) -> int:
    log = logsafe.Log()
    if len(argv) != 1 or argv[0] not in ("scan", "probe"):
        log.annotate("error", "usage: run.py scan|probe")
        return 2
    command = argv[0]
    workdir = runner.runner_dir(environ) / f"svalinn-{command}"

    def job() -> pipeline.JobResult:
        path = _workspace_path(environ, environ.get("SVALINN_INPUT_PATH", "."))
        if command == "scan":
            opts = pipeline.ScanOptions(
                path=path,
                workdir=workdir,
                baseline_path=environ.get("SVALINN_INPUT_BASELINE_PATH", ".svalinn/baseline.json"),
                config_path=environ.get("SVALINN_INPUT_CONFIG_PATH", "svalinn.yaml"),
                image=environ.get("SVALINN_INPUT_IMAGE", pipeline.DEFAULT_IMAGE),
            )
            return pipeline.run_scan_job(environ, opts, log)
        names = tuple(n for n in environ.get("SVALINN_INPUT_PROBE_ALLOW_ENV", "").split() if n)
        return probe_job.run_probe_job(
            environ,
            path=path,
            target=environ.get("SVALINN_INPUT_PROBE_TARGET", ""),
            workdir=workdir,
            allow_env=names,
            log=log,
        )

    result = pipeline.run_guarded(job, log)
    try:
        pipeline.write_outputs(environ, result)
    except pipeline.CIError as exc:
        log.annotate("error", logsafe.clean_line(str(exc))[:300])
        return exc.exit_code
    if result.exit_code != 0:
        log.annotate("error", f"svalinn {command}: exit {result.exit_code} (gate: {result.gate})")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], dict(os.environ)))
