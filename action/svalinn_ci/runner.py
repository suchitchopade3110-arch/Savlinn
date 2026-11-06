"""Running the ``svalinn`` CLI from the action with a scrubbed environment.

The CLI never needs the job's secrets: the child gets an allow-listed environment (PATH, HOME,
locale, Docker client settings) and nothing else, so a token the workflow author put in the job
environment is not visible to the scanner or to anything it starts. The probe is the one command
that needs more (``SVALINN_RUN_TOKEN`` and the variables the target file names).
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from svalinn_ci.errors import Incomplete

#: Module attribute so tests can substitute a fake CLI. ``-I``: ignore PYTHON* variables and the
#: user site directory; the working directory is not put on ``sys.path`` either.
CLI_ARGV: list[str] = [sys.executable, "-I", "-m", "svalinn"]

_PASS_THROUGH = (
    "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "SYSTEMROOT",
    "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY",
    "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME",
)  # fmt: skip
MAX_CAPTURE = 4 * 1024 * 1024


def cli_env(source: Mapping[str, str], extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {name: source[name] for name in _PASS_THROUGH if name in source}
    env["NO_COLOR"] = "1"
    env["PYTHONUTF8"] = "1"
    if extra:
        env.update(extra)
    return env


@dataclass(frozen=True)
class CliResult:
    returncode: int
    stdout: str
    stderr: str


def run_cli(
    args: Sequence[str], *, env: Mapping[str, str], cwd: Path, timeout: int = 3600
) -> CliResult:
    try:
        done = subprocess.run(  # noqa: S603
            [*CLI_ARGV, *args],
            capture_output=True,
            env=dict(env),
            cwd=str(cwd),
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise Incomplete(f"svalinn {args[0]} timed out after {timeout} s") from None
    except OSError as exc:
        raise Incomplete(f"svalinn {args[0]} did not start: {type(exc).__name__}") from None
    return CliResult(
        done.returncode,
        done.stdout[:MAX_CAPTURE].decode("utf-8", "replace"),
        done.stderr[:MAX_CAPTURE].decode("utf-8", "replace"),
    )


def runner_dir(environ: Mapping[str, str]) -> Path:
    base = environ.get("RUNNER_TEMP") or os.environ.get("TMPDIR") or "/tmp"  # noqa: S108
    return Path(base)
