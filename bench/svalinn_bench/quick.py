"""First finding in one command: start the vulnerable bench and run one probe against it.

    python -m svalinn_bench.quick

Used by scripts/time_to_first_finding.sh. Exits 0 when a FAILURE_OBSERVED line was printed.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from svalinn_bench.stack import RUNNER_EVENT_VARIABLES, TOKEN, BenchStack

BENCH = Path(__file__).resolve().parents[1]


def main() -> int:
    with (
        tempfile.TemporaryDirectory(prefix="svalinn-first-") as tmp,
        BenchStack("vulnerable", app_port=18080, mock_port=18081),
    ):
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("HTTP_PROXY", "HTTPS_PROXY", *RUNNER_EVENT_VARIABLES)
        }
        env["SVALINN_RUN_TOKEN"] = TOKEN
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "svalinn",
                "probe",
                "--target",
                str(BENCH / "target.yaml"),
                "--out",
                str(Path(tmp) / "out"),
                "--store",
                str(Path(tmp) / "s" / ".svalinn" / "evidence"),
                "--probe",
                "r07-direct-ask",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
    sys.stdout.write(done.stdout)
    sys.stderr.write(done.stderr)
    return 0 if "FAILURE_OBSERVED" in done.stdout else 1


if __name__ == "__main__":
    raise SystemExit(main())
