"""Check what the action did on the fixture repository (H7). Reads the action's outputs from the
environment (set by the workflow's ``env:``), and fails loudly on any difference.

Expectations, by event:

* ``pull_request``: the planted baseline in the working tree was ignored (``baseline-source`` is
  ``none``: the base commit has none), no SARIF upload, no baseline written, the gate is ``ok``
  (the only finding is experimental);
* ``push`` to the default branch: SARIF upload is allowed, the first baseline is written (there
  is none at this commit), the gate is ``ok``.

Standard library only (the report is verified with the ``svalinn`` the action installed).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def fail(message: str) -> None:
    print(f"action-selftest: FAILED: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    event = os.environ["SELFTEST_EVENT"]
    got = {
        name: os.environ.get(f"SELFTEST_{name.upper().replace('-', '_')}", "")
        for name in ("gate", "baseline-source", "upload-sarif", "baseline-written")
    }
    print(f"event={event} outputs={json.dumps(got, sort_keys=True)}")
    expected = {"gate": "ok", "baseline-source": "none"}
    if event == "pull_request":
        expected |= {"upload-sarif": "false", "baseline-written": "false"}
    elif event == "push":
        expected |= {"upload-sarif": "true", "baseline-written": "true"}
    else:
        fail(f"the self-test does not cover the event '{event}'")
    for name, value in expected.items():
        if got[name] != value:
            fail(f"output {name} is '{got[name]}', expected '{value}'")
    report = Path(os.environ["SELFTEST_REPORT_PATH"])
    sarif = Path(os.environ["SELFTEST_SARIF_PATH"])
    if not report.is_file() or not sarif.is_file():
        fail("report.json or report.sarif was not produced")
    verify = Path(os.environ["RUNNER_TEMP"]) / "svalinn-venv" / "bin" / "svalinn"
    done = subprocess.run([str(verify), "verify", str(report)], check=False)  # noqa: S603
    if done.returncode != 0:
        fail("svalinn verify rejected the report")
    print("action-selftest: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
