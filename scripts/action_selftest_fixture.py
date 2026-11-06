"""Build the fixture repository the ``action-selftest`` CI job runs the action on (H7).

``python scripts/action_selftest_fixture.py <workspace> <destination>``

The fixture is a tiny repository *inside the workspace* whose git object store is borrowed from
the workspace checkout (``objects/info/alternates``), so the pull request's real base commit and
the pushed commit are readable from it, while its working tree holds only the fixture files:

* ``app.py``: a model load with ``trust_remote_code=True`` (an experimental S2 finding);
* ``.svalinn/baseline.json``: a baseline **planted by the "pull request"** in the working tree.
  The action must ignore it (S1): on a pull request the job asserts ``baseline-source`` is
  ``none`` (the base commit has no baseline), never the planted file;
* ``svalinn.yaml``: a planted configuration, also ignored (T12).

Standard library only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

APP = (
    "from transformers import AutoModel\n\n"
    'model = AutoModel.from_pretrained("example/model", trust_remote_code=True)\n'
)
PLANTED_CONFIG = (
    "schema: svalinn.config/v1\nnot_applicable:\n"
    "  - risk: R11\n    reason: planted by the pull request, must be ignored\n"
)


def build(workspace: Path, destination: Path) -> Path:
    workspace = workspace.resolve()
    destination = destination.resolve()
    if workspace != destination and workspace not in destination.parents:
        raise SystemExit("the fixture must live inside the workspace")
    destination.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", "-b", "fixture", str(destination)], check=True)  # noqa: S603, S607
    alternates = destination / ".git" / "objects" / "info" / "alternates"
    alternates.parent.mkdir(parents=True, exist_ok=True)
    alternates.write_text(str(workspace / ".git" / "objects") + "\n", encoding="utf-8")
    (destination / "app.py").write_text(APP, encoding="utf-8")
    (destination / "svalinn.yaml").write_text(PLANTED_CONFIG, encoding="utf-8")
    baseline = destination / ".svalinn" / "baseline.json"
    baseline.parent.mkdir()
    baseline.write_text(
        json.dumps({"schema": "svalinn.baseline/v1", "planted": True}) + "\n", encoding="utf-8"
    )
    # The engine reads HEAD to record the commit it scanned, so the fixture needs a commit of its
    # own (its history is unrelated to the trusted commit the action reads from the workspace).
    env = {
        "GIT_AUTHOR_NAME": "selftest",
        "GIT_AUTHOR_EMAIL": "selftest@example.invalid",
        "GIT_COMMITTER_NAME": "selftest",
        "GIT_COMMITTER_EMAIL": "selftest@example.invalid",
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(destination),
    }
    for args in (["add", "-A"], ["commit", "-q", "-m", "fixture"]):
        subprocess.run(["git", "-C", str(destination), *args], check=True, env=env)  # noqa: S603, S607
    return destination


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    build(Path(argv[0]), Path(argv[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
