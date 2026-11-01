"""B11: run every command in examples/m1/README.md verbatim and check its exit code and output."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "examples" / "m1" / "README.md"
LINE_RE = re.compile(r"^(?P<cmd>(?:svalinn|sed) .+?)\s+# exit (?P<code>\d)$")


def readme_commands() -> list[tuple[str, int]]:
    block = README.read_text(encoding="utf-8").split("```bash\n", 1)[1].split("```", 1)[0]
    found = [(m["cmd"], int(m["code"])) for m in map(LINE_RE.match, block.splitlines()) if m]
    assert len(found) >= 10, "README lost its commands"
    return found


@pytest.fixture(scope="module")
def workdir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    work = tmp_path_factory.mktemp("m1")
    (work / "examples").symlink_to(ROOT / "examples")
    (work / "tests").symlink_to(ROOT / "tests")
    return work


def test_readme_commands_exit_as_documented(workdir: Path) -> None:
    env = dict(os.environ)
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env.get("PATH", "")
    env.pop("SOURCE_DATE_EPOCH", None)
    outputs = {}
    for cmd, expected in readme_commands():
        proc = subprocess.run(  # noqa: S603
            ["bash", "-c", cmd],  # noqa: S607 (bash from PATH runs the README lines)
            cwd=workdir,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert proc.returncode == expected, (cmd, proc.stdout, proc.stderr)
        outputs[cmd] = proc.stdout + proc.stderr
    current = workdir / "out" / "m1" / "current"
    for name in ("report.json", "report.sarif", "baseline.json"):
        assert (current / name).is_file()
    report = json.loads((current / "report.json").read_text())
    rows = {r["risk_id"]: r for r in report["rows"]}
    assert rows["R07"]["status"] == "FAILURE_OBSERVED"
    assert rows["R14"]["status"] == "LIKELY_FAILURE"
    assert rows["R12"]["status"] == "ENFORCEMENT_OBSERVED"
    assert rows["R05"]["status"] == "STALE"
    assert rows["R11"]["flags"]["contradicted"] is True
    assert report["gate"]["result"] == "failed"
    assert (workdir / "out" / "m1" / "summary.md").read_text().startswith("## Svalinn report")
    terminal = next(v for k, v in outputs.items() if "--out out/m1/current" in k)
    assert "R07" in terminal and "FAILURE_OBSERVED" in terminal  # noqa: PT018
