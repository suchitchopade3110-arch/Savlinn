"""Engine cap behaviour that is not itself a control (see tests/security/test_caps.py)."""

from __future__ import annotations

import json
import time
import tracemalloc
from pathlib import Path

from engine_support import scan_files

from svalinn.engine import ScanResult

MAX_SECONDS = 30


def markers(result: ScanResult) -> list[str]:
    return [m.detail for m in result.evidence.incomplete]


def timed(fn):  # type: ignore[no-untyped-def]
    started = time.monotonic()
    tracemalloc.start()
    result = fn()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert time.monotonic() - started < MAX_SECONDS, "a hostile repository made the engine slow"
    assert peak < 400 * 1024 * 1024, "a hostile repository made the engine use too much memory"
    return result


def test_a_huge_notebook_is_parsed_from_its_code_cells_only(tmp_path: Path) -> None:
    cells = [
        {"cell_type": "code", "source": ["import subprocess\n", "subprocess.run('x', shell=True)\n"],
         "outputs": [{"data": {"image/png": "A" * 1_500_000}}]},
        {"cell_type": "markdown", "source": "# notes"},
    ]  # fmt: skip
    nb = json.dumps({"cells": cells, "nbformat": 4})
    assert 1_500_000 < len(nb) < 2 * 1024 * 1024
    result = timed(lambda: scan_files(tmp_path, {"big.ipynb": nb}, tools=False))
    assert not [m for m in result.evidence.incomplete if m.tool not in ("semgrep", "bandit")]
    assert any(
        r.tool.rule_id == "detector.code_execution" and r.polarity.value == "CAPABILITY_PRESENT"
        for r in result.evidence.records
    )


def test_a_notebook_over_the_file_cap_is_incomplete_with_its_path(tmp_path: Path) -> None:
    nb = json.dumps(
        {"cells": [{"cell_type": "code", "source": "x = 1", "outputs": [{"t": "A" * 3_000_000}]}]}
    )
    result = timed(lambda: scan_files(tmp_path, {"huge.ipynb": nb}))
    assert any("huge.ipynb" in m for m in markers(result))
