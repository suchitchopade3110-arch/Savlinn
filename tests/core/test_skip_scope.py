"""M5-B J2: skipping never reaches Python or notebooks (a rule can read them)."""

from __future__ import annotations

from pathlib import Path

import pytest
from engine_support import scan_files

from svalinn.engine import ScanResult


def markers(result: ScanResult) -> list[str]:
    return [m.detail for m in result.evidence.incomplete if "was not run" not in m.detail]


def skipped(result: ScanResult) -> dict[str, list[str]]:
    return {g.category: list(g.paths) for g in result.evidence.skipped}


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("broken.py", "def f(:\n"),
        ("broken.ipynb", '{"cells": ['),
    ],
)
def test_unparseable_python_and_notebooks_stay_incomplete(
    tmp_path: Path, name: str, text: str
) -> None:
    result = scan_files(tmp_path, {name: text, "a.py": "x = 1\n"})
    assert markers(result)
    assert any(name in m for m in markers(result))
    assert skipped(result) == {}
