"""M3.9: every cap-hit marker names the cap and its value (not just "too large")."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from engine_support import scan_files

from svalinn.engine import Budgets
from svalinn.parsers import load_json, load_toml, load_yaml_all
from svalinn.parsers.safe import ParseLimit, ParseLimits
from svalinn.walker.walk import WalkLimits


def caps(result: object) -> list[str]:
    return [m.detail for m in result.evidence.incomplete if m.reason.value == "CAP_EXCEEDED"]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("limits", "files", "value"),
    [
        (WalkLimits(max_files=2), {f"f{i}.py": "x=1\n" for i in range(5)}, 2),
        (WalkLimits(max_file_bytes=10), {"a.py": "x = 1\n" * 10}, 10),
        (WalkLimits(max_total_bytes=20), {"a.py": "x = 1\n" * 3, "b.py": "x = 1\n" * 3}, 20),
        (WalkLimits(max_depth=2), {"a/b/c/d/e.py": "x=1\n"}, 2),
        (WalkLimits(max_path_chars=20), {"d" * 30 + ".py": "x=1\n"}, 20),
    ],
)
def test_walker_caps_name_their_value(
    tmp_path: Path, limits: WalkLimits, files: dict[str, str], value: int
) -> None:
    found = caps(scan_files(tmp_path, files, limits=limits))
    assert found
    assert any(str(value) in d for d in found), found


def test_engine_budgets_name_their_value(tmp_path: Path) -> None:
    py = scan_files(
        tmp_path / "a", {"a.py": "x = 1\n" * 50, "b.py": "y = 1\n" * 50},
        budgets=Budgets(max_python_bytes=100),
    )  # fmt: skip
    assert any("100" in d for d in caps(py))
    cfg = scan_files(
        tmp_path / "b", {"a.yaml": "servers: 1\n" + "a: 1\n" * 20, "b.yaml": "servers: 1\n" + "b: 1\n" * 20},
        budgets=Budgets(max_structured_bytes=50),
    )  # fmt: skip
    assert any("50" in d for d in caps(cfg))


@pytest.mark.parametrize(
    ("loader", "data", "limits", "value"),
    [
        (load_yaml_all, b"a: &a 1\nb: *a\nc: *a\n", ParseLimits(max_aliases=1), "1"),
        (load_yaml_all, b"---\na\n---\nb\n---\nc\n", ParseLimits(max_documents=2), "2"),
        (
            load_yaml_all,
            b"a: &a [1,2]\nb: &b [*a,*a]\nc: [*b,*b]\n",
            ParseLimits(max_nodes=3, max_aliases=99),
            "3",
        ),
        (load_yaml_all, b"[[[[1]]]]", ParseLimits(max_depth=2), "2"),
        (load_json, b'{"a": ' * 5 + b"1" + b"}" * 5, ParseLimits(max_depth=3), "3"),
        (load_toml, b"a = [[[[1]]]]", ParseLimits(max_depth=3), "3"),
        (load_json, b" " * 40, ParseLimits(max_bytes=10), "10"),
    ],
)
def test_parser_caps_name_their_value(
    loader: object, data: bytes, limits: ParseLimits, value: str
) -> None:
    with pytest.raises(ParseLimit) as info:
        loader(data, limits)  # type: ignore[operator]
    assert info.value.reason.startswith("cap_")
    assert re.search(rf"\b{value}\b", info.value.detail), info.value.detail


def _notebook(code: str, junk: int = 0) -> str:
    import json

    cell = {
        "cell_type": "code",
        "metadata": {},
        "source": code,
        "outputs": [],
        "execution_count": None,
    }
    out = {"cell_type": "code", "metadata": {}, "source": "", "execution_count": None,
           "outputs": [{"output_type": "stream", "name": "stdout", "text": "x" * junk}]}  # fmt: skip
    return json.dumps({"cells": [cell, out], "metadata": {}, "nbformat": 4, "nbformat_minor": 5})


def test_only_code_cell_text_counts_against_the_python_budget(tmp_path: Path) -> None:
    """A notebook with a megabyte of output but little code stays under a small Python budget."""
    files = {"a.ipynb": _notebook("x = 1\n", junk=1_500_000)}
    result = scan_files(tmp_path / "a", files, budgets=Budgets(max_python_bytes=1000))
    assert not [d for d in caps(result) if "bytes of Python source" in d]
    big = {"b.ipynb": _notebook("y = 1\n" * 500)}
    over = scan_files(tmp_path / "b", big, budgets=Budgets(max_python_bytes=1000))
    assert any("1000" in d and "Python source" in d for d in caps(over))


def test_raw_notebook_bytes_have_their_own_named_cap(tmp_path: Path) -> None:
    files = {f"n{i}.ipynb": _notebook("x = 1\n", junk=2000) for i in range(3)}
    result = scan_files(tmp_path, files, budgets=Budgets(max_notebook_bytes=3000))
    assert any("3000" in d and "notebook" in d for d in caps(result))
