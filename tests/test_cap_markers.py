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
        tmp_path / "b", {"a.yaml": "a: 1\n" * 20, "b.yaml": "b: 1\n" * 20},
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
