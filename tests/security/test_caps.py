"""E4 / T7-T9, through the whole engine: hostile repositories end in INCOMPLETE (a marker with the
path) or a correct finding -- within a time and memory bound, never a crash, never a pass."""

from __future__ import annotations

import time
import tracemalloc
from pathlib import Path

import pytest
from engine_support import scan_files

from svalinn.engine import ScanResult
from svalinn.walker.walk import WalkLimits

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


@pytest.mark.control("svalinn.engine.MAX_LINE_CHARS", disabled=10**9)
def test_a_redos_bait_line_is_reported_incomplete_and_fast(tmp_path: Path) -> None:
    bait = "SVALINN_TEST_MODE" + "=" * 100_000 + "a" * 400_000 + "1" + "\n"
    files = {".env.production": bait + "APP_ENV=production\n", "a.py": "x = 1\n"}
    result = timed(lambda: scan_files(tmp_path, files))
    assert any(".env.production" in m and "longer than" in m for m in markers(result))


@pytest.mark.control("svalinn.parsers.safe._check_events")
def test_a_billion_laughs_mcp_config_is_incomplete_not_expanded(tmp_path: Path) -> None:
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [{', '.join(f'*a{i - 1}' for _ in range(9))}]" for i in range(1, 10)]
    # holds an MCP key, so the rules that read configuration could act on it: INCOMPLETE
    # (a bomb with no such key is skipped and listed instead: test_skip_relevance.py)
    result = timed(
        lambda: scan_files(tmp_path, {"mcp.yaml": "mcpServers: {}\n" + "\n".join(lines) + "\n"})
    )
    assert any("mcp.yaml" in m and "more than 20 aliases" in m for m in markers(result))
    assert result.incomplete


@pytest.mark.control("svalinn.parsers.safe._max_nesting")
def test_a_deep_json_config_and_a_deep_notebook_are_incomplete(tmp_path: Path) -> None:
    deep = "[" * 100 + "]" * 100  # within the C parser's own limit: only our cap stops it
    nb = '{"cells": [], "x": ' + deep + "}"
    cfg = '{"mcpServers": ' + deep + "}"  # an MCP key keeps it relevant: INCOMPLETE, not skipped
    result = timed(lambda: scan_files(tmp_path, {"cfg.json": cfg, "n.ipynb": nb}))
    details = markers(result)
    assert any("cfg.json" in m and "nested deeper" in m for m in details)
    assert any("n.ipynb" in m and "nested deeper" in m for m in details)


@pytest.mark.control("svalinn.parsers.requirements._cycle")
def test_cyclic_requirements_includes_are_incomplete_through_the_engine(tmp_path: Path) -> None:
    files = {"requirements.txt": "-r b.txt\ntorch==2.6.0\n", "b.txt": "-r requirements.txt\n"}
    result = timed(lambda: scan_files(tmp_path, files))
    assert any("requirements" in m and "cycle" in m for m in markers(result))


@pytest.mark.control("svalinn.walker.walk._file", disabled=lambda *_a: None)
def test_many_files_and_a_sparse_file_are_incomplete_through_the_engine(tmp_path: Path) -> None:
    files = {f"d/f{i}.py": "" for i in range(300)}
    result = timed(lambda: scan_files(tmp_path, files, limits=WalkLimits(max_files=100)))
    assert any("more than 100 files" in m for m in markers(result))
    repo = tmp_path / "repo"
    with (repo / "sparse.py").open("wb") as handle:
        handle.truncate(2 * 1024**3)
    result = timed(lambda: scan_files(tmp_path, {}, limits=WalkLimits()))
    assert any("sparse.py" in m for m in markers(result))


@pytest.mark.control(
    "svalinn.engine.parse_python", disabled=lambda *_a, **_k: __import__("ast").parse("")
)
def test_hostile_python_nesting_and_syntax_errors_are_incomplete(tmp_path: Path) -> None:
    deep = "x = " + "(" * 5000 + "1" + ")" * 5000 + "\n"
    files = {"deep.py": deep, "bad.py": "def f(:\n"}
    result = timed(lambda: scan_files(tmp_path, files))
    details = markers(result)
    assert any("deep.py" in m for m in details) and any("bad.py" in m for m in details)
