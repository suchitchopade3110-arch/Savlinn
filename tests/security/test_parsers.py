"""E4 / T7: parser caps. Every hostile document ends in ParseLimit, never a crash or a hang."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from svalinn.parsers import (
    ParseLimit,
    load_json,
    load_notebook,
    load_toml,
    load_yaml,
    parse_requirements,
)
from svalinn.parsers.safe import ParseLimits

ROOT = Path(__file__).resolve().parents[2]


def laughs(levels: int, fan: int) -> bytes:
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    for i in range(1, levels):
        refs = ", ".join(f"*a{i - 1}" for _ in range(fan))
        lines.append(f"a{i}: &a{i} [{refs}]")
    return ("\n".join(lines) + "\n").encode()


@pytest.mark.control("svalinn.parsers.safe._check_events")
def test_too_many_aliases_are_refused_before_anything_is_built() -> None:
    with pytest.raises(ParseLimit) as caught:
        load_yaml(laughs(5, 9))
    assert caught.value.reason == "cap_aliases"


@pytest.mark.control("svalinn.parsers.safe._expanded_size", disabled=lambda *_a: 0)
def test_an_alias_bomb_under_the_alias_cap_is_refused_by_its_expanded_size() -> None:
    limits = ParseLimits(max_aliases=100, max_anchors=100, max_nodes=10_000)
    started = time.monotonic()
    with pytest.raises(ParseLimit) as caught:
        load_yaml(laughs(5, 10), limits)  # 10^5 expanded nodes, only 40 aliases
    assert caught.value.reason == "cap_expansion"
    assert time.monotonic() - started < 5


@pytest.mark.control("svalinn.parsers.safe._text", disabled=lambda data, *_a: data.decode())
def test_oversized_input_is_refused_by_every_parser() -> None:
    big = b"a: " + b"x" * 5000
    limits = ParseLimits(max_bytes=1000)
    for loader in (load_yaml, load_json, load_toml):
        with pytest.raises(ParseLimit) as caught:
            loader(big, limits)
        assert caught.value.reason == "cap_bytes"


@pytest.mark.control("svalinn.parsers.safe._max_nesting")
def test_deep_json_is_refused_before_the_recursive_parser_runs() -> None:
    limits = ParseLimits(max_depth=64)
    for depth in (100, 10_000):
        with pytest.raises(ParseLimit) as caught:
            load_json(b"[" * depth + b"]" * depth, limits)
        assert caught.value.reason == "cap_depth"
    load_json(b"[" * 60 + b"]" * 60, limits)  # within the cap
    assert load_json(b'{"s": "[[[[[[[["}') == {"s": "[[[[[[[["}  # brackets in strings do not count


@pytest.mark.control("svalinn.parsers.notebook.MAX_CELLS", disabled=10**9)
def test_a_notebook_with_too_many_cells_is_refused_and_outputs_are_ignored() -> None:
    cells = [{"cell_type": "code", "source": ["x = 1\n"], "outputs": []} for _ in range(5001)]
    with pytest.raises(ParseLimit) as caught:
        load_notebook(json.dumps({"cells": cells}).encode(), ParseLimits(max_bytes=10_000_000))
    assert caught.value.reason == "cap_cells"
    heavy = {
        "cells": [
            {
                "cell_type": "code",
                "source": "import os\n",
                "outputs": [{"data": {"image/png": "A" * 3_000_000}}],
            },
            {"cell_type": "markdown", "source": "# title"},
        ]
    }
    got = load_notebook(json.dumps(heavy).encode(), ParseLimits(max_bytes=10_000_000))
    assert got == [(0, "import os\n")]


def reader(files: dict[str, str]):  # type: ignore[no-untyped-def]
    calls: list[str] = []

    def read(rel: str) -> bytes:
        calls.append(rel)
        return files[rel].encode()

    read.calls = calls  # type: ignore[attr-defined]
    return read


@pytest.mark.control("svalinn.parsers.requirements._cycle")
def test_cyclic_requirements_includes_are_refused() -> None:
    files = {"requirements.txt": "-r dev.txt\nrequests\n", "dev.txt": "-r requirements.txt\n"}
    with pytest.raises(ParseLimit) as caught:
        parse_requirements("requirements.txt", reader(files), frozenset(files))
    assert caught.value.reason == "include_cycle"


@pytest.mark.control("svalinn.parsers.requirements._confined", disabled=lambda rel, target: target)
def test_includes_cannot_leave_the_repository_even_if_the_file_were_listed() -> None:
    for target in ("/etc/passwd", "../secret.txt", "sub/../../secret.txt", "file:///etc/passwd"):
        files = {
            "requirements.txt": f"-r {target}\n",
            target: "evil==1\n",
            "../secret.txt": "evil==1\n",
        }
        read = reader(files)
        with pytest.raises(ParseLimit) as caught:
            parse_requirements("requirements.txt", read, frozenset(files))
        assert caught.value.reason == "include_outside"
        assert read.calls == ["requirements.txt"]  # the outside file was never read
