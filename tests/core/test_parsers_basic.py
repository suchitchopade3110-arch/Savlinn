"""Parser behaviour that is not itself a security control (see tests/security/test_parsers.py)."""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from svalinn.parsers import ParseLimit, load_json, load_toml, load_yaml, parse_requirements

ROOT = Path(__file__).resolve().parents[2]


def laughs(levels: int, fan: int) -> bytes:
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    for i in range(1, levels):
        refs = ", ".join(f"*a{i - 1}" for _ in range(fan))
        lines.append(f"a{i}: &a{i} [{refs}]")
    return ("\n".join(lines) + "\n").encode()


def reader(files: dict[str, str]):  # type: ignore[no-untyped-def]
    calls: list[str] = []

    def read(rel: str) -> bytes:
        calls.append(rel)
        return files[rel].encode()

    read.calls = calls  # type: ignore[attr-defined]
    return read


def test_the_real_billion_laughs_is_refused_fast_and_small() -> None:
    import tracemalloc

    tracemalloc.start()
    started = time.monotonic()
    with pytest.raises(ParseLimit):
        load_yaml(laughs(10, 9))  # 9^10 nodes if expanded
    assert time.monotonic() - started < 5
    assert tracemalloc.get_traced_memory()[1] < 50 * 1024 * 1024
    tracemalloc.stop()


def test_deep_toml_and_yaml_are_refused() -> None:
    with pytest.raises(ParseLimit):
        load_toml(b"a = " + b"[" * 5000 + b"]" * 5000)
    with pytest.raises(ParseLimit):
        load_yaml(b"[" * 5000 + b"]" * 5000)


def test_bad_syntax_and_bad_encoding_are_parse_limits_not_crashes() -> None:
    for loader, data in (
        (load_yaml, b"a: [unclosed"),
        (load_json, b'{"a": '),
        (load_toml, b"a = = 1"),
        (load_json, b"\xff\xfe\x00"),
    ):
        with pytest.raises(ParseLimit):
            loader(data)


def test_yaml_cannot_construct_python_objects() -> None:
    with pytest.raises(ParseLimit):
        load_yaml(b"!!python/object/apply:os.system ['echo pwned']")


def test_includes_resolve_relative_to_the_including_file_and_collect_requirements() -> None:
    files = {
        "requirements.txt": "-r deps/base.txt\ntorch==2.6.0\n",
        "deps/base.txt": "-c ../constraints.txt\nlangchain>=1.0  # fine\n",
        "constraints.txt": "openai==3.42.0\n",
    }
    reqs, read = parse_requirements("requirements.txt", reader(files), frozenset(files))
    assert sorted(r.name for r in reqs) == ["langchain", "openai", "torch"]
    assert read == ["requirements.txt", "deps/base.txt", "constraints.txt"]


def test_an_include_of_an_unlisted_file_is_refused() -> None:
    files = {"requirements.txt": "-r hidden.txt\n", "hidden.txt": "x\n"}
    with pytest.raises(ParseLimit) as caught:
        parse_requirements("requirements.txt", reader(files), frozenset({"requirements.txt"}))
    assert caught.value.reason == "include_outside"


def test_no_rule_detector_or_engine_code_parses_or_opens_files_directly() -> None:
    """Goal step 4: everything goes through svalinn.parsers and the walker's read_file."""
    pattern = re.compile(
        r"\b(yaml\.(safe_)?load|json\.loads?|tomllib\.loads?|open\(|\.read_text\(|\.read_bytes\(|os\.open\()"
    )
    offenders = []
    for base in ("rules", "detectors"):
        for path in (ROOT / "src" / "svalinn" / base).rglob("*.py"):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if pattern.search(line) and "# parse-ok" not in line:
                    offenders.append(f"{path.relative_to(ROOT)}:{number}")
    engine = ROOT / "src" / "svalinn" / "engine.py"
    if engine.exists():
        for number, line in enumerate(engine.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line) and "# parse-ok" not in line:
                offenders.append(f"engine.py:{number}")
    assert not offenders, offenders
