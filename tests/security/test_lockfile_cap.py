"""M6-D: lock files get a larger per-file cap (4 MiB); every other file keeps 2 MiB.

The goal asked for 8 MiB if the memory measurement fits; it did not, so the cap is 4 MiB
(``docs/peakskill/facts/M6D-lockfile-cap.md``)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from engine_support import scan_files

from svalinn import engine
from svalinn.filecaps import LOCK_FILE_NAMES, file_cap
from svalinn.parsers import ParseLimit, load_json, load_toml
from svalinn.walker.walk import ReadError, WalkLimits, read_file, walk

MIB = 1024 * 1024
ORDINARY = 2 * MIB
LOCK = 4 * MIB
LOCKS = ("uv.lock", "poetry.lock", "Pipfile.lock")


class _Every:
    """Disabled form of ``LOCK_FILE_NAMES``: every file is treated as a lock file."""

    def __contains__(self, _name: object) -> bool:
        return True


NAMES_EVERY = pytest.mark.control("svalinn.filecaps.LOCK_FILE_NAMES", disabled=_Every())
NAMES_NONE = pytest.mark.control("svalinn.filecaps.LOCK_FILE_NAMES", disabled=frozenset())
NO_LIMIT = pytest.mark.control("svalinn.filecaps.LOCK_FILE_BYTES", disabled=1 << 40)


def lock_text(name: str, size: int) -> str:
    """A valid, small-to-parse lock file of exactly ``size`` bytes."""
    if name.lower() == "pipfile.lock":
        head, tail = '{"default": {}, "pad": "', '"}'
    else:
        head, tail = 'pad = "', '"\n'
    return head + "x" * (size - len(head) - len(tail)) + tail


def markers(result: object) -> list[str]:
    """The markers about files (the tools are not run here, and say so in their own)."""
    return [m.detail for m in result.evidence.incomplete if m.tool.startswith("svalinn")]  # type: ignore[attr-defined]


def sized(root: Path, name: str, size: int) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / name).write_bytes(lock_text(name, size).encode())
    return root


@NAMES_NONE
@pytest.mark.parametrize("name", LOCKS)
@pytest.mark.parametrize("size", [LOCK - 1, LOCK])
def test_a_lock_file_up_to_the_cap_is_read_and_parsed(tmp_path: Path, name: str, size: int) -> None:
    result = scan_files(tmp_path, {name: lock_text(name, size), "a.py": "x = 1\n"})
    assert markers(result) == []


@NO_LIMIT
@pytest.mark.parametrize("name", LOCKS)
def test_a_lock_file_one_byte_over_the_cap_is_incomplete(tmp_path: Path, name: str) -> None:
    result = scan_files(tmp_path, {name: lock_text(name, LOCK + 1), "a.py": "x = 1\n"})
    assert markers(result) == [f"{name}: {LOCK + 1} bytes > {LOCK}"]


@NAMES_EVERY
@pytest.mark.parametrize(
    "name",
    [
        "uv.lock.json",
        "uv.lock.bak",
        "my-uv.lock",
        "uv.LOCK.txt",
        "pyproject.toml",
    ],
)
def test_only_the_exact_lock_names_get_the_larger_cap(tmp_path: Path, name: str) -> None:
    """3 MiB: never listed for reading. Whether it also makes the scan INCOMPLETE is the
    unchanged M5-B behaviour for its type (a log or an unscanned type does not)."""
    (tmp_path / name).write_bytes(b'{"mcpServers": {}}' + b" " * (3 * MIB))
    walked = walk(tmp_path)
    assert file_cap(name) == ORDINARY
    assert walked.paths == []


@NAMES_EVERY
@pytest.mark.parametrize("name", ["uv.lock.json", "my-uv.lock", "pyproject.toml"])
def test_a_large_look_alike_that_a_rule_reads_is_incomplete(tmp_path: Path, name: str) -> None:
    body = '{"mcpServers": {}}' + " " * (3 * MIB)
    result = scan_files(tmp_path, {name: body, "a.py": "x = 1\n"})
    assert any(m.startswith(f"{name}: {len(body)} bytes > {ORDINARY}") for m in markers(result))


@pytest.mark.control(
    "svalinn.filecaps.is_lock_name", disabled=lambda name: name.lower() in LOCK_FILE_NAMES
)
@pytest.mark.parametrize("name", ["uv.loc\u212a", "poetry.loc\u212a", "Pipfile.loc\u212a"])
def test_a_non_ascii_name_that_lowers_to_a_lock_name_keeps_the_ordinary_cap(
    tmp_path: Path, name: str
) -> None:
    assert name.lower() in LOCK_FILE_NAMES  # KELVIN SIGN: str.lower() turns it into "k"
    body = lock_text(name.lower(), 3 * MIB)
    result = scan_files(tmp_path, {name: body, "a.py": "x = 1\n"})
    assert file_cap(name) == ORDINARY
    assert any(m.endswith(f"{len(body)} bytes > {ORDINARY}") for m in markers(result))


@pytest.mark.control(
    "svalinn.walker.walk.file_cap", disabled=lambda _name, _ordinary=0: 16 * 1024 * 1024
)
@pytest.mark.parametrize(
    ("name", "cap"),
    [("uv.lock", LOCK), ("POETRY.LOCK", LOCK), ("data.toml", ORDINARY)],
)
def test_the_walker_the_read_and_the_parser_agree_on_the_cap(
    tmp_path: Path, name: str, cap: int
) -> None:
    assert file_cap(name) == cap
    at = sized(tmp_path / "at", name, cap)
    (entry,) = walk(at).files
    assert load_toml(read_file(at, entry), what=name.lower())

    over = sized(tmp_path / "over", name, cap + 1)
    walked = walk(over)
    assert walked.files == []
    assert [i.detail for i in walked.incomplete] == [f"{cap + 1} bytes > {cap}"]
    (listed,) = walked.unread
    with pytest.raises(ReadError, match=f"larger than {cap} bytes"):
        read_file(over, listed)
    with pytest.raises(ParseLimit, match=f"larger than {cap} bytes"):
        load_toml((over / name).read_bytes(), what=name.lower())


@NAMES_EVERY
def test_a_label_or_a_path_does_not_widen_a_parser_limit() -> None:
    data = b" " * ORDINARY + b"{}"
    for what in ("JSON", "sub/uv.lock", "semgrep output"):
        with pytest.raises(ParseLimit, match=f"larger than {ORDINARY} bytes"):
            load_json(data, what=what)


@NO_LIMIT
def test_a_lock_file_that_grows_past_the_cap_while_being_read_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sized(tmp_path, "uv.lock", LOCK - 10)
    (entry,) = walk(tmp_path).files
    real = os.read
    grown = False

    def growing(fd: int, count: int) -> bytes:
        nonlocal grown
        if not grown:
            grown = True
            with (tmp_path / "uv.lock").open("ab") as handle:
                handle.write(b"#" * 100)
        return real(fd, count)

    monkeypatch.setattr(os, "read", growing)
    with pytest.raises(ReadError, match="grew beyond"):
        read_file(tmp_path, entry)


def nested(name: str, depth: int) -> str:
    """Just under the lock cap: ``depth`` nested arrays, then padding."""
    open_, close = "[" * depth, "]" * depth
    if name == "Pipfile.lock":
        head = '{"default": {}, "x": ' + open_ + close + ', "pad": "'
        tail = '"}'
    else:
        head, tail = "x = " + open_ + close + '\npad = "', '"\n'
    return head + "x" * (LOCK - 1 - len(head) - len(tail)) + tail


@pytest.mark.parametrize(
    "name",
    [
        pytest.param(
            "Pipfile.lock",
            marks=pytest.mark.control(
                "svalinn.parsers.safe._max_nesting", disabled=lambda *_a: None
            ),
        ),
        pytest.param(
            "poetry.lock",
            marks=pytest.mark.control(
                "svalinn.parsers.safe._max_nesting_toml", disabled=lambda *_a: None
            ),
        ),
    ],
)
def test_a_deeply_nested_lock_file_hits_the_depth_limit(tmp_path: Path, name: str) -> None:
    within = scan_files(tmp_path / "within", {name: nested(name, 60), "a.py": "x = 1\n"})
    assert markers(within) == []
    deep = scan_files(tmp_path / "deep", {name: nested(name, 70), "a.py": "x = 1\n"})
    assert markers(deep) == [f"{name}: {name.lower()} nested deeper than 64"]


@NAMES_NONE
def test_the_override_search_reads_an_unread_lock_file_up_to_its_cap(tmp_path: Path) -> None:
    """A lock file a caller's tighter walk left unread is still searched with the lock cap."""
    (tmp_path / "uv.lock").write_bytes(b"# NO_WEIGHTS_ONLY_LOAD\n" + b"#" * (3 * MIB))
    walked = walk(tmp_path, WalkLimits(max_file_bytes=4096))
    assert engine._unread_has_override(str(tmp_path), walked) is True
