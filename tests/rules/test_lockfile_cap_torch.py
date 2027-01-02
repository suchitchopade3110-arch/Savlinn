"""M6-D regression: a large, valid ``uv.lock`` that pins torch (the pattern that left
``awslabs/agentcore-rl-toolkit`` INCOMPLETE) is read, and drives the B614 downgrade."""

from __future__ import annotations

from pathlib import Path

from engine_support import rule_hits, scan_files

LOAD = 'import torch\n\nmodel = torch.load("model.pt")\n'


def uv_lock(size: int) -> str:
    """Many packages, as a real lock file has, with torch 2.6.0 last."""
    parts = ["version = 1\n"]
    used = 0
    number = 0
    while used < size:
        part = (
            f'\n[[package]]\nname = "pkg{number}"\nversion = "1.0.{number}"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
            f'wheels = [\n    {{ url = "https://example.invalid/pkg{number}.whl", '
            f'hash = "sha256:{"0" * 64}", size = 12345 }},\n]\n'
        )
        parts.append(part)
        used += len(part)
        number += 1
    parts.append('\n[[package]]\nname = "torch"\nversion = "2.6.0"\n')
    return "".join(parts)


def test_a_large_lock_file_that_pins_torch_is_complete_and_downgrades_b614(
    tmp_path: Path,
) -> None:
    lock = uv_lock(2_500_000)
    assert 2_474_210 <= len(lock) < 3_000_000
    files = {"app.py": LOAD, "uv.lock": lock}
    runs = [
        scan_files(tmp_path / str(i), files, tools=True, tool_names=frozenset({"bandit"}))
        for i in range(3)
    ]
    assert [m for m in runs[0].evidence.incomplete if m.tool != "semgrep"] == []
    assert rule_hits(runs[0], "B614") == [("app.py", 3, "note")]
    assert runs[0].data == runs[1].data == runs[2].data

    unpinned = scan_files(
        tmp_path / "unpinned", {"app.py": LOAD}, tools=True, tool_names=frozenset({"bandit"})
    )
    assert rule_hits(unpinned, "B614") != rule_hits(runs[0], "B614")
