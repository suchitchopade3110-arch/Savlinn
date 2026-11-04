"""E9: the committed hand-checked table (docs/peakskill/facts/M3-dev-corpus.md) still matches what
the engine says about the ten pinned repositories. Needs the corpus:

    python scripts/fetch_dev_corpus.py /tmp/corpus && SVALINN_DEV_CORPUS=/tmp/corpus pytest tests/detectors/test_dev_corpus.py
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from engine_support import TOOLS_BIN

from svalinn.engine import scan

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs" / "peakskill" / "facts" / "M3-dev-corpus.md"
LIST = ROOT / "scripts" / "dev_corpus.txt"
CORPUS = os.environ.get("SVALINN_DEV_CORPUS")
ORDER = ["rag", "agents_tools", "memory", "multi_agent", "code_execution", "frontier_model"]


def table() -> dict[str, list[bool]]:
    out: dict[str, list[bool]] = {}
    for line in DOC.read_text().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) > 8 and cells[1].startswith("`") and cells[2] in ("yes", "no"):
            out[cells[0]] = [c == "yes" for c in cells[2:8]]
    return out


def pinned() -> dict[str, str]:
    return {
        line.split()[0]: line.split()[2]
        for line in LIST.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    }


def test_the_table_lists_ten_repositories_at_the_pinned_commits() -> None:
    rows, shas = table(), pinned()
    assert len(rows) == len(shas) == 10 and set(rows) == set(shas)
    text = DOC.read_text()
    assert all(sha[:12] in text for sha in shas.values())
    assert all(len(sha) == 40 for sha in shas.values())


@pytest.mark.skipif(CORPUS is None, reason="set SVALINN_DEV_CORPUS to a fetched corpus")
@pytest.mark.parametrize("name", sorted(pinned()))
def test_the_engine_reproduces_the_hand_checked_profile(name: str) -> None:
    os.environ.setdefault("SVALINN_TOOLS_BIN", str(TOOLS_BIN))
    result = scan(Path(CORPUS or "") / name, commit=pinned()[name], run_tools=False)
    got = {
        r.tool.rule_id.removeprefix("detector."): r.polarity.value == "CAPABILITY_PRESENT"
        for r in result.evidence.records
        if r.tool.rule_id.startswith("detector.")
    }
    assert [got[k] for k in ORDER] == table()[name]
