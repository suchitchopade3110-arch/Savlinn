"""H10: RELEASE.md names every v0.1 release blocker with a status, evidence and an owner."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW = (ROOT / "docs" / "peakskill" / "RELEASE.md").read_text(encoding="utf-8")
TEXT = " ".join(RAW.split())

#: (what the row is about, a phrase that must be in the row)
REQUIRED = [
    ("S1", "S1"),
    ("R1", "R1"),
    ("T16/T17", "T17"),
    ("M4 Phase 3 graduation", "M4 Phase 3"),
    ("INCOMPLETE-rate fix (M5-B)", "INCOMPLETE-rate fix"),
    ("M0.3 register or M0.5 clean-room fallback", "M0.5"),
    ("D11 Ollama recording", "D11"),
    ("NOTICE sources (M0.2)", "NOTICE"),
    ("publishing setup", "Publishing setup"),
    ("final reviews", "Final independent review"),
]


def rows() -> list[list[str]]:
    section = RAW.split("## 1.", 1)[1].split("## 2.", 1)[0]
    table = [ln for ln in section.splitlines() if ln.startswith("| ") and "---" not in ln]
    return [[c.strip() for c in ln.strip("|").split("|")] for ln in table[1:]]


def test_every_required_blocker_has_a_row() -> None:
    found = rows()
    for name, phrase in REQUIRED:
        assert any(phrase in row[1] for row in found), name


def test_every_row_has_a_status_evidence_owner_and_a_clearing_condition() -> None:
    for row in rows():
        assert len(row) == 6, row
        number, blocker, status, evidence, owner, clears = row
        assert re.fullmatch(r"\d+", number)
        assert all(cell for cell in (blocker, status, evidence, owner, clears)), row


def test_the_publishing_steps_name_who_does_them() -> None:
    assert "Suchit; the builder does not touch repository settings" in TEXT
    for needle in ("Trusted Publisher", "environment", "required reviewer", "TestPyPI"):
        assert needle in TEXT


def test_it_says_that_nothing_was_published() -> None:
    assert "Nothing has been published" in TEXT


def test_only_the_maintainers_own_rows_are_open() -> None:
    """M5-B J10: every row is closed (or obsolete by his decision) unless it is his to decide or do."""
    for row in rows():
        status, owner = row[2], row[4]
        if not status.startswith(("**Closed", "**Obsolete")):
            assert "Suchit" in owner, row
