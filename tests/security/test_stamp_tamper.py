"""T21 / B6: a tampered report never verifies, and diff refuses it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from factories import build_report_from, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core import stamp
from svalinn.core.errors import TamperedError
from svalinn.core.report import parse_report

runner = CliRunner()


def _accept_all(raw: bytes) -> list[str]:
    return []


def _raw() -> bytes:
    return build_report_from(record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1")).to_bytes()


EDITS = [
    (b'"result":"failed"', b'"result":"ok"'),  # flip the gate
    (b'"FAILURE_OBSERVED"', b'"NOT_ASSESSED"'),  # hide a failure
    (b'"R07"', b'"R08"'),
    (b'"signature":"unsigned"', b'"signature":"signed"'),
]


@pytest.mark.control("svalinn.core.stamp.verify_report_bytes", disabled=_accept_all)
@pytest.mark.parametrize(("old", "new"), EDITS)
def test_tampered_report_fails_verify_and_parse(old: bytes, new: bytes) -> None:
    raw = _raw()
    assert old in raw
    tampered = raw.replace(old, new, 1)
    assert stamp.verify_report_bytes(tampered)
    with pytest.raises(TamperedError):
        parse_report(tampered)


@pytest.mark.control("svalinn.core.stamp.verify_report_bytes", disabled=_accept_all)
def test_cli_verify_and_diff_reject_a_tampered_report(tmp_path: Path) -> None:
    raw = _raw()
    good = tmp_path / "good.json"
    good.write_bytes(raw)
    bad = tmp_path / "bad.json"
    # Only the stamp covers the timestamp: the consistency check can't see this edit.
    bad.write_bytes(raw.replace(b'"generated_at":"2026', b'"generated_at":"2025', 1))
    assert bad.read_bytes() != raw
    assert runner.invoke(app, ["verify", str(bad)]).exit_code == 1
    diffed = runner.invoke(app, ["diff", "--baseline", str(good), str(bad)])
    assert diffed.exit_code != 0


def _no_consistency_check(report: object) -> list[str]:
    return []


def _restamped(raw: bytes) -> bytes:
    """Hide the R07 failure in rows/findings/gate and recompute the stamp (S2)."""
    doc = json.loads(raw)
    for row in doc["rows"]:
        if row["risk_id"] == "R07":
            row["status"] = "NOT_ASSESSED"
            row["subcontrols"][0]["status"] = "NOT_ASSESSED"
    doc["findings"] = []
    doc["summary"]["counts_by_status"]["FAILURE_OBSERVED"] = 0
    doc["summary"]["counts_by_status"]["NOT_ASSESSED"] += 1
    doc["gate"] = {
        "result": "ok",
        "reasons": [],
        "details": [],
        "new_findings": [],
        "baseline": None,
    }
    body = {k: v for k, v in doc.items() if k != "stamp"}
    doc["stamp"] = stamp.stamp_for(body)
    return stamp.serialise(doc)


@pytest.mark.control("svalinn.core.report.consistency_problems", disabled=_no_consistency_check)
def test_restamped_report_with_hidden_failure_is_rejected(tmp_path: Path) -> None:
    forged = _restamped(_raw())
    assert stamp.verify_report_bytes(forged) == []  # the unsigned stamp alone is satisfied
    path = tmp_path / "forged.json"
    path.write_bytes(forged)
    result = runner.invoke(app, ["verify", str(path)])
    assert result.exit_code == 1
    assert "do not follow from the evidence" in result.output
    with pytest.raises(TamperedError):
        parse_report(forged)
