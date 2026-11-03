"""Regressions for problems found when re-checking the security fixes (N1-N3, 2026-11-03)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import STUB_REGISTER, build_report_from, evidence_file_dict, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core import stamp
from svalinn.core.report import report_to_baseline, verify_report

runner = CliRunner()


def _no_consistency_check(report: object) -> list[str]:
    return []


def _restamp(doc: dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k != "stamp"}
    doc["stamp"] = stamp.stamp_for(body)
    return stamp.serialise(doc)


@pytest.mark.control("svalinn.core.report.consistency_problems", disabled=_no_consistency_check)
def test_n1_fake_baseline_reference_cannot_silence_the_gate() -> None:
    from svalinn.core.resolver import RESOLVER_HASH

    doc = json.loads(build_report_from(record_dict()).to_bytes())
    assert doc["gate"]["result"] == "failed"
    doc["gate"] = {
        "result": "ok",
        "reasons": [],
        "details": [],
        "new_findings": [],
        "baseline": {"digest": "0" * 64, "resolver_hash": RESOLVER_HASH, "known_findings": []},
    }
    problems = verify_report(_restamp(doc))
    assert "gate does not follow from the evidence" in problems


def _no_baseline_check(report: object, baseline: object) -> list[str]:
    return []


@pytest.mark.control("svalinn.core.report.baseline_problems", disabled=_no_baseline_check)
def test_n1_claimed_known_findings_are_checked_against_the_real_baseline(tmp_path: Path) -> None:
    """Listing the finding as 'known' is self-consistent; only the baseline can refute it."""
    from svalinn.core.resolver import RESOLVER_HASH

    honest = build_report_from(record_dict())
    fp = honest.findings[0].fingerprint
    doc = json.loads(honest.to_bytes())
    doc["gate"] = {
        "result": "ok",
        "reasons": [],
        "details": [],
        "new_findings": [],
        "baseline": {"digest": "0" * 64, "resolver_hash": RESOLVER_HASH, "known_findings": [fp]},
    }
    forged = tmp_path / "forged.json"
    forged.write_bytes(_restamp(doc))
    real = tmp_path / "baseline.json"
    empty = report_to_baseline(
        build_report_from(record_dict("PROBE", "NO_FAILURE", "R07", "R07.sc1"))
    )
    from svalinn.core.canonical import canonical_bytes

    real.write_bytes(canonical_bytes(empty.to_json_dict()) + b"\n")
    plain = runner.invoke(app, ["verify", str(forged)])
    assert plain.exit_code == 0  # integrity only (S1 accepted residual) ...
    assert "pass --baseline to check it" in plain.output  # ... and it says so
    checked = runner.invoke(app, ["verify", str(forged), "--baseline", str(real)])
    assert checked.exit_code == 1
    assert "different baseline" in checked.output


@pytest.mark.control("svalinn.cli._clear_previous_outputs", disabled=lambda out: None)
def test_n2_baseline_inside_out_dir_still_gates(tmp_path: Path) -> None:
    ev = tmp_path / "e.json"
    ev.write_text(json.dumps(evidence_file_dict(record_dict())))
    out = tmp_path / "out"
    args = ["report", "--evidence", str(ev), "--register", str(STUB_REGISTER), "--out", str(out)]
    assert runner.invoke(app, args).exit_code == 1  # first run: the finding is new
    again = runner.invoke(app, [*args, "--baseline", str(out / "baseline.json")])
    assert again.exit_code == 0, again.output  # known finding: gate ok
    # Old outputs are still cleared when an input fails (S8 kept).
    broken = tmp_path / "broken.json"
    broken.write_text("{nope")
    bad = runner.invoke(
        app,
        ["report", "--evidence", str(broken), "--register", str(STUB_REGISTER), "--out", str(out)],
    )
    assert bad.exit_code == 3
    assert not (out / "report.json").exists()


@pytest.mark.parametrize(
    "path",
    [
        "web/assets/Logo-4fGh7Kp2Qx9Ls3Vb.svg",
        "tests/fixtures/AbC123XyZ789QwE456RtY/case.json",
        "alembic/versions/3fA9bC2dE7xY_add_users2.py",
    ],
)
@pytest.mark.control(
    "svalinn.core.redact.assert_redacted_tree", disabled=lambda node, sink, **k: None
)
def test_n3_random_looking_paths_neither_redacted_nor_tripping_backstops(path: str) -> None:
    from svalinn.core.errors import RedactionError
    from svalinn.core.outputs import json_out, sarif

    report = build_report_from(record_dict(location={"path": path, "line": 1}))
    assert report.findings[0].path == path
    json_out.render(report)
    sarif.render(report)
    # ...while a secret in a non-path field is still caught by the same backstop.
    secret = "Zq3xT9vB2mK7pL4wR8nY1cF6hJ5dG0sA"  # noqa: S105 (fake)
    rows = tuple(
        r.model_copy(update={"title": secret}) if r.risk_id == "R05" else r for r in report.rows
    )
    with pytest.raises(RedactionError):
        json_out.render(report.model_copy(update={"rows": rows}))
