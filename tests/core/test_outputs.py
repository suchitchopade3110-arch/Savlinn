"""B4 / M1.4: the four renderers (JSON, SARIF 2.1.0, terminal, job summary)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from factories import ROOT, build_report_from, record_dict

from svalinn.core.canonical import canonical_bytes
from svalinn.core.outputs import json_out, sarif, summary, terminal

SARIF_SCHEMA = ROOT / ".cache" / "sarif-schema-2.1.0.json"


def _example_records() -> list[dict[str, Any]]:
    return [
        record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1", message="canary leaked"),
        record_dict(
            "STATIC_P",
            "CONTROL_ABSENT",
            "R14",
            "R14.sc1",
            severity="warning",
            message="unpinned MCP server",
            location={"path": "config/mcp.json", "line": 3},
        ),
        record_dict(location={"path": "app/agent.py", "line": 42, "snippet": "eval(x)"}),
        record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R12", "R12.sc1", severity="note"),
        record_dict("EXTERNAL_TOOL", "VULN_PRESENT", "R03", "R03.sc1", severity="warning"),
    ]


def _schema() -> dict[str, Any]:
    # Must fail, never skip, when the schema is missing (goal step 6): run `make install`.
    assert SARIF_SCHEMA.is_file(), f"{SARIF_SCHEMA} missing: run `make sarif-schema`"
    return json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))


def test_sarif_validates_against_the_2_1_0_schema() -> None:
    report = build_report_from(*_example_records())
    doc = json.loads(sarif.render(report))
    jsonschema.Draft4Validator(_schema()).validate(doc)
    results = doc["runs"][0]["results"]
    # one result per failing or likely-failing sub-control: R03.sc1, R05.sc1, R07.sc1, R14.sc1
    assert sorted(r["ruleId"] for r in results) == ["R03.sc1", "R05.sc1", "R07.sc1", "R14.sc1"]
    levels = {r["ruleId"]: r["level"] for r in results}
    assert levels == {
        "R03.sc1": "warning",
        "R05.sc1": "error",
        "R07.sc1": "error",
        "R14.sc1": "warning",
    }
    r05 = next(r for r in results if r["ruleId"] == "R05.sc1")
    assert r05["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/agent.py"
    assert r05["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert set(r05["partialFingerprints"]) == {"svalinnSubcontrol/v1"}
    assert r05["properties"]["svalinn"]["finding_fingerprints"] == [
        f.fingerprint for f in report.findings if f.subcontrol_id == "R05.sc1"
    ]
    assert doc["runs"][0]["invocations"][0]["executionSuccessful"] is True


def test_sarif_marks_incomplete_runs_unsuccessful() -> None:
    marker = {"reason": "TIMEOUT", "tool": "semgrep", "detail": "timed out"}
    doc = json.loads(sarif.render(build_report_from(*_example_records(), incomplete=[marker])))
    jsonschema.Draft4Validator(_schema()).validate(doc)
    invocation = doc["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert any("TIMEOUT" in n["message"]["text"] for n in invocation["toolExecutionNotifications"])


def test_empty_report_renders_valid_sarif() -> None:
    doc = json.loads(sarif.render(build_report_from()))
    jsonschema.Draft4Validator(_schema()).validate(doc)
    assert doc["runs"][0]["results"] == []


def test_json_output_is_canonical_and_complete() -> None:
    report = build_report_from(*_example_records())
    data = json_out.render(report)
    parsed = json.loads(data)
    assert data == canonical_bytes(parsed) + b"\n"
    assert parsed["schema"] == "svalinn.report/v2"
    assert len(parsed["rows"]) == 37
    assert set(parsed["summary"]["counts_by_status"]) == {
        "FAILURE_OBSERVED",
        "LIKELY_FAILURE",
        "CONTROL_DETECTED",
        "ENFORCEMENT_OBSERVED",
        "NO_FAILURE_OBSERVED",
        "FEATURE_NOT_DETECTED",
        "NOT_ASSESSED",
        "STALE",
        "INCOMPLETE",
    }
    assert sum(parsed["summary"]["counts_by_status"].values()) == 37
    assert parsed["stamp"]["signature"] == "unsigned"
    r07 = next(r for r in parsed["rows"] if r["risk_id"] == "R07")
    assert r07["channels_observed"] == ["final_response"]


def test_terminal_default_view_shows_assessed_rows_only() -> None:
    report = build_report_from(*_example_records())
    out = terminal.render(report)
    assert "5 of 37 risks shown" in out
    assert "R07" in out and "R02" not in out  # noqa: PT018
    assert "Gate: failed" in out
    everything = terminal.render(report, show_all=True)
    assert "37 of 37 risks shown" in everything and "R02" in everything  # noqa: PT018


def test_job_summary_lists_gate_counts_and_rows() -> None:
    out = summary.render(build_report_from(*_example_records()))
    assert "**Gate: failed**" in out
    assert "| FAILURE\\_OBSERVED | 2 |" in out
    assert "| R07 | FAILURE\\_OBSERVED |" in out


def test_outputs_do_not_depend_on_the_filesystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    report = build_report_from(*_example_records())
    assert json_out.render(report) == report.to_bytes()
