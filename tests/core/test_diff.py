"""B8 / M1.7: fingerprints, baselines and `svalinn diff`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import STUB_REGISTER, build_report_from, evidence_file_dict, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core.baseline import fingerprint, parse_baseline_bytes
from svalinn.core.canonical import canonical_bytes
from svalinn.core.errors import IncompleteError, TamperedError
from svalinn.core.evidence import Evidence
from svalinn.core.gate import GateResult
from svalinn.core.report import diff, report_to_baseline
from svalinn.exitcodes import ExitCode

runner = CliRunner()


def static(line: int, snippet: str = "eval(response.content)", **kw: Any) -> dict[str, Any]:
    return record_dict(location={"path": "app/agent.py", "line": line, "snippet": snippet}, **kw)


def test_fingerprint_survives_line_shifts_and_whitespace() -> None:
    a = Evidence.model_validate(static(42))
    shifted = Evidence.model_validate(static(97))
    spaced = Evidence.model_validate(static(42, "  eval(response.content)\n\t"))
    assert a.id != shifted.id
    assert fingerprint(a) == fingerprint(shifted) == fingerprint(spaced)
    assert fingerprint(Evidence.model_validate(static(42, "exec(x)"))) != fingerprint(a)
    moved = Evidence.model_validate(
        record_dict(
            location={"path": "app/other.py", "line": 42, "snippet": "eval(response.content)"}
        )
    )
    assert fingerprint(moved) != fingerprint(a)
    other_rule = static(42, tool={"name": "svalinn-static", "version": "0.1.0", "rule_id": "S2"})
    assert fingerprint(Evidence.model_validate(other_rule)) != fingerprint(a)


def test_diff_fails_only_for_new_error_findings() -> None:
    old = build_report_from(static(42))
    same_shifted = build_report_from(static(80))
    assert diff(report_to_baseline(old), same_shifted).result is GateResult.OK
    with_new = build_report_from(static(80), static(10, "exec(user_input)"))
    decision = diff(report_to_baseline(old), with_new)
    assert decision.result is GateResult.FAILED
    assert len(decision.new_findings) == 1
    r07 = build_report_from(static(80), record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1"))
    assert diff(report_to_baseline(old), r07).result is GateResult.FAILED
    likely_only = build_report_from(
        static(80), record_dict("STATIC_P", "CONTROL_ABSENT", "R14", "R14.sc1")
    )
    assert diff(report_to_baseline(old), likely_only).result is GateResult.OK


def test_diff_refuses_when_ruleset_or_resolver_differs() -> None:
    old = build_report_from(static(42))
    newer_rules = static(42, tool={"name": "svalinn-static", "version": "0.2.0", "rule_id": "S3"})
    with pytest.raises(IncompleteError, match="version or ruleset differs"):
        diff(report_to_baseline(old), build_report_from(newer_rules))
    ruleset = static(
        42,
        tool={
            "name": "svalinn-static",
            "version": "0.1.0",
            "rule_id": "S3",
            "ruleset_sha": "1" * 64,
        },
    )
    with pytest.raises(IncompleteError, match="version or ruleset differs"):
        diff(report_to_baseline(old), build_report_from(ruleset))
    other_resolver = report_to_baseline(old).model_copy(update={"resolver_hash": "2" * 64})
    with pytest.raises(IncompleteError, match="resolver hash differs"):
        diff(other_resolver.sealed(), build_report_from(static(42)))
    with pytest.raises(IncompleteError, match="refusing"):
        build_report_from(newer_rules, baseline=report_to_baseline(old))


def test_baseline_digest_is_checked() -> None:
    baseline = report_to_baseline(build_report_from(static(42)))
    good = canonical_bytes(baseline.to_json_dict())
    assert parse_baseline_bytes(good) == baseline
    doc = baseline.to_json_dict()
    doc["fingerprints"] = []
    with pytest.raises(TamperedError):
        parse_baseline_bytes(json.dumps(doc).encode())


def _write(tmp_path: Path, name: str, *records: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(evidence_file_dict(*records)))
    return path


def _cli_report(tmp_path: Path, name: str, *records: dict[str, Any]) -> Path:
    ev = _write(tmp_path, f"{name}.json", *records)
    out = tmp_path / name
    runner.invoke(
        app, ["report", "--evidence", str(ev), "--register", str(STUB_REGISTER), "--out", str(out)]
    )
    return out


def test_cli_diff_end_to_end(tmp_path: Path) -> None:
    base = _cli_report(tmp_path, "base", static(42))
    same = _cli_report(tmp_path, "same", static(50))
    new = _cli_report(tmp_path, "new", static(50), static(9, "exec(user_input)"))
    for baseline in (base / "report.json", base / "baseline.json"):
        ok = runner.invoke(app, ["diff", "--baseline", str(baseline), str(same / "report.json")])
        assert ok.exit_code == ExitCode.OK, ok.output
        bad = runner.invoke(app, ["diff", "--baseline", str(baseline), str(new / "report.json")])
        assert bad.exit_code == ExitCode.GATE_FAILED, bad.output
        assert "New verified error findings: 1" in bad.output
    tampered = tmp_path / "tampered.json"
    tampered.write_bytes((base / "report.json").read_bytes().replace(b'"R05"', b'"R06"', 1))
    refused = runner.invoke(app, ["diff", "--baseline", str(tampered), str(same / "report.json")])
    assert refused.exit_code != ExitCode.OK
