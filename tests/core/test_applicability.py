"""B3 / M1.3: N/A claims vs FEATURE_NOT_DETECTED, withholding, contradictions."""

from __future__ import annotations

from typing import Any

import pytest
from factories import build_report_from, record_dict

from svalinn.core.applicability import (
    ClaimedNotApplicable,
    FeatureNotDetected,
    feature_not_detected_status,
    parse_config,
)
from svalinn.core.errors import IncompleteError
from svalinn.core.evidence import Evidence, Status
from svalinn.core.gate import GateResult

S = Status
# No project config (it names packages, which conflicts with -c).
MYPY_ARGS = ["--config-file", "", "--strict", "--no-incremental", "-c"]


def not_detected(risk: str = "R11", **coverage: Any) -> dict[str, Any]:
    rec = record_dict("DETECTOR", "CAPABILITY_NOT_DETECTED", risk, None)
    rec["coverage"] = {**rec["coverage"], **coverage}
    return rec


def present(risk: str = "R11") -> dict[str, Any]:
    return record_dict("DETECTOR", "CAPABILITY_PRESENT", risk, None)


def claim_config(*risks: str) -> Any:
    lines = ["schema: svalinn.config/v1", "not_applicable:"]
    lines += [f"  - risk: {r}\n    reason: we do not use this" for r in risks]
    return parse_config("\n".join(lines).encode())


def row(report: Any, risk: str) -> Any:
    return next(r for r in report.rows if r.risk_id == risk)


def test_complete_not_detected_yields_feature_not_detected() -> None:
    report = build_report_from(not_detected())
    assert row(report, "R11").status is S.FEATURE_NOT_DETECTED
    assert row(report, "R11").flags.capability == "not_detected"
    assert report.summary.evidence_coverage.denominator == 36  # 37 - 1 FEATURE_NOT_DETECTED
    assert row(build_report_from(not_detected("R02")), "R02").status is S.FEATURE_NOT_DETECTED


@pytest.mark.parametrize(
    ("coverage", "reason"),
    [
        ({"dynamic_loading_seen": True, "dynamic_loaders": ["importlib"]}, "importlib"),
        ({"dynamic_loading_seen": True, "dynamic_loaders": ["__import__"]}, "__import__"),
        ({"dynamic_loading_seen": True, "dynamic_loaders": ["entry_points"]}, "entry_points"),
        ({"dynamic_loading_seen": True, "dynamic_loaders": ["plugin_loader"]}, "plugin_loader"),
        ({"dynamic_loading_seen": True}, "dynamic loading seen"),
        ({"unparsed_relevant_paths": ["web/server.ts"]}, "not parsed"),
        ({"paths_parsed": 9}, "parsed 9 of 10"),
    ],
)
def test_dynamic_loading_or_gaps_withhold_feature_not_detected(
    coverage: dict[str, Any], reason: str
) -> None:
    r = row(build_report_from(not_detected(**coverage)), "R11")
    assert r.status is S.NOT_ASSESSED
    assert r.flags.capability == "withheld"
    assert any(reason in w for w in r.flags.withheld_reasons)


def test_any_other_current_evidence_wins_over_feature_not_detected() -> None:
    other = record_dict("STATIC_H", "CONTROL_DETECTED", "R11", "R11.sc1")
    assert row(build_report_from(not_detected(), other), "R11").status is S.NOT_ASSESSED
    both = [other, record_dict("STATIC_H", "CONTROL_DETECTED", "R11", "R11.sc2")]
    assert row(build_report_from(not_detected(), *both), "R11").status is S.CONTROL_DETECTED
    assert row(build_report_from(not_detected(), present()), "R11").status is S.NOT_ASSESSED


def test_na_claim_alone_is_only_claimed() -> None:
    r = row(build_report_from(config=claim_config("R11")), "R11")
    assert r.status is S.NOT_ASSESSED
    assert r.flags.na_claimed
    assert not r.flags.contradicted
    assert r.flags.na_source == "svalinn.yaml"
    assert r.assessed
    na_record = record_dict("POLICY_H", "NA_CLAIM", "R11", None, message="not used")
    r2 = row(build_report_from(na_record), "R11")
    assert r2.status is S.NOT_ASSESSED
    assert r2.flags.na_claimed


def test_claim_plus_detector_not_detected_keeps_detector_result() -> None:
    r = row(build_report_from(not_detected(), config=claim_config("R11")), "R11")
    assert r.status is S.FEATURE_NOT_DETECTED
    assert r.flags.na_claimed
    assert not r.flags.contradicted


@pytest.mark.parametrize("via", ["config", "record"])
def test_detector_finding_capability_contradicts_claim_and_fails_gate(via: str) -> None:
    if via == "config":
        report = build_report_from(present(), config=claim_config("R11"))
    else:
        report = build_report_from(
            present(), record_dict("POLICY_H", "NA_CLAIM", "R11", None, message="not used")
        )
    r = row(report, "R11")
    assert r.flags.contradicted
    assert r.status is S.NOT_ASSESSED  # a flag, not a tenth status
    assert report.summary.contradictions == ("R11",)
    assert report.gate.result is GateResult.FAILED
    assert any("R11: N/A claimed" in reason for reason in report.gate.reasons)


def test_claim_can_never_construct_feature_not_detected_at_runtime() -> None:
    claim = ClaimedNotApplicable("R11", "not used", "svalinn.yaml")
    with pytest.raises(TypeError):
        feature_not_detected_status(claim)  # type: ignore[arg-type]
    na = Evidence.model_validate(record_dict("POLICY_H", "NA_CLAIM", "R11", None, message="x"))
    with pytest.raises(ValueError, match="CAPABILITY_NOT_DETECTED"):
        FeatureNotDetected("R11", (na,))
    withheld = Evidence.model_validate(not_detected(dynamic_loading_seen=True))
    with pytest.raises(ValueError, match="complete"):
        FeatureNotDetected("R11", (withheld,))
    with pytest.raises(ValueError, match="needs detector evidence"):
        FeatureNotDetected("R11", ())


def test_claim_can_never_become_feature_not_detected_by_type() -> None:
    """Enforced by types: mypy rejects passing a claim where a detector result is needed."""
    from mypy import api

    header = (
        "from svalinn.core.applicability import ClaimedNotApplicable, FeatureNotDetected, "
        "feature_not_detected_status\n"
    )
    bad = header + 'feature_not_detected_status(ClaimedNotApplicable("R11", "x", "y"))\n'
    good = header + "def f(x: FeatureNotDetected) -> None:\n    feature_not_detected_status(x)\n"
    out_bad, _, code_bad = api.run([*MYPY_ARGS, bad])
    out_good, _, code_good = api.run([*MYPY_ARGS, good])
    assert code_good == 0, out_good
    assert code_bad == 1
    assert 'incompatible type "ClaimedNotApplicable"' in out_bad


def test_config_validation() -> None:
    with pytest.raises(IncompleteError, match="twice"):
        claim_config("R11", "R11")
    with pytest.raises(IncompleteError, match="schema"):
        parse_config(b"schema: svalinn.config/v2\n")
    with pytest.raises(IncompleteError, match="validation"):
        parse_config(b"schema: svalinn.config/v1\nnot_applicable: [{risk: R11}]\n")
    with pytest.raises(IncompleteError, match="not valid YAML"):
        parse_config(b"schema: svalinn.config/v1\nx: &a 1\ny: *a\n")
    with pytest.raises(IncompleteError, match="unknown risk"):
        build_report_from(config=claim_config("R40"))
