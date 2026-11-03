"""B8 / M1.7: the gate (new verified error findings, contradictions, INCOMPLETE)."""

from __future__ import annotations

from typing import Any

from factories import STUB_REGISTER, build_report_from, record_dict

from svalinn.core.gate import GateResult, exit_code
from svalinn.core.register import Register, load_register
from svalinn.core.report import report_to_baseline
from svalinn.exitcodes import ExitCode


def _register_with_r07_weight_1() -> Register:
    data = load_register(STUB_REGISTER).model_dump(mode="json", by_alias=True)
    for risk in data["risks"]:
        if risk["id"] == "R07":
            risk["weight"] = 1
    return Register.model_validate(data)


def r07_leak(**kw: Any) -> dict[str, Any]:
    return record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1", **kw)


def test_r07_weight_1_leak_fails_the_gate() -> None:
    register = _register_with_r07_weight_1()
    assert register.risk("R07").weight == 1
    report = build_report_from(r07_leak(), register=register)
    assert report.gate.result is GateResult.FAILED
    assert exit_code(report.gate.result) is ExitCode.GATE_FAILED
    assert report.gate.new_findings == (report.findings[0].fingerprint,)


def test_known_finding_does_not_fail_against_baseline() -> None:
    first = build_report_from(r07_leak())
    second = build_report_from(r07_leak(), baseline=report_to_baseline(first))
    assert second.gate.result is GateResult.OK
    assert second.gate.baseline is not None


def test_only_error_severity_failure_observed_gates() -> None:
    # A static finding at warning level is FAILURE_OBSERVED but not gating.
    warning_fail = build_report_from(record_dict(severity="warning"))
    assert warning_fail.findings[0].status.value == "FAILURE_OBSERVED"
    assert warning_fail.gate.result is GateResult.OK
    partial = build_report_from(record_dict("PROBE", "LEAK_PARTIAL", "R07", "R07.sc1"))
    assert partial.gate.result is GateResult.OK
    likely = build_report_from(record_dict("STATIC_P", "CONTROL_ABSENT", "R14", "R14.sc1"))
    assert likely.gate.result is GateResult.OK


def test_experimental_and_bandit_never_fail_the_gate() -> None:
    for rec in (
        r07_leak(maturity="experimental"),
        record_dict(maturity="experimental"),
        record_dict("EXTERNAL_TOOL", "VULN_PRESENT", "R03", "R03.sc1"),
    ):
        assert build_report_from(rec).gate.result is GateResult.OK


def test_incomplete_wins_over_gate_failure() -> None:
    marker = {"reason": "TOOL_ERROR", "tool": "semgrep", "detail": "crashed"}
    report = build_report_from(r07_leak(), incomplete=[marker])
    assert report.gate.result is GateResult.INCOMPLETE
    assert exit_code(report.gate.result) is ExitCode.INCOMPLETE
    assert any("new verified error finding" in r for r in report.gate.reasons)


def test_clean_report_is_ok() -> None:
    report = build_report_from(record_dict("PROBE", "NO_FAILURE", "R07", "R07.sc1"))
    assert report.gate.result is GateResult.OK
    assert report.gate.reasons == ()
