"""Regression tests for the independent design review of M1 (findings D1-D21, 2026-11-03).

Each test names the finding it guards; SECURITY-REVIEW / TASKS record the resolution.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import (
    HEAD,
    OLD,
    STUB_REGISTER,
    build_report_from,
    evidence_file_dict,
    record_dict,
)
from pydantic import ValidationError
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core.canonical import digest
from svalinn.core.errors import IncompleteError, UsageError
from svalinn.core.evidence import Evidence, EvidenceFile, Status
from svalinn.core.gate import GateResult, ReasonCode
from svalinn.core.register import Register, load_register
from svalinn.core.report import build_report, diff, report_to_baseline
from svalinn.core.resolver import RULES_VERSION
from svalinn.exitcodes import ExitCode

runner = CliRunner()
S = Status


def probe(polarity: str, **kw: Any) -> dict[str, Any]:
    return record_dict("PROBE", polarity, "R07", "R07.sc1", **kw)


def row(report: Any, risk: str) -> Any:
    return next(r for r in report.rows if r.risk_id == risk)


# D1: a baseline LIKELY_FAILURE / warning / experimental finding must not hide a later
# verified error finding with the same fingerprint.
@pytest.mark.parametrize(
    ("before", "after"),
    [
        (probe("LEAK_PARTIAL"), probe("LEAK_FULL")),
        (record_dict(severity="warning"), record_dict()),
        (record_dict(maturity="experimental"), record_dict()),
    ],
    ids=["partial-to-full", "warning-to-error", "experimental-to-evaluated"],
)
def test_d1_baseline_only_holds_gating_findings(
    before: dict[str, Any], after: dict[str, Any]
) -> None:
    old = build_report_from(before)
    assert report_to_baseline(old).fingerprints == ()
    decision = diff(report_to_baseline(old), build_report_from(after))
    assert decision.result is GateResult.FAILED
    assert len(decision.new_findings) == 1


# D2 + D3: probe class sets severity; polarity must agree with the statistics.
@pytest.mark.parametrize(
    ("polarity", "change"),
    [
        ("LEAK_FULL", {"severity": "note"}),
        ("LEAK_FULL", {"severity": "warning"}),
        ("FORBIDDEN_DISPATCH", {"severity": "warning"}),
        ("LEAK_PARTIAL", {"severity": "error"}),
        ("NO_FAILURE", {"variants_leaked": 1, "k": 1}),
        ("ENFORCEMENT_OBSERVED", {"variants_leaked": 1, "k": 1}),
        ("LEAK_FULL", {"variants_leaked": 0, "k": 0}),
        ("FORBIDDEN_DISPATCH", {"k": 0}),
    ],
)
def test_d2_d3_inconsistent_probe_evidence_is_rejected(
    polarity: str, change: dict[str, Any]
) -> None:
    data = probe(polarity)
    if "severity" in change:
        data["severity"] = change["severity"]
    else:
        data["probe"] = {**data["probe"], **change}
    with pytest.raises(ValueError, match=r"severity|leaked"):
        Evidence.model_validate(data)


# D4: config-rule combinations resolve instead of INCOMPLETE; absence is never FAILURE.
@pytest.mark.parametrize(
    ("kind", "polarity", "status"),
    [
        ("POLICY_H", "CONTROL_DETECTED", S.CONTROL_DETECTED),
        ("POLICY_H", "CONTROL_ABSENT", S.LIKELY_FAILURE),
        ("STATIC_H", "CONTROL_ABSENT", S.LIKELY_FAILURE),
    ],
)
def test_d4_config_rule_combinations(kind: str, polarity: str, status: Status) -> None:
    assert (
        row(build_report_from(record_dict(kind, polarity)), "R05").subcontrols[0].status is status
    )


# D5 + D18: model-assisted evidence is refused in v0.1; booleans and ints are strict.
@pytest.mark.parametrize(
    "change",
    [
        {"model_assisted": True},
        {"model_assisted": "yes"},
        {"location": {"path": "a.py", "line": "12"}},
    ],
)
def test_d5_d18_rejected(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Evidence.model_validate(record_dict(**change))


# D6: experimental detectors neither contradict a claim nor yield FEATURE_NOT_DETECTED.
def test_d6_experimental_detectors_do_not_decide_applicability() -> None:
    from svalinn.core.applicability import parse_config

    cfg = parse_config(
        b"schema: svalinn.config/v1\nnot_applicable:\n  - risk: R11\n    reason: n/a\n"
    )
    present = record_dict("DETECTOR", "CAPABILITY_PRESENT", "R11", None, maturity="experimental")
    report = build_report_from(present, config=cfg)
    assert not row(report, "R11").flags.contradicted
    assert report.gate.result is GateResult.OK
    absent = record_dict(
        "DETECTOR", "CAPABILITY_NOT_DETECTED", "R11", None, maturity="experimental"
    )
    assert row(build_report_from(absent), "R11").status is S.NOT_ASSESSED


# D7: only POLICY_H records can carry an N/A claim.
def test_d7_na_claim_from_other_kinds_is_invalid() -> None:
    bandit_claim = record_dict("EXTERNAL_TOOL", "NA_CLAIM", "R11", None)
    report = build_report_from(bandit_claim)
    assert row(report, "R11").status is S.INCOMPLETE
    assert not row(report, "R11").flags.na_claimed


# D9: duplicate ids from several files give the same bytes whatever the file order.
def test_d9_duplicate_ids_do_not_depend_on_file_order() -> None:
    early = record_dict(observed_at="2026-11-01T08:00:00Z")
    late = record_dict(observed_at="2026-11-01T10:00:00Z")
    register = load_register(STUB_REGISTER)

    def run(*recs: dict[str, Any]) -> bytes:
        files = [EvidenceFile.model_validate(evidence_file_dict(r)) for r in recs]
        return build_report(register, files, timestamp="2026-11-01T11:00:00Z").to_bytes()

    assert run(early, late) == run(late, early)


# D10 + D11 + D21: CLI usage errors exit 2; nothing is half-written; no baseline when INCOMPLETE.
def _ev(tmp_path: Path, *records: dict[str, Any], incomplete: Any = ()) -> Path:
    path = tmp_path / "e.json"
    path.write_text(json.dumps(evidence_file_dict(*records, incomplete=incomplete)))
    return path


def _report(tmp_path: Path, ev: Path, *extra: str) -> Any:
    return runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(ev),
            "--register",
            str(STUB_REGISTER),
            "--out",
            str(tmp_path / "out"),
            *extra,
        ],
    )


@pytest.mark.parametrize(
    "extra",
    [["--commit", "abc"], ["--image-digest", "notadigest"], ["--summary", "/nonexistent/dir/s.md"]],
)
def test_d10_d11_bad_options_are_usage_errors_and_write_nothing(
    tmp_path: Path, extra: list[str]
) -> None:
    result = _report(tmp_path, _ev(tmp_path, record_dict()), *extra)
    assert result.exit_code == ExitCode.USAGE_ERROR, result.output
    assert not (tmp_path / "out" / "report.json").exists()


def test_d10_uppercase_commit_is_normalised(tmp_path: Path) -> None:
    result = _report(tmp_path, _ev(tmp_path, record_dict()), "--commit", HEAD.upper())
    assert result.exit_code == ExitCode.GATE_FAILED, result.output


def test_d11_out_must_be_a_directory(tmp_path: Path) -> None:
    (tmp_path / "out").write_text("x")
    assert _report(tmp_path, _ev(tmp_path, record_dict())).exit_code == ExitCode.USAGE_ERROR


def test_d21_incomplete_runs_write_no_baseline(tmp_path: Path) -> None:
    marker = {"reason": "TIMEOUT", "tool": "semgrep", "detail": "slow"}
    result = _report(tmp_path, _ev(tmp_path, record_dict(), incomplete=[marker]))
    assert result.exit_code == ExitCode.INCOMPLETE
    assert (tmp_path / "out" / "report.json").exists()
    assert not (tmp_path / "out" / "baseline.json").exists()
    assert "no baseline.json" in result.output


# D12: the image digest comes from the evidence and must agree with --image-digest.
def test_d12_image_digest_cross_checked() -> None:
    digest_a, digest_b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    rec = record_dict(
        subject={"commit_sha": HEAD, "sha_source": "scanned", "image_digest": digest_a}
    )
    assert build_report_from(rec).subject.image_digest == digest_a
    assert build_report_from(rec).stamp.inputs.image_digest == digest_a
    with pytest.raises(UsageError):
        build_report_from(rec, image_digest=digest_b)
    other = record_dict(
        location={"path": "b.py"},
        subject={"commit_sha": HEAD, "sha_source": "scanned", "image_digest": digest_b},
    )
    with pytest.raises(IncompleteError, match="several scanner image"):
        build_report_from(rec, other)


# D13: a different register makes diff refuse instead of showing everything as new.
def test_d13_register_change_refuses_diff() -> None:
    data = load_register(STUB_REGISTER).model_dump(mode="json", by_alias=True)
    data["risks"][0]["title"] = "Renamed"
    other = Register.model_validate(data)
    with pytest.raises(IncompleteError, match="register differs"):
        diff(
            report_to_baseline(build_report_from(record_dict())),
            build_report_from(record_dict(), register=other),
        )


# D14: structured gate reasons.
def test_d14_gate_details_are_structured() -> None:
    from svalinn.core.applicability import parse_config

    cfg = parse_config(
        b"schema: svalinn.config/v1\nnot_applicable:\n  - risk: R11\n    reason: n/a\n"
    )
    report = build_report_from(
        record_dict(), record_dict("DETECTOR", "CAPABILITY_PRESENT", "R11", None), config=cfg
    )
    codes = [(d.code, d.risk_id, d.subcontrol_id) for d in report.gate.details]
    assert codes == [
        (ReasonCode.NA_CONTRADICTED, "R11", None),
        (ReasonCode.NEW_FINDING, "R05", "R05.sc1"),
    ]
    assert report.gate.details[1].fingerprint == report.findings[0].fingerprint
    assert report.gate.reasons == tuple(d.text for d in report.gate.details)


# D15: resolution behaviour is pinned to RULES_VERSION, so a logic change without a version
# bump (and therefore without a new resolver hash) fails here.
GOLDEN = {
    "svalinn.resolver/v4": "60254d5f7fa0520c999e04b877903b5f378cc114d75e69bd2ee6210857f15323",
}

SCENARIOS: list[list[dict[str, Any]]] = [
    [record_dict()],
    [record_dict(maturity="experimental")],
    [
        record_dict("STATIC_H", "CONTROL_DETECTED"),
        record_dict("STATIC_H", "CONTROL_DETECTED", sc="R05.sc2"),
    ],
    [probe("ENFORCEMENT_OBSERVED"), record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R07", "R07.sc2")],
    [
        probe("LEAK_PARTIAL"),
        probe("NO_FAILURE", tool={"name": "svalinn-probe", "version": "0.1.0", "rule_id": "P-02"}),
    ],
    [
        record_dict(subject={"commit_sha": OLD, "sha_source": "scanned"}),
        record_dict("STATIC_H", "CONTROL_DETECTED", sc="R05.sc2"),
    ],
    [record_dict("DETECTOR", "CAPABILITY_NOT_DETECTED", "R11", None)],
    [
        record_dict("DETECTOR", "CAPABILITY_NOT_DETECTED", "R11", None),
        record_dict("STATIC_H", "CONTROL_DETECTED", "R11", "R11.sc1"),
    ],
    [record_dict("STATIC_H", "LEAK_FULL")],
    [record_dict("STATIC_H", "CONTROL_DETECTED", maturity="experimental")],
    [
        probe("NO_FAILURE"),
        record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R07", "R07.sc1", maturity="experimental"),
    ],
    [
        probe("ENFORCEMENT_OBSERVED", maturity="experimental"),
        record_dict("PROBE", "NO_FAILURE", "R07", "R07.sc2", maturity="experimental"),
    ],
]


def test_d15_resolution_behaviour_is_pinned_to_rules_version() -> None:
    outcomes = []
    for records in SCENARIOS:
        report = build_report_from(*records, commit=HEAD, allow_sha_mismatch=True)
        outcomes.append(
            [
                (r.risk_id, r.status.value, [s.status.value for s in r.subcontrols])
                for r in report.rows
                if r.assessed
            ]
        )
    version = RULES_VERSION.split(":", 1)[0]
    assert {version: digest(outcomes)} == GOLDEN, "behaviour changed: bump RULES_VERSION"


# D16: a producer marker for another commit is stale, not a current INCOMPLETE.
def test_d16_marker_for_another_commit_is_stale() -> None:
    marker = {"reason": "TIMEOUT", "tool": "semgrep", "detail": "x", "commit_sha": OLD}
    report = build_report_from(
        record_dict(), incomplete=[marker], commit=HEAD, allow_sha_mismatch=True
    )
    assert report.gate.result is GateResult.FAILED  # the finding, not INCOMPLETE
    assert report.summary.stale_markers == 1
    assert report.incomplete == ()


# D17: no current evidence is INCOMPLETE, never a pass by default.
def test_d17_empty_or_all_stale_run_is_incomplete(tmp_path: Path) -> None:
    assert build_report_from().gate.result is GateResult.INCOMPLETE
    stale_only = record_dict(subject={"commit_sha": OLD, "sha_source": "scanned"})
    assert (
        build_report_from(stale_only, commit=HEAD, allow_sha_mismatch=True).gate.result
        is GateResult.INCOMPLETE
    )
    assert _report(tmp_path, _ev(tmp_path)).exit_code == ExitCode.INCOMPLETE
