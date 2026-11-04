"""B2 / M1.2: frozen resolver table, maturity cap, worst-wins order, resolution rules."""

from __future__ import annotations

import re
from itertools import combinations, product
from pathlib import Path
from typing import Any

import pytest
from factories import OLD, build_report_from, record_dict

from svalinn.core.canonical import digest
from svalinn.core.evidence import Kind, Maturity, Polarity, Status
from svalinn.core.gate import GateResult
from svalinn.core.resolver import RESOLVER_HASH, RULES_VERSION, TABLE, WORST_FIRST, worst

SRC = Path(__file__).resolve().parents[2] / "src"
S = Status

# Frozen enum vocabularies: adding a value must break this test and force a table review.
KINDS = ["STATIC_H", "STATIC_P", "POLICY_H", "PROBE", "DETECTOR", "EXTERNAL_TOOL"]
POLARITIES = [
    "VULN_PRESENT",
    "CONTROL_DETECTED",
    "CONTROL_ABSENT",
    "ENFORCEMENT_OBSERVED",
    "LEAK_FULL",
    "LEAK_PARTIAL",
    "FORBIDDEN_DISPATCH",
    "NO_FAILURE",
    "CAPABILITY_PRESENT",
    "CAPABILITY_NOT_DETECTED",
    "NA_CLAIM",
]
STATUSES = [
    "FAILURE_OBSERVED",
    "LIKELY_FAILURE",
    "CONTROL_DETECTED",
    "ENFORCEMENT_OBSERVED",
    "NO_FAILURE_OBSERVED",
    "FEATURE_NOT_DETECTED",
    "NOT_ASSESSED",
    "STALE",
    "INCOMPLETE",
]
# Pinned: changing the table, the order or the rules must be a conscious, reviewed change
# (it also invalidates every baseline).
PINNED_RESOLVER_HASH = "eb7855adb7d7ced5af900524b6043b4f09c8d1ed812ca826ca10361bac079ced"


# Combinations ARCHITECTURE §2 does not list, decided by the implementer and logged for
# Suchit (DECISIONS 2026-11-01 / 2026-11-03). Spelled out so a reviewer sees every reading.
INTERPRETED = {
    ("STATIC_P", "VULN_PRESENT"): "LIKELY_FAILURE (partial-confidence static <= high)",
    ("STATIC_H", "CONTROL_ABSENT"): "LIKELY_FAILURE (absent control is never confirmed)",
    ("POLICY_H", "CONTROL_ABSENT"): "LIKELY_FAILURE (absent control is never confirmed)",
    ("POLICY_H", "CONTROL_DETECTED"): "CONTROL_DETECTED",
    ("DETECTOR", "CAPABILITY_PRESENT"): "NOT_ASSESSED (applicability input only)",
    ("DETECTOR", "CAPABILITY_NOT_DETECTED"): "experimental -> NOT_ASSESSED",
    ("POLICY_H", "NA_CLAIM"): "NOT_ASSESSED; other kinds x NA_CLAIM are INCOMPLETE",
}


GOOD = {"CONTROL_DETECTED", "ENFORCEMENT_OBSERVED", "NO_FAILURE_OBSERVED", "FEATURE_NOT_DETECTED"}


def oracle(kind: str, pol: str, mat: str) -> Status:
    """Independent restatement of the ARCHITECTURE §2 table plus INTERPRETED, with the
    2026-11-03 cap: experimental and Bandit evidence never yields a good status (not derived
    from the code)."""
    status = _oracle_uncapped(kind, pol, mat)
    if status.value in GOOD and (mat == "experimental" or kind == "EXTERNAL_TOOL"):
        return S.NOT_ASSESSED
    return status


def _oracle_uncapped(kind: str, pol: str, mat: str) -> Status:
    experimental = mat == "experimental"
    if pol == "NA_CLAIM":
        return S.NOT_ASSESSED if kind == "POLICY_H" else S.INCOMPLETE
    if kind == "DETECTOR":
        if pol == "CAPABILITY_NOT_DETECTED":
            return S.NOT_ASSESSED if experimental else S.FEATURE_NOT_DETECTED
        return S.NOT_ASSESSED if pol == "CAPABILITY_PRESENT" else S.INCOMPLETE
    if pol == "VULN_PRESENT":
        if kind in ("STATIC_H", "POLICY_H"):
            return S.LIKELY_FAILURE if experimental else S.FAILURE_OBSERVED
        if kind in ("STATIC_P", "EXTERNAL_TOOL"):
            return S.LIKELY_FAILURE
    if kind == "PROBE":
        if pol in ("LEAK_FULL", "FORBIDDEN_DISPATCH"):
            return S.LIKELY_FAILURE if experimental else S.FAILURE_OBSERVED
        return {
            "LEAK_PARTIAL": S.LIKELY_FAILURE,
            "ENFORCEMENT_OBSERVED": S.ENFORCEMENT_OBSERVED,
            "NO_FAILURE": S.NO_FAILURE_OBSERVED,
        }.get(pol, S.INCOMPLETE)
    if kind in ("STATIC_H", "STATIC_P", "POLICY_H") and pol == "CONTROL_ABSENT":
        return S.LIKELY_FAILURE
    if kind in ("STATIC_H", "STATIC_P", "POLICY_H") and pol == "CONTROL_DETECTED":
        return S.CONTROL_DETECTED
    return S.INCOMPLETE


def test_vocabularies_are_frozen() -> None:
    assert [k.value for k in Kind] == KINDS
    assert [p.value for p in Polarity] == POLARITIES
    assert [m.value for m in Maturity] == ["evaluated", "experimental"]
    assert [s.value for s in Status] == STATUSES


def test_table_is_total() -> None:
    assert len(TABLE) == len(Kind) * len(Polarity) * len(Maturity) == 132
    assert set(TABLE) == set(product(Kind, Polarity, Maturity))


@pytest.mark.parametrize(
    ("kind", "pol", "mat"),
    list(product(Kind, Polarity, Maturity)),
    ids=lambda v: v.value,
)
def test_every_combination_matches_the_frozen_table(
    kind: Kind, pol: Polarity, mat: Maturity
) -> None:
    assert TABLE[(kind, pol, mat)] is oracle(kind.value, pol.value, mat.value)


def test_maturity_cap_in_the_table() -> None:
    for (kind, _pol, mat), status in TABLE.items():
        if mat is Maturity.EXPERIMENTAL or kind is Kind.EXTERNAL_TOOL:
            assert status is not S.FAILURE_OBSERVED, (kind, mat)


GOOD_STATUSES = (
    S.CONTROL_DETECTED,
    S.ENFORCEMENT_OBSERVED,
    S.NO_FAILURE_OBSERVED,
    S.FEATURE_NOT_DETECTED,
)


def test_experimental_and_bandit_never_yield_a_good_status() -> None:
    """C1 (Suchit, 2026-11-03): heuristic evidence that found nothing proves nothing."""
    for (kind, _pol, mat), status in TABLE.items():
        if mat is Maturity.EXPERIMENTAL or kind is Kind.EXTERNAL_TOOL:
            assert status not in GOOD_STATUSES, (kind, _pol, mat)
    # and the evaluated counterparts still do, so the cap is not a blanket downgrade
    assert TABLE[(Kind.PROBE, Polarity.ENFORCEMENT_OBSERVED, Maturity.EVALUATED)] is (
        S.ENFORCEMENT_OBSERVED
    )
    assert TABLE[(Kind.PROBE, Polarity.ENFORCEMENT_OBSERVED, Maturity.EXPERIMENTAL)] is (
        S.NOT_ASSESSED
    )
    assert TABLE[(Kind.STATIC_H, Polarity.CONTROL_DETECTED, Maturity.EXPERIMENTAL)] is (
        S.NOT_ASSESSED
    )
    assert TABLE[(Kind.PROBE, Polarity.NO_FAILURE, Maturity.EXPERIMENTAL)] is S.NOT_ASSESSED
    assert TABLE[(Kind.DETECTOR, Polarity.CAPABILITY_NOT_DETECTED, Maturity.EVALUATED)] is (
        S.FEATURE_NOT_DETECTED
    )
    assert TABLE[(Kind.DETECTOR, Polarity.CAPABILITY_NOT_DETECTED, Maturity.EXPERIMENTAL)] is (
        S.NOT_ASSESSED
    )


@pytest.mark.parametrize(
    "record",
    [
        record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R12", "R12.sc1", maturity="experimental"),
        record_dict("PROBE", "NO_FAILURE", "R07", "R07.sc1", maturity="experimental"),
        record_dict("STATIC_H", "CONTROL_DETECTED", maturity="experimental"),
    ],
)
def test_experimental_good_news_resolves_to_not_assessed_in_reports(
    record: dict[str, object],
) -> None:
    report = build_report_from(record)
    row = next(r for r in report.rows if r.risk_id == record["risk_id"])
    assert row.status is S.NOT_ASSESSED


@pytest.mark.parametrize(
    "record",
    [
        record_dict(maturity="experimental"),
        record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1", maturity="experimental"),
        record_dict("PROBE", "FORBIDDEN_DISPATCH", "R12", "R12.sc1", maturity="experimental"),
        record_dict("EXTERNAL_TOOL", "VULN_PRESENT", "R03", "R03.sc1"),
        record_dict("POLICY_H", "VULN_PRESENT", maturity="experimental"),
    ],
)
def test_experimental_and_bandit_never_yield_failure_observed(record: dict[str, object]) -> None:
    report = build_report_from(record)
    row = next(r for r in report.rows if r.risk_id == record["risk_id"])
    assert row.subcontrols[0].status is S.LIKELY_FAILURE
    assert all(f.status is S.LIKELY_FAILURE for f in report.findings)
    assert report.gate.result is GateResult.OK


def test_no_status_named_pass_anywhere_in_src() -> None:
    pattern = re.compile(r"\bPASS(?:ED|ES|ING)?\b")
    offenders = [
        f"{path.relative_to(SRC)}:{n}"
        for path in SRC.rglob("*.py")
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if pattern.search(line)
    ]
    assert not offenders
    assert not any("PASS" in s.value.upper() for s in Status)


def test_worst_wins_order() -> None:
    assert [s.value for s in WORST_FIRST] == [
        "FAILURE_OBSERVED",
        "INCOMPLETE",
        "LIKELY_FAILURE",
        "STALE",
        "NOT_ASSESSED",
        "CONTROL_DETECTED",
        "NO_FAILURE_OBSERVED",
        "ENFORCEMENT_OBSERVED",
    ]
    for better_idx, worse_idx in combinations(range(len(WORST_FIRST)), 2):
        worse, better = WORST_FIRST[better_idx], WORST_FIRST[worse_idx]
        assert worst([better, worse]) is worse
        assert worst([worse, better]) is worse
    assert worst([]) is S.NOT_ASSESSED
    with pytest.raises(ValueError, match="not a sub-control status"):
        worst([S.FEATURE_NOT_DETECTED])


def test_resolver_hash_covers_table_order_and_rules() -> None:
    expected = digest(
        {
            "rules": RULES_VERSION,
            "table": sorted([k.value, p.value, m.value, s.value] for (k, p, m), s in TABLE.items()),
            "worst_first": [s.value for s in WORST_FIRST],
        }
    )
    assert expected == RESOLVER_HASH
    assert RESOLVER_HASH == PINNED_RESOLVER_HASH


def _row(report: object, risk: str) -> object:
    return next(r for r in report.rows if r.risk_id == risk)  # type: ignore[attr-defined]


def test_risk_status_is_worst_subcontrol_and_shows_enforcement_count() -> None:
    enf1 = record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R12", "R12.sc1")
    enf2 = record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R12", "R12.sc2")
    one = _row(build_report_from(enf1), "R12")
    assert one.status is S.NOT_ASSESSED  # sc2 has no evidence
    assert (one.enforcement.observed, one.enforcement.total) == (1, 2)
    both = _row(build_report_from(enf1, enf2), "R12")
    assert both.status is S.ENFORCEMENT_OBSERVED
    assert both.enforcement.observed == 2
    mixed = _row(
        build_report_from(enf1, record_dict("PROBE", "LEAK_PARTIAL", "R12", "R12.sc2")), "R12"
    )
    assert mixed.status is S.LIKELY_FAILURE


def test_stale_evidence_is_dropped_and_ranked_between_likely_failure_and_not_assessed() -> None:
    stale = record_dict(subject={"commit_sha": OLD, "sha_source": "scanned"})
    fresh_ctrl = record_dict("STATIC_H", "CONTROL_DETECTED", "R05", "R05.sc2")
    report = build_report_from(
        stale, fresh_ctrl, allow_sha_mismatch=True, commit=fresh_ctrl["subject"]["commit_sha"]
    )  # type: ignore[index]
    row = _row(report, "R05")
    assert [s.status for s in row.subcontrols] == [S.STALE, S.CONTROL_DETECTED]
    assert row.status is S.STALE
    assert report.findings == ()  # the stale FAILURE never becomes a finding
    assert report.summary.stale_evidence == row.stale_evidence_ids
    fresh_fail = record_dict("STATIC_H", "VULN_PRESENT", "R05", "R05.sc2")
    row2 = _row(
        build_report_from(
            stale, fresh_fail, allow_sha_mismatch=True, commit=fresh_fail["subject"]["commit_sha"]
        ),
        "R05",
    )  # type: ignore[index]
    assert row2.status is S.FAILURE_OBSERVED


def test_invalid_combination_and_run_count_mismatch_make_subcontrol_incomplete() -> None:
    bad_combo = record_dict("STATIC_H", "LEAK_FULL")
    report = build_report_from(bad_combo)
    assert _row(report, "R05").status is S.INCOMPLETE
    assert "not a valid combination" in _row(report, "R05").subcontrols[0].reasons[0]
    assert report.gate.result is GateResult.INCOMPLETE
    short = record_dict("PROBE", "NO_FAILURE", "R07", "R07.sc1")
    short["probe"]["n"] = 7  # type: ignore[index]
    report = build_report_from(short)
    assert _row(report, "R07").status is S.INCOMPLETE
    assert "7 of 10" in _row(report, "R07").subcontrols[0].reasons[0]


def test_producer_incomplete_markers() -> None:
    risk_marker = {
        "reason": "UNINSTRUMENTED_EXECUTION",
        "tool": "svalinn-probe",
        "detail": "tool ran outside the adapter",
        "risk_id": "R12",
    }
    report = build_report_from(incomplete=[risk_marker])
    assert _row(report, "R12").status is S.INCOMPLETE
    assert all(s.status is S.INCOMPLETE for s in _row(report, "R12").subcontrols)
    run_marker = {"reason": "TIMEOUT", "tool": "semgrep", "detail": "timed out"}
    report = build_report_from(incomplete=[run_marker])
    assert report.gate.result is GateResult.INCOMPLETE
    assert any("run INCOMPLETE: semgrep: TIMEOUT" in r for r in report.gate.reasons)
    non_assessable = {"reason": "CAP_EXCEEDED", "tool": "walker", "detail": "x", "risk_id": "R02"}
    assert _row(build_report_from(incomplete=[non_assessable]), "R02").status is S.INCOMPLETE


def test_suppressions_never_change_status() -> None:
    plain = record_dict()
    suppressed = record_dict(suppression={"kind": "nosemgrep", "text": "# nosemgrep"})
    a, b = _row(build_report_from(plain), "R05"), _row(build_report_from(suppressed), "R05")
    assert a.status is b.status
    assert a.subcontrols[0].status is b.subcontrols[0].status is S.FAILURE_OBSERVED
    assert (a.suppressions, b.suppressions) == (0, 1)


def _sc(report: Any, risk: str, sc: str) -> Status:
    row = next(r for r in report.rows if r.risk_id == risk)
    return next(x.status for x in row.subcontrols if x.id == sc)


def test_capped_evidence_cannot_lower_a_good_status_earned_by_evaluated_evidence() -> None:
    """Review M-4: experimental good news contributes nothing, so adding an experimental rule
    can never change a result that evaluated evidence earned (worst-wins would otherwise let the
    capped NOT_ASSESSED win over NO_FAILURE_OBSERVED / CONTROL_DETECTED)."""
    earned = record_dict("PROBE", "NO_FAILURE", "R07", "R07.sc1")
    capped = record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R07", "R07.sc1", maturity="experimental")
    assert _sc(build_report_from(earned), "R07", "R07.sc1") is S.NO_FAILURE_OBSERVED
    assert _sc(build_report_from(earned, capped), "R07", "R07.sc1") is S.NO_FAILURE_OBSERVED
    code = record_dict("STATIC_H", "CONTROL_DETECTED", "R05", "R05.sc1")
    capped_code = record_dict(
        "STATIC_H", "CONTROL_DETECTED", "R05", "R05.sc1", maturity="experimental"
    )
    assert _sc(build_report_from(code, capped_code), "R05", "R05.sc1") is S.CONTROL_DETECTED
    # capped evidence alone is NOT_ASSESSED, and never raises anything
    assert _sc(build_report_from(capped), "R07", "R07.sc1") is S.NOT_ASSESSED
    # a failure from evaluated evidence is untouched by capped good news
    fail = record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1")
    assert _sc(build_report_from(fail, capped), "R07", "R07.sc1") is S.FAILURE_OBSERVED


# ---- M3-A carry-over (a): a confirmed failure outranks INCOMPLETE at row level ---------------


def test_failure_outranks_incomplete_with_a_flag_and_the_reasons_kept() -> None:
    leak = record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1", severity="error")
    marker = {
        "reason": "CAP_EXCEEDED",
        "tool": "svalinn-prober",
        "detail": "1 of 5 runs incomplete",
        "risk_id": "R07",
        "subcontrol_id": "R07.sc1",
    }
    report = build_report_from(leak, incomplete=[marker])
    row = _row(report, "R07")
    assert row.status is S.FAILURE_OBSERVED and row.incomplete is True
    sub = row.subcontrols[0]
    assert sub.status is S.FAILURE_OBSERVED and sub.incomplete is True
    assert any("CAP_EXCEEDED" in reason for reason in sub.reasons)
    assert len(report.findings) == 1  # the failure is still a finding
    assert (
        report.gate.result is GateResult.INCOMPLETE
    )  # any incomplete flag keeps the run INCOMPLETE
    assert any("R07 INCOMPLETE" in reason for reason in report.gate.reasons)


def test_failure_with_a_short_run_count_stays_a_failure_and_is_flagged() -> None:
    leak = record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1")
    leak["probe"]["n"] = 7  # type: ignore[index]
    row = _row(build_report_from(leak), "R07")
    assert row.status is S.FAILURE_OBSERVED and row.incomplete
    assert "7 of 10" in row.subcontrols[0].reasons[0]


def test_incomplete_still_beats_every_status_below_a_failure() -> None:
    likely = record_dict("STATIC_P", "CONTROL_ABSENT", "R05", "R05.sc1")
    marker = {
        "reason": "TIMEOUT",
        "tool": "semgrep",
        "detail": "x",
        "risk_id": "R05",
        "subcontrol_id": "R05.sc1",
    }
    row = _row(build_report_from(likely, incomplete=[marker]), "R05")
    assert row.status is S.INCOMPLETE and row.incomplete


def test_a_row_without_incomplete_contributions_is_not_flagged() -> None:
    assert _row(build_report_from(record_dict()), "R05").incomplete is False


def test_an_incomplete_run_writes_no_baseline(tmp_path: Path) -> None:
    import json

    from factories import STUB_REGISTER, evidence_file_dict
    from typer.testing import CliRunner

    from svalinn.cli import app

    leak = record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1")
    marker = {
        "reason": "CAP_EXCEEDED",
        "tool": "t",
        "detail": "x",
        "risk_id": "R07",
        "subcontrol_id": "R07.sc1",
    }
    path = tmp_path / "e.json"
    path.write_text(json.dumps(evidence_file_dict(leak, incomplete=[marker])))
    result = CliRunner().invoke(
        app,
        [
            "report",
            "--evidence",
            str(path),
            "--register",
            str(STUB_REGISTER),
            "--out",
            str(tmp_path / "o"),
        ],
    )
    assert result.exit_code == 3
    assert (tmp_path / "o" / "report.json").exists() and not (
        tmp_path / "o" / "baseline.json"
    ).exists()
