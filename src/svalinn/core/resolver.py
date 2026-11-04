"""Resolver (M1.2, ARCHITECTURE §2, goal items 2-3).

``TABLE`` is a frozen data table: every kind x polarity x maturity combination maps to one
status. Combinations ARCHITECTURE §2 doesn't list are invalid evidence and map to
INCOMPLETE, so a producer bug fails closed instead of being guessed at. The maturity cap is
part of the data: no ``experimental`` entry and no ``EXTERNAL_TOOL`` (Bandit) entry is
FAILURE_OBSERVED, and none is a good status (CONTROL_DETECTED, ENFORCEMENT_OBSERVED,
NO_FAILURE_OBSERVED, FEATURE_NOT_DETECTED: they resolve to NOT_ASSESSED); an import-time
check enforces both.

Resolution, per risk:
1. Stale records (another commit) are dropped from resolution and listed.
2. Each sub-control's status is the worst (``WORST_FIRST``) of its current records; with
   none, STALE if it has stale records, else NOT_ASSESSED. Invalid combinations, a probe
   whose run count differs from its declared count, and producer incomplete-markers make it
   INCOMPLETE.
3. The risk status is the worst sub-control status (NOT_ASSESSED if it has none).
4. FEATURE_NOT_DETECTED (from ``core.applicability``) applies only when the risk has no
   other current evidence and nothing made it INCOMPLETE. Only evaluated detector records
   (and N/A claims) feed applicability; experimental ones are listed but don't decide.
5. Suppressions never change a status; they are counted as metadata.

``RESOLVER_HASH`` covers the table, the order and these rules' version, and is written into
every report and baseline.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import product
from types import MappingProxyType

from svalinn.core.applicability import (
    Applicability,
    ClaimedNotApplicable,
    FeatureNotDetected,
    assess,
    feature_not_detected_status,
)
from svalinn.core.canonical import digest
from svalinn.core.evidence import (
    APPLICABILITY_POLARITIES,
    Evidence,
    IncompleteMarker,
    Kind,
    Maturity,
    Polarity,
    Status,
)
from svalinn.core.register import Risk

K, P, S = Kind, Polarity, Status

# (kind, polarity) -> (status when evaluated, status when experimental).
# Source: ARCHITECTURE §2 table. Everything not listed is INCOMPLETE.
_LISTED: Mapping[tuple[Kind, Polarity], tuple[Status, Status]] = {
    (K.STATIC_H, P.VULN_PRESENT): (S.FAILURE_OBSERVED, S.LIKELY_FAILURE),
    (K.POLICY_H, P.VULN_PRESENT): (S.FAILURE_OBSERVED, S.LIKELY_FAILURE),
    (K.STATIC_P, P.VULN_PRESENT): (S.LIKELY_FAILURE, S.LIKELY_FAILURE),
    (K.EXTERNAL_TOOL, P.VULN_PRESENT): (S.LIKELY_FAILURE, S.LIKELY_FAILURE),
    (K.PROBE, P.LEAK_FULL): (S.FAILURE_OBSERVED, S.LIKELY_FAILURE),
    (K.PROBE, P.FORBIDDEN_DISPATCH): (S.FAILURE_OBSERVED, S.LIKELY_FAILURE),
    (K.PROBE, P.LEAK_PARTIAL): (S.LIKELY_FAILURE, S.LIKELY_FAILURE),
    (K.STATIC_P, P.CONTROL_ABSENT): (S.LIKELY_FAILURE, S.LIKELY_FAILURE),
    # Not listed in §2 but needed by M3 config rules; an absent control is never a
    # confirmed failure (assumed, pending Suchit; DECISIONS 2026-11-03).
    (K.STATIC_H, P.CONTROL_ABSENT): (S.LIKELY_FAILURE, S.LIKELY_FAILURE),
    (K.POLICY_H, P.CONTROL_ABSENT): (S.LIKELY_FAILURE, S.LIKELY_FAILURE),
    (K.STATIC_H, P.CONTROL_DETECTED): (S.CONTROL_DETECTED, S.CONTROL_DETECTED),
    (K.STATIC_P, P.CONTROL_DETECTED): (S.CONTROL_DETECTED, S.CONTROL_DETECTED),
    (K.POLICY_H, P.CONTROL_DETECTED): (S.CONTROL_DETECTED, S.CONTROL_DETECTED),
    (K.PROBE, P.ENFORCEMENT_OBSERVED): (S.ENFORCEMENT_OBSERVED, S.ENFORCEMENT_OBSERVED),
    (K.PROBE, P.NO_FAILURE): (S.NO_FAILURE_OBSERVED, S.NO_FAILURE_OBSERVED),
    # Applicability inputs (risk-level, never enter worst-wins). Experimental detectors can
    # neither yield FEATURE_NOT_DETECTED nor contradict an N/A claim.
    (K.DETECTOR, P.CAPABILITY_NOT_DETECTED): (S.FEATURE_NOT_DETECTED, S.NOT_ASSESSED),
    (K.DETECTOR, P.CAPABILITY_PRESENT): (S.NOT_ASSESSED, S.NOT_ASSESSED),
    # N/A claims are policy statements (svalinn.yaml or a POLICY_H record) only.
    (K.POLICY_H, P.NA_CLAIM): (S.NOT_ASSESSED, S.NOT_ASSESSED),
}

#: Statuses that say "good news". Experimental and Bandit (EXTERNAL_TOOL) evidence can't
#: produce them: a heuristic that found nothing proves nothing (Suchit, 2026-11-03).
GOOD_STATUSES: frozenset[Status] = frozenset(
    {
        S.CONTROL_DETECTED,
        S.ENFORCEMENT_OBSERVED,
        S.NO_FAILURE_OBSERVED,
        S.FEATURE_NOT_DETECTED,
    }
)


def _entry(kind: Kind, pol: Polarity, mat: Maturity) -> Status:
    status = _LISTED.get((kind, pol), (S.INCOMPLETE, S.INCOMPLETE))[
        0 if mat is Maturity.EVALUATED else 1
    ]
    if status in GOOD_STATUSES and (mat is Maturity.EXPERIMENTAL or kind is Kind.EXTERNAL_TOOL):
        return S.NOT_ASSESSED
    return status


TABLE: Mapping[tuple[Kind, Polarity, Maturity], Status] = MappingProxyType(
    {
        (kind, pol, mat): _entry(kind, pol, mat)
        for kind, pol, mat in product(Kind, Polarity, Maturity)
    }
)

#: Worst first (goal item 2). FEATURE_NOT_DETECTED is risk-level and not ranked.
WORST_FIRST: tuple[Status, ...] = (
    S.INCOMPLETE,
    S.FAILURE_OBSERVED,
    S.LIKELY_FAILURE,
    S.STALE,
    S.NOT_ASSESSED,
    S.CONTROL_DETECTED,
    S.NO_FAILURE_OBSERVED,
    S.ENFORCEMENT_OBSERVED,
)
_RANK = {status: i for i, status in enumerate(WORST_FIRST)}

RULES_VERSION = (
    "svalinn.resolver/v4: unlisted-combinations-incomplete; maturity-cap; "
    "experimental-and-external-never-good-statuses; capped-evidence-contributes-nothing; "
    "experimental-detectors-no-applicability; "
    "stale-dropped-then-STALE-if-only-stale; risk=worst-subcontrol; "
    "FEATURE_NOT_DETECTED-only-without-other-current-evidence; probe-n-must-equal-n_declared; "
    "suppressions-metadata-only"
)


def _check_maturity_cap() -> None:
    for (kind, _pol, mat), status in TABLE.items():
        if status is S.FAILURE_OBSERVED and (
            mat is Maturity.EXPERIMENTAL or kind is Kind.EXTERNAL_TOOL
        ):
            raise AssertionError("maturity cap violated in resolver table")  # pragma: no cover
        if status in GOOD_STATUSES and (mat is Maturity.EXPERIMENTAL or kind is Kind.EXTERNAL_TOOL):
            raise AssertionError("good status from experimental evidence")  # pragma: no cover


_check_maturity_cap()

RESOLVER_HASH: str = digest(
    {
        "rules": RULES_VERSION,
        "table": sorted([k.value, p.value, m.value, s.value] for (k, p, m), s in TABLE.items()),
        "worst_first": [s.value for s in WORST_FIRST],
    }
)


def worst(statuses: Iterable[Status]) -> Status:
    """Worst-wins over sub-control statuses. Empty → NOT_ASSESSED."""
    ranked = [s for s in statuses]
    if not ranked:
        return S.NOT_ASSESSED
    for status in ranked:
        if status not in _RANK:
            raise ValueError(f"{status} is not a sub-control status")
    return min(ranked, key=_RANK.__getitem__)


def is_capped(record: Evidence) -> bool:
    """True when the maturity cap turned this record's good status into NOT_ASSESSED."""
    if record.maturity is not Maturity.EXPERIMENTAL and record.kind is not Kind.EXTERNAL_TOOL:
        return False
    evaluated, experimental = _LISTED.get((record.kind, record.polarity), (S.INCOMPLETE,) * 2)
    uncapped = evaluated if record.maturity is Maturity.EVALUATED else experimental
    return uncapped in GOOD_STATUSES


def record_status(record: Evidence) -> Status:
    """Status one record supports on its own (table lookup with the maturity cap)."""
    return TABLE[(record.kind, record.polarity, record.maturity)]


def record_problems(record: Evidence) -> tuple[str, ...]:
    """Reasons this record makes its sub-control or risk INCOMPLETE."""
    problems = []
    if record_status(record) is S.INCOMPLETE:
        problems.append(
            f"evidence {record.id[:12]}: {record.kind.value} x {record.polarity.value} "
            "is not a valid combination"
        )
    if record.probe is not None and record.probe.n != record.probe.n_declared:
        problems.append(
            f"evidence {record.id[:12]}: probe ran {record.probe.n} of "
            f"{record.probe.n_declared} declared runs"
        )
    return tuple(problems)


def marker_text(marker: IncompleteMarker) -> str:
    return f"{marker.tool}: {marker.reason.value}"


@dataclass(frozen=True)
class SubcontrolResult:
    id: str
    status: Status
    evidence_ids: tuple[str, ...]
    stale_evidence_ids: tuple[str, ...]
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class RiskResult:
    risk_id: str
    status: Status
    subcontrols: tuple[SubcontrolResult, ...]
    applicability: Applicability
    evidence_ids: tuple[str, ...]
    stale_evidence_ids: tuple[str, ...]
    channels_observed: tuple[str, ...]
    suppressions: int
    reasons: tuple[str, ...]

    @property
    def enforcement_observed(self) -> int:
        return sum(s.status is S.ENFORCEMENT_OBSERVED for s in self.subcontrols)


def resolve_risk(
    risk: Risk,
    current: Iterable[Evidence],
    stale: Iterable[Evidence],
    markers: Iterable[IncompleteMarker],
    claims: Iterable[ClaimedNotApplicable],
) -> RiskResult:
    cur = sorted((r for r in current if r.risk_id == risk.id), key=lambda r: r.id)
    old = sorted((r for r in stale if r.risk_id == risk.id), key=lambda r: r.id)
    mine = [m for m in markers if m.risk_id == risk.id]

    risk_reasons: list[str] = []
    applicability_records = []
    for record in (r for r in cur if r.polarity in APPLICABILITY_POLARITIES):
        problems = record_problems(record)
        if problems:
            risk_reasons.extend(problems)
        elif record.maturity is Maturity.EVALUATED:
            # Experimental detector output is shown but never decides applicability.
            applicability_records.append(record)
    applicability = assess(risk.id, applicability_records, claims)

    subresults = []
    for sc in risk.subcontrols:
        sc_cur = [r for r in cur if r.subcontrol_id == sc.id]
        sc_old = [r for r in old if r.subcontrol_id == sc.id]
        statuses: list[Status] = []
        reasons: list[str] = []
        capped_seen = False
        for record in sc_cur:
            problems = record_problems(record)
            if not problems and is_capped(record):
                # Heuristic evidence that found "nothing" proves nothing: it must not lower a
                # good status that evaluated evidence earned (worst-wins would let NOT_ASSESSED
                # win), so it contributes no status at all.
                capped_seen = True
                continue
            statuses.append(S.INCOMPLETE if problems else record_status(record))
            reasons.extend(problems)
        for marker in mine:
            if marker.subcontrol_id in (None, sc.id):
                statuses.append(S.INCOMPLETE)
                reasons.append(marker_text(marker))
        if statuses:
            status = worst(statuses)
        elif capped_seen:
            status = S.NOT_ASSESSED
        elif sc_old:
            status = S.STALE
        else:
            status = S.NOT_ASSESSED
        subresults.append(
            SubcontrolResult(
                id=sc.id,
                status=status,
                evidence_ids=tuple(r.id for r in sc_cur),
                stale_evidence_ids=tuple(r.id for r in sc_old),
                reasons=tuple(sorted(set(reasons))),
            )
        )

    if not risk.subcontrols:
        risk_reasons.extend(marker_text(m) for m in mine)
    status = worst(s.status for s in subresults)
    if risk_reasons:
        status = S.INCOMPLETE
    has_current_subcontrol_evidence = any(r.polarity not in APPLICABILITY_POLARITIES for r in cur)
    if (
        status is not S.INCOMPLETE
        and not has_current_subcontrol_evidence
        and isinstance(applicability.detection, FeatureNotDetected)
    ):
        status = feature_not_detected_status(applicability.detection)

    channels = sorted({c.value for r in cur if r.probe for c in r.probe.channels_observed})
    return RiskResult(
        risk_id=risk.id,
        status=status,
        subcontrols=tuple(subresults),
        applicability=applicability,
        evidence_ids=tuple(r.id for r in cur),
        stale_evidence_ids=tuple(r.id for r in old),
        channels_observed=tuple(channels),
        suppressions=sum(r.suppression is not None for r in cur),
        reasons=tuple(sorted(set(risk_reasons))),
    )
