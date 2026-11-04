"""CI gate (M1.7, REQUIREMENTS "Severity and gate", goal item 7).

The gate fails on:
(a) a **new** (not in the baseline) verified ``error``-severity FAILURE_OBSERVED finding,
    whatever the risk weight, so an R07 (weight 1) leak fails;
(b) a contradicted N/A claim;
(c) INCOMPLETE anywhere (a row, or a run-level producer marker).

INCOMPLETE wins over a gate failure: exit 3, not 1. LIKELY_FAILURE (experimental rules,
Bandit, partial leaks) never fails the gate.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from svalinn.core.evidence import Severity, Status
from svalinn.exitcodes import ExitCode


class GateResult(StrEnum):
    OK = "ok"
    FAILED = "failed"
    INCOMPLETE = "incomplete"


class FindingLike(Protocol):
    @property
    def fingerprint(self) -> str: ...
    @property
    def status(self) -> Status: ...
    @property
    def severity(self) -> Severity: ...
    @property
    def risk_id(self) -> str: ...
    @property
    def subcontrol_id(self) -> str: ...


class RowLike(Protocol):
    @property
    def risk_id(self) -> str: ...
    @property
    def status(self) -> Status: ...
    @property
    def reasons(self) -> tuple[str, ...]: ...
    @property
    def contradicted(self) -> bool: ...
    @property
    def incomplete(self) -> bool: ...


class ReasonCode(StrEnum):
    RUN_INCOMPLETE = "RUN_INCOMPLETE"
    ROW_INCOMPLETE = "ROW_INCOMPLETE"
    NA_CONTRADICTED = "NA_CONTRADICTED"
    NEW_FINDING = "NEW_FINDING"


@dataclass(frozen=True)
class GateReason:
    """Structured reason, so CI integrations never have to parse prose (``text``)."""

    code: ReasonCode
    text: str
    risk_id: str | None = None
    subcontrol_id: str | None = None
    fingerprint: str | None = None


@dataclass(frozen=True)
class Decision:
    result: GateResult
    details: tuple[GateReason, ...]
    new_findings: tuple[str, ...]

    @property
    def reasons(self) -> tuple[str, ...]:
        return tuple(d.text for d in self.details)

    @property
    def exit_code(self) -> ExitCode:
        return exit_code(self.result)


def exit_code(result: GateResult) -> ExitCode:
    return {
        GateResult.OK: ExitCode.OK,
        GateResult.FAILED: ExitCode.GATE_FAILED,
        GateResult.INCOMPLETE: ExitCode.INCOMPLETE,
    }[result]


def gating(finding: FindingLike) -> bool:
    """A verified error finding: the only kind that can fail the gate."""
    return finding.status is Status.FAILURE_OBSERVED and finding.severity is Severity.ERROR


def decide(
    rows: Iterable[RowLike],
    run_incomplete: Iterable[str],
    findings: Sequence[FindingLike],
    baseline_fingerprints: frozenset[str] | None,
) -> Decision:
    """Decide the gate. ``baseline_fingerprints=None`` means no baseline: all findings are new."""
    known = baseline_fingerprints or frozenset()
    incomplete = [
        GateReason(ReasonCode.RUN_INCOMPLETE, f"run INCOMPLETE: {reason}")
        for reason in sorted(set(run_incomplete))
    ]
    failed: list[GateReason] = []
    for row in sorted(rows, key=lambda r: r.risk_id):
        if row.status is Status.INCOMPLETE or row.incomplete:
            detail = "; ".join(row.reasons) if row.reasons else "see sub-controls"
            incomplete.append(
                GateReason(
                    ReasonCode.ROW_INCOMPLETE,
                    f"{row.risk_id} INCOMPLETE: {detail}",
                    risk_id=row.risk_id,
                )
            )
        if row.contradicted:
            failed.append(
                GateReason(
                    ReasonCode.NA_CONTRADICTED,
                    f"{row.risk_id}: N/A claimed but the capability was detected",
                    risk_id=row.risk_id,
                )
            )
    new = sorted(
        {
            (f.fingerprint, f.risk_id, f.subcontrol_id)
            for f in findings
            if gating(f) and f.fingerprint not in known
        },
        key=lambda t: (t[1], t[2], t[0]),
    )
    failed.extend(
        GateReason(
            ReasonCode.NEW_FINDING,
            f"{risk}/{sc}: new verified error finding {fp[:12]}",
            risk_id=risk,
            subcontrol_id=sc,
            fingerprint=fp,
        )
        for fp, risk, sc in new
    )
    if incomplete:
        result = GateResult.INCOMPLETE
    elif failed:
        result = GateResult.FAILED
    else:
        result = GateResult.OK
    return Decision(result, tuple(incomplete + failed), tuple(sorted({t[0] for t in new})))
