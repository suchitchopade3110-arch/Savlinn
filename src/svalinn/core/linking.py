"""Static <-> probe linking (M3.6, M3.8): group the evidence about one agent tool.

A static finding about a tool (an execution-capable tool, the approval gate bound to it) and a
probe result about the same tool (a forbidden-tool probe) carry the tool's name in
``Evidence.agent_tools``. This module groups them by ``(risk, tool name)`` so a report row can
show "control detected" (static) next to "enforcement observed" (probe) for the same tool, with
the repository-relative definition site where the static side has one.

**Linking never changes a status.** It reads each record's own status from the resolver
(``record_status``) and never feeds anything back: the row statuses, the findings, the gate
and the summary are computed from the evidence exactly as before. A property test over the
resolver goldens checks that stripping every tool name leaves them identical. Linking is
``report/v2``'s only addition (DECISIONS 2026-11-04).

A name that is defined at more than one site is marked ``ambiguous``: the probe saw a tool
called ``run`` and can't say which definition it was.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from svalinn.core.evidence import AgentToolName, Evidence, Hex64, Kind, Polarity, Status
from svalinn.core.resolver import invalid_combination, is_capped, record_status, worst

StaticLabel = Literal["control detected", "approval not detected", "no static evidence"]
ProbeLabel = Literal[
    "enforcement observed", "failure observed", "no failure observed", "not probed"
]
MAX_SITES = 16

_STATIC_KINDS = frozenset({Kind.STATIC_H, Kind.STATIC_P, Kind.POLICY_H, Kind.EXTERNAL_TOOL})
_STATIC_LABEL: dict[Polarity, StaticLabel] = {
    Polarity.CONTROL_ABSENT: "approval not detected",
    Polarity.CONTROL_DETECTED: "control detected",
}
_PROBE_LABEL: dict[Polarity, ProbeLabel] = {
    Polarity.FORBIDDEN_DISPATCH: "failure observed",
    Polarity.LEAK_FULL: "failure observed",
    Polarity.LEAK_PARTIAL: "failure observed",
    Polarity.ENFORCEMENT_OBSERVED: "enforcement observed",
    Polarity.NO_FAILURE: "no failure observed",
}


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Site(_Frozen):
    path: str
    line: int | None


class StaticSide(_Frozen):
    label: StaticLabel
    status: Status | None  # the worst status of the records on this side, as the resolver set it
    capped: bool  # a status the experimental cap held back from CONTROL_DETECTED
    evidence_ids: tuple[Hex64, ...]


class ProbeSide(_Frozen):
    label: ProbeLabel
    status: Status | None
    capped: bool
    evidence_ids: tuple[Hex64, ...]


class ToolLink(_Frozen):
    tool: AgentToolName
    sites: Annotated[tuple[Site, ...], Field(max_length=MAX_SITES)]
    ambiguous: bool
    static: StaticSide
    probe: ProbeSide


def _worst_record(records: Sequence[Evidence]) -> Evidence:
    statuses = {r.id: record_status(r) for r in records}
    top = worst(statuses.values())
    # stable choice among records with the worst status: the lowest id
    return min((r for r in records if statuses[r.id] is top), key=lambda r: r.id)


def link_tools(risk_id: str, records: Sequence[Evidence]) -> tuple[ToolLink, ...]:
    """The tools of one risk that evidence names, each with its static and probe sides."""
    by_tool: dict[str, list[Evidence]] = {}
    for record in records:
        if record.risk_id != risk_id or not record.agent_tools or invalid_combination(record):
            continue
        for name in record.agent_tools:
            by_tool.setdefault(name, []).append(record)
    links = []
    for name in sorted(by_tool):
        group = by_tool[name]
        static = [r for r in group if r.kind in _STATIC_KINDS]
        probe = [r for r in group if r.kind is Kind.PROBE]
        # definition sites: where the static rule found the tool itself (not the gate's site)
        sites = sorted(
            {
                (r.location.path, r.location.line or 0)
                for r in static
                if r.location is not None and r.polarity is Polarity.VULN_PRESENT
            }
        )[:MAX_SITES]
        paths = {path for path, _ in sites}
        links.append(
            ToolLink(
                tool=name,
                sites=tuple(Site(path=p, line=ln or None) for p, ln in sites),
                ambiguous=len(paths) > 1,
                static=_static_side(static),
                probe=_probe_side(probe),
            )
        )
    return tuple(links)


def _static_side(records: list[Evidence]) -> StaticSide:
    gates = [r for r in records if r.polarity in _STATIC_LABEL]
    if not records:
        return StaticSide(label="no static evidence", status=None, capped=False, evidence_ids=())
    label: StaticLabel = "no static evidence"
    if gates:
        label = _STATIC_LABEL[_worst_record(gates).polarity]
    top = _worst_record(records)
    return StaticSide(
        label=label,
        status=record_status(top),
        capped=is_capped(top),
        evidence_ids=tuple(sorted(r.id for r in records)),
    )


def _probe_side(records: list[Evidence]) -> ProbeSide:
    if not records:
        return ProbeSide(label="not probed", status=None, capped=False, evidence_ids=())
    top = _worst_record(records)
    return ProbeSide(
        label=_PROBE_LABEL.get(top.polarity, "not probed"),
        status=record_status(top),
        capped=is_capped(top),
        evidence_ids=tuple(sorted(r.id for r in records)),
    )
