"""Report assembly (goal step 6, ARCHITECTURE §2 "Report").

``build_report`` merges evidence files, checks every id against the register (unknown ids
fail closed), splits current from stale evidence, resolves all 37 risks, derives findings
and the gate, and stamps the result. The JSON form (``svalinn.report/v1``) is the source of
truth; SARIF, the terminal table and the job summary are rendered from the ``Report`` model.

Determinism (N1): everything without a natural order is sorted; the only clock value is
``generated_at``, which honours ``SOURCE_DATE_EPOCH``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from svalinn import __version__
from svalinn.core import stamp as _stamp
from svalinn.core.applicability import Config
from svalinn.core.baseline import Baseline, ToolRef, comparability_problems, fingerprint
from svalinn.core.canonical import digest, strict_loads
from svalinn.core.errors import IncompleteError, TamperedError, UsageError
from svalinn.core.evidence import (
    Capability,
    CommitSha,
    Evidence,
    EvidenceFile,
    Hex64,
    ImageDigest,
    IncompleteMarker,
    Kind,
    Polarity,
    RedactedStr,
    RiskId,
    RuleId,
    Severity,
    Status,
    SubcontrolId,
    describe_validation_error,
)
from svalinn.core.gate import Decision, GateResult, decide
from svalinn.core.register import Register
from svalinn.core.resolver import (
    RESOLVER_HASH,
    RiskResult,
    record_problems,
    record_status,
    resolve_risk,
)

REPORT_SCHEMA = _stamp.REPORT_SCHEMA
FINDING_STATUSES = frozenset({Status.FAILURE_OBSERVED, Status.LIKELY_FAILURE})
CapabilityState = Literal["present", "not_detected", "withheld"]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class SubcontrolRow(_Frozen):
    id: SubcontrolId
    title: str
    status: Status
    evidence_ids: tuple[Hex64, ...]
    stale_evidence_ids: tuple[Hex64, ...]
    reasons: tuple[str, ...]


class Flags(_Frozen):
    na_claimed: bool
    na_reason: RedactedStr | None
    na_source: str | None
    contradicted: bool
    capability: CapabilityState | None
    withheld_reasons: tuple[str, ...]


class Enforcement(_Frozen):
    observed: int
    total: int


class Row(_Frozen):
    risk_id: RiskId
    title: str
    weight: Literal[1, 2, 3] | None
    assessable: bool
    assessed: bool
    status: Status
    enforcement: Enforcement
    subcontrols: tuple[SubcontrolRow, ...]
    flags: Flags
    evidence_ids: tuple[Hex64, ...]
    stale_evidence_ids: tuple[Hex64, ...]
    channels_observed: tuple[str, ...]
    suppressions: int
    reasons: tuple[str, ...]

    @property
    def contradicted(self) -> bool:
        return self.flags.contradicted


class Finding(_Frozen):
    fingerprint: Hex64
    evidence_id: Hex64
    risk_id: RiskId
    subcontrol_id: SubcontrolId
    status: Status
    severity: Severity
    tool: str
    rule_id: RuleId
    path: str | None
    line: int | None


class EvidenceCoverage(_Frozen):
    rows_with_evidence: int
    denominator: int


class Summary(_Frozen):
    counts_by_status: dict[Status, int]
    assessed_rows: int
    evidence_coverage: EvidenceCoverage
    capability_profile: dict[Capability, CapabilityState]
    channels_observed: tuple[str, ...]
    contradictions: tuple[RiskId, ...]
    stale_evidence: tuple[Hex64, ...]
    suppressions: int


class BaselineRef(_Frozen):
    digest: Hex64
    resolver_hash: Hex64


class Gate(_Frozen):
    result: GateResult
    reasons: tuple[str, ...]
    new_findings: tuple[Hex64, ...]
    baseline: BaselineRef | None


class Subject(_Frozen):
    commit_sha: CommitSha | None
    image_digest: ImageDigest | None
    config_hash: Hex64 | None
    register_digest: Hex64
    rule_pack_digest: Hex64
    tools: tuple[ToolRef, ...]


class StampInputs(_Frozen):
    commit_sha: CommitSha | None
    config_hash: Hex64 | None
    image_digest: ImageDigest | None
    report_body_hash: Hex64
    resolver_hash: Hex64
    rule_pack_digest: Hex64
    svalinn_version: str


class Stamp(_Frozen):
    signature: Literal["unsigned"]
    inputs: StampInputs
    digest: Hex64


class Report(_Frozen):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    schema_: Literal["svalinn.report/v1"] = Field(alias="schema")
    svalinn_version: str
    generated_at: str
    subject: Subject
    resolver_hash: Hex64
    rows: Annotated[tuple[Row, ...], Field(min_length=37, max_length=37)]
    findings: tuple[Finding, ...]
    summary: Summary
    gate: Gate
    incomplete: tuple[IncompleteMarker, ...]
    evidence: tuple[Evidence, ...]
    stamp: Stamp

    def to_json_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", by_alias=True)

    def to_bytes(self) -> bytes:
        return _stamp.serialise(self.to_json_dict())

    @property
    def assessed_rows(self) -> tuple[Row, ...]:
        return tuple(r for r in self.rows if r.assessed)

    def evidence_by_id(self) -> dict[str, Evidence]:
        return {e.id: e for e in self.evidence}


def generated_at(env: Mapping[str, str] | None = None) -> str:
    """UTC timestamp, seconds precision; ``SOURCE_DATE_EPOCH`` makes it reproducible."""
    source: Mapping[str, str] = os.environ if env is None else env
    epoch = source.get("SOURCE_DATE_EPOCH")
    if epoch is not None:
        try:
            moment = datetime.fromtimestamp(int(epoch), tz=UTC)
        except (ValueError, OverflowError, OSError):
            raise UsageError("SOURCE_DATE_EPOCH must be an integer Unix time") from None
    else:
        moment = datetime.now(tz=UTC)
    return moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _merge(files: Sequence[EvidenceFile]) -> tuple[list[Evidence], list[IncompleteMarker]]:
    records: dict[str, Evidence] = {}
    markers: dict[str, IncompleteMarker] = {}
    for f in files:
        for record in f.records:
            records[record.id] = record
        for marker in f.incomplete:
            markers[digest(marker.model_dump(mode="json"))] = marker
    return (
        [records[k] for k in sorted(records)],
        [markers[k] for k in sorted(markers)],
    )


def _check_ids(
    register: Register, records: list[Evidence], markers: list[IncompleteMarker]
) -> None:
    known = {r.id: set(register.subcontrol_ids(r.id)) for r in register.risks}
    for record in records:
        if record.risk_id not in known:
            raise IncompleteError(f"evidence {record.id[:12]}: unknown risk id {record.risk_id}")
        if record.subcontrol_id is not None and record.subcontrol_id not in known[record.risk_id]:
            raise IncompleteError(
                f"evidence {record.id[:12]}: {record.risk_id} has no sub-control "
                f"{record.subcontrol_id} in the register"
            )
    for marker in markers:
        if marker.risk_id is not None and marker.risk_id not in known:
            raise IncompleteError(f"incomplete marker: unknown risk id {marker.risk_id}")
        if marker.subcontrol_id is not None and marker.subcontrol_id not in known.get(
            marker.risk_id or "", set()
        ):
            raise IncompleteError(f"incomplete marker: unknown sub-control {marker.subcontrol_id}")


def _target_commit(
    records: list[Evidence], commit: str | None, allow_sha_mismatch: bool
) -> str | None:
    shas = sorted({r.subject.commit_sha for r in records})
    if commit is not None:
        if any(s != commit for s in shas) and not allow_sha_mismatch:
            raise UsageError(
                "some evidence is for another commit; pass --allow-sha-mismatch to mark it STALE"
            )
        return commit
    if len(shas) > 1:
        raise UsageError(
            f"evidence covers {len(shas)} commits; pass --commit <sha> and --allow-sha-mismatch "
            "to mark evidence from other commits STALE"
        )
    return shas[0] if shas else None


def _row(register: Register, result: RiskResult) -> Row:
    risk = register.risk(result.risk_id)
    app = result.applicability
    titles = {s.id: s.title for s in risk.subcontrols}
    withheld = getattr(app.detection, "reasons", ())
    # Assessed = there is something to show: any evidence (current or stale), a claim,
    # or a status other than NOT_ASSESSED.
    assessed = (
        result.status is not Status.NOT_ASSESSED
        or bool(result.evidence_ids or result.stale_evidence_ids)
        or app.claim is not None
    )
    return Row(
        risk_id=risk.id,
        title=risk.title,
        weight=risk.weight,
        assessable=risk.assessable,
        assessed=assessed,
        status=result.status,
        enforcement=Enforcement(observed=result.enforcement_observed, total=len(risk.subcontrols)),
        subcontrols=tuple(
            SubcontrolRow(
                id=s.id,
                title=titles[s.id],
                status=s.status,
                evidence_ids=s.evidence_ids,
                stale_evidence_ids=s.stale_evidence_ids,
                reasons=s.reasons,
            )
            for s in result.subcontrols
        ),
        flags=Flags(
            na_claimed=app.claim is not None,
            na_reason=app.claim.reason if app.claim else None,
            na_source=app.claim.source if app.claim else None,
            contradicted=app.contradicted,
            capability=app.capability_state,  # type: ignore[arg-type]
            withheld_reasons=tuple(withheld),
        ),
        evidence_ids=result.evidence_ids,
        stale_evidence_ids=result.stale_evidence_ids,
        channels_observed=result.channels_observed,
        suppressions=result.suppressions,
        reasons=result.reasons,
    )


def _findings(current: list[Evidence]) -> tuple[Finding, ...]:
    out = []
    for record in current:
        status = record_status(record)
        if status not in FINDING_STATUSES or record_problems(record):
            continue
        if record.subcontrol_id is None:  # pragma: no cover (finding polarities always have one)
            continue
        out.append(
            Finding(
                fingerprint=fingerprint(record),
                evidence_id=record.id,
                risk_id=record.risk_id,
                subcontrol_id=record.subcontrol_id,
                status=status,
                severity=record.severity,
                tool=record.tool.name,
                rule_id=record.tool.rule_id,
                path=record.location.path if record.location else None,
                line=record.location.line if record.location else None,
            )
        )
    return tuple(sorted(out, key=lambda f: (f.fingerprint, f.evidence_id)))


def _capability_profile(current: list[Evidence]) -> dict[Capability, CapabilityState]:
    rank = {"present": 0, "withheld": 1, "not_detected": 2}
    profile: dict[Capability, CapabilityState] = {}
    for record in current:
        if record.kind is not Kind.DETECTOR or record.coverage is None:
            continue
        state: CapabilityState
        if record.polarity is Polarity.CAPABILITY_PRESENT:
            state = "present"
        elif record.polarity is Polarity.CAPABILITY_NOT_DETECTED:
            state = "not_detected" if record.coverage.complete else "withheld"
        else:
            continue
        cap = record.coverage.capability
        if cap not in profile or rank[state] < rank[profile[cap]]:
            profile[cap] = state
    return dict(sorted(profile.items()))


def _summary(rows: tuple[Row, ...], current: list[Evidence], stale: list[Evidence]) -> Summary:
    counts = {status: 0 for status in Status}
    for row in rows:
        counts[row.status] += 1
    fnd = counts[Status.FEATURE_NOT_DETECTED]
    with_evidence = sum(
        1
        for row in rows
        if row.status is not Status.FEATURE_NOT_DETECTED
        and any(s.evidence_ids for s in row.subcontrols)
    )
    return Summary(
        counts_by_status=counts,
        assessed_rows=sum(r.assessed for r in rows),
        evidence_coverage=EvidenceCoverage(
            rows_with_evidence=with_evidence, denominator=len(rows) - fnd
        ),
        capability_profile=_capability_profile(current),
        channels_observed=tuple(sorted({c for r in rows for c in r.channels_observed})),
        contradictions=tuple(r.risk_id for r in rows if r.flags.contradicted),
        stale_evidence=tuple(sorted(r.id for r in stale)),
        suppressions=sum(r.suppressions for r in rows),
    )


def tools_of(records: list[Evidence]) -> tuple[ToolRef, ...]:
    by_name: dict[str, set[tuple[str, str | None]]] = {}
    for r in records:
        by_name.setdefault(r.tool.name, set()).add((r.tool.version, r.tool.ruleset_sha))
    tools = []
    for name in sorted(by_name):
        versions = by_name[name]
        if len(versions) > 1:
            raise IncompleteError(f"tool {name} appears with several versions or rulesets")
        version, ruleset = next(iter(versions))
        tools.append(ToolRef(name=name, version=version, ruleset_sha=ruleset))
    return tuple(tools)


def build_report(
    register: Register,
    files: Sequence[EvidenceFile],
    *,
    config: Config | None = None,
    commit: str | None = None,
    allow_sha_mismatch: bool = False,
    image_digest: str | None = None,
    baseline: Baseline | None = None,
    timestamp: str | None = None,
) -> Report:
    records, markers = _merge(files)
    _check_ids(register, records, markers)
    claims = config.claims() if config is not None else ()
    for claim in claims:
        if claim.risk_id not in {r.id for r in register.risks}:
            raise IncompleteError(f"svalinn.yaml: unknown risk id {claim.risk_id}")
    target = _target_commit(records, commit, allow_sha_mismatch)
    current = [r for r in records if target is None or r.subject.commit_sha == target]
    stale = [r for r in records if target is not None and r.subject.commit_sha != target]

    results = [resolve_risk(risk, current, stale, markers, claims) for risk in register.risks]
    rows = tuple(_row(register, res) for res in results)
    findings = _findings(current)
    tools = tools_of(current)
    if baseline is not None:
        problems = comparability_problems(baseline, RESOLVER_HASH, tools)
        if problems:
            raise IncompleteError("refusing to compare with the baseline: " + "; ".join(problems))
    run_reasons = [f"{m.tool}: {m.reason.value}" for m in markers if m.risk_id is None]
    decision = decide(
        rows, run_reasons, findings, frozenset(baseline.fingerprints) if baseline else None
    )
    body = {
        "schema": REPORT_SCHEMA,
        "svalinn_version": __version__,
        "generated_at": timestamp or generated_at(),
        "subject": Subject(
            commit_sha=target,
            image_digest=image_digest,
            config_hash=config.digest if config is not None else None,
            register_digest=register.digest,
            rule_pack_digest=digest([t.model_dump(mode="json") for t in tools]),
            tools=tools,
        ).model_dump(mode="json"),
        "resolver_hash": RESOLVER_HASH,
        "rows": [r.model_dump(mode="json") for r in rows],
        "findings": [f.model_dump(mode="json") for f in findings],
        "summary": _summary(rows, current, stale).model_dump(mode="json"),
        "gate": _gate_section(decision, baseline).model_dump(mode="json"),
        "incomplete": [m.model_dump(mode="json") for m in markers],
        "evidence": [r.to_json_dict() for r in records],
    }
    body["stamp"] = _stamp.stamp_for(body)
    return Report.model_validate(body)


def _gate_section(decision: Decision, baseline: Baseline | None) -> Gate:
    ref = None
    if baseline is not None:
        ref = BaselineRef(
            digest=baseline.digest or baseline.content_digest(),
            resolver_hash=baseline.resolver_hash,
        )
    return Gate(
        result=decision.result,
        reasons=decision.reasons,
        new_findings=decision.new_findings,
        baseline=ref,
    )


def parse_report(raw: bytes, what: str = "report") -> Report:
    """Verify a report's stamp and parse it. Tampering raises TamperedError."""
    problems = _stamp.verify_report_bytes(raw)
    if problems:
        raise TamperedError(f"{what} failed verification: " + "; ".join(problems))
    try:
        return Report.model_validate(strict_loads(raw))
    except ValidationError as exc:
        raise IncompleteError(describe_validation_error(exc, what)) from None


def report_to_baseline(report: Report) -> Baseline:
    from svalinn.core.baseline import make_baseline

    return make_baseline(
        report.resolver_hash,
        report.subject.tools,
        {f.fingerprint for f in report.findings},
        report.stamp.digest,
    )


def diff(baseline: Baseline, report: Report) -> Decision:
    """Re-decide ``report``'s gate against ``baseline`` (refuses if not comparable)."""
    problems = comparability_problems(baseline, report.resolver_hash, report.subject.tools)
    if report.resolver_hash != RESOLVER_HASH:
        problems.append("report was produced by a different resolver than this svalinn")
    if problems:
        raise IncompleteError("refusing to compare with the baseline: " + "; ".join(problems))
    run_reasons = [f"{m.tool}: {m.reason.value}" for m in report.incomplete if m.risk_id is None]
    return decide(report.rows, run_reasons, report.findings, frozenset(baseline.fingerprints))
