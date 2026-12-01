"""Report assembly (goal step 6, ARCHITECTURE §2 "Report").

``build_report`` merges evidence files, checks every id against the register (unknown ids
fail closed), splits current from stale evidence, resolves all 37 risks, derives findings
and the gate, and stamps the result. The JSON form (``svalinn.report/v2``) is the source of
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
from svalinn.core.applicability import ClaimedNotApplicable, Config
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
    Maturity,
    Polarity,
    RedactedStr,
    RiskId,
    RuleId,
    Severity,
    SkippedFiles,
    Status,
    SubcontrolId,
    describe_validation_error,
)
from svalinn.core.gate import Decision, GateResult, ReasonCode, decide, gating
from svalinn.core.linking import ToolLink, link_tools
from svalinn.core.register import Register
from svalinn.core.resolver import (
    RESOLVER_HASH,
    RiskResult,
    invalid_combination,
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
    incomplete: bool = False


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
    incomplete: bool = False  # INCOMPLETE contributions exist even when FAILURE_OBSERVED wins
    tool_links: tuple[ToolLink, ...] = ()  # report/v2: static and probe evidence per agent tool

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
    stale_markers: int
    suppressions: int


class BaselineRef(_Frozen):
    """The baseline a gate was decided against. ``known_findings`` are this run's gating
    fingerprints that the baseline already held, so the gate can be fully re-derived from the
    report alone (N1); whether the baseline itself is genuine needs ``verify --baseline``."""

    digest: Hex64
    resolver_hash: Hex64
    known_findings: tuple[Hex64, ...]


class GateDetail(_Frozen):
    code: ReasonCode
    text: str
    risk_id: RiskId | None
    subcontrol_id: SubcontrolId | None
    fingerprint: Hex64 | None


class Gate(_Frozen):
    result: GateResult
    reasons: tuple[str, ...]
    details: tuple[GateDetail, ...]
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

    schema_: Literal["svalinn.report/v2"] = Field(alias="schema")
    svalinn_version: str
    generated_at: str
    subject: Subject
    resolver_hash: Hex64
    rows: Annotated[tuple[Row, ...], Field(min_length=37, max_length=37)]
    findings: tuple[Finding, ...]
    summary: Summary
    gate: Gate
    incomplete: tuple[IncompleteMarker, ...]
    #: Files skipped on purpose because no rule could read them as found (M5-B); never silent.
    skipped_files: tuple[SkippedFiles, ...] = ()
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


def _merge_skipped(files: Sequence[EvidenceFile]) -> list[SkippedFiles]:
    """One group per category. Identical groups (the same evidence file given twice) count once;
    different groups add up their counts; the listed paths are the union (at most 1000)."""
    distinct: dict[str, SkippedFiles] = {}
    for f in files:
        for group in f.skipped:
            distinct[digest(group.model_dump(mode="json"))] = group
    paths: dict[str, set[str]] = {}
    counts: dict[str, int] = {}
    for group in distinct.values():
        paths.setdefault(group.category, set()).update(group.paths)
        counts[group.category] = counts.get(group.category, 0) + group.count
    return [
        SkippedFiles(
            category=category,
            count=counts[category],
            paths=tuple(sorted(paths[category]))[:1000],
        )
        for category in sorted(paths)
    ]


def _merge(files: Sequence[EvidenceFile]) -> tuple[list[Evidence], list[IncompleteMarker]]:
    records: dict[str, Evidence] = {}
    markers: dict[str, IncompleteMarker] = {}
    for f in files:
        for record in f.records:
            # Same id = same observation; keep the earliest so file order can't change bytes.
            prev = records.get(record.id)
            if prev is None or (record.observed_at, record.model_dump_json()) < (
                prev.observed_at,
                prev.model_dump_json(),
            ):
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
    records: list[Evidence],
    markers: list[IncompleteMarker],
    commit: str | None,
    allow_sha_mismatch: bool,
) -> str | None:
    shas = sorted(
        {r.subject.commit_sha for r in records} | {m.commit_sha for m in markers if m.commit_sha}
    )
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


def _row(register: Register, result: RiskResult, current: Sequence[Evidence] = ()) -> Row:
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
                incomplete=s.incomplete,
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
        incomplete=result.incomplete,
        tool_links=link_tools(risk.id, current),
    )


def _findings(current: list[Evidence]) -> tuple[Finding, ...]:
    out = []
    for record in current:
        status = record_status(record)
        if status not in FINDING_STATUSES or invalid_combination(record):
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
        if (
            record.kind is not Kind.DETECTOR
            or record.coverage is None
            or record.maturity is not Maturity.EVALUATED
        ):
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


def _summary(
    rows: tuple[Row, ...], current: list[Evidence], stale: list[Evidence], stale_markers: int
) -> Summary:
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
        stale_markers=stale_markers,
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
    target = _target_commit(records, markers, commit, allow_sha_mismatch)
    current = [r for r in records if target is None or r.subject.commit_sha == target]
    stale = [r for r in records if target is not None and r.subject.commit_sha != target]
    live_markers = [m for m in markers if m.commit_sha is None or m.commit_sha == target]
    image = _image_digest(current, image_digest)

    results = [resolve_risk(risk, current, stale, live_markers, claims) for risk in register.risks]
    rows = tuple(_row(register, res, current) for res in results)
    findings = _findings(current)
    tools = tools_of(current)
    if baseline is not None:
        problems = comparability_problems(baseline, RESOLVER_HASH, register.digest, tools)
        if problems:
            raise IncompleteError("refusing to compare with the baseline: " + "; ".join(problems))
    run_reasons = run_incomplete_reasons(live_markers, current)
    decision = decide(
        rows, run_reasons, findings, frozenset(baseline.fingerprints) if baseline else None
    )
    body = {
        "schema": REPORT_SCHEMA,
        "svalinn_version": __version__,
        "generated_at": timestamp or generated_at(),
        "subject": Subject(
            commit_sha=target,
            image_digest=image,
            config_hash=config.digest if config is not None else None,
            register_digest=register.digest,
            rule_pack_digest=digest([t.model_dump(mode="json") for t in tools]),
            tools=tools,
        ).model_dump(mode="json"),
        "resolver_hash": RESOLVER_HASH,
        "rows": [r.model_dump(mode="json") for r in rows],
        "findings": [f.model_dump(mode="json") for f in findings],
        "summary": _summary(rows, current, stale, len(markers) - len(live_markers)).model_dump(
            mode="json"
        ),
        "gate": _gate_section(decision, _baseline_ref(baseline, findings)).model_dump(mode="json"),
        "incomplete": [m.model_dump(mode="json") for m in live_markers],
        "skipped_files": [g.model_dump(mode="json") for g in _merge_skipped(files)],
        "evidence": [r.to_json_dict() for r in records],
    }
    body["stamp"] = _stamp.stamp_for(body)
    return Report.model_validate(body)


NO_CURRENT_EVIDENCE = "no current evidence: nothing was assessed"


def run_incomplete_reasons(
    markers: Sequence[IncompleteMarker], current: Sequence[Evidence]
) -> list[str]:
    """Run-level INCOMPLETE reasons: producer markers without a risk, or no evidence at all.

    An empty or all-stale run is INCOMPLETE rather than OK: a mis-wired CI step that feeds no
    evidence must never pass by default (N4).
    """
    reasons = [f"{m.tool}: {m.reason.value}" for m in markers if m.risk_id is None]
    if not current and not markers:
        reasons.append(NO_CURRENT_EVIDENCE)
    return reasons


def _image_digest(current: list[Evidence], cli_value: str | None) -> str | None:
    seen = sorted({r.subject.image_digest for r in current if r.subject.image_digest})
    if cli_value is not None:
        if seen and seen != [cli_value]:
            raise UsageError("--image-digest disagrees with the image digest in the evidence")
        return cli_value
    if len(seen) > 1:
        raise IncompleteError("current evidence names several scanner image digests")
    return seen[0] if seen else None


def _baseline_ref(baseline: Baseline | None, findings: Sequence[Finding]) -> BaselineRef | None:
    if baseline is None:
        return None
    gating_fps = {f.fingerprint for f in findings if gating(f)}
    return BaselineRef(
        digest=baseline.digest or baseline.content_digest(),
        resolver_hash=baseline.resolver_hash,
        known_findings=tuple(sorted(gating_fps & set(baseline.fingerprints))),
    )


def _gate_section(decision: Decision, ref: BaselineRef | None) -> Gate:
    return Gate(
        result=decision.result,
        reasons=decision.reasons,
        details=tuple(
            GateDetail(
                code=d.code,
                text=d.text,
                risk_id=d.risk_id,
                subcontrol_id=d.subcontrol_id,
                fingerprint=d.fingerprint,
            )
            for d in decision.details
        ),
        new_findings=decision.new_findings,
        baseline=ref,
    )


def _register_from_rows(report: Report) -> Register:
    """The parts of the register resolution needs, rebuilt from the report's own rows."""
    return Register.model_validate(
        {
            "schema": "svalinn.register/v1",
            "risks": [
                {
                    "id": r.risk_id,
                    "title": r.title,
                    "weight": r.weight,
                    "assessable": r.assessable,
                    "subcontrols": [{"id": s.id, "title": s.title} for s in r.subcontrols],
                }
                for r in report.rows
            ],
        }
    )


def consistency_problems(report: Report) -> list[str]:
    """Re-derive everything from the embedded evidence; any difference is a problem (S2).

    A report whose rows, findings or gate were edited and re-stamped no longer verifies. A
    forgery that also rewrites the evidence is still possible: the stamp is unsigned
    (integrity, not authenticity; signing is v0.2).
    """
    if report.resolver_hash != RESOLVER_HASH:
        return ["report was produced by a different resolver; it can't be re-checked here"]
    problems: list[str] = []
    try:
        register = _register_from_rows(report)
    except ValidationError:
        return ["rows do not form a valid register"]
    stale_ids = set(report.summary.stale_evidence)
    current = [e for e in report.evidence if e.id not in stale_ids]
    stale = [e for e in report.evidence if e.id in stale_ids]
    target = report.subject.commit_sha
    if any(e.subject.commit_sha != target for e in current) or any(
        e.subject.commit_sha == target for e in stale
    ):
        problems.append("stale/current split does not match the evidence commits")
    claims = [
        ClaimedNotApplicable(r.risk_id, r.flags.na_reason or "", "svalinn.yaml")
        for r in report.rows
        if r.flags.na_claimed and r.flags.na_source == "svalinn.yaml"
    ]
    markers = list(report.incomplete)
    rows = tuple(
        _row(register, resolve_risk(risk, current, stale, markers, claims), current)
        for risk in register.risks
    )
    if rows != report.rows:
        changed = [a.risk_id for a, b in zip(rows, report.rows, strict=True) if a != b]
        problems.append("rows do not follow from the evidence: " + ", ".join(changed[:10]))
    findings = _findings(current)
    if findings != report.findings:
        problems.append("findings do not follow from the evidence")
    if _summary(rows, current, stale, report.summary.stale_markers) != report.summary:
        problems.append("summary does not follow from the rows and evidence")
    try:
        tools = tools_of(current)
    except IncompleteError:
        tools = ()
        problems.append("evidence names one tool with several versions")
    if tools != report.subject.tools or report.subject.rule_pack_digest != digest(
        [t.model_dump(mode="json") for t in tools]
    ):
        problems.append("tools or rule-pack digest do not follow from the evidence")
    if report.subject.image_digest is not None and any(
        e.subject.image_digest not in (None, report.subject.image_digest) for e in current
    ):
        problems.append("image digest disagrees with the evidence")
    problems.extend(_gate_problems(report, rows, findings, current))
    return problems


def _gate_problems(
    report: Report, rows: tuple[Row, ...], findings: tuple[Finding, ...], current: list[Evidence]
) -> list[str]:
    ref = report.gate.baseline
    known = frozenset(ref.known_findings) if ref is not None else None
    problems = []
    if known is not None and not known <= {f.fingerprint for f in findings if gating(f)}:
        problems.append("baseline lists known findings that are not gating findings of this run")
    expected = _gate_section(
        decide(rows, run_incomplete_reasons(report.incomplete, current), findings, known), ref
    )
    if report.gate != expected:
        problems.append("gate does not follow from the evidence")
    return problems


def baseline_problems(report: Report, baseline: Baseline) -> list[str]:
    """Check that ``report`` was gated against ``baseline`` (``svalinn verify --baseline``)."""
    ref = report.gate.baseline
    if ref is None:
        return ["the report was not gated against a baseline"]
    problems = []
    if ref.digest != (baseline.digest or baseline.content_digest()):
        problems.append("the report was gated against a different baseline")
    if ref.resolver_hash != baseline.resolver_hash:
        problems.append("baseline resolver hash differs")
    if not set(ref.known_findings) <= set(baseline.fingerprints):
        problems.append("known findings are not in the baseline")
    return problems


def verify_report(raw: bytes) -> list[str]:
    """Integrity (stamp, canonical form), schema and consistency problems of a report file."""
    problems = _stamp.verify_report_bytes(raw)
    if problems:
        return problems
    try:
        report = Report.model_validate(strict_loads(raw))
    except ValidationError as exc:
        return [describe_validation_error(exc, "report")]
    except IncompleteError as exc:
        return [str(exc)]
    return consistency_problems(report)


def parse_report(raw: bytes, what: str = "report") -> Report:
    """Verify a report (stamp, schema, consistency) and parse it. Failure: TamperedError."""
    problems = verify_report(raw)
    if problems:
        raise TamperedError(f"{what} failed verification: " + "; ".join(problems))
    return Report.model_validate(strict_loads(raw))


def report_to_baseline(report: Report) -> Baseline:
    from svalinn.core.baseline import make_baseline

    return make_baseline(
        report.resolver_hash,
        report.subject.register_digest,
        report.subject.tools,
        {f.fingerprint for f in report.findings if gating(f)},
        report.stamp.digest,
    )


def diff(baseline: Baseline, report: Report) -> Decision:
    """Re-decide ``report``'s gate against ``baseline`` (refuses if not comparable)."""
    problems = comparability_problems(
        baseline, report.resolver_hash, report.subject.register_digest, report.subject.tools
    )
    if report.resolver_hash != RESOLVER_HASH:
        problems.append("report was produced by a different resolver than this svalinn")
    if problems:
        raise IncompleteError("refusing to compare with the baseline: " + "; ".join(problems))
    current = [e for e in report.evidence if e.id not in set(report.summary.stale_evidence)]
    run_reasons = run_incomplete_reasons(report.incomplete, current)
    return decide(report.rows, run_reasons, report.findings, frozenset(baseline.fingerprints))
