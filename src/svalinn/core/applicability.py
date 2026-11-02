"""Applicability (M1.3, ARCHITECTURE §2-3, REQUIREMENTS F3).

Two different things must never be confused:

- ``ClaimedNotApplicable``: the user *says* a risk doesn't apply (``svalinn.yaml`` or an
  NA_CLAIM record). It is only ever reported as "N/A claimed"; the risk stays NOT_ASSESSED
  unless evidence says more.
- ``FeatureNotDetected``: a capability detector parsed every relevant path and saw neither
  the feature nor any dynamic loading that could hide it. Only this can yield
  FEATURE_NOT_DETECTED, and only through ``feature_not_detected_status`` (which accepts
  nothing else). Its constructor re-checks the evidence, so it can't be built from a claim.

If the detector saw dynamic loading (``importlib``, ``__import__``, entry points, plugin
loaders, env-driven provider selection), unparsed relevant paths, or incomplete coverage,
the result is ``Withheld`` and the risk stays NOT_ASSESSED. A detector that finds the
capability despite an N/A claim makes the claim *contradicted*: a row flag and a gate
reason, not a status.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from svalinn.core.canonical import digest, read_capped
from svalinn.core.errors import IncompleteError
from svalinn.core.evidence import (
    Evidence,
    Kind,
    Polarity,
    RedactedStr,
    RiskId,
    Status,
    describe_validation_error,
)
from svalinn.core.register import safe_yaml_load

CONFIG_SCHEMA = "svalinn.config/v1"
MAX_CONFIG_BYTES = 256 * 1024


@dataclass(frozen=True)
class ClaimedNotApplicable:
    risk_id: str
    reason: str
    source: str  # "svalinn.yaml" or "evidence:<id>"


@dataclass(frozen=True)
class FeatureNotDetected:
    risk_id: str
    evidence: tuple[Evidence, ...]

    def __post_init__(self) -> None:
        if not self.evidence:
            raise ValueError("FeatureNotDetected needs detector evidence")
        for record in self.evidence:
            if (
                record.risk_id != self.risk_id
                or record.kind is not Kind.DETECTOR
                or record.polarity is not Polarity.CAPABILITY_NOT_DETECTED
                or record.coverage is None
                or not record.coverage.complete
            ):
                raise ValueError(
                    "FeatureNotDetected needs complete CAPABILITY_NOT_DETECTED evidence"
                )

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return tuple(sorted(r.id for r in self.evidence))


@dataclass(frozen=True)
class Withheld:
    risk_id: str
    reasons: tuple[str, ...]
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True)
class CapabilityPresent:
    risk_id: str
    evidence_ids: tuple[str, ...]


Detection = FeatureNotDetected | Withheld | CapabilityPresent


@dataclass(frozen=True)
class Applicability:
    risk_id: str
    detection: Detection | None
    claim: ClaimedNotApplicable | None

    @property
    def contradicted(self) -> bool:
        return self.claim is not None and isinstance(self.detection, CapabilityPresent)

    @property
    def capability_state(self) -> str | None:
        if isinstance(self.detection, CapabilityPresent):
            return "present"
        if isinstance(self.detection, Withheld):
            return "withheld"
        if isinstance(self.detection, FeatureNotDetected):
            return "not_detected"
        return None


def feature_not_detected_status(result: FeatureNotDetected) -> Literal[Status.FEATURE_NOT_DETECTED]:
    """The only path to FEATURE_NOT_DETECTED. Accepts detector results, never claims."""
    if not isinstance(result, FeatureNotDetected):  # runtime guard behind the type
        raise TypeError("FEATURE_NOT_DETECTED needs a FeatureNotDetected result")
    return Status.FEATURE_NOT_DETECTED


def _withhold_reasons(record: Evidence) -> list[str]:
    cov = record.coverage
    if cov is None:
        return ["no coverage"]
    reasons = [f"dynamic loading: {loader.value}" for loader in cov.dynamic_loaders]
    if cov.dynamic_loading_seen and not cov.dynamic_loaders:
        reasons.append("dynamic loading seen")
    if cov.unparsed_relevant_paths:
        reasons.append(f"{len(cov.unparsed_relevant_paths)} relevant path(s) not parsed")
    if cov.paths_parsed < cov.paths_total:
        reasons.append(f"parsed {cov.paths_parsed} of {cov.paths_total} paths")
    return reasons


def assess(
    risk_id: str, records: Iterable[Evidence], claims: Iterable[ClaimedNotApplicable]
) -> Applicability:
    """Combine current applicability evidence and N/A claims for one risk.

    ``records`` must already be filtered to current (non-stale) DETECTOR / NA_CLAIM records
    whose kind x polarity is valid; the resolver does that.
    """
    present: list[str] = []
    not_detected: list[Evidence] = []
    claim_list = [c for c in claims if c.risk_id == risk_id]
    for record in records:
        if record.risk_id != risk_id:
            continue
        if record.polarity is Polarity.CAPABILITY_PRESENT:
            present.append(record.id)
        elif record.polarity is Polarity.CAPABILITY_NOT_DETECTED:
            not_detected.append(record)
        elif record.polarity is Polarity.NA_CLAIM:
            claim_list.append(
                ClaimedNotApplicable(risk_id, record.message, f"evidence:{record.id}")
            )

    detection: Detection | None = None
    if present:
        detection = CapabilityPresent(risk_id, tuple(sorted(present)))
    elif not_detected:
        reasons = sorted({r for rec in not_detected for r in _withhold_reasons(rec)})
        ids = tuple(sorted(r.id for r in not_detected))
        if reasons:
            detection = Withheld(risk_id, tuple(reasons), ids)
        else:
            detection = FeatureNotDetected(risk_id, tuple(sorted(not_detected, key=lambda r: r.id)))
    claim = min(claim_list, key=lambda c: (c.source, c.reason)) if claim_list else None
    return Applicability(risk_id, detection, claim)


# ---------- svalinn.yaml ----------


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class NAClaimConfig(_Frozen):
    risk: RiskId
    reason: Annotated[RedactedStr, Field(min_length=1, max_length=500)]


class Config(_Frozen):
    schema_: Literal["svalinn.config/v1"] = Field(alias="schema")
    not_applicable: Annotated[tuple[NAClaimConfig, ...], Field(max_length=37)] = ()

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    @property
    def digest(self) -> str:
        return digest(self.model_dump(mode="json", by_alias=True))

    def claims(self) -> tuple[ClaimedNotApplicable, ...]:
        risks = [c.risk for c in self.not_applicable]
        if len(set(risks)) != len(risks):
            raise IncompleteError("svalinn.yaml lists a risk twice under not_applicable")
        return tuple(
            ClaimedNotApplicable(c.risk, c.reason, "svalinn.yaml")
            for c in sorted(self.not_applicable, key=lambda c: c.risk)
        )


def parse_config(raw: bytes, what: str = "svalinn.yaml") -> Config:
    if len(raw) > MAX_CONFIG_BYTES:
        raise IncompleteError(f"{what} exceeds {MAX_CONFIG_BYTES} bytes")
    data = safe_yaml_load(raw, what)
    if not isinstance(data, dict) or data.get("schema") != CONFIG_SCHEMA:
        raise IncompleteError(f"{what}: unknown or missing schema (expected {CONFIG_SCHEMA})")
    try:
        config = Config.model_validate(data)
    except ValidationError as exc:
        raise IncompleteError(describe_validation_error(exc, what)) from None
    config.claims()  # duplicate check
    return config


def load_config(path: Path) -> Config:
    return parse_config(read_capped(path, MAX_CONFIG_BYTES, "config"), f"config {path.name}")
