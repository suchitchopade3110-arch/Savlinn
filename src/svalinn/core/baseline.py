"""Finding fingerprints, baselines and diff (M1.7, goal step 9).

A fingerprint survives line shifts: SHA-256 over (tool name, rule or probe id, risk id,
sub-control id, repo-relative path, whitespace-normalised matched snippet), never the line
number. A baseline (``svalinn.baseline/v1``) holds only the fingerprints of *gating*
findings (verified error FAILURE_OBSERVED) from an earlier report, plus the resolver hash,
register digest and tool versions it was produced with. Storing only gating findings means a
finding that was a LIKELY_FAILURE or a warning in the baseline still fails the gate once it
becomes a verified error (a partial leak turning into a full leak, say).

``svalinn diff`` refuses to compare (INCOMPLETE, exit 3) when the resolver hash or register
digest differs, or when a tool present in both runs has a different version or ruleset hash.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from svalinn.core.canonical import digest, strict_loads
from svalinn.core.errors import IncompleteError, TamperedError
from svalinn.core.evidence import (
    Evidence,
    Hex64,
    ToolName,
    ToolVersion,
    describe_validation_error,
)

BASELINE_SCHEMA = "svalinn.baseline/v1"
FINGERPRINT_VERSION = "svalinn.fingerprint/v1"
MAX_FINGERPRINTS = 100_000


def normalise_snippet(snippet: str) -> str:
    return " ".join(snippet.split())


def fingerprint(record: Evidence) -> str:
    loc = record.location
    return digest(
        [
            FINGERPRINT_VERSION,
            record.tool.name,
            record.tool.rule_id,
            record.risk_id,
            record.subcontrol_id or "",
            loc.path if loc else "",
            normalise_snippet(loc.snippet or "") if loc else "",
        ]
    )


class ToolRef(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: ToolName
    version: ToolVersion
    ruleset_sha: Hex64 | None = None


class Baseline(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    schema_: Literal["svalinn.baseline/v1"] = Field(alias="schema", default="svalinn.baseline/v1")
    resolver_hash: Hex64
    register_digest: Hex64
    tools: Annotated[tuple[ToolRef, ...], Field(max_length=256)]
    fingerprints: Annotated[tuple[Hex64, ...], Field(max_length=MAX_FINGERPRINTS)]
    source_stamp: Hex64 | None = None
    digest: Hex64 | None = None

    @model_validator(mode="after")
    def _normalised(self) -> Self:
        if list(self.fingerprints) != sorted(set(self.fingerprints)):
            raise ValueError("fingerprints must be sorted and unique")
        if [t.name for t in self.tools] != sorted({t.name for t in self.tools}):
            raise ValueError("tools must be sorted by name and unique")
        return self

    def content_digest(self) -> str:
        return digest(self.model_dump(mode="json", by_alias=True, exclude={"digest"}))

    def sealed(self) -> Baseline:
        return self.model_copy(update={"digest": self.content_digest()})

    def to_json_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", by_alias=True)


def make_baseline(
    resolver_hash: str,
    register_digest: str,
    tools: tuple[ToolRef, ...],
    fingerprints: set[str],
    source_stamp: str,
) -> Baseline:
    return Baseline(
        resolver_hash=resolver_hash,
        register_digest=register_digest,
        tools=tuple(sorted(tools, key=lambda t: t.name)),
        fingerprints=tuple(sorted(fingerprints)),
        source_stamp=source_stamp,
    ).sealed()


def parse_baseline(data: Any, what: str = "baseline") -> Baseline:
    try:
        baseline = Baseline.model_validate(data)
    except ValidationError as exc:
        raise IncompleteError(describe_validation_error(exc, what)) from None
    if baseline.digest is None or baseline.digest != baseline.content_digest():
        raise TamperedError(f"{what}: digest does not match its content")
    return baseline


def parse_baseline_bytes(raw: bytes, what: str = "baseline") -> Baseline:
    data = strict_loads(raw)
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA:
        raise IncompleteError(f"{what}: unknown or missing schema (expected {BASELINE_SCHEMA})")
    return parse_baseline(data, what)


def comparability_problems(
    baseline: Baseline, resolver_hash: str, register_digest: str, tools: tuple[ToolRef, ...]
) -> list[str]:
    """Reasons the current run can't be compared with ``baseline`` (empty = comparable)."""
    problems = []
    if baseline.resolver_hash != resolver_hash:
        problems.append("resolver hash differs from the baseline's")
    if baseline.register_digest != register_digest:
        problems.append("risk register differs from the baseline's")
    old = {t.name: t for t in baseline.tools}
    for tool in tools:
        prev = old.get(tool.name)
        if prev is not None and (prev.version, prev.ruleset_sha) != (
            tool.version,
            tool.ruleset_sha,
        ):
            problems.append(f"tool {tool.name}: version or ruleset differs from the baseline's")
    return problems
