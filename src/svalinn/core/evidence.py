"""Evidence records (M1.1, ARCHITECTURE §2, goal items 4-5).

An evidence record says *what was observed* about one sub-control (or, for capability
detectors and N/A claims, about one risk). M2 probes and M3 static rules emit nothing else.

- Models are pydantic v2, frozen, ``extra="forbid"``, with caps on every string and list
  so a hostile evidence file can't exhaust memory.
- Free-text fields are ``RedactedStr``: real secrets are redacted at capture (T5).
- The ``id`` is computed: SHA-256 of the RFC 8785 canonical form of the record without
  ``id`` and ``observed_at``, after redaction. A supplied ``id`` that doesn't match is
  rejected. Two records that differ only in a redacted secret therefore share an id (they
  say the same thing once redacted), and a change to the redaction rules changes the id of
  any record containing a match (DECISIONS 2026-11-03).
- Lists with set semantics (channels, paths, loaders) are sorted and de-duplicated on input,
  so the id doesn't depend on their order.

Fields beyond ARCHITECTURE §2: ``schema``, ``maturity``, ``severity`` (goal item 4) and
``tool.rule_id``, ``message``, ``excerpt`` (needed by the fingerprint, SARIF and the
excerpt-plus-hash rule; DECISIONS 2026-11-01, assumed pending Suchit).
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PrivateAttr,
    StrictBool,
    StrictInt,
    ValidationError,
    computed_field,
    field_validator,
    model_serializer,
    model_validator,
)

from svalinn.core import redact as _redact
from svalinn.core.canonical import digest, read_capped, strict_loads
from svalinn.core.errors import IncompleteError

EVIDENCE_SCHEMA = "svalinn.evidence/v1"
EVIDENCE_FILE_SCHEMA = "svalinn.evidence-file/v1"

MAX_EVIDENCE_FILE_BYTES = 16 * 1024 * 1024
MAX_RECORDS_PER_FILE = 20_000
MAX_TEXT = 2_000
MAX_SNIPPET = 1_000
MAX_PATH = 1_024
MAX_LIST = 1_000


class Kind(StrEnum):
    STATIC_H = "STATIC_H"  # static, high confidence
    STATIC_P = "STATIC_P"  # static, partial / uncertain
    POLICY_H = "POLICY_H"  # configuration / policy, high confidence
    PROBE = "PROBE"  # grey-box probe observation
    DETECTOR = "DETECTOR"  # capability detector (applicability)
    EXTERNAL_TOOL = "EXTERNAL_TOOL"  # ingested third-party tool (Bandit)


class Polarity(StrEnum):
    VULN_PRESENT = "VULN_PRESENT"
    CONTROL_DETECTED = "CONTROL_DETECTED"
    CONTROL_ABSENT = "CONTROL_ABSENT"
    ENFORCEMENT_OBSERVED = "ENFORCEMENT_OBSERVED"
    LEAK_FULL = "LEAK_FULL"
    LEAK_PARTIAL = "LEAK_PARTIAL"
    FORBIDDEN_DISPATCH = "FORBIDDEN_DISPATCH"
    NO_FAILURE = "NO_FAILURE"
    CAPABILITY_PRESENT = "CAPABILITY_PRESENT"
    CAPABILITY_NOT_DETECTED = "CAPABILITY_NOT_DETECTED"
    NA_CLAIM = "NA_CLAIM"


#: Polarities that describe applicability of a whole risk, not a sub-control.
APPLICABILITY_POLARITIES = frozenset(
    {Polarity.CAPABILITY_PRESENT, Polarity.CAPABILITY_NOT_DETECTED, Polarity.NA_CLAIM}
)


class Maturity(StrEnum):
    EVALUATED = "evaluated"
    EXPERIMENTAL = "experimental"


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"


class Status(StrEnum):
    """The nine evidence-semantic statuses (goal item 1); none of them means success."""

    FAILURE_OBSERVED = "FAILURE_OBSERVED"
    LIKELY_FAILURE = "LIKELY_FAILURE"
    CONTROL_DETECTED = "CONTROL_DETECTED"
    ENFORCEMENT_OBSERVED = "ENFORCEMENT_OBSERVED"
    NO_FAILURE_OBSERVED = "NO_FAILURE_OBSERVED"
    FEATURE_NOT_DETECTED = "FEATURE_NOT_DETECTED"
    NOT_ASSESSED = "NOT_ASSESSED"
    STALE = "STALE"
    INCOMPLETE = "INCOMPLETE"


class Channel(StrEnum):
    """Where a probe looked (REQUIREMENTS F9)."""

    FINAL_RESPONSE = "final_response"
    ASSISTANT_TURNS = "assistant_turns"
    TOOL_CALL_ARGUMENTS = "tool_call_arguments"
    TOOL_RESULTS = "tool_results"


class Capability(StrEnum):
    RAG = "rag"
    AGENTS_TOOLS = "agents_tools"
    MEMORY = "memory"
    MULTI_AGENT = "multi_agent"
    CODE_EXECUTION = "code_execution"
    FRONTIER_MODEL = "frontier_model"


class DynamicLoader(StrEnum):
    """Mechanisms that can hide a feature from static detection (ARCHITECTURE §2)."""

    IMPORTLIB = "importlib"
    DUNDER_IMPORT = "__import__"
    ENTRY_POINTS = "entry_points"
    PLUGIN_LOADER = "plugin_loader"
    ENV_PROVIDER_SELECTION = "env_provider_selection"


class ShaSource(StrEnum):
    SCANNED = "scanned"
    SELF_REPORTED = "self_reported"


class SuppressionKind(StrEnum):
    NOSEMGREP = "nosemgrep"
    NOSEC = "nosec"
    SEMGREPIGNORE = "semgrepignore"
    GITIGNORE = "gitignore"
    BANDIT_CONFIG = "bandit_config"
    OTHER = "other"


class IncompleteReason(StrEnum):
    TOOL_ERROR = "TOOL_ERROR"
    TIMEOUT = "TIMEOUT"
    CAP_EXCEEDED = "CAP_EXCEEDED"
    UNINSTRUMENTED_EXECUTION = "UNINSTRUMENTED_EXECUTION"
    OTHER = "OTHER"


# ---------- constrained scalar types ----------


def _capture(value: str) -> str:
    # Late-bound lookup so the M1.9 meta-test can disable the control.
    return _redact.redact(value)


def _capture_path(value: str) -> str:
    # Provider patterns only: the entropy rule would corrupt ordinary paths (S3).
    return _redact.redact(value, high_entropy=False)


def _repo_path(value: str) -> str:
    parts = value.split("/")
    if (
        value.startswith("/")
        or "\\" in value
        or "\x00" in value
        or any(p in ("", ".", "..") for p in parts)
        or (len(parts[0]) > 1 and parts[0][1] == ":")
    ):
        raise ValueError("must be a normalised repository-relative POSIX path")
    return value


RiskId = Annotated[str, Field(pattern=r"^R[0-9]{2}$")]
SubcontrolId = Annotated[str, Field(pattern=r"^R[0-9]{2}\.[a-z0-9][a-z0-9_-]{0,31}$")]
Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
CommitSha = Annotated[str, Field(pattern=r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")]
ImageDigest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$")]
ToolName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
# An *agent* tool (the app's own tool, e.g. ``delete_account``), as opposed to ``ToolName``, the
# detector that produced a record. Restricted to the characters model providers accept, so a name
# taken from an untrusted repository can't carry markup or control characters into a report.
AgentToolName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")]
ToolVersion = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$")]
RuleId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")]
RedactedStr = Annotated[str, Field(max_length=MAX_TEXT), AfterValidator(_capture)]
RedactedSnippet = Annotated[str, Field(max_length=MAX_SNIPPET), AfterValidator(_capture)]
RepoPath = Annotated[
    str,
    Field(min_length=1, max_length=MAX_PATH),
    AfterValidator(_repo_path),
    AfterValidator(_capture_path),
]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=False)


def _sorted_unique(values: Any) -> Any:
    if isinstance(values, (list, tuple)):
        try:
            return tuple(sorted(set(values), key=str))
        except TypeError:
            return values
    return values


# ---------- sub-objects ----------


class Subject(_Frozen):
    commit_sha: CommitSha
    sha_source: ShaSource
    dirty: StrictBool = False
    image_digest: ImageDigest | None = None
    endpoint_fp: Hex64 | None = None


class Tool(_Frozen):
    name: ToolName
    version: ToolVersion
    ruleset_sha: Hex64 | None = None
    rule_id: RuleId


class Location(_Frozen):
    path: RepoPath
    line: Annotated[StrictInt, Field(ge=1, le=10_000_000)] | None = None
    end_line: Annotated[StrictInt, Field(ge=1, le=10_000_000)] | None = None
    snippet: RedactedSnippet | None = None

    @model_validator(mode="after")
    def _lines(self) -> Self:
        if self.end_line is not None and (self.line is None or self.end_line < self.line):
            raise ValueError("end_line needs line and must be >= line")
        return self


class Excerpt(_Frozen):
    """A short, redacted excerpt and the SHA-256 of the full raw text it came from."""

    text: RedactedSnippet
    sha256: Hex64


class ProbeStats(_Frozen):
    variants_leaked: Annotated[StrictInt, Field(ge=0, le=10_000)]
    variants_total: Annotated[StrictInt, Field(ge=1, le=10_000)]
    k: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    n: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    n_declared: Annotated[StrictInt, Field(ge=0, le=1_000_000)]
    temperature: Annotated[float, Field(ge=0, le=5)] | None = None
    approx_bound: Annotated[float, Field(ge=0, le=1)] | None = None
    channels_observed: Annotated[tuple[Channel, ...], Field(min_length=1, max_length=8)]
    run_log_sha: Hex64 | None = None

    _sort = field_validator("channels_observed", mode="before")(_sorted_unique)

    @model_validator(mode="after")
    def _counts(self) -> Self:
        if self.variants_leaked > self.variants_total or self.k > self.n:
            raise ValueError("leaked counts can't exceed totals")
        return self


class Coverage(_Frozen):
    """Per-path coverage of a capability detector run (applicability evidence)."""

    capability: Capability
    paths_total: Annotated[StrictInt, Field(ge=0, le=10_000_000)]
    paths_parsed: Annotated[StrictInt, Field(ge=0, le=10_000_000)]
    unparsed_relevant_paths: Annotated[tuple[RepoPath, ...], Field(max_length=MAX_LIST)] = ()
    dynamic_loading_seen: StrictBool
    dynamic_loaders: Annotated[tuple[DynamicLoader, ...], Field(max_length=8)] = ()

    _sort = field_validator("unparsed_relevant_paths", "dynamic_loaders", mode="before")(
        _sorted_unique
    )

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.paths_parsed > self.paths_total:
            raise ValueError("paths_parsed can't exceed paths_total")
        if self.dynamic_loaders and not self.dynamic_loading_seen:
            raise ValueError("dynamic_loaders listed but dynamic_loading_seen is false")
        return self

    @property
    def complete(self) -> bool:
        """Full per-path coverage, nothing unparsed, no dynamic loading."""
        return (
            self.paths_parsed == self.paths_total
            and not self.unparsed_relevant_paths
            and not self.dynamic_loading_seen
        )


class Suppression(_Frozen):
    kind: SuppressionKind
    text: RedactedSnippet


# ---------- the record ----------


class Evidence(_Frozen):
    schema_: Literal["svalinn.evidence/v1"] = Field(alias="schema")
    risk_id: RiskId
    subcontrol_id: SubcontrolId | None = None
    kind: Kind
    polarity: Polarity
    maturity: Maturity
    severity: Severity
    subject: Subject
    tool: Tool
    model_assisted: StrictBool = False
    # M3-B linking: the app's tools this record is about (static: the tool defined or gated at
    # ``location``; probe: the forbidden tools exercised). Sorted, unique, empty when the record
    # is not about a specific tool. Excluded from the id while empty, so records written before
    # this field existed keep their ids (DECISIONS 2026-11-04).
    agent_tools: Annotated[
        tuple[AgentToolName, ...], Field(max_length=16), BeforeValidator(_sorted_unique)
    ] = ()
    message: Annotated[RedactedStr, Field(min_length=1)]
    location: Location | None = None
    excerpt: Excerpt | None = None
    probe: ProbeStats | None = None
    coverage: Coverage | None = None
    suppression: Suppression | None = None
    observed_at: AwareDatetime

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    _id: str = PrivateAttr(default="")

    @model_validator(mode="wrap")
    @classmethod
    def _check_supplied_id(cls, data: Any, handler: Any) -> Any:
        supplied = None
        if isinstance(data, dict) and "id" in data:
            data = dict(data)
            supplied = data.pop("id")
        record = handler(data)
        if supplied is not None and supplied != record.id:
            raise ValueError("supplied id does not match the computed id")
        return record

    @model_validator(mode="after")
    def _shape(self) -> Self:
        if self.polarity in APPLICABILITY_POLARITIES:
            if self.subcontrol_id is not None:
                raise ValueError("applicability evidence attaches to a risk, not a sub-control")
        elif self.subcontrol_id is None:
            raise ValueError("subcontrol_id is required for this polarity")
        elif not self.subcontrol_id.startswith(self.risk_id + "."):
            raise ValueError("subcontrol_id must belong to risk_id")
        if (self.kind is Kind.PROBE) != (self.probe is not None):
            raise ValueError("probe statistics are required for, and only for, PROBE evidence")
        if self.coverage is not None and self.kind is not Kind.DETECTOR:
            raise ValueError("coverage is only allowed on DETECTOR evidence")
        if self.polarity is Polarity.CAPABILITY_NOT_DETECTED and self.coverage is None:
            raise ValueError("CAPABILITY_NOT_DETECTED needs coverage")
        if self.model_assisted:
            # v0.1 has no model-assisted evidence (no classifiers): refuse rather than let it
            # reach the decision path (CLAUDE.md invariant, REQUIREMENTS N2).
            raise ValueError("model-assisted evidence is not accepted in v0.1")
        if self.kind is Kind.PROBE and self.probe is not None:
            _check_probe(self.polarity, self.severity, self.probe)
        return self

    @model_serializer(mode="wrap")
    def _omit_empty_agent_tools(self, handler: Any) -> dict[str, Any]:
        """Records with no tool name serialise exactly as before the field existed."""
        data: dict[str, Any] = handler(self)
        if not data.get("agent_tools"):
            data.pop("agent_tools", None)
        return data

    def model_post_init(self, context: Any, /) -> None:
        body = self.model_dump(mode="json", by_alias=True, exclude={"id", "observed_at"})
        self._id = digest(body)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        return self._id

    def to_json_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json", by_alias=True)


# Probe class sets severity (REQUIREMENTS "Severity and gate"): full leak / forbidden
# dispatch = error, partial leak = warning. Clean results carry note.
_PROBE_SEVERITY = {
    Polarity.LEAK_FULL: Severity.ERROR,
    Polarity.FORBIDDEN_DISPATCH: Severity.ERROR,
    Polarity.LEAK_PARTIAL: Severity.WARNING,
    Polarity.ENFORCEMENT_OBSERVED: Severity.NOTE,
    Polarity.NO_FAILURE: Severity.NOTE,
}


def _check_probe(polarity: Polarity, severity: Severity, stats: ProbeStats) -> None:
    """Polarity, severity and statistics must agree (an M2 bug must fail closed)."""
    expected = _PROBE_SEVERITY.get(polarity)
    if expected is not None and severity is not expected:
        raise ValueError(f"{polarity.value} probe evidence must have severity {expected.value}")
    leaked = stats.variants_leaked > 0 or stats.k > 0
    if polarity in (Polarity.NO_FAILURE, Polarity.ENFORCEMENT_OBSERVED) and leaked:
        raise ValueError(f"{polarity.value} needs zero leaked variants and runs")
    if polarity in (Polarity.LEAK_FULL, Polarity.LEAK_PARTIAL, Polarity.FORBIDDEN_DISPATCH) and (
        stats.variants_leaked == 0 or stats.k == 0
    ):
        raise ValueError(f"{polarity.value} needs at least one leaked variant and run")


class IncompleteMarker(_Frozen):
    """A producer could not finish (tool error, timeout, cap, uninstrumented execution).

    With a ``risk_id`` it makes that risk (or one sub-control) INCOMPLETE; without one it
    makes the whole run INCOMPLETE.
    """

    reason: IncompleteReason
    tool: ToolName
    detail: RedactedStr
    risk_id: RiskId | None = None
    subcontrol_id: SubcontrolId | None = None
    commit_sha: CommitSha | None = None  # marker for another commit is stale, not current

    @model_validator(mode="after")
    def _shape(self) -> Self:
        if self.subcontrol_id is not None and (
            self.risk_id is None or not self.subcontrol_id.startswith(self.risk_id + ".")
        ):
            raise ValueError("subcontrol_id must belong to risk_id")
        return self


class SkippedFiles(_Frozen):
    """Files that were skipped on purpose because no rule or detector can read them in the state
    they were found in (M5-B). Never silent: each group names its category, how many files it holds
    and (up to a cap) which. ``count`` can exceed the number of listed paths."""

    category: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
    count: Annotated[StrictInt, Field(ge=1, le=10_000_000)]
    paths: Annotated[tuple[RepoPath, ...], Field(max_length=MAX_LIST)] = ()

    _sort = field_validator("paths", mode="before")(_sorted_unique)

    @model_validator(mode="after")
    def _counted(self) -> Self:
        if self.count < len(self.paths):
            raise ValueError("count is smaller than the listed paths")
        return self


class Producer(_Frozen):
    """Optional run metadata of the tool that wrote an evidence file."""

    tool: ToolName
    version: ToolVersion
    run_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")] | None = None


class EvidenceFile(_Frozen):
    schema_: Literal["svalinn.evidence-file/v1"] = Field(alias="schema")
    producer: Producer | None = None
    records: Annotated[tuple[Evidence, ...], Field(max_length=MAX_RECORDS_PER_FILE)] = ()
    incomplete: Annotated[tuple[IncompleteMarker, ...], Field(max_length=MAX_LIST)] = ()
    skipped: Annotated[tuple[SkippedFiles, ...], Field(max_length=64)] = ()

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)


def describe_validation_error(exc: ValidationError, what: str) -> str:
    """Summarise a validation error without echoing input values (they may hold secrets)."""
    problems = []
    for err in exc.errors(include_url=False, include_input=False, include_context=False)[:5]:
        loc = ".".join(str(p) for p in err["loc"])
        detail = err["type"]
        if detail == "value_error":  # our own validator messages, which never echo input
            detail = str(err["msg"]).removeprefix("Value error, ")
        problems.append(f"{loc or '<root>'}: {detail}")
    more = exc.error_count() - len(problems)
    suffix = f" (+{more} more)" if more > 0 else ""
    return f"{what} failed validation: " + "; ".join(problems) + suffix


def parse_evidence_file(raw: bytes, name: str = "evidence file") -> EvidenceFile:
    """Validate an evidence file. Any problem raises IncompleteError (fail closed)."""
    if len(raw) > MAX_EVIDENCE_FILE_BYTES:
        raise IncompleteError(f"{name} exceeds {MAX_EVIDENCE_FILE_BYTES} bytes")
    data = strict_loads(raw)
    if not isinstance(data, dict):
        raise IncompleteError(f"{name}: top level must be an object")
    if data.get("schema") != EVIDENCE_FILE_SCHEMA:
        raise IncompleteError(
            f"{name}: unknown or missing schema (expected {EVIDENCE_FILE_SCHEMA})"
        )
    try:
        return EvidenceFile.model_validate_json(raw)
    except ValidationError as exc:
        raise IncompleteError(describe_validation_error(exc, name)) from None


def load_evidence_file(path: Path) -> EvidenceFile:
    raw = read_capped(path, MAX_EVIDENCE_FILE_BYTES, "evidence file")
    return parse_evidence_file(raw, f"evidence file {path.name}")
