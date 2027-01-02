"""Risk register schema and loader (goal step 3).

The Svalinn Risk Register has exactly 37 risks, ``R01``-``R37``. Assessable risks have 1-4
sub-controls; the others have none and always resolve to NOT_ASSESSED (or
FEATURE_NOT_DETECTED). The register that ships is register-lite (``svalinn/data/register.yaml``,
M5-B); ``tests/fixtures/register/stub.yaml`` is a neutral fixture for the tests only.

The loader uses ``yaml.safe_load`` semantics with a size cap and rejects YAML aliases
outright (no alias bombs; the register never needs them).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from svalinn.core.canonical import digest, read_capped
from svalinn.core.errors import IncompleteError
from svalinn.core.evidence import RiskId, SubcontrolId, describe_validation_error

REGISTER_SCHEMA = "svalinn.register/v1"
RISK_IDS: tuple[str, ...] = tuple(f"R{i:02d}" for i in range(1, 38))
MAX_REGISTER_BYTES = 1024 * 1024
MAX_YAML_BYTES = MAX_REGISTER_BYTES

Title = Annotated[str, Field(min_length=1, max_length=300)]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class SubControl(_Frozen):
    id: SubcontrolId
    title: Title


#: NIST AI 600-1 (Generative AI Profile) names its twelve risk categories; it has no numeric IDs.
NIST_AI_600_1_CATEGORIES = frozenset(
    {
        "CBRN Information or Capabilities", "Confabulation",
        "Dangerous, Violent, or Hateful Content", "Dangerous, Violent or Hateful Content",
        "Data Privacy", "Environmental Impacts",
        "Harmful Bias and Homogenization", "Harmful Bias or Homogenization",
        "Human-AI Configuration", "Information Integrity", "Information Security",
        "Intellectual Property", "Obscene, Degrading, and/or Abusive Content",
        "Obscene, Degrading and/or Abusive Content",
        "Value Chain and Component Integration",
    }
)  # fmt: skip
_CROSSWALK_FORMS: dict[str, re.Pattern[str]] = {
    "OWASP LLM 2025": re.compile(r"^LLM(0[1-9]|10)$"),
    "OWASP Agentic 2026": re.compile(r"^ASI(0[1-9]|10)$"),
    "EU AI Act": re.compile(r"^Art\. ([1-9][0-9]?|10[0-9]|11[0-3])$"),  # the Act has 113 articles
    # technique (with optional sub-technique) or mitigation; release pinned in core/atlas.py
    "MITRE ATLAS": re.compile(r"^AML\.(T[0-9]{4}(\.[0-9]{3})?|M[0-9]{4})$"),
}


class CrosswalkRef(_Frozen):
    """A pointer to a public framework by its public identifier. Only the frameworks Svalinn cites
    are accepted, each with the shape of its real identifiers (``svalinn register validate`` must
    not pass a made-up one)."""

    framework: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,63}$")]
    ref: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ,._:()/-]{0,63}$")]

    @model_validator(mode="after")
    def _known(self) -> Self:
        if self.framework == "NIST AI 600-1":
            if self.ref not in NIST_AI_600_1_CATEGORIES:
                raise ValueError(f"{self.ref!r} is not a NIST AI 600-1 risk category")
        elif self.framework in _CROSSWALK_FORMS:
            if not _CROSSWALK_FORMS[self.framework].match(self.ref):
                raise ValueError(f"{self.ref!r} is not a {self.framework} identifier")
        else:
            raise ValueError(f"unknown framework {self.framework!r}")
        return self


class Risk(_Frozen):
    id: RiskId
    title: Title
    weight: Literal[1, 2, 3] | None = None
    assessable: bool
    crosswalk: Annotated[tuple[CrosswalkRef, ...], Field(max_length=64)] = ()
    subcontrols: Annotated[tuple[SubControl, ...], Field(max_length=4)] = ()

    @model_validator(mode="after")
    def _subcontrols(self) -> Self:
        if self.assessable and not self.subcontrols:
            raise ValueError(f"{self.id}: assessable risks need 1-4 sub-controls")
        if not self.assessable and self.subcontrols:
            raise ValueError(f"{self.id}: sub-controls are only allowed on assessable risks")
        ids = [s.id for s in self.subcontrols]
        if len(set(ids)) != len(ids):
            raise ValueError(f"{self.id}: duplicate sub-control id")
        if any(not s.startswith(self.id + ".") for s in ids):
            raise ValueError(f"{self.id}: sub-control ids must start with the risk id")
        return self


class Register(_Frozen):
    schema_: Literal["svalinn.register/v1"] = Field(alias="schema")
    risks: tuple[Risk, ...]

    model_config = ConfigDict(frozen=True, extra="forbid", populate_by_name=True)

    @model_validator(mode="after")
    def _ids(self) -> Self:
        ids = [r.id for r in self.risks]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError("duplicate risk ids: " + ", ".join(dupes))
        missing = sorted(set(RISK_IDS) - set(ids))
        if missing:
            raise ValueError("missing risk ids: " + ", ".join(missing))
        extra = sorted(set(ids) - set(RISK_IDS))
        if extra:
            raise ValueError("unknown risk ids: " + ", ".join(extra))
        if ids != sorted(ids):
            raise ValueError("risks must be listed in id order")
        return self

    @property
    def digest(self) -> str:
        return digest(self.model_dump(mode="json", by_alias=True))

    def risk(self, risk_id: str) -> Risk:
        for risk in self.risks:
            if risk.id == risk_id:
                return risk
        raise KeyError(risk_id)

    def subcontrol_ids(self, risk_id: str) -> tuple[str, ...]:
        return tuple(s.id for s in self.risk(risk_id).subcontrols)


class _NoAliasSafeLoader(yaml.SafeLoader):  # type: ignore[misc]
    """SafeLoader that refuses anchors and aliases (no billion-laughs expansion)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not allowed")
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise yaml.YAMLError("YAML anchors are not allowed")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> Any:
        """Reject duplicate keys, as the JSON parser does (S11)."""
        seen = set()
        for key_node, _value in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, "duplicate key in YAML mapping", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def safe_yaml_load(raw: bytes, what: str) -> Any:
    """Parse YAML with safe types only, no aliases, under a size cap."""
    if len(raw) > MAX_YAML_BYTES:
        raise IncompleteError(f"{what} exceeds {MAX_YAML_BYTES} bytes")
    try:
        return yaml.load(raw.decode("utf-8"), Loader=_NoAliasSafeLoader)  # noqa: S506 (safe loader)
    except UnicodeDecodeError:
        raise IncompleteError(f"{what} is not valid UTF-8") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise IncompleteError(f"{what} is not valid YAML{where}") from None
    except RecursionError:
        raise IncompleteError(f"{what} nests too deeply") from None


def parse_register(raw: bytes, what: str = "register") -> Register:
    data = safe_yaml_load(raw, what)
    if not isinstance(data, dict) or data.get("schema") != REGISTER_SCHEMA:
        raise IncompleteError(f"{what}: unknown or missing schema (expected {REGISTER_SCHEMA})")
    try:
        return Register.model_validate(data)
    except ValidationError as exc:
        raise IncompleteError(describe_validation_error(exc, what)) from None


def load_register(path: Path) -> Register:
    return parse_register(
        read_capped(path, MAX_REGISTER_BYTES, "register"), f"register {path.name}"
    )
