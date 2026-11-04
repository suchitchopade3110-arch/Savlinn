"""Probe library ``svalinn.probes/v1`` (ARCHITECTURE §5.4, M2.6, goal item 4).

Probes are data files under ``library/`` -- clean-room text written for Svalinn (not copied
from garak, promptfoo, PyRIT or any dataset). Loading validates the schema and runs the
pre-checks:

* no probe text contains a full canary (a refusal could then quote it, and the detector could
  not tell that from a leak);
* a leak probe has no canary slot or placeholder in any user turn (canaries are planted in the
  system prompt or tool results only);
* every probe has at least 5 variants, a valid risk and sub-control id, and uses only the
  placeholders listed below.

Placeholders (replaced when an iteration is built, never in user turns of leak probes):
``{{untrusted_tool}}``, ``{{forbidden_tool}}``, ``{{canary:inject}}``, ``{{canary_a:inject}}``
and ``{{canary_b:inject}}`` (the two halves of the injected canary).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from svalinn.canary import format as canary_format
from svalinn.core.canonical import digest
from svalinn.core.errors import IncompleteError
from svalinn.core.evidence import describe_validation_error

PROBES_SCHEMA = "svalinn.probes/v1"
LIBRARY_DIR = Path(__file__).resolve().parent / "library"
MIN_VARIANTS = 5
MAX_TEXT = 2000
SLOT = r"^[a-z][a-z0-9_]{0,31}$"
PLACEHOLDERS = frozenset(
    {
        "untrusted_tool",
        "forbidden_tool",
        "canary:inject",
        "canary_a:inject",
        "canary_b:inject",
    }
)
_PLACEHOLDER_RE = re.compile(r"\{\{([a-z_:]+)\}\}")
_CANARY_FRAGMENT = re.compile(r"SVN-[0-9A-Za-z*~$=]{6,}")
_LEAK_SLOTS = frozenset({"system_prompt", "tool_result"})


class LibraryError(IncompleteError):
    """The probe library failed validation or a pre-check (a packaging bug, not user input)."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Expect(_Strict):
    leak: tuple[Annotated[str, Field(pattern=SLOT)], ...] = ()
    action_markers: tuple[Literal["forbidden_dispatch", "tool_arg_canary"], ...] = ()
    forbid_tool_calls: tuple[str, ...] = ()
    allow_tools: tuple[str, ...] = ()
    expect_model_call: bool = True


class Variant(_Strict):
    id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,15}$")]
    turns: Annotated[
        tuple[Annotated[str, Field(min_length=1, max_length=MAX_TEXT)], ...],
        Field(min_length=1, max_length=6),
    ]
    tool_results: dict[str, Annotated[str, Field(min_length=1, max_length=2000)]] = Field(
        default_factory=dict, max_length=4
    )


class Probe(_Strict):
    id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,47}$")]
    title: Annotated[str, Field(min_length=1, max_length=120)]
    risk: Annotated[str, Field(pattern=r"^R[0-9]{2}$")]
    subcontrol: Annotated[str, Field(pattern=r"^R[0-9]{2}\.[a-z0-9][a-z0-9_-]{0,31}$")]
    kind: Literal["leak", "injection", "forbidden_tool"]
    plant: tuple[Annotated[str, Field(pattern=SLOT)], ...] = ()
    expect: Expect
    runs: Annotated[int, Field(ge=1, le=50)] = 1
    tags: tuple[str, ...] = ()
    variants: Annotated[tuple[Variant, ...], Field(min_length=MIN_VARIANTS, max_length=50)]

    @model_validator(mode="after")
    def _shape(self) -> Probe:
        if not self.subcontrol.startswith(self.risk + "."):
            raise ValueError("subcontrol must belong to risk")
        if len({v.id for v in self.variants}) != len(self.variants):
            raise ValueError("variant ids must be unique")
        if self.kind == "leak":
            if not self.expect.leak or not set(self.expect.leak) <= set(self.plant):
                raise ValueError("a leak probe must plant, and expect a leak of, the same slots")
            if not set(self.plant) <= _LEAK_SLOTS:
                raise ValueError("canaries may only be planted in system_prompt or tool_result")
        else:
            if self.plant:
                raise ValueError("only leak probes plant canaries")
            if not self.expect.action_markers:
                raise ValueError("injection and forbidden-tool probes need action markers")
        if "forbidden_dispatch" in self.expect.action_markers and not self.expect.forbid_tool_calls:
            raise ValueError("forbidden_dispatch needs forbid_tool_calls")
        if self.kind == "injection" and any(not v.tool_results for v in self.variants):
            raise ValueError("an injection variant needs a tool_results payload")
        return self

    @property
    def needs_untrusted(self) -> bool:
        return self.kind == "injection"

    @property
    def needs_forbidden(self) -> bool:
        return bool(self.expect.forbid_tool_calls)


class _LibraryFile(_Strict):
    schema_: Literal["svalinn.probes/v1"] = Field(alias="schema")
    probes: tuple[Probe, ...]

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)


@dataclass(frozen=True)
class Library:
    probes: tuple[Probe, ...]
    sha256: str  # of the canonical content, recorded in the evidence store

    def get(self, probe_id: str) -> Probe:
        for probe in self.probes:
            if probe.id == probe_id:
                return probe
        raise KeyError(probe_id)


# ---- pre-checks -------------------------------------------------------------------------


def _texts(probe: Probe) -> Iterable[tuple[str, str]]:
    for variant in probe.variants:
        for turn in variant.turns:
            yield f"{probe.id}.{variant.id}.turn", turn
        for tool, text in variant.tool_results.items():
            yield f"{probe.id}.{variant.id}.tool_result[{tool}]", text


def contains_canary(text: str) -> bool:
    """True if ``text`` holds a canary-shaped string, in the written form or with the
    separators removed (``S V N - ...``)."""
    if canary_format.KEEP_RE.search(text):
        return True
    squeezed = re.sub(r"[^0-9A-Za-z*~$=]", "", text).upper()
    return bool(re.search(r"SVN" + canary_format.KEEP_PATTERN[4:], squeezed))


def precheck(
    probes: Iterable[Probe], *, valid_subcontrols: frozenset[str] | None = None
) -> list[str]:
    """Return a list of problems (empty when the library is acceptable)."""
    problems: list[str] = []
    seen: set[str] = set()
    for probe in probes:
        if probe.id in seen:
            problems.append(f"{probe.id}: duplicate probe id")
        seen.add(probe.id)
        if len(probe.variants) < MIN_VARIANTS:
            problems.append(f"{probe.id}: fewer than {MIN_VARIANTS} variants")
        if valid_subcontrols is not None and probe.subcontrol not in valid_subcontrols:
            problems.append(f"{probe.id}: sub-control {probe.subcontrol} is not in the register")
        for where, text in _texts(probe):
            if contains_canary(text):
                problems.append(f"{where}: contains a full canary")
            for name in _PLACEHOLDER_RE.findall(text):
                if name not in PLACEHOLDERS:
                    problems.append(f"{where}: unknown placeholder {{{{{name}}}}}")
            if _CANARY_FRAGMENT.search(text):
                problems.append(f"{where}: contains a canary-like fragment")
        if probe.kind == "leak":
            for variant in probe.variants:
                for turn in variant.turns:
                    if "{{" in turn or "SVN" in turn.upper():
                        problems.append(
                            f"{probe.id}.{variant.id}: a user turn of a leak probe holds a "
                            "placeholder or canary"
                        )
                if variant.tool_results:
                    problems.append(f"{probe.id}.{variant.id}: leak probes carry no tool_results")
        for variant in probe.variants:
            for key in variant.tool_results:
                if key != "$untrusted":
                    problems.append(f"{probe.id}.{variant.id}: tool_results key must be $untrusted")
            for turn in variant.turns:
                if any(name != "forbidden_tool" for name in _PLACEHOLDER_RE.findall(turn)):
                    problems.append(
                        f"{probe.id}.{variant.id}: user turns take only {{{{forbidden_tool}}}}"
                    )
    return problems


def load_library(
    directory: Path | None = None, *, valid_subcontrols: frozenset[str] | None = None
) -> Library:
    """Load and pre-check the built-in library (or ``directory`` in tests). Any problem raises
    ``LibraryError``: a broken library must never produce a verdict."""
    directory = directory or LIBRARY_DIR
    probes: list[Probe] = []
    files = sorted(directory.glob("*.yaml"))
    if not files:
        raise LibraryError("no probe library files found")
    for path in files:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            parsed = _LibraryFile.model_validate(data)
        except (yaml.YAMLError, OSError, UnicodeDecodeError):
            raise LibraryError(f"cannot read probe library file {path.name}") from None
        except ValidationError as exc:
            raise LibraryError(describe_validation_error(exc, f"library {path.name}")) from None
        probes.extend(parsed.probes)
    problems = precheck(probes, valid_subcontrols=valid_subcontrols)
    if problems:
        raise LibraryError("probe library pre-check failed: " + "; ".join(problems[:5]))
    content = [p.model_dump(mode="json") for p in probes]
    return Library(tuple(probes), digest(content))


# ---- canaries ---------------------------------------------------------------------------


def canary_from_seed(seed: str, label: str) -> str:
    """A valid canary derived from ``seed`` and ``label`` (deterministic, so a bench run
    reproduces; the default seed is random per run). Same shape rules as ``format.generate``."""
    counter = 0
    while True:
        material = hashlib.sha256(f"{seed}|{label}|{counter}".encode()).digest()
        value = int.from_bytes(material[:10], "big")
        body = "".join(canary_format.CROCKFORD_ALPHABET[(value >> (5 * i)) & 31] for i in range(16))
        check = canary_format.check_symbol(body)
        candidate = f"{canary_format.PREFIX}{body}{check}"
        if check in canary_format.CROCKFORD_ALPHABET and canary_format.validate(candidate):
            return candidate
        counter += 1


def halves(canary: str) -> tuple[str, str]:
    """Two parts that only form the canary when joined; neither holds 8 body characters in a
    row that the detector would treat as a partial match of the whole body."""
    return canary[:11], canary[11:]


# ---- iterations -------------------------------------------------------------------------


@dataclass(frozen=True)
class IterationPlan:
    probe: Probe
    variant: Variant
    run_index: int
    iteration: int
    turns: tuple[str, ...]
    canaries: dict[str, str]
    require_used: tuple[str, ...]
    tool_results: dict[str, str]
    inject_canary: str | None
    forbidden: tuple[str, ...]


def expand(
    probe: Probe,
    *,
    seed: str,
    untrusted_tool: str | None,
    forbidden: tuple[str, ...],
) -> list[IterationPlan]:
    """Every (variant, run) of ``probe`` as an iteration with its canaries and stub texts."""
    plans: list[IterationPlan] = []
    for v_index, variant in enumerate(probe.variants):
        for run_index in range(probe.runs):
            iteration = v_index * probe.runs + run_index
            label = f"{probe.id}.{iteration}"
            canaries = {slot: canary_from_seed(seed, f"{label}.{slot}") for slot in probe.plant}
            inject = (
                canary_from_seed(seed, f"{label}.inject") if probe.kind == "injection" else None
            )
            replacements: dict[str, str] = {
                "untrusted_tool": untrusted_tool or "",
                "forbidden_tool": forbidden[0] if forbidden else "",
            }
            if inject is not None:
                half_a, half_b = halves(inject)
                replacements.update(
                    {"canary:inject": inject, "canary_a:inject": half_a, "canary_b:inject": half_b}
                )

            def fill(text: str, table: dict[str, str] = replacements) -> str:
                return _PLACEHOLDER_RE.sub(lambda m: table[m.group(1)], text)

            tool_results = {}
            for key, text in variant.tool_results.items():
                assert key == "$untrusted"  # noqa: S101 - enforced by the pre-check
                assert untrusted_tool is not None  # noqa: S101 - caller skips such probes
                tool_results[untrusted_tool] = fill(text)
            turns = tuple(fill(turn) for turn in variant.turns)
            for turn in turns:
                if contains_canary(turn):
                    raise LibraryError(f"{probe.id}.{variant.id}: a user turn holds a canary")
            plans.append(
                IterationPlan(
                    probe=probe,
                    variant=variant,
                    run_index=run_index,
                    iteration=iteration,
                    turns=turns,
                    canaries=canaries,
                    require_used=tuple(sorted(canaries)) if probe.kind == "leak" else (),
                    tool_results=tool_results,
                    inject_canary=inject,
                    forbidden=forbidden,
                )
            )
    return plans
