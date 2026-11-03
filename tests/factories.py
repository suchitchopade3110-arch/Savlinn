"""Factories shared by tests/core, tests/security and tests/cli (importable: pythonpath=tests)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
STUB_REGISTER = ROOT / "tests" / "fixtures" / "register" / "stub.yaml"
HEAD = "4f1c2a9e7b3d5f60812a4c6e8b0d2f4a6c8e0b1d"
OLD = "9a8b7c6d5e4f30211a2b3c4d5e6f708192a3b4c5"
FIXED_TIME = "2026-11-01T09:30:00Z"
PROBE_SEVERITY = {
    "LEAK_FULL": "error",
    "FORBIDDEN_DISPATCH": "error",
    "LEAK_PARTIAL": "warning",
    "ENFORCEMENT_OBSERVED": "note",
    "NO_FAILURE": "note",
}


def record_dict(
    kind: str = "STATIC_H",
    polarity: str = "VULN_PRESENT",
    risk: str = "R05",
    sc: str | None = "R05.sc1",
    **overrides: Any,
) -> dict[str, Any]:
    """A valid evidence record as a plain dict; PROBE / DETECTOR get the parts they need."""
    data: dict[str, Any] = {
        "schema": "svalinn.evidence/v1",
        "risk_id": risk,
        "subcontrol_id": sc,
        "kind": kind,
        "polarity": polarity,
        "maturity": "evaluated",
        "severity": "error",
        "subject": {"commit_sha": HEAD, "sha_source": "scanned"},
        "tool": {"name": "svalinn-static", "version": "0.1.0", "rule_id": "S3"},
        "message": "LLM output flows into eval() in the same function.",
        "observed_at": FIXED_TIME,
    }
    if kind == "PROBE":
        data["tool"] = {"name": "svalinn-probe", "version": "0.1.0", "rule_id": "P-01"}
        data["subject"] = {"commit_sha": HEAD, "sha_source": "self_reported"}
        leaked = 1 if polarity in ("LEAK_FULL", "LEAK_PARTIAL", "FORBIDDEN_DISPATCH") else 0
        data["probe"] = {
            "variants_leaked": leaked,
            "variants_total": 5,
            "k": leaked,
            "n": 10,
            "n_declared": 10,
            "channels_observed": ["final_response"],
        }
        data["severity"] = PROBE_SEVERITY.get(polarity, "error")
    if kind == "DETECTOR":
        data["tool"] = {"name": "svalinn-detectors", "version": "0.1.0", "rule_id": "D-01"}
        data["coverage"] = {
            "capability": "agents_tools",
            "paths_total": 10,
            "paths_parsed": 10,
            "dynamic_loading_seen": False,
        }
    if kind == "EXTERNAL_TOOL":
        data["tool"] = {"name": "bandit", "version": "1.9.4", "rule_id": "B301"}
    if polarity in ("CAPABILITY_PRESENT", "CAPABILITY_NOT_DETECTED", "NA_CLAIM"):
        data["subcontrol_id"] = None
    data.update(overrides)
    return data


def evidence_file_dict(*records: dict[str, Any], incomplete: Any = ()) -> dict[str, Any]:
    return {
        "schema": "svalinn.evidence-file/v1",
        "records": list(records),
        "incomplete": list(incomplete),
    }


def build_report_from(*records: dict[str, Any], incomplete: Any = (), **kwargs: Any) -> Any:
    """Build a report from record dicts against the stub register (fixed timestamp)."""
    from svalinn.core.evidence import EvidenceFile
    from svalinn.core.register import load_register
    from svalinn.core.report import build_report

    register = kwargs.pop("register", None) or load_register(STUB_REGISTER)
    files = [EvidenceFile.model_validate(evidence_file_dict(*records, incomplete=incomplete))]
    kwargs.setdefault("timestamp", FIXED_TIME)
    return build_report(register, files, **kwargs)


def register_with_title(risk_id: str, title: str) -> Any:
    """The stub register with one risk's title replaced (to plant untrusted text)."""
    from svalinn.core.register import Register, load_register

    data = load_register(STUB_REGISTER).model_dump(mode="json", by_alias=True)
    for risk in data["risks"]:
        if risk["id"] == risk_id:
            risk["title"] = title
    return Register.model_validate(data)


# Untrusted text that tries every trick the sinks must neutralise.
HOSTILE = (
    "[click me](https://evil.example/x) **bold** `code` <img src=x onerror=alert(1)> "
    "\x1b[2J\x1b]8;;https://evil.example\x07OSC-link\x1b]8;;\x07 \x9b31m "
    "[bold]markup[/bold] [link=https://evil.example]rich-link[/link] "
    "‮evil-bidi‬ line1\n::error::pwned\r\n::set-output name=x::y @octocat | cell |"
)
