"""Evidence helpers shared by the M4 scan, item and report scripts (PREREGISTRATION §4.1)."""

from __future__ import annotations

from typing import Any

from eval_common import seeded_key

CAP_PER_REPO = 5
CAP_PER_RULE = 30
MIN_N = 20


def eligible(doc: dict[str, Any], rule: str) -> list[dict[str, Any]]:
    """Eligible findings of ``rule`` in one evidence file: records of the rule with a location,
    S4 only its tool finding (R12.sc1), one per (path, line)."""
    seen: set[tuple[str, int]] = set()
    out: list[dict[str, Any]] = []
    for record in doc.get("records", []):
        if record.get("tool", {}).get("rule_id") != rule:
            continue
        if rule == "S4" and record.get("subcontrol_id") != "R12.sc1":
            continue
        location = record.get("location")
        if not location:
            continue
        key = (str(location["path"]), int(location["line"]))
        if key in seen:
            continue
        seen.add(key)
        out.append(record)
    return out


def capped(doc: dict[str, Any], rule: str, seed: str) -> list[dict[str, Any]]:
    """At most 5 eligible findings of one repository, in ascending seeded order."""
    found = sorted(eligible(doc, rule), key=lambda r: seeded_key(seed, "cap", rule, str(r["id"])))
    return found[:CAP_PER_REPO]


def noise_count(doc: dict[str, Any]) -> int:
    """Findings a user would see: error or warning severity, VULN_PRESENT or CONTROL_ABSENT."""
    return sum(
        1
        for r in doc.get("records", [])
        if r.get("kind") != "DETECTOR"
        and r.get("severity") in ("error", "warning")
        and r.get("polarity") in ("VULN_PRESENT", "CONTROL_ABSENT")
    )
