"""SARIF 2.1.0 output (M1.4, T14).

One result per failing (FAILURE_OBSERVED) or likely-failing (LIKELY_FAILURE) sub-control.
Untrusted text (titles, evidence messages, excerpts) appears only in ``message.text``, after
``escape.sarif_text``. Other fields carry only ids, enum values, numbers and
percent-encoded repository paths. Results and locations per result are capped; a truncation
note is added as a tool execution notification.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from svalinn import __version__
from svalinn.core import escape as _escape
from svalinn.core import redact as _redact
from svalinn.core.canonical import digest
from svalinn.core.evidence import Severity, Status
from svalinn.core.gate import GateResult
from svalinn.core.report import Report
from svalinn.core.resolver import record_status

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/suchitchopade3110-arch/savlinn"
MAX_RESULTS = 1000
SARIF_IDENTITY_VERSION = "svalinn.sarif-identity/v1"
MAX_LOCATIONS_PER_RESULT = 10
MAX_MESSAGES_PER_RESULT = 5

_LEVEL = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.NOTE: "note"}
_SEVERITY_RANK = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.NOTE: 2}


def backstop(text: str) -> None:
    """Last check before the SARIF sink (defence in depth behind escaping and capture),
    with the capture rules applied field by field (``uri`` holds repository paths)."""
    _redact.assert_redacted_tree(json.loads(text), "SARIF")


def cap_results(results: list[dict[str, Any]], limit: int) -> tuple[list[dict[str, Any]], int]:
    """Keep at most ``limit`` results; return them and how many were dropped."""
    if len(results) <= limit:
        return results, 0
    return results[:limit], len(results) - limit


def artifact_uri(path: str) -> str:
    """Repository paths are already validated relative POSIX paths; percent-encode the rest."""
    return quote(path, safe="/-._~")


def render(
    report: Report,
    *,
    max_results: int = MAX_RESULTS,
    max_locations: int = MAX_LOCATIONS_PER_RESULT,
) -> str:
    evidence = report.evidence_by_id()
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for row in report.rows:
        for sc in row.subcontrols:
            if sc.status not in (Status.FAILURE_OBSERVED, Status.LIKELY_FAILURE):
                continue
            # The records that drive this sub-control's status.
            records = [
                evidence[i] for i in sc.evidence_ids if record_status(evidence[i]) is sc.status
            ]
            failing = sorted(
                (f for f in report.findings if f.subcontrol_id == sc.id and f.status is sc.status),
                key=lambda f: f.fingerprint,
            )
            severity = min(
                (r.severity for r in records),
                key=_SEVERITY_RANK.__getitem__,
                default=Severity.WARNING,
            )
            rules.setdefault(
                sc.id,
                {
                    "id": sc.id,
                    "name": sc.id.replace(".", "_"),
                    "shortDescription": {"text": f"Risk {row.risk_id}, sub-control {sc.id}"},
                },
            )
            messages = "; ".join(r.message for r in records[:MAX_MESSAGES_PER_RESULT])
            more = len(records) - MAX_MESSAGES_PER_RESULT
            if more > 0:
                messages += f" (+{more} more)"
            text = _escape.sarif_text(f"{sc.status.value}: {row.title} / {sc.title}: {messages}")
            locations = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri(r.location.path)},
                        **({"region": {"startLine": r.location.line}} if r.location.line else {}),
                    }
                }
                for r in records
                if r.location is not None
            ][:max_locations]
            result: dict[str, Any] = {
                "ruleId": sc.id,
                "level": _LEVEL[severity],
                "message": {"text": text},
                "properties": {
                    "svalinn": {
                        "status": sc.status.value,
                        "risk_id": row.risk_id,
                        "evidence_ids": [r.id for r in records][:max_locations],
                    }
                },
            }
            # Alert identity is the sub-control (one result per sub-control), so a new finding
            # under it doesn't churn code-scanning alerts; finding fingerprints are listed.
            result["partialFingerprints"] = {
                "svalinnSubcontrol/v1": digest([SARIF_IDENTITY_VERSION, sc.id])
            }
            result["properties"]["svalinn"]["finding_fingerprints"] = [
                f.fingerprint for f in failing
            ]
            if locations:
                result["locations"] = locations
            results.append(result)

    kept, omitted = cap_results(results, max_results)
    notifications = []
    if omitted:
        notifications.append(
            {
                "level": "warning",
                "message": {"text": f"{omitted} results omitted (cap {max_results})"},
            }
        )
    for reason in report.gate.reasons:
        if reason.startswith("run INCOMPLETE") or " INCOMPLETE: " in reason:
            notifications.append(
                {"level": "error", "message": {"text": _escape.sarif_text(reason)}}
            )
    sarif = {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "svalinn",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": report.gate.result is not GateResult.INCOMPLETE,
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "results": kept,
                "properties": {
                    "svalinn": {
                        "report_stamp": report.stamp.digest,
                        "resolver_hash": report.resolver_hash,
                        "gate": report.gate.result.value,
                    }
                },
            }
        ],
    }
    text_out = json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    backstop(text_out)
    return text_out
