"""Report stamp and verification (M1.5, T21, goal item 8).

The stamp is a JCS SHA-256 over ``{image_digest, rule_pack_digest, resolver_hash,
commit_sha, config_hash, svalinn_version, report_body_hash}``, where the body is the whole
report except the ``stamp`` object. Local reports are labelled ``"signature": "unsigned"``
(signing is v0.2), so the stamp proves integrity against accidental or casual edits, not
authorship.

The report file is exactly its RFC 8785 canonical form plus one trailing newline. ``verify``
checks that too, so a one-byte edit anywhere is caught: it either breaks the JSON, changes a
hashed value, or leaves the file non-canonical.
"""

from __future__ import annotations

from typing import Any

from svalinn.core.canonical import canonical_bytes, digest, strict_loads
from svalinn.core.errors import IncompleteError

REPORT_SCHEMA = "svalinn.report/v2"
SIGNATURE_UNSIGNED = "unsigned"
MAX_REPORT_BYTES = 64 * 1024 * 1024


def stamp_for(body: dict[str, Any]) -> dict[str, Any]:
    """Compute the stamp object for a report body (a report dict without ``stamp``)."""
    subject = body["subject"]
    inputs = {
        "commit_sha": subject["commit_sha"],
        "config_hash": subject["config_hash"],
        "image_digest": subject["image_digest"],
        "report_body_hash": digest(body),
        "resolver_hash": body["resolver_hash"],
        "rule_pack_digest": subject["rule_pack_digest"],
        "svalinn_version": body["svalinn_version"],
    }
    return {"digest": digest(inputs), "inputs": inputs, "signature": SIGNATURE_UNSIGNED}


def serialise(report: dict[str, Any]) -> bytes:
    """The on-disk form of a report: canonical JSON plus a trailing newline."""
    return canonical_bytes(report) + b"\n"


def verify_report_bytes(raw: bytes) -> list[str]:
    """Return the integrity problems of a report file (empty list = verified)."""
    if len(raw) > MAX_REPORT_BYTES:
        return [f"report exceeds {MAX_REPORT_BYTES} bytes"]
    try:
        report = strict_loads(raw)
    except IncompleteError as exc:
        return [f"not a valid JSON report ({exc})"]
    if not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA:
        return [f"not a {REPORT_SCHEMA} document"]
    stamp = report.get("stamp")
    if not isinstance(stamp, dict):
        return ["report has no stamp"]
    problems = []
    try:
        if serialise(report) != raw:
            problems.append("file is not in canonical form (edited after it was written)")
        body = {k: v for k, v in report.items() if k != "stamp"}
        expected = stamp_for(body)
    except (IncompleteError, KeyError, TypeError) as exc:
        return [*problems, f"report structure is invalid ({type(exc).__name__})"]
    if stamp.get("signature") != SIGNATURE_UNSIGNED:
        problems.append("unknown signature type (only 'unsigned' exists in v0.1)")
    if stamp.get("inputs") != expected["inputs"]:
        problems.append("stamp inputs do not match the report body")
    if stamp.get("digest") != expected["digest"]:
        problems.append("stamp digest does not match")
    if set(stamp) != {"digest", "inputs", "signature"}:
        problems.append("stamp has unexpected fields")
    return problems
