"""Canonical JSON output: the source of truth (RFC 8785 + trailing newline)."""

from __future__ import annotations

from svalinn.core import redact as _redact
from svalinn.core.report import Report


def backstop(text: str) -> None:
    """Last check before the JSON sink (defence in depth behind capture-time redaction)."""
    _redact.assert_redacted(text, "JSON")


def render(report: Report) -> bytes:
    data = report.to_bytes()
    backstop(data.decode("utf-8"))
    return data
