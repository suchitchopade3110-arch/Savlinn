"""Canonical JSON output: the source of truth (RFC 8785 + trailing newline)."""

from __future__ import annotations

from svalinn.core import redact as _redact
from svalinn.core.report import Report


def render(report: Report) -> bytes:
    data = report.to_bytes()
    _redact.assert_redacted(data.decode("utf-8"), "JSON")
    return data
