"""CI job summary in Markdown (M1.4; written to ``$GITHUB_STEP_SUMMARY`` by the M5 Action).

Every dynamic string goes through ``escape.markdown_text``: controls removed, newlines
collapsed, all ASCII punctuation backslash-escaped. That neutralises Markdown, HTML, links,
table pipes and ``::`` workflow commands. Only ids, enum values and numbers are unescaped.
"""

from __future__ import annotations

import re

from svalinn.core import escape as _escape
from svalinn.core import redact as _redact
from svalinn.core import skipped
from svalinn.core.evidence import Status
from svalinn.core.report import Report

_UNESCAPE_RE = re.compile(r"\\(.)")


def backstop(text: str) -> None:
    """Last check before the summary sink, on the text with Markdown escapes removed, so a
    secret containing punctuation (``sk\\-proj\\-``) is still seen (S5)."""
    _redact.assert_redacted(_UNESCAPE_RE.sub(r"\1", text), "job summary")


def _md(text: str) -> str:
    return _escape.markdown_text(text)


def render(report: Report) -> str:
    lines = [
        "## Svalinn report",
        "",
        f"**Gate: {_md(report.gate.result.value)}**",
        "",
    ]
    for reason in report.gate.reasons:
        lines.append(f"- {_md(reason)}")
    if report.gate.reasons:
        lines.append("")
    lines += ["| Status | Rows |", "|---|---|"]
    for status in Status:
        lines.append(f"| {_md(status.value)} | {report.summary.counts_by_status[status]} |")
    cov = report.summary.evidence_coverage
    lines += [
        "",
        f"Evidence coverage: {cov.rows_with_evidence} of {cov.denominator} rows.",
        "",
        "| Risk | Status | Enforced | Title | N/A |",
        "|---|---|---|---|---|",
    ]
    for row in report.assessed_rows:
        na = (
            "contradicted"
            if row.flags.contradicted
            else ("claimed" if row.flags.na_claimed else "")
        )
        lines.append(
            f"| {_md(row.risk_id)} | {_md(row.status.value)} | "
            f"{row.enforcement.observed}/{row.enforcement.total} | {_md(row.title)} | {_md(na)} |"
        )
    links = [(row.risk_id, link) for row in report.assessed_rows for link in row.tool_links]
    if links:
        lines += [
            "",
            "| Risk | Tool | Static | Probe |",
            "|---|---|---|---|",
        ]
        for risk_id, link in links:
            lines.append(
                f"| {_md(risk_id)} | {_md(link.tool)} | {_md(link.static.label)} | "
                f"{_md(link.probe.label)} |"
            )
    if report.skipped_files:
        lines += ["", "Skipped files (no rule can read them as found):", ""]
        for group in report.skipped_files:
            what = _md(skipped.describe(group.category))
            lines.append(f"- {group.count} file(s), `{_md(group.category)}`: {what}")
    lines += ["", f"Stamp: `{report.stamp.digest}` (unsigned)", ""]
    out = "\n".join(lines)
    backstop(out)
    return out
