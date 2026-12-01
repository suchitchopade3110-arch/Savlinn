"""Terminal table (M1.4, T13 terminal part).

Untrusted text is passed through ``escape.terminal_text`` and rendered as ``rich.text.Text``,
never as markup, so ``[bold]`` or ``[link=...]`` in a title or reason stays literal and no
escape sequence from the data reaches the terminal. Default view: assessed rows only.
"""

from __future__ import annotations

import io

from rich.console import Console
from rich.table import Table
from rich.text import Text

from svalinn.core import escape as _escape
from svalinn.core import redact as _redact
from svalinn.core import skipped
from svalinn.core.evidence import Status
from svalinn.core.gate import GateResult
from svalinn.core.report import Report, Row

_STYLE = {
    Status.INCOMPLETE: "bold magenta",
    Status.FAILURE_OBSERVED: "bold red",
    Status.LIKELY_FAILURE: "yellow",
    Status.STALE: "dim",
    Status.NOT_ASSESSED: "dim",
    Status.CONTROL_DETECTED: "cyan",
    Status.NO_FAILURE_OBSERVED: "green",
    Status.ENFORCEMENT_OBSERVED: "bold green",
    Status.FEATURE_NOT_DETECTED: "blue",
}


def backstop(text: str) -> None:
    """Last check before the terminal sink (defence in depth behind escaping and capture)."""
    _redact.assert_redacted(text, "terminal")


def cell(text: str) -> Text:
    """Untrusted text as an inert rich ``Text`` (control: never parsed as markup)."""
    return Text(_escape.terminal_text(text))


def _flags(row: Row) -> str:
    flags = []
    if row.flags.contradicted:
        flags.append("N/A CONTRADICTED")
    elif row.flags.na_claimed:
        flags.append("N/A claimed")
    if row.flags.withheld_reasons:
        flags.append("not-detected withheld: " + ", ".join(row.flags.withheld_reasons))
    if row.stale_evidence_ids:
        flags.append(f"{len(row.stale_evidence_ids)} stale")
    if row.suppressions:
        flags.append(f"{row.suppressions} suppressed (ignored)")
    if row.channels_observed:
        flags.append("channels: " + ", ".join(row.channels_observed))
    return "; ".join(flags)


def render(report: Report, *, show_all: bool = False, width: int = 120, color: bool = False) -> str:
    rows = report.rows if show_all else report.assessed_rows
    table = Table(title=f"Svalinn report ({len(rows)} of {len(report.rows)} risks shown)")
    for name in ("Risk", "Status", "Enforced", "Evidence", "Title", "Flags"):
        table.add_column(name, overflow="fold")
    for row in rows:
        table.add_row(
            Text(row.risk_id),
            Text(row.status.value, style=_STYLE[row.status]),
            Text(f"{row.enforcement.observed}/{row.enforcement.total}"),
            Text(str(len(row.evidence_ids))),
            cell(row.title),
            cell(_flags(row)),
        )
    buffer = io.StringIO()
    console = Console(
        file=buffer,
        width=width,
        force_terminal=color,
        no_color=not color,
        color_system="standard" if color else None,
        highlight=False,
        emoji=False,
        markup=False,
    )
    console.print(table)
    links = [(row.risk_id, link) for row in rows for link in row.tool_links]
    if links:
        tools = Table(title="Tools: static evidence beside probe evidence (same tool name)")
        for name in ("Risk", "Tool", "Static", "Probe", "Defined at"):
            tools.add_column(name, overflow="fold")
        for risk_id, link in links:
            where = ", ".join(f"{s.path}:{s.line}" if s.line else s.path for s in link.sites)
            if link.ambiguous:
                where += " (several definitions: the probe can't tell which)"
            tools.add_row(
                Text(risk_id),
                cell(link.tool),
                cell(link.static.label + (" (capped)" if link.static.capped else "")),
                cell(link.probe.label + (" (capped)" if link.probe.capped else "")),
                cell(where),
            )
        console.print(tools)
    for group in report.skipped_files:
        listed = len(group.paths)
        where = (
            "all listed in report.json"
            if listed == group.count
            else f"the first {listed} are listed in report.json"
        )
        console.print(
            cell(
                f"Skipped, no rule can read it: {group.count} file(s), category {group.category} "
                f"({where}): {skipped.describe(group.category)}."
            )
        )
    gate_style = {"ok": "green", "failed": "bold red", "incomplete": "bold magenta"}
    console.print(Text(f"Gate: {report.gate.result.value}", style=gate_style[report.gate.result]))
    for reason in report.gate.reasons:
        console.print(cell(f"  - {reason}"))
    if report.gate.result is GateResult.INCOMPLETE:
        console.print(Text("INCOMPLETE: the result can't be trusted (exit 3)."))
    console.print(Text(f"Stamp: {report.stamp.digest} (unsigned)"))
    out = buffer.getvalue()
    backstop(out)
    return out
