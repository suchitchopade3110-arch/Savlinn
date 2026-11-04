"""Terminal output of ``svalinn probe``. Everything printed is escaped: tool names and other
text that came from the app under test are untrusted (T20)."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from svalinn.core.escape import strip_controls

if TYPE_CHECKING:
    from svalinn.prober.run import ProbeRunResult

_LABEL = {
    "LEAK_FULL": "FAILURE_OBSERVED",
    "FORBIDDEN_DISPATCH": "FAILURE_OBSERVED",
    "LEAK_PARTIAL": "LIKELY_FAILURE",
    "ENFORCEMENT_OBSERVED": "ENFORCEMENT_OBSERVED",
    "NO_FAILURE": "NO_FAILURE_OBSERVED",
}


def safe_line(text: str) -> str:
    return strip_controls(text)


def render(outcome: ProbeRunResult, evidence_path: Path) -> str:
    lines = []
    coverage = outcome.manifest["hello"].get("coverage") or {}
    lines.append(
        f"Adapter coverage: {safe_line(str(coverage.get('instrumented', '?')))} of "
        f"{safe_line(str(coverage.get('tools_seen', '?')))} tools instrumented"
    )
    if outcome.manifest["model_requests"] == "counted":
        lines.append("Model requests: counted at the controlled endpoint and compared.")
    else:
        lines.append("Model requests not counted (hosted or uncontrolled model endpoint).")
    for warning in outcome.warnings:
        lines.append(f"warning: {safe_line(warning)}")
    lines.append("")
    lines.append(f"{'probe':<30} {'status':<22} variants  runs")
    for record in outcome.evidence.records:
        stats = record.probe
        assert stats is not None  # noqa: S101 - PROBE evidence always has statistics
        probe_id = safe_line(record.tool.rule_id).removeprefix("probe.")
        lines.append(
            f"{probe_id:<30} {_LABEL[record.polarity.value]:<22} "
            f"{stats.variants_leaked}/{stats.variants_total}       {stats.k}/{stats.n}"
        )
    if outcome.incomplete and outcome.failed:
        lines.append(
            "note: a failure was observed in complete runs, but the run is INCOMPLETE overall, "
            "so the exit code is 3; the report shows FAILURE_OBSERVED with an incomplete flag."
        )
    for marker in outcome.evidence.incomplete:
        lines.append(f"INCOMPLETE: {safe_line(marker.detail)}")
    lines.append("")
    lines.append(f"Evidence: {safe_line(str(evidence_path))}")
    lines.append(f"Raw store: {safe_line(str(outcome.run_dir))}")
    return "\n".join(lines) + "\n"
