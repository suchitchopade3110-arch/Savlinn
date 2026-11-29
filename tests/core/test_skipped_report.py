"""M5-B J2: skipped files are listed in the evidence, the report and its outputs (never silent)."""

from __future__ import annotations

from pathlib import Path

from engine_support import scan_files


def test_skipped_files_reach_the_report_and_its_outputs(tmp_path: Path) -> None:
    from svalinn.cli import BUNDLED_REGISTER
    from svalinn.core.outputs import summary, terminal
    from svalinn.core.register import load_register
    from svalinn.core.report import build_report

    template = "metadata:\n  name: {{ x }}\n"
    result = scan_files(tmp_path, {"chart/templates/sa.yaml": template, "a.py": "x = 1\n"})
    report = build_report(
        load_register(BUNDLED_REGISTER), [result.evidence], timestamp="2026-11-29T00:00:00Z"
    )
    assert [(g.category, g.count, g.paths) for g in report.skipped_files] == [
        ("config_not_parsed_no_rule_keyword", 1, ("chart/templates/sa.yaml",))
    ]
    assert "Skipped, no rule can read it: 1 file(s)" in terminal.render(report)
    assert "chart/templates/sa.yaml" in terminal.render(report)
    assert "Skipped files" in summary.render(report)
    assert report.to_json_dict()["skipped_files"][0]["count"] == 1
