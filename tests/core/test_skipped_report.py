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
    assert "all listed in report.json" in terminal.render(report)
    assert "chart/templates" not in terminal.render(report), "paths stay out of the terminal"
    assert "Skipped files" in summary.render(report)
    assert report.to_json_dict()["skipped_files"][0]["count"] == 1


def _report(*files):  # type: ignore[no-untyped-def]
    from svalinn.cli import BUNDLED_REGISTER
    from svalinn.core.register import load_register
    from svalinn.core.report import build_report

    return build_report(
        load_register(BUNDLED_REGISTER), list(files), timestamp="2026-11-29T00:00:00Z"
    )


def test_a_skipped_file_with_a_random_looking_name_does_not_fail_the_report(tmp_path: Path) -> None:
    """N3 regression found by the security review: the path backstop must treat skipped paths as paths."""
    from typer.testing import CliRunner

    from svalinn.cli import app

    names = ["data/Logo-4fGh7Kp2Qx9Ls3Vb.yaml", "q4Zr8XkP2vLm9TbW7yNc3HdJ6sFa1Ge5.yaml"]
    files = {n: "metadata:\n  name: {{ x }}\n" for n in names}
    files["a.py"] = "x = 1\n"
    result = scan_files(tmp_path / "scan", files)
    assert sorted(result.evidence.skipped[0].paths) == sorted(names)
    evidence = tmp_path / "evidence.json"
    evidence.write_bytes(result.data)
    out = tmp_path / "out"
    run = CliRunner().invoke(app, ["report", "--evidence", str(evidence), "--out", str(out)])
    assert "RedactionError" not in run.output, run.output
    assert (out / "report.json").is_file()
    assert "Logo-4fGh7Kp2Qx9Ls3Vb.yaml" in (out / "report.json").read_text()


def test_skip_counts_from_different_runs_add_up_and_the_same_file_twice_counts_once(
    tmp_path: Path,
) -> None:
    template = "metadata:\n  name: {{ x }}\n"
    one = scan_files(
        tmp_path / "one", {"a/t.yaml": template, "b/t.yaml": template, "a.py": "x = 1\n"}
    )
    two = scan_files(tmp_path / "two", {"c/t.yaml": template, "a.py": "x = 1\n"})
    both = _report(one.evidence, two.evidence)
    assert [(g.count, g.paths) for g in both.skipped_files] == [
        (3, ("a/t.yaml", "b/t.yaml", "c/t.yaml"))
    ]
    twice = _report(one.evidence, one.evidence)
    assert [g.count for g in twice.skipped_files] == [2]


def test_merged_counts_add_up_even_when_the_listed_paths_are_capped() -> None:
    """Counts above the listed paths (the producer caps its list): 500 + 300 must be 800, not 500."""
    from svalinn.core.evidence import EvidenceFile

    def producer(prefix: str, count: int) -> EvidenceFile:
        paths = [f"{prefix}/f{i:03d}.yaml" for i in range(200)]
        return EvidenceFile.model_validate(
            {
                "schema": "svalinn.evidence-file/v1",
                "records": [],
                "incomplete": [],
                "skipped": [
                    {"category": "oversize_data_no_rule_keyword", "count": count, "paths": paths}
                ],
            }
        )

    merged = _report(producer("a", 500), producer("b", 300))
    assert [(g.count, len(g.paths)) for g in merged.skipped_files] == [(800, 400)]
