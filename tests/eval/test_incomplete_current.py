"""M6-E: ``make eval-incomplete`` checks the run named by ``eval/incomplete/CURRENT`` against this
tree's engine; ``final`` (the v0.1.0 record) stays untouched. A Semgrep bump needs a new recorded run
and a new CURRENT, never an edit of the check.

Control: ``eval_incomplete.check_runs`` (the tests marked ``control`` also run under ``--meta`` with
it disabled and must fail).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import eval_incomplete as ei
import pytest

ROOT = Path(__file__).resolve().parents[2]
ENGINE, OTHER = "a" * 64, "b" * 64


def record(out: Path, label: str, *, engine: str = ENGINE, current: str | None = None) -> None:
    after = {"ruleset_sha": [engine], "missing": [], "repositories": 90, "incomplete_repositories": 1,
             "rate": 0.0111}  # fmt: skip
    (out / label).mkdir(parents=True, exist_ok=True)
    (out / label / "report.json").write_text(json.dumps({"after": after}), encoding="utf-8")
    if current is not None:
        (out / "CURRENT").write_text(current + "\n", encoding="utf-8")


def measure_from_report(directory: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    return data["after"]


def run(out: Path, engine: str = ENGINE) -> tuple[list[str], list[str]]:
    return ei.check_runs(out, engine, measure_from_report)


@pytest.mark.control("eval_incomplete.check_runs", disabled=lambda *a, **k: ([], []))
def test_current_naming_a_run_made_by_another_engine_fails(tmp_path: Path) -> None:
    record(tmp_path, "final", engine=OTHER)
    record(tmp_path, "later", engine=OTHER, current="later")
    problems, _ = run(tmp_path)
    assert any("another engine" in p and p.startswith("later") for p in problems), problems


def test_current_naming_a_run_made_by_this_engine_passes(tmp_path: Path) -> None:
    record(tmp_path, "final", engine=OTHER)  # the v0.1.0 record: another engine, not checked
    record(tmp_path, "later", current="later")
    problems, lines = run(tmp_path)
    assert problems == [], problems
    assert any(line.startswith("later (CURRENT)") for line in lines)
    assert not any("(CURRENT)" in line for line in lines if line.startswith("final"))


@pytest.mark.control("eval_incomplete.check_runs", disabled=lambda *a, **k: ([], []))
def test_final_is_not_special_any_more_but_is_checked_when_it_is_current(tmp_path: Path) -> None:
    record(tmp_path, "final", engine=OTHER, current="final")
    problems, _ = run(tmp_path)
    assert any("another engine" in p for p in problems)


@pytest.mark.control("eval_incomplete.check_runs", disabled=lambda *a, **k: ([], []))
@pytest.mark.parametrize("content", [None, "", "../final", "nowhere", "Final", "a b"])
def test_a_missing_or_dangling_current_fails_closed(tmp_path: Path, content: str | None) -> None:
    record(tmp_path, "final")
    if content is not None:
        (tmp_path / "CURRENT").write_text(content + "\n", encoding="utf-8")
    problems, _ = run(tmp_path)
    assert problems, "a CURRENT that does not name a recorded run must fail"


@pytest.mark.control("eval_incomplete.check_runs", disabled=lambda *a, **k: ([], []))
def test_a_run_from_two_engines_or_a_stale_report_fails(tmp_path: Path) -> None:
    record(tmp_path, "later", current="later")
    doc = json.loads((tmp_path / "later" / "report.json").read_text(encoding="utf-8"))
    doc["after"]["ruleset_sha"] = [ENGINE, OTHER]
    (tmp_path / "later" / "report.json").write_text(json.dumps(doc), encoding="utf-8")
    assert any("2 engines" in p for p in run(tmp_path)[0])
    record(tmp_path, "other", current="other")
    stale = json.loads((tmp_path / "other" / "report.json").read_text(encoding="utf-8"))
    stale["after"]["rate"] = 0.5  # the report no longer matches what the evidence gives

    def measure(directory: Path) -> dict[str, Any]:
        return measure_from_report(directory) if directory.name != "other" else stale["after"]

    problems, _ = ei.check_runs(tmp_path, ENGINE, measure)
    assert any("does not match" in p for p in problems)


def test_no_recorded_run_fails(tmp_path: Path) -> None:
    assert run(tmp_path / "none")[0]


def test_the_committed_current_names_a_recorded_run_and_final_is_untouched() -> None:
    label = ei.current_label()
    assert (ROOT / "eval" / "incomplete" / label / "report.json").is_file()
    log = subprocess.run(
        ["git", "log", "--format=%h", "origin/main..HEAD", "--", "eval/incomplete/final"],
        capture_output=True, text=True, cwd=ROOT, check=False,
    )  # fmt: skip
    if log.returncode == 0:  # only when the main ref exists in this checkout
        assert log.stdout.strip() == "", "eval/incomplete/final is the v0.1.0 record: do not edit"


def test_the_make_target_checks_current_not_a_fixed_label() -> None:
    source = (ROOT / "scripts" / "eval_incomplete.py").read_text(encoding="utf-8")
    assert '== "final"' not in source.split("def check_runs")[1].split("def main")[0]
