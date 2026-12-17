"""M5-B J7: the release notes are generated from the recorded results and say what they must."""

from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import release_notes as rn  # noqa: E402
from eval_incomplete import current_label  # noqa: E402

NOTES = ROOT / "docs" / "RELEASE-NOTES-v0.1.md"
METRICS = json.loads(rn.METRICS.read_text(encoding="utf-8"))


def text() -> str:
    return NOTES.read_text(encoding="utf-8")


def test_the_notes_are_exactly_what_the_script_generates() -> None:
    assert NOTES.read_text(encoding="utf-8") == rn.build()


def test_the_notes_file_fails_the_check_when_it_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stale = tmp_path / "notes.md"
    stale.write_text(NOTES.read_text(encoding="utf-8") + "\nedited by hand\n", encoding="utf-8")
    monkeypatch.setattr(rn, "OUT", stale)
    monkeypatch.setattr(sys, "argv", ["release_notes.py", "--check"])
    assert rn.main() == 1
    stale.write_text(rn.build(), encoding="utf-8")
    assert rn.main() == 0


def test_every_per_rule_number_comes_from_metrics_json() -> None:
    body = text()
    for name, row in METRICS["rules"].items():
        cells = (
            f"| {name} | {row['n']} | {row['strict_precision']:.3f} | "
            f"{row['wilson'][0]:.3f} to {row['wilson'][1]:.3f} | {row['lenient_precision']:.3f} | "
        )
        assert cells in body, name
    err = METRICS["detector_error"]
    assert f"{err['rate']:.3f}" in body
    assert f"{err['wilson_upper']:.3f}" in body
    assert f"{METRICS['agreement']['kappa']:.3f}" in body
    assert f"{METRICS['agreement']['pabak']:.3f}" in body


def test_changing_a_number_in_metrics_json_changes_the_notes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    changed = copy.deepcopy(METRICS)
    changed["rules"]["S2"]["strict_precision"] = 0.123
    path = tmp_path / "metrics.json"
    path.write_text(json.dumps(changed), encoding="utf-8")
    monkeypatch.setattr(rn, "METRICS", path)
    assert "0.123" in rn.build()
    assert "0.123" not in text()


def test_no_precision_like_number_is_typed_by_hand() -> None:
    """Every three-decimal number in the notes is one the generator derives from the data."""
    body = text()
    allowed: set[str] = set()

    def collect(node: Any) -> None:
        if isinstance(node, dict):
            for v in node.values():
                collect(v)
        elif isinstance(node, list):
            for v in node:
                collect(v)
        elif isinstance(node, float):
            allowed.add(f"{node:.3f}")

    collect(METRICS)
    allowed.update(
        f"{bar:.3f}"
        for bar in (rn.BAR_DETECTOR, rn.BAR_STRICT, rn.BAR_WILSON_LOWER, rn.BAR_LENIENT)
    )
    for number in re.findall(r"(?<![\d.])\d\.\d{3}(?![\d.])", body):
        assert number in allowed, f"{number} is not from metrics.json"


def test_it_says_the_evaluation_is_model_labelled_not_human_verified_and_preliminary() -> None:
    body = text()
    assert "model-labelled, not human-verified, and preliminary" in body
    assert "No rule graduates" in body
    assert body.count("model-labelled") >= 2


def test_it_says_which_findings_block_and_which_only_warn() -> None:
    body = text()
    assert "Probe findings block" in body
    assert "Static rules are experimental: they warn and never block" in body
    assert "never fails the gate" in body


def test_it_lists_every_known_limit() -> None:
    body = text()
    for needle in (
        "R1",  # as decided by the maintainer
        "S1: reports and baselines are not signed",
        "S4 matches tools by name",
        "Detector misses on memory and multi-agent",
        "Streaming responses are not covered",
        "Scans that end `INCOMPLETE`",
        "the detector bar is not met",
        "The probe guard reads the runner's environment",
        "Leak detection has limits",
        "Some file names make every scan `INCOMPLETE`",
        "a:b.py",
        "Only some rules were evaluated",
        "Skipped files",
        "Python 3.11",
        "register-lite",
        "has not been recorded yet",
        "never produce",
    ):
        assert needle in body, needle
    cross = METRICS["detector_cross"]
    memory, multi = cross["memory"], cross["multi_agent"]
    assert (
        f"present in {memory['tp'] + memory['miss']} cells, and the detector missed it in {memory['miss']}"
        in body
    )
    assert (
        f"present in {multi.get('tp', 0) + multi['miss']} cells, missed in {multi['miss']}" in body
    )


def test_the_detector_cells_are_counted_from_the_data() -> None:
    cross = METRICS["detector_cross"]
    total = sum(sum(c.get(k, 0) for k in ("tp", "tn", "miss", "fp")) for c in cross.values())
    not_detected = sum(c.get("miss", 0) + c.get("tn", 0) for c in cross.values())
    missed = sum(c.get("miss", 0) for c in cross.values())
    body = text()
    assert f"covered {total} (repository, capability) cells" in body
    assert f'said "not detected" in {not_detected} of them' in body
    assert f"present in {missed} of those" in body
    assert (
        f"| memory | {cross['memory']['tp'] + cross['memory']['miss']} | {cross['memory']['miss']} |"
        in body
    )


def test_the_verdicts_are_computed_not_typed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    changed = copy.deepcopy(METRICS)
    changed["detector_error"]["rate"] = 0.01
    for row in changed["rules"].values():
        row.update(n=40, strict_precision=0.99, lenient_precision=0.99, wilson=[0.9, 1.0])
    path = tmp_path / "metrics.json"
    path.write_text(json.dumps(changed), encoding="utf-8")
    monkeypatch.setattr(rn, "METRICS", path)
    body = rn.build()
    assert "the detector bar is met" in body
    assert "| met |" in body
    assert "At least one rule meets the precision bars" in body
    assert "No rule meets the pre-registered precision bars" not in body
    assert "below the minimum" not in body


@pytest.mark.parametrize("status", ["pending", "accepted", "blocking"])
def test_the_r1_paragraph_follows_the_recorded_decision(
    status: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    inputs = json.loads(rn.INPUTS.read_text(encoding="utf-8"))
    inputs["r1"] = {"status": status, "decided_on": "2026-12-01"}
    path = tmp_path / "inputs.json"
    path.write_text(json.dumps(inputs), encoding="utf-8")
    monkeypatch.setattr(rn, "INPUTS", path)
    body = rn.build()
    if status == "pending":
        assert "decision on it is pending" in body
    elif status == "accepted":
        assert "accepted by the maintainer on 2026-12-01" in body
    else:
        assert "blocks this release" in body


def test_an_unknown_r1_status_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    inputs = json.loads(rn.INPUTS.read_text(encoding="utf-8"))
    inputs["r1"]["status"] = "waived"
    path = tmp_path / "inputs.json"
    path.write_text(json.dumps(inputs), encoding="utf-8")
    monkeypatch.setattr(rn, "INPUTS", path)
    with pytest.raises(SystemExit):
        rn.build()


def test_the_incomplete_numbers_come_from_the_recorded_run() -> None:
    report = json.loads(
        (rn.INCOMPLETE_DIR / current_label(rn.INCOMPLETE_DIR) / "report.json").read_text(
            encoding="utf-8"
        )
    )
    body = text()
    after = report["after"]
    assert f"({after['incomplete_repositories']} of {after['repositories']}) now" in body
    for cause, count in after["markers_by_cause"].items():
        assert f"| {cause} | {count} |" in body


def test_the_notes_read_the_run_named_by_current(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Not a hard-coded label: another CURRENT gives another run's numbers, a dangling one stops."""
    real = json.loads((rn.INCOMPLETE_DIR / "final" / "report.json").read_text(encoding="utf-8"))
    other = copy.deepcopy(real)
    other["after"]["incomplete_repositories"] = 1
    other["after"]["repositories"] = 90
    (tmp_path / "later").mkdir()
    (tmp_path / "later" / "report.json").write_text(json.dumps(other), encoding="utf-8")
    (tmp_path / "CURRENT").write_text("later\n", encoding="utf-8")
    monkeypatch.setattr(rn, "INCOMPLETE_DIR", tmp_path)
    assert "(1 of 90) now" in rn.build()
    (tmp_path / "CURRENT").write_text("nowhere\n", encoding="utf-8")
    with pytest.raises(SystemExit, match=r"no recorded report\.json"):
        rn.build()
