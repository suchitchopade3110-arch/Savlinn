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
            f"{row['wilson'][0]:.3f} to {row['wilson'][1]:.3f} | {row['lenient_precision']:.3f} |"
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
    allowed.add(f"{rn.BAR_DETECTOR:.3f}")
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
    ):
        assert needle in body, needle
    memory = METRICS["detector_cross"]["memory"]["miss"]
    multi = METRICS["detector_cross"]["multi_agent"]["miss"]
    assert f"in {memory} cells" in body
    assert f"in {multi}." in body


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
    inputs = json.loads(rn.INPUTS.read_text(encoding="utf-8"))
    report = json.loads(
        (rn.INCOMPLETE_DIR / inputs["incomplete_run"] / "report.json").read_text(encoding="utf-8")
    )
    body = text()
    after = report["after"]
    assert f"({after['incomplete_repositories']} of {after['repositories']}) now" in body
    for cause, count in after["markers_by_cause"].items():
        assert f"| {cause} | {count} |" in body
