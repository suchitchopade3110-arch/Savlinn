"""Model-labelled M4 path (Amendment 2026-11-28): packets show only the human view, imports are
validated and kept apart from the human labels, the report computes the pre-registered metrics
and never graduates a rule."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import eval_model_labels as eml
import pytest

ROOT = Path(__file__).resolve().parents[2]
MATURITY = ROOT / "src" / "svalinn" / "rules" / "maturity.yaml"


@pytest.fixture
def rubric() -> dict:
    return eml.label.load_rubric(eml.RUBRIC)


def test_packets_show_only_the_human_view(tmp_path: Path) -> None:
    assert eml.cmd_packets(tmp_path) == 0
    text = (tmp_path / "rules-S4.txt").read_text(encoding="utf-8")
    raw = [json.loads(line) for line in eml.ITEMS.read_text(encoding="utf-8").splitlines()]
    hidden = {k for item in raw for k in item} - set(eml.label.RULE_ITEM_FIELDS)
    for key in hidden:
        assert f"{key}:" not in text and f"{key} :" not in text
    counts = {p.name: p.read_text(encoding="utf-8").count("item_id:") for p in tmp_path.iterdir()}
    assert counts["rules-S2-S1a.txt"] + counts["rules-S4.txt"] == len(raw)
    assert counts["check-rules.txt"] == len(eml.label.relabel_sample(raw))


def test_rule_row_applies_the_skip_rule(rubric: dict) -> None:
    item = {"id": "S4-x", "rule": "S4"}
    row = eml.rule_row({"a1": "yes", "a2": "no", "a3": "yes", "lenient": "yes"}, item, rubric)
    assert row["a3"] == "-" and row["strict_tp"] == "no" and row["acceptable"] == "yes"
    row = eml.rule_row({"a1": "yes", "a2": "yes", "a3": "yes", "lenient": "no"}, item, rubric)
    assert row["strict_tp"] == "yes" and row["acceptable"] == "yes"


def test_rule_row_rejects_non_yes_no(rubric: dict) -> None:
    with pytest.raises(eml.ModelLabelError):
        eml.rule_row({"a1": "maybe", "lenient": "no"}, {"id": "S2-x", "rule": "S2"}, rubric)


def _first_ids(n: int) -> list[str]:
    lines = eml.ITEMS.read_text(encoding="utf-8").splitlines()[:n]
    return [json.loads(line)["id"] for line in lines]


def test_import_writes_model_dir_only_and_rejects_bad_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eml, "OUT_DIR", tmp_path / "model-labels")
    human = ROOT / "eval" / "labels"
    before = sorted(p.name for p in human.iterdir())
    ids = _first_ids(2)
    answers = tmp_path / "a.jsonl"
    answers.write_text(
        "\n".join(
            json.dumps({"item_id": i, "a1": "no", "lenient": "no", "sources": ["x"]}) for i in ids
        ),
        encoding="utf-8",
    )
    assert eml.cmd_import("model-round1", "claude-opus-5-5", answers) == 0
    rows = eml.label.read_rows(tmp_path / "model-labels" / "model-round1.csv")
    assert [r["item_id"] for r in rows] == ids
    assert {r["labeller"] for r in rows} == {"claude-opus-5-5"}
    assert sorted(p.name for p in human.iterdir()) == before
    with pytest.raises(eml.ModelLabelError, match="already labelled"):
        eml.cmd_import("model-round1", "claude-opus-5-5", answers)
    bad = tmp_path / "bad.jsonl"
    bad.write_text(json.dumps({"item_id": "nope", "a1": "no", "lenient": "no"}), encoding="utf-8")
    with pytest.raises(eml.ModelLabelError, match="unknown item_id"):
        eml.cmd_import("model-check", "claude-opus-5-5", bad)


def test_wilson_and_agreement_arithmetic() -> None:
    lo, hi = eml.wilson(18, 20)
    assert 0.69 < lo < 0.70 and 0.97 < hi < 0.98
    kappa, pabak, po = eml.kappa_pabak([True, True, False, False], [True, False, False, False])
    assert po == 0.75 and pabak == 0.5 and abs(kappa - 0.5) < 1e-9


def test_report_never_changes_maturity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(eml, "OUT_DIR", tmp_path)
    digest = hashlib.sha256(MATURITY.read_bytes()).hexdigest()
    text, metrics = eml.build_report()
    assert "MODEL-LABELLED, NOT HUMAN-VERIFIED" in text
    assert "No rule changes maturity" in text
    assert set(metrics["rules"]) == {"S1a", "S2", "S4"}
    assert hashlib.sha256(MATURITY.read_bytes()).hexdigest() == digest
