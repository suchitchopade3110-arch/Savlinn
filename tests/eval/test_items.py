"""G3/G8 inputs: the labelling items. At most 5 per repository, at most 30 per rule, n >= 20 flag,
seeded selection, only whitelisted fields in the labeller's file, what Svalinn said kept apart."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import eval_items
import eval_scan
import label
import pytest
from eval_evidence import CAP_PER_REPO, CAP_PER_RULE, capped, eligible, noise_count


def record(
    rule: str, rid: str, path: str, line: int, sub: str | None = None, **over: Any
) -> dict[str, Any]:
    base = {
        "id": rid, "kind": "STATIC_H", "polarity": "VULN_PRESENT", "severity": "error",
        "subcontrol_id": sub, "message": "MSG-HIDDEN-TOKEN", "maturity": "experimental",
        "tool": {"rule_id": rule}, "location": {"path": path, "line": line, "end_line": line, "snippet": "x"},
    }  # fmt: skip
    return {**base, **over}


def write_evidence(
    tmp: Path, name: str, records: list[dict[str, Any]], source: str | None = None
) -> None:
    (tmp / "ev").mkdir(exist_ok=True)
    (tmp / "ev" / f"{eval_scan.safe(name)}.json.gz").write_bytes(
        gzip.compress(json.dumps({"records": records}).encode())
    )
    if source is not None:
        repo = tmp / "cache" / eval_scan.safe(name)
        repo.mkdir(parents=True, exist_ok=True)
        (repo / "app.py").write_text(source)


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(eval_scan, "EVIDENCE", tmp_path / "ev")
    monkeypatch.setattr(eval_scan, "CACHE", tmp_path / "cache")
    return tmp_path


def summary(pools: dict[str, list[str]]) -> dict[str, Any]:
    return {
        "results": {
            p: [{"name": n, "sha": "a" * 40, "valid_evidence": True} for n in names]
            for p, names in pools.items()
        }
    }


def test_at_most_five_per_repository_and_the_choice_is_seeded(world: Path) -> None:
    recs = [record("S2", f"r{i:02d}", "app.py", i + 1) for i in range(9)]
    doc = {"records": recs}
    first = [r["id"] for r in capped(doc, "S2", "seed-a")]
    assert len(first) == CAP_PER_REPO
    assert first == [r["id"] for r in capped({"records": list(reversed(recs))}, "S2", "seed-a")]
    assert first != [r["id"] for r in capped(doc, "S2", "seed-b")]


def test_only_the_rules_own_eligible_findings_count() -> None:
    doc = {
        "records": [
            record("S4", "a", "t.py", 3, "R12.sc1"),
            record("S4", "b", "t.py", 3, "R12.sc1"),  # same (path, line): one finding
            record("S4", "c", "t.py", 9, "R12.sc2"),  # the gate record is not the S4 tool finding
            record("S2", "d", "m.py", 1),
            record("S2", "e", "m.py", 2, location=None),  # no location: not eligible
        ]
    }
    assert [r["id"] for r in eligible(doc, "S4")] == ["a"]
    assert [r["id"] for r in eligible(doc, "S2")] == ["d"]


def test_noise_counts_what_a_user_would_see() -> None:
    doc = {
        "records": [
            record("S2", "1", "a.py", 1),  # error
            record("S4", "2", "a.py", 2, severity="warning", polarity="CONTROL_ABSENT"),
            record("S4", "3", "a.py", 3, severity="note"),
            record("S4", "4", "a.py", 4, polarity="CONTROL_DETECTED"),
            record(
                "detector.rag",
                "5",
                "a.py",
                5,
                kind="DETECTOR",
                polarity="CAPABILITY_PRESENT",
                severity="note",
            ),
        ]
    }
    assert noise_count(doc) == 2


def test_items_are_capped_per_rule_hidden_fields_stay_out_and_linkage_keeps_them(
    world: Path,
) -> None:
    names = [f"org/r{i}" for i in range(12)]
    for n in names:
        write_evidence(
            world,
            n,
            [record("S2", f"{n}-{j}", "app.py", 3 + j) for j in range(6)],
            source="a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\nm\nn\n",
        )
    items, linkage, stats = eval_items.build_rule_items(summary({"S2": names, "S4": [], "S1a": []}))
    assert len(items) == CAP_PER_RULE  # 12 repos x 5 = 60 capped, kept 30
    assert stats["S2"]["items"] == CAP_PER_RULE
    assert stats["S2"]["n_ge_20"] is True
    assert max(stats["S2"]["items_per_repository"].values()) <= CAP_PER_REPO
    for item in items:
        assert set(item) <= label.RULE_ITEM_FIELDS
        assert "MSG-HIDDEN-TOKEN" not in json.dumps(item)
    assert {row["item_id"] for row in linkage} == {i["id"] for i in items}
    assert all(
        row["severity"] == "error" and "MSG-HIDDEN-TOKEN" in row["message"] for row in linkage
    )
    item = items[0]
    assert item["context"] and item["context_first"] >= 1
    assert (
        item["url"].startswith("https://github") and "/org/r" in item["url"] and "#L" in item["url"]
    )


def test_a_rule_with_fewer_than_twenty_items_is_flagged(world: Path) -> None:
    names = [f"org/r{i}" for i in range(3)]
    for n in names:
        write_evidence(
            world,
            n,
            [record("S4", f"{n}-{j}", "t.py", 2 + j, "R12.sc1") for j in range(3)],
            source="x\n" * 20,
        )
    _items, _linkage, stats = eval_items.build_rule_items(
        summary({"S2": [], "S4": names, "S1a": []})
    )
    assert stats["S4"]["items"] == 9
    assert stats["S4"]["n_ge_20"] is False


def test_the_selection_is_a_pure_function_of_the_seed(world: Path) -> None:
    names = [f"org/r{i}" for i in range(10)]
    for n in names:
        write_evidence(
            world,
            n,
            [record("S2", f"{n}-{j}", "app.py", 2 + j) for j in range(5)],
            source="x\n" * 30,
        )
    a = eval_items.build_rule_items(summary({"S2": names, "S4": [], "S1a": []}))[0]
    b = eval_items.build_rule_items(summary({"S2": list(reversed(names)), "S4": [], "S1a": []}))[0]
    assert sorted(i["id"] for i in a) == sorted(i["id"] for i in b)


def test_context_never_follows_a_symlink_out_of_the_checkout(world: Path) -> None:
    repo = world / "cache" / "org__r"
    repo.mkdir(parents=True)
    (world / "secret.txt").write_text("TOP-SECRET")
    (repo / "link.py").symlink_to(world / "secret.txt")
    assert eval_items.read_context(repo, "link.py", 1, 1) is None


def test_the_committed_item_files_carry_only_visible_fields() -> None:
    items = Path(__file__).resolve().parents[2] / "eval" / "items" / "items.jsonl"
    if not items.exists():
        pytest.skip("items are built after the scans")
    assert eval_items.check() == 0
