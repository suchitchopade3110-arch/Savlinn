"""G4: the mutation harness. Operators are valid, every rule has negative controls, a miss is
reported as a miss, and the recall arithmetic and bar are what the pre-registration says."""

from __future__ import annotations

import ast
import json
import tomllib
from pathlib import Path
from typing import Any

import eval_corpus
import eval_mutation as em
import eval_scan
import pytest
import yaml


def test_every_python_operator_is_valid_python_and_every_config_operator_parses() -> None:
    for op in em.OPERATORS:
        if op.kind == "py":
            ast.parse(op.snippet)
        elif op.config_path.endswith(".json"):
            json.loads(op.snippet)
        elif op.config_path.endswith(".toml"):
            tomllib.loads(op.snippet)
        else:
            yaml.safe_load(op.snippet)


def test_each_evaluated_rule_has_several_forms_and_negative_controls() -> None:
    for rule in ("S1a", "S2", "S4", "S3"):
        true = [o for o in em.OPERATORS if o.rule == rule and o.expect]
        neg = [o for o in em.OPERATORS if o.rule == rule and not o.expect]
        assert len(true) >= 8, rule
        assert len(neg) >= 1, rule
    forms = {o.id for o in em.OPERATORS if o.rule == "S4"}
    assert {"tool-getattr", "tool-dunder-import", "tool-import-module"} <= forms  # the M3-B forms
    forms = {o.id for o in em.OPERATORS if o.rule == "S2"}
    assert {"kwargs-dict", "splat-literal", "splat-dict-call", "truthy-one"} <= forms
    cross = [o for o in em.OPERATORS if o.rule == "S3" and o.group == "cross-function"]
    assert len(cross) >= 2  # S3 cross-function is reported separately


def make_hosts(tmp_path: Path, count: int = 4) -> dict[str, Any]:
    root = tmp_path / "cache"
    rows = []
    for i in range(count):
        repo = f"org{i}/repo{i}"
        d = root / repo.replace("/", "__")
        d.mkdir(parents=True)
        (d / "app.py").write_text(
            "import json\n\n\ndef main():\n    return json.dumps({})\n" * 12, encoding="utf-8"
        )
        rows.append({"name": repo, "valid_evidence": True})
    return {"results": {"S2": rows}}


def test_mutants_are_valid_seeded_and_never_clash_with_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(eval_scan, "CACHE", tmp_path / "cache")
    summary = make_hosts(tmp_path)
    mutants, files = em.build_mutants(summary)
    again, files2 = em.build_mutants(summary)
    assert [m.mutant_id for m in mutants] == [m.mutant_id for m in again]
    assert files == files2  # a pure function of the seed and the hosts
    for m in mutants:
        text = files[m.path]
        if m.kind == "py":
            ast.parse(text)
            lines = text.split("\n")
            assert "\n".join(lines[m.start - 1 : m.end]).strip() == m.text.strip()
    assert sum(1 for m in mutants if m.operator == "direct") == em.HOSTS_PER_FORM


def finding(path: str, line: int, rule: str, sub: str | None = None) -> dict[str, Any]:
    return {
        "id": f"{path}{line}",
        "tool": {"rule_id": rule},
        "subcontrol_id": sub,
        "location": {"path": path, "line": line},
    }


def mutant(**over: Any) -> em.Mutant:
    base = dict(
        mutant_id="S2-direct-0",
        operator="direct",
        rule="S2",
        kind="py",
        path="m/app.py",
        host="o/r:app.py",
        start=10,
        end=12,
        text="x",
        expect=True,
        group="same-function",
        outside_definition=False,
    )
    return em.Mutant(**{**base, **over})


def test_a_mutant_is_caught_only_by_an_eligible_finding_at_the_inserted_lines() -> None:
    m = mutant()
    assert em.caught({"records": [finding("m/app.py", 11, "S2")]}, m)
    assert not em.caught({"records": [finding("m/app.py", 3, "S2")]}, m)  # a pre-existing line
    assert not em.caught({"records": [finding("other/app.py", 11, "S2")]}, m)
    assert not em.caught({"records": [finding("m/app.py", 11, "S4", "R12.sc1")]}, m)  # another rule
    assert not em.caught(
        {"records": [finding("m/app.py", 11, "S4", "R12.sc2")]}, mutant(rule="S4")
    )  # S4's gate record is not the tool finding
    assert em.caught({"records": [finding("m/app.py", 11, "S4", "R12.sc1")]}, mutant(rule="S4"))
    assert em.caught(
        {"records": [finding("c/.mcp.json", 7, "S1a")]},
        mutant(rule="S1a", kind="config", path="c/.mcp.json", start=1, end=3),
    )


def result(
    rule: str, op: str, caught: bool, expect: bool = True, group: str = "same-function"
) -> dict[str, Any]:
    return {
        "mutant_id": f"{rule}-{op}",
        "operator": op,
        "rule": rule,
        "expect": expect,
        "caught": caught,
        "group": group,
        "outside_definition": False,
    }


def test_recall_arithmetic_miss_classes_and_negative_controls() -> None:
    rows = (
        [result("S2", "a", True)] * 9
        + [result("S2", "b", False)]
        + [result("S2", "neg", True, expect=False)]
    )
    rows += [result("S4", "x", True)] * 2 + [
        result("S3", "same", True),
        result("S3", "cross", False, group="cross-function"),
    ]
    table = em.recall_table(rows)
    assert table["S2"]["recall"] == 0.9
    assert table["S2"]["missed_forms"] == ["b"]
    assert table["S2"]["negative_controls_flagged"] == 1
    assert table["S3"]["by_group"] == {
        "cross-function": {"caught": 0, "total": 1},
        "same-function": {"caught": 1, "total": 1},
    }
    assert table["S1a"]["recall"] is None


def test_the_recall_bar_is_the_preregistered_one() -> None:
    assert em.BAR == 0.90
    text = (Path(__file__).resolve().parents[2] / "eval" / "PREREGISTRATION.md").read_text(
        encoding="utf-8"
    )
    assert "≥ 0.90" in text
    assert eval_corpus.ENGINE_DIGEST in text


def test_the_committed_results_recompute() -> None:
    root = Path(__file__).resolve().parents[2] / "eval" / "mutation"
    if not (root / "results.json").exists():
        pytest.skip("mutation results are produced later in Phase 1")
    assert em.check() in (
        0,
        1,
    )  # the table must at least be consistent; the bar itself is reported, not asserted
