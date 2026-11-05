"""E10: maturity comes from one manifest; with every entry experimental no output holds
FAILURE_OBSERVED, CONTROL_DETECTED or FEATURE_NOT_DETECTED; an `evaluated` entry lets that rule
produce FAILURE_OBSERVED."""

from __future__ import annotations

from pathlib import Path

import pytest
from engine_support import scan_files
from factories import STUB_REGISTER

from svalinn.core.register import load_register
from svalinn.core.report import build_report
from svalinn.rules import maturity
from svalinn.rules.maturity import MATURITY_FILE, load_maturity

RICH = {
    "a.py": (
        "from langchain_community.tools import ShellTool\n"
        "from transformers import AutoModel\n"
        "t = ShellTool()\n"
        "m = AutoModel.from_pretrained('x', trust_remote_code=True)\n"
    ),
    "gate.py": "from langgraph.types import interrupt\nx = interrupt('ok')\n",
    ".mcp.json": '{"mcpServers": {"s": {"command": "npx", "args": ["pkg"]}}}',
    ".env.production": "SVALINN_TEST_MODE=1\nAPP_ENV=production\n",
}


def statuses(result: object) -> set[str]:
    report = build_report(load_register(STUB_REGISTER), [result.evidence])  # type: ignore[attr-defined]
    found = {row.status.value for row in report.rows}
    found |= {s.status.value for row in report.rows for s in row.subcontrols}
    return found


def test_every_entry_of_the_manifest_is_experimental_and_covers_every_rule_and_detector() -> None:
    table = load_maturity()
    assert set(table["rules"]) == {"S1a", "S1b", "S2", "S3", "S4", "SX", "R1"}
    assert set(table["detectors"]) == {
        "rag", "agents_tools", "memory", "multi_agent", "code_execution", "frontier_model",
    }  # fmt: skip
    assert set(table["external"]) == {"bandit"}
    assert {v for section in table.values() for v in section.values()} == {"experimental"}


@pytest.mark.control("svalinn.engine.maturity_of", disabled=lambda *_a, **_k: "evaluated")
def test_with_everything_experimental_no_output_is_a_confirmed_or_good_status(
    tmp_path: Path,
) -> None:
    result = scan_files(tmp_path, RICH)
    assert {r.maturity.value for r in result.evidence.records} == {"experimental"}
    found = statuses(result)
    assert not found & {
        "FAILURE_OBSERVED",
        "CONTROL_DETECTED",
        "FEATURE_NOT_DETECTED",
        "ENFORCEMENT_OBSERVED",
        "NO_FAILURE_OBSERVED",
    }
    assert "LIKELY_FAILURE" in found  # the findings are still shown


def test_flipping_one_entry_to_evaluated_lets_that_rule_fail(tmp_path: Path) -> None:
    flipped = tmp_path / "maturity.yaml"
    flipped.write_text(MATURITY_FILE.read_text().replace("  S2: experimental", "  S2: evaluated"))
    result = scan_files(tmp_path / "r", RICH, maturity_path=flipped)
    by_rule = {r.tool.rule_id: r.maturity.value for r in result.evidence.records}
    assert by_rule["S2"] == "evaluated" and by_rule["S4"] == "experimental"
    report = build_report(load_register(STUB_REGISTER), [result.evidence])
    rows = {row.risk_id: row.status.value for row in report.rows if row.assessed}
    assert rows["R03"] == "FAILURE_OBSERVED"
    assert rows["R12"] == "LIKELY_FAILURE" and rows["R14"] == "LIKELY_FAILURE"


def test_a_bad_manifest_is_refused(tmp_path: Path) -> None:
    from svalinn.core.errors import IncompleteError

    bad = tmp_path / "m.yaml"
    bad.write_text(
        "schema: svalinn.maturity/v1\nrules: {S1a: certain}\ndetectors: {}\nexternal: {}\n"
    )
    with pytest.raises(IncompleteError):
        maturity.load_maturity(bad)
    assert maturity.maturity_of("rules", "unknown-rule") == "experimental"  # the safe side


def _entries() -> list[tuple[str, str]]:
    table = load_maturity()
    return [
        (section, key) for section in ("rules", "detectors", "external") for key in table[section]
    ]


@pytest.mark.parametrize(("section", "key"), _entries())
def test_each_manifest_entry_alone_controls_its_own_maturity(
    tmp_path: Path, section: str, key: str
) -> None:
    """Flip one entry at a time: only that entry reads back as evaluated (no entry is ignored,
    none leaks into another)."""
    lines = MATURITY_FILE.read_text().splitlines()
    inside = ""
    out = []
    for line in lines:
        if line and not line.startswith((" ", "#")) and line.endswith(":"):
            inside = line[:-1]
        if inside == section and line.strip() == f"{key}: experimental":
            line = line.replace("experimental", "evaluated")
        out.append(line)
    flipped = tmp_path / "m.yaml"
    flipped.write_text("\n".join(out) + "\n")
    table = load_maturity(flipped)
    for other_section, other_key in _entries():
        expected = "evaluated" if (other_section, other_key) == (section, key) else "experimental"
        assert maturity.maturity_of(other_section, other_key, table) == expected


@pytest.mark.parametrize("rule", ["S1a", "S1b", "S2", "S4", "SX"])
def test_flipping_a_rule_changes_its_records_in_a_scan(tmp_path: Path, rule: str) -> None:
    flipped = tmp_path / "maturity.yaml"
    flipped.write_text(
        MATURITY_FILE.read_text().replace(f"  {rule}: experimental", f"  {rule}: evaluated")
    )
    result = scan_files(tmp_path / "r", RICH, maturity_path=flipped)
    mats = {r.tool.rule_id: r.maturity.value for r in result.evidence.records}
    if rule in mats:  # the fixture may not trigger every rule
        assert mats[rule] == "evaluated"
    assert all(v == "experimental" for k, v in mats.items() if k != rule)
