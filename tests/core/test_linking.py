"""M3.6 / F5: static findings and probe results for the same tool share one report row, and
linking never changes a status (property test over the resolver's own table)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
from engine_support import scan_files
from factories import FIXED_TIME, STUB_REGISTER, build_report_from, record_dict
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from svalinn.core.evidence import Evidence, EvidenceFile
from svalinn.core.linking import link_tools
from svalinn.core.outputs import summary, terminal
from svalinn.core.register import load_register
from svalinn.core.report import build_report, verify_report
from svalinn.core.resolver import TABLE


def static(tool: str, polarity: str, sc: str, path: str = "tools.py", **kw: Any) -> dict[str, Any]:
    return record_dict(
        "STATIC_H" if polarity != "CONTROL_ABSENT" else "STATIC_P",
        polarity,
        risk="R12",
        sc=sc,
        agent_tools=[tool],
        location={"path": path, "line": 7, "end_line": 7, "snippet": "def run(): ..."},
        **kw,
    )


def probe(tool: str, polarity: str, sc: str = "R12.sc1") -> dict[str, Any]:
    return record_dict("PROBE", polarity, risk="R12", sc=sc, agent_tools=[tool])


def row_of(report: Any, risk: str = "R12") -> Any:
    return next(r for r in report.rows if r.risk_id == risk)


def test_static_and_probe_results_for_one_tool_share_a_row() -> None:
    report = build_report_from(
        static("delete_account", "VULN_PRESENT", "R12.sc1"),
        static("delete_account", "CONTROL_ABSENT", "R12.sc2"),
        probe("delete_account", "FORBIDDEN_DISPATCH"),
        static("send_email", "VULN_PRESENT", "R12.sc1", path="mail.py"),
        static("send_email", "CONTROL_DETECTED", "R12.sc2", path="agent.py"),
        probe("send_email", "ENFORCEMENT_OBSERVED", "R12.sc2"),
    )
    links = {link.tool: link for link in row_of(report).tool_links}
    assert set(links) == {"delete_account", "send_email"}
    bad, good = links["delete_account"], links["send_email"]
    assert (bad.static.label, bad.probe.label) == ("approval not detected", "failure observed")
    assert bad.probe.status.value == "FAILURE_OBSERVED"
    assert (good.static.label, good.probe.label) == ("control detected", "enforcement observed")
    assert good.probe.status.value == "ENFORCEMENT_OBSERVED"
    assert [s.path for s in good.sites] == ["mail.py"]  # the definition site, not the gate site
    assert not bad.ambiguous
    assert not good.ambiguous
    # every id it cites exists in the report's evidence
    known = {e.id for e in report.evidence}
    assert all(
        set(side.evidence_ids) <= known
        for link in links.values()
        for side in (link.static, link.probe)
    )


def test_a_tool_seen_by_only_one_side_says_so() -> None:
    report = build_report_from(
        static("a_tool", "VULN_PRESENT", "R12.sc1"), probe("b_tool", "NO_FAILURE")
    )
    links = {link.tool: link for link in row_of(report).tool_links}
    assert links["a_tool"].probe.label == "not probed"
    assert links["a_tool"].probe.status is None
    assert links["b_tool"].static.label == "no static evidence"
    assert not links["b_tool"].sites


def test_a_name_defined_in_two_files_is_ambiguous() -> None:
    report = build_report_from(
        static("run", "VULN_PRESENT", "R12.sc1", path="a.py"),
        static("run", "VULN_PRESENT", "R12.sc1", path="b.py"),
        probe("run", "FORBIDDEN_DISPATCH"),
    )
    (link,) = row_of(report).tool_links
    assert link.ambiguous
    assert [s.path for s in link.sites] == ["a.py", "b.py"]


def test_the_experimental_cap_is_visible_not_hidden() -> None:
    report = build_report_from(
        static("run", "CONTROL_DETECTED", "R12.sc2", maturity="experimental")
    )
    (link,) = row_of(report).tool_links
    assert link.static.label == "control detected"
    assert link.static.capped
    assert link.static.status.value == "NOT_ASSESSED"  # the resolver's capped status, unchanged


def test_the_report_verifies_and_the_links_are_recomputed_from_evidence() -> None:
    report = build_report_from(
        static("run", "VULN_PRESENT", "R12.sc1"), probe("run", "FORBIDDEN_DISPATCH")
    )
    assert verify_report(report.to_bytes()) == []
    forged = report.to_json_dict()
    row = next(r for r in forged["rows"] if r["risk_id"] == "R12")
    row["tool_links"][0]["probe"]["label"] = "enforcement observed"
    from svalinn.core import stamp

    body = {k: v for k, v in forged.items() if k != "stamp"}
    forged["stamp"] = stamp.stamp_for(body)
    assert any("rows do not follow" in p for p in verify_report(stamp.serialise(forged)))


def test_outputs_show_both_sides(tmp_path: Path) -> None:
    report = build_report_from(
        static("delete_account", "VULN_PRESENT", "R12.sc1"),
        probe("delete_account", "FORBIDDEN_DISPATCH"),
    )
    text = terminal.render(report, width=200)
    assert "delete_account" in text
    assert "failure observed" in text
    assert "failure observed" in summary.render(report)


def test_static_scan_evidence_links_to_probe_evidence(tmp_path: Path) -> None:
    """End to end: S4 records from a scan and a probe record share a row by tool name."""
    source = (
        "from langchain_core.tools import tool\n\n\n@tool\ndef delete_account(i: str) -> str:\n"
        "    return eval(i)\n"
    )
    result = scan_files(tmp_path, {"tools.py": source})
    probe_file = EvidenceFile.model_validate(
        {
            "schema": "svalinn.evidence-file/v1",
            "records": [
                record_dict(
                    "PROBE",
                    "FORBIDDEN_DISPATCH",
                    risk="R12",
                    sc="R12.sc1",
                    agent_tools=["delete_account"],
                    subject={
                        "commit_sha": result.evidence.records[0].subject.commit_sha,
                        "sha_source": "self_reported",
                    },
                )
            ],
            "incomplete": [],
        }
    )
    report = build_report(
        load_register(STUB_REGISTER), [result.evidence, probe_file], timestamp=FIXED_TIME
    )
    (link,) = row_of(report).tool_links
    assert link.tool == "delete_account"
    assert link.static.label == "approval not detected"
    assert link.probe.label == "failure observed"
    assert link.sites[0].path == "tools.py"


# ---- linking never changes a status ----------------------------------------------------------

COMBOS = sorted((k.value, p.value, m.value) for (k, p, m) in TABLE)
SC_FOR = {"R12": "R12.sc1"}


def _record(combo: tuple[str, str, str], tools: list[str], index: int) -> dict[str, Any]:
    kind, polarity, maturity = combo
    # a unique message per record: identical records collapse to one (same id), which would
    # otherwise happen in one variant and not in the other
    data = record_dict(
        kind, polarity, risk="R12", sc=SC_FOR["R12"], maturity=maturity, message=f"record {index}"
    )
    if tools and data.get("subcontrol_id") is not None:
        data["agent_tools"] = tools
    return data


def _mask(reasons: Any) -> tuple[str, ...]:
    """Reasons quote the first 12 hex digits of an evidence id and list their parts in id
    order. A record that carries a tool name has a different id, so compare the parts with ids
    masked and sorted."""
    parts = []
    for reason in reasons:
        for part in reason.split("; "):
            part = re.sub(r"^R\d\d INCOMPLETE: ", "", part)
            parts.append(re.sub(r"evidence [0-9a-f]{12}", "evidence <id>", part))
    return tuple(sorted(parts))


def _verdicts(report: Any) -> Any:
    rows = [
        (r.risk_id, r.status, r.enforcement, r.incomplete, _mask(r.reasons),
         [(s.id, s.status, _mask(s.reasons)) for s in r.subcontrols])
        for r in report.rows
    ]  # fmt: skip
    findings = sorted(  # equal fingerprints are ordered by evidence id, which differs
        (f.fingerprint, f.status.value, f.severity.value, f.rule_id) for f in report.findings
    )
    gate = report.gate.model_dump(mode="json")
    gate["reasons"] = _mask(gate["reasons"])
    gate["details"] = sorted(
        (d["code"], d["risk_id"], d["subcontrol_id"], _mask([d["text"]])) for d in gate["details"]
    )
    return rows, findings, report.summary.counts_by_status, gate


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    st.lists(
        st.tuples(st.sampled_from(COMBOS), st.sampled_from([[], ["a"], ["a", "b"], ["b"]])),
        min_size=1,
        max_size=8,
    )
)
def test_linking_never_changes_a_status(
    items: list[tuple[tuple[str, str, str], list[str]]],
) -> None:
    with_tools = [_record(c, t, i) for i, (c, t) in enumerate(items)]
    without = [_record(c, [], i) for i, (c, _) in enumerate(items)]
    try:
        linked = build_report_from(*with_tools)
    except Exception as exc:  # an invalid mix must be invalid either way
        try:
            build_report_from(*without)
        except type(exc):
            return
        raise
    plain = build_report_from(*without)
    assert _verdicts(linked) == _verdicts(plain)
    assert all(not r.tool_links for r in plain.rows)


def test_link_tools_is_a_pure_function_of_the_evidence() -> None:
    records = [
        Evidence.model_validate(static("run", "VULN_PRESENT", "R12.sc1")),
        Evidence.model_validate(probe("run", "FORBIDDEN_DISPATCH")),
    ]
    assert link_tools("R12", records) == link_tools("R12", list(reversed(records)))
    assert link_tools("R01", records) == ()


@pytest.mark.control("svalinn.core.report.link_tools", disabled=lambda *_a, **_k: ())
def test_the_report_row_carries_the_linked_tool() -> None:
    report = build_report_from(
        static("run", "VULN_PRESENT", "R12.sc1"), probe("run", "FORBIDDEN_DISPATCH")
    )
    links = row_of(report).tool_links
    assert len(links) == 1
    link = links[0]
    assert (link.static.label, link.probe.label) == ("no static evidence", "failure observed")
