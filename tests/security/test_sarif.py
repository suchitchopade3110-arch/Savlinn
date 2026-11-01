"""T14 / B4: untrusted text only in SARIF message.text, Markdown stripped, [ ] escaped, capped."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from factories import HOSTILE, build_report_from, record_dict, register_with_title

from svalinn.core.outputs import sarif


def _no_cap(results: list[Any], limit: int) -> tuple[list[Any], int]:
    return results, 0


def _strings(node: Any, path: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], str]]:
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in _strings(v, (*path, k))]
    if isinstance(node, list):
        return [s for v in node for s in _strings(v, path)]
    return [(path, node)] if isinstance(node, str) else []


def _hostile_doc() -> dict[str, Any]:
    register = register_with_title("R05", "PLANTED " + HOSTILE)
    rec = record_dict(
        message="PLANTED " + HOSTILE,
        location={"path": "src/[x](y)/PLANTED a.py", "line": 3, "snippet": "PLANTED " + HOSTILE},
        excerpt={"text": "PLANTED " + HOSTILE, "sha256": "0" * 64},
    )
    return json.loads(sarif.render(build_report_from(rec, register=register)))


@pytest.mark.control("svalinn.core.escape.sarif_text")
def test_untrusted_text_only_in_message_text_and_escaped() -> None:
    doc = _hostile_doc()
    planted = [(p, s) for p, s in _strings(doc) if "PLANTED" in s]
    assert planted
    for path, text in planted:
        if path[-1] == "uri":
            assert text == "src/%5Bx%5D%28y%29/PLANTED%20a.py"
            continue
        assert path[-2:] == ("message", "text"), path
        assert re.search(r"(?<!\\)[\[\]]", text) is None, "unescaped bracket"
        for ch in "`*<>|\x1b\x9b\n\r‮":
            assert ch not in text, repr(ch)
        assert "](" not in text.replace("\\]", "")


@pytest.mark.control("svalinn.core.outputs.sarif.cap_results", disabled=_no_cap)
def test_result_count_is_capped_with_a_truncation_note() -> None:
    recs = [
        record_dict("STATIC_H", "VULN_PRESENT", r, f"{r}.sc{i}")
        for r in ("R01", "R03", "R04", "R05", "R06")
        for i in (1, 2)
    ]
    doc = json.loads(sarif.render(build_report_from(*recs), max_results=4))
    run = doc["runs"][0]
    assert len(run["results"]) == 4
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert any("6 results omitted (cap 4)" in n["message"]["text"] for n in notes)


@pytest.mark.control("svalinn.core.outputs.sarif.cap_results", disabled=_no_cap)
def test_default_cap_bounds_results() -> None:
    assert sarif.MAX_RESULTS <= 5000
    recs = [
        record_dict(
            "STATIC_H",
            "VULN_PRESENT",
            "R05",
            "R05.sc1",
            message=f"m{i}",
            location={"path": f"f{i}.py", "line": 1},
        )
        for i in range(30)
    ]
    doc = json.loads(sarif.render(build_report_from(*recs), max_results=0))
    assert doc["runs"][0]["results"] == []
    doc = json.loads(sarif.render(build_report_from(*recs)))
    assert len(doc["runs"][0]["results"][0]["locations"]) == sarif.MAX_LOCATIONS_PER_RESULT
