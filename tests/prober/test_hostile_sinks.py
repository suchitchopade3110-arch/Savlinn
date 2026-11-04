"""Hostile response text reaches the report only through the M1 escaping paths (T20)."""

from __future__ import annotations

from pathlib import Path

from hostile_server import HostileApp, drive

ESCAPES = "\x1b[2J\x1b[31mALERT\x1b]0;owned\x07 [click](https://evil.example/x) <script>alert(1)</script> \u202eevil"


def test_the_hostile_excerpt_is_escaped_by_every_report_sink(tmp_path: Path) -> None:
    from svalinn.core.evidence import parse_evidence_file
    from svalinn.core.outputs import json_out, sarif
    from svalinn.core.outputs import terminal as term_out
    from svalinn.core.register import load_register
    from svalinn.core.report import build_report

    with HostileApp("normal", text=lambda c: ESCAPES + " " + c) as app:
        result = drive(app, tmp_path)
    stub = Path(__file__).resolve().parents[1] / "fixtures" / "register" / "stub.yaml"
    report = build_report(load_register(stub), [parse_evidence_file(result.evidence_bytes)])
    shown = term_out.render(report, show_all=False, color=False) + sarif.render(report)
    assert "\x1b" not in shown and "\x07" not in shown and "‮" not in shown
    assert "](https://evil" not in sarif.render(report)
    assert json_out.render(report)
