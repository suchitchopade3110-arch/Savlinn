"""T5 / S5: each renderer's own redaction backstop, and secrets reassembled by escaping.

The backstops sit behind capture-time redaction and the escapers. To test a backstop on its
own, the escapers are bypassed here (simulating a future renderer that forgets to escape),
and a secret is planted after capture with ``model_copy`` (which skips validation).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import STUB_REGISTER, build_report_from, evidence_file_dict, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core.errors import RedactionError
from svalinn.core.outputs import json_out, sarif, summary, terminal

runner = CliRunner()
SECRET = "sk-proj-FAKEfake0123456789abcdefABCDEF"  # noqa: S105 (obviously fake)


def _off(text: str) -> None:
    return None


def _report_with_secret_title() -> Any:
    report = build_report_from(record_dict())
    rows = tuple(
        r.model_copy(update={"title": f"title {SECRET}"}) if r.risk_id == "R05" else r
        for r in report.rows
    )
    return report.model_copy(update={"rows": rows})


@pytest.fixture
def no_escaping(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("sarif_text", "terminal_text", "markdown_text"):
        monkeypatch.setattr(f"svalinn.core.escape.{name}", lambda t: t)


@pytest.mark.control("svalinn.core.outputs.json_out.backstop", disabled=_off)
def test_json_backstop() -> None:
    with pytest.raises(RedactionError):
        json_out.render(_report_with_secret_title())


@pytest.mark.control("svalinn.core.outputs.sarif.backstop", disabled=_off)
def test_sarif_backstop(no_escaping: None) -> None:
    with pytest.raises(RedactionError):
        sarif.render(_report_with_secret_title())


@pytest.mark.control("svalinn.core.outputs.terminal.backstop", disabled=_off)
def test_terminal_backstop(no_escaping: None) -> None:
    with pytest.raises(RedactionError):
        terminal.render(_report_with_secret_title())


@pytest.mark.control("svalinn.core.outputs.summary.backstop", disabled=_off)
def test_summary_backstop_sees_through_markdown_escapes() -> None:
    # The real escaper runs: the secret reaches the backstop as "sk\-proj\-…".
    from svalinn.core import escape

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("svalinn.core.redact.assert_redacted", lambda text, sink: None)
        escaped = escape.markdown_text(SECRET)
    assert "\\-" in escaped
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("svalinn.core.escape.markdown_text", lambda t: escaped if SECRET in t else t)
        with pytest.raises(RedactionError):
            summary.render(_report_with_secret_title())


def _noop_assert(text: str, sink: str) -> None:
    return None


@pytest.mark.control("svalinn.core.redact.assert_redacted", disabled=_noop_assert)
def test_secret_split_by_escape_sequences_never_reaches_a_sink(tmp_path: Path) -> None:
    """A register title holding a key split by ANSI codes is reassembled by stripping."""
    split = "sk-proj-FAKE\x1b[mfake0123456789\x1b[mabcdefABCDEF"
    reg = tmp_path / "register.yaml"
    reg.write_text(
        STUB_REGISTER.read_text()
        .replace('title: "Risk R05"', f'title: "{split}"', 1)
        .replace("\x1b", "\\e")
    )
    ev = tmp_path / "e.json"
    ev.write_text(json.dumps(evidence_file_dict(record_dict())))
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(ev),
            "--register",
            str(reg),
            "--out",
            str(out),
            "--summary",
            str(tmp_path / "s.md"),
        ],
    )
    assert result.exit_code == 3, result.output
    written = [p.read_text() for p in (out / "report.sarif", tmp_path / "s.md") if p.exists()]
    assert all("FAKEfake0123456789" not in t for t in [*written, result.output])
