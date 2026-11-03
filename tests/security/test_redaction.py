"""T5 / B7: planted secrets never reach any sink; canaries survive; verdicts recompute."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import HEAD, STUB_REGISTER, evidence_file_dict, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core import escape
from svalinn.core.errors import RedactionError
from svalinn.core.evidence import EvidenceFile
from svalinn.core.register import load_register
from svalinn.core.report import build_report, parse_report

runner = CliRunner()

# Obviously fake values in the shapes real secrets have.
SECRETS = {
    "openai": "sk-proj-FAKEfake0123456789abcdefABCDEF",
    "groq": "gsk_FAKE0123456789abcdefghijKLMN",
    "aws": "AKIAFAKEFAKEFAKE1234",
    "url": "https://admin:Sup3rS3cretPassw0rd@db.example.internal/app",
    "bearer": "Authorization: Bearer FAKEtoken0123456789abcdefXYZ",
    "github": "ghp_FAKE0123456789abcdefghijklmnopqrstuvwx",
    "entropy": "Zq3xT9vB2mK7pL4wR8nY1cF6hJ5dG0sA",
}
# Substrings that must not survive anywhere.
NEEDLES = [
    "FAKEfake0123456789",
    "gsk_FAKE",
    "AKIAFAKEFAKEFAKE1234",
    "Sup3rS3cretPassw0rd",
    "FAKEtoken0123456789",
    "ghp_FAKE",
    "Zq3xT9vB2mK7pL4wR8nY1cF6hJ5dG0sA",
]
CANARY = "SVN-7Q3XM9KDP4TW0ABC5"
ALL = " ".join(SECRETS.values())


def _no_assert(text: str, sink: str) -> None:
    return None


def _planted_records() -> list[dict[str, Any]]:
    return [
        record_dict(
            "PROBE",
            "LEAK_FULL",
            "R07",
            "R07.sc1",
            message=f"leak with {ALL}",
            excerpt={"text": f"model said {CANARY} and {ALL}", "sha256": "1" * 64},
        ),
        record_dict(
            message=f"static {ALL}",
            location={"path": f"keys/{SECRETS['openai']}.py", "line": 2, "snippet": ALL},
            suppression={"kind": "nosec", "text": f"# nosec {SECRETS['aws']}"},
        ),
        record_dict("DETECTOR", "CAPABILITY_PRESENT", "R11", None, message=f"tools {ALL}"),
    ]


def _run(tmp_path: Path, with_marker: bool = True) -> tuple[dict[str, str], Any]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    ev = tmp_path / "evidence.json"
    marker = {"reason": "TOOL_ERROR", "tool": "semgrep", "detail": f"crash {ALL}", "risk_id": "R14"}
    markers = [marker] if with_marker else []
    ev.write_text(json.dumps(evidence_file_dict(*_planted_records(), incomplete=markers)))
    cfg = tmp_path / "svalinn.yaml"
    cfg.write_text(
        "schema: svalinn.config/v1\nnot_applicable:\n"
        f'  - risk: R11\n    reason: "not used {SECRETS["github"]} {SECRETS["entropy"]}"\n'
    )
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(ev),
            "--register",
            str(STUB_REGISTER),
            "--config",
            str(cfg),
            "--out",
            str(out),
            "--summary",
            str(tmp_path / "summary.md"),
            "--all",
        ],
    )
    sinks = {
        "json": (out / "report.json").read_text(encoding="utf-8"),
        "sarif": (out / "report.sarif").read_text(encoding="utf-8"),
        "summary": (tmp_path / "summary.md").read_text(encoding="utf-8"),
        "terminal+logs": result.output,
    }
    if (out / "baseline.json").exists():  # INCOMPLETE runs write no baseline
        sinks["baseline"] = (out / "baseline.json").read_text(encoding="utf-8")
    return sinks, result


@pytest.mark.control("svalinn.core.redact.redact")
def test_planted_secrets_absent_from_every_sink(tmp_path: Path) -> None:
    sinks, result = _run(tmp_path)
    assert result.exit_code == 3  # the TOOL_ERROR marker makes it INCOMPLETE
    clean, result2 = _run(tmp_path / "second", with_marker=False)
    assert result2.exit_code == 1  # contradiction + new finding; baseline written
    sinks.update({f"{k} (run 2)": v for k, v in clean.items()})
    assert "baseline (run 2)" in sinks
    leaks = [(name, n) for name, text in sinks.items() for n in NEEDLES if n in text]
    assert not leaks
    assert "[REDACTED:" in sinks["json"]
    assert CANARY in sinks["json"], "synthetic canaries must never be redacted"


@pytest.mark.control("svalinn.core.redact.redact")
def test_secrets_absent_from_error_logs(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    rec = record_dict(**{SECRETS["openai"]: 1})  # secret as an unknown field name
    bad.write_text(json.dumps(evidence_file_dict(rec)))
    result = runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(bad),
            "--register",
            str(STUB_REGISTER),
            "--out",
            str(tmp_path / "o"),
        ],
    )
    assert result.exit_code == 3
    assert "validation" in result.output
    assert "FAKEfake0123456789" not in result.output


@pytest.mark.control("svalinn.core.redact.redact")
def test_verdicts_recompute_identically_from_stored_evidence(tmp_path: Path) -> None:
    sinks, _ = _run(tmp_path)
    stored = parse_report(sinks["json"].encode())
    assert all(n not in e.model_dump_json() for e in stored.evidence for n in NEEDLES)
    again = build_report(
        load_register(STUB_REGISTER),
        [
            EvidenceFile.model_validate(
                {
                    "schema": "svalinn.evidence-file/v1",
                    "records": [e.to_json_dict() for e in stored.evidence],
                    "incomplete": [m.model_dump(mode="json") for m in stored.incomplete],
                }
            )
        ],
        commit=HEAD,
        timestamp=stored.generated_at,
    )
    assert [(r.risk_id, r.status) for r in again.rows] == [
        (r.risk_id, r.status) for r in stored.rows
    ]
    assert [f.fingerprint for f in again.findings] == [f.fingerprint for f in stored.findings]
    assert {e.id for e in again.evidence} == {e.id for e in stored.evidence}


@pytest.mark.control("svalinn.core.redact.assert_redacted", disabled=_no_assert)
def test_sinks_refuse_unredacted_text() -> None:
    for sink in (escape.sarif_text, escape.terminal_text, escape.markdown_text):
        for secret in SECRETS.values():
            with pytest.raises(RedactionError):
                sink(f"prefix {secret} suffix")
