"""B9 / T9 / N4: malformed input, unknown ids, oversized input or any internal exception →
INCOMPLETE, exit 3, never exit 0."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from factories import OLD, STUB_REGISTER, evidence_file_dict, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core.errors import IncompleteError, TamperedError, UsageError
from svalinn.core.evidence import MAX_EVIDENCE_FILE_BYTES
from svalinn.core.failclosed import exit_code_for, run_guarded
from svalinn.exitcodes import ExitCode

runner = CliRunner()


def _report(tmp_path: Path, content: bytes, *extra: str) -> Any:
    ev = tmp_path / "evidence.json"
    ev.write_bytes(content)
    args = [
        "report",
        "--evidence",
        str(ev),
        "--register",
        str(STUB_REGISTER),
        "--out",
        str(tmp_path / "out"),
        *extra,
    ]
    return runner.invoke(app, args)


def _file(*records: dict[str, Any], **kw: Any) -> bytes:
    return json.dumps(evidence_file_dict(*records, **kw)).encode()


@pytest.mark.parametrize(
    ("content", "why"),
    [
        (b"{not json", "malformed JSON"),
        (b"[]", "top level not an object"),
        (_file(record_dict(schema="svalinn.evidence/v9")), "unknown record schema version"),
        (
            json.dumps({"schema": "svalinn.evidence-file/v2", "records": []}).encode(),
            "unknown file schema version",
        ),
        (_file(record_dict(risk_id="R38", subcontrol_id="R38.sc1")), "unknown risk id"),
        (_file(record_dict(subcontrol_id="R05.sc9")), "unknown sub-control"),
        (
            _file(record_dict("STATIC_H", "VULN_PRESENT", "R02", "R02.sc1")),
            "sub-control on a non-assessable risk",
        ),
        (
            _file(incomplete=[{"reason": "TIMEOUT", "tool": "x", "detail": "y", "risk_id": "R99"}]),
            "unknown risk in a marker",
        ),
        (b'{"schema": "svalinn.evidence-file/v1", "records": [], "records": []}', "duplicate key"),
        (b"\xff\xfe", "not UTF-8"),
        (b"[" * 50_000 + b"]" * 50_000, "too deep"),
        (_file(record_dict("STATIC_H", "LEAK_FULL")), "invalid kind x polarity (row INCOMPLETE)"),
        (
            _file(incomplete=[{"reason": "TOOL_ERROR", "tool": "semgrep", "detail": "crash"}]),
            "producer marker",
        ),
    ],
)
def test_bad_input_exits_incomplete(tmp_path: Path, content: bytes, why: str) -> None:
    result = _report(tmp_path, content)
    assert result.exit_code == ExitCode.INCOMPLETE, (why, result.output)
    assert "INCOMPLETE" in result.output


def test_oversized_evidence_exits_incomplete(tmp_path: Path) -> None:
    result = _report(tmp_path, b" " * (MAX_EVIDENCE_FILE_BYTES + 1))
    assert result.exit_code == ExitCode.INCOMPLETE
    assert "exceeds" in result.output


def test_internal_exception_exits_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise ZeroDivisionError("unexpected")

    monkeypatch.setattr("svalinn.core.report.build_report", boom)
    result = _report(tmp_path, _file(record_dict()))
    assert result.exit_code == ExitCode.INCOMPLETE
    assert "ZeroDivisionError" in result.output


@pytest.mark.parametrize(
    "target", ["svalinn.core.outputs.sarif.render", "svalinn.core.outputs.terminal.render"]
)
def test_renderer_crash_exits_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    monkeypatch.setattr(target, lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("x")))
    assert _report(tmp_path, _file(record_dict())).exit_code == ExitCode.INCOMPLETE
    assert not (tmp_path / "out" / "report.json").exists(), "no partial output on failure"


def test_missing_files_exit_incomplete(tmp_path: Path) -> None:
    missing = runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(tmp_path / "none.json"),
            "--register",
            str(STUB_REGISTER),
            "--out",
            str(tmp_path),
        ],
    )
    assert missing.exit_code == ExitCode.INCOMPLETE
    ev = tmp_path / "e.json"
    ev.write_bytes(_file())
    no_register = runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(ev),
            "--register",
            str(tmp_path / "none.yaml"),
            "--out",
            str(tmp_path),
        ],
    )
    assert no_register.exit_code == ExitCode.INCOMPLETE


def test_usage_errors_exit_2(tmp_path: Path) -> None:
    assert runner.invoke(app, ["report"]).exit_code == ExitCode.USAGE_ERROR
    two_commits = _file(
        record_dict(), record_dict(subject={"commit_sha": OLD, "sha_source": "scanned"})
    )
    result = _report(tmp_path, two_commits)
    assert result.exit_code == ExitCode.USAGE_ERROR
    assert "--allow-sha-mismatch" in result.output
    result = _report(tmp_path, _file(record_dict()), "--commit", OLD)
    assert result.exit_code == ExitCode.USAGE_ERROR


def test_exit_code_mapping_never_returns_ok() -> None:
    for exc in (
        Exception(),
        RuntimeError(),
        IncompleteError("x"),
        KeyboardInterrupt(),
        MemoryError(),
        RecursionError(),
        OSError(),
    ):
        assert exit_code_for(exc) is ExitCode.INCOMPLETE
    assert exit_code_for(UsageError("x")) is ExitCode.USAGE_ERROR
    assert exit_code_for(TamperedError("x")) is ExitCode.GATE_FAILED


def test_body_without_exit_code_is_incomplete() -> None:
    assert run_guarded("x", lambda: 0) is ExitCode.INCOMPLETE  # type: ignore[arg-type,return-value]
    assert run_guarded("x", lambda: ExitCode.OK) is ExitCode.OK
