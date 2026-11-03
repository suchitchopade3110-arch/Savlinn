"""T9 / T5 hygiene (S6, S8, S9): log redaction order, stale outputs, temp-file symlinks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from factories import STUB_REGISTER, evidence_file_dict, record_dict
from typer.testing import CliRunner

from svalinn.cli import app

runner = CliRunner()


def _report(tmp_path: Path, content: str) -> object:
    ev = tmp_path / "e.json"
    ev.write_text(content)
    return runner.invoke(
        app,
        [
            "report",
            "--evidence",
            str(ev),
            "--register",
            str(STUB_REGISTER),
            "--out",
            str(tmp_path / "out"),
        ],
    )


def _redact_then_strip(text: str) -> str:
    from svalinn.core import redact
    from svalinn.core.escape import strip_controls

    return strip_controls(redact.redact(text))  # the old, wrong order


@pytest.mark.control("svalinn.core.failclosed.safe_message", disabled=_redact_then_strip)
def test_log_secret_split_by_escape_codes_is_redacted(tmp_path: Path) -> None:
    rec = record_dict(**{"AKIAIOSF\x1b[0mODNN7EXAMPLE": 1})
    result = _report(tmp_path, json.dumps(evidence_file_dict(rec)))
    assert result.exit_code == 3
    assert "AKIAIOSFODNN7EXAMPLE" not in result.output  # type: ignore[attr-defined]


def _keep_outputs(out: Path) -> None:
    return None


@pytest.mark.control("svalinn.cli._clear_previous_outputs", disabled=_keep_outputs)
def test_failed_run_leaves_no_stale_outputs(tmp_path: Path) -> None:
    good = _report(tmp_path, json.dumps(evidence_file_dict(record_dict())))
    assert good.exit_code == 1  # type: ignore[attr-defined]
    out = tmp_path / "out"
    assert (out / "baseline.json").exists()
    bad = _report(tmp_path, "{broken")
    assert bad.exit_code == 3  # type: ignore[attr-defined]
    assert not any((out / n).exists() for n in ("report.json", "report.sarif", "baseline.json"))
    marker = {"reason": "TIMEOUT", "tool": "semgrep", "detail": "slow"}
    _report(tmp_path, json.dumps(evidence_file_dict(record_dict())))
    inc = _report(tmp_path, json.dumps(evidence_file_dict(record_dict(), incomplete=[marker])))
    assert inc.exit_code == 3  # type: ignore[attr-defined]
    assert (out / "report.json").exists()
    assert not (out / "baseline.json").exists(), "previous run's baseline must not survive"


def _naive_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


@pytest.mark.control("svalinn.cli._write", disabled=_naive_write)
def test_planted_symlinks_are_never_followed(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("precious")
    for name in ("report.json", "report.sarif", "baseline.json"):
        (out / f".{name}.tmp").symlink_to(victim)
    (out / "report.sarif").symlink_to(victim)
    result = _report(tmp_path, json.dumps(evidence_file_dict(record_dict())))
    assert result.exit_code == 1  # type: ignore[attr-defined]
    assert victim.read_text() == "precious"
    assert not (out / "report.sarif").is_symlink()
