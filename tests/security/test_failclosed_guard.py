"""T9 / B9: the single exception → exit-code function never lets an error exit 0."""

from __future__ import annotations

from pathlib import Path

import pytest
from factories import STUB_REGISTER
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core.failclosed import run_guarded
from svalinn.exitcodes import ExitCode

runner = CliRunner()


def _always_ok(exc: BaseException) -> ExitCode:
    return ExitCode.OK


@pytest.mark.control("svalinn.core.failclosed.exit_code_for", disabled=_always_ok)
def test_errors_never_exit_zero(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{oops")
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
    assert result.exit_code == ExitCode.INCOMPLETE
    missing = runner.invoke(app, ["verify", str(tmp_path / "missing.json")])
    assert missing.exit_code == ExitCode.INCOMPLETE


@pytest.mark.control("svalinn.core.failclosed.exit_code_for", disabled=_always_ok)
def test_unexpected_exception_is_incomplete() -> None:
    def body() -> ExitCode:
        raise RuntimeError("bug")

    assert run_guarded("test", body) is ExitCode.INCOMPLETE
