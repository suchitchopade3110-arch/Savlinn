"""T21 / B6: a tampered report never verifies, and diff refuses it."""

from __future__ import annotations

from pathlib import Path

import pytest
from factories import build_report_from, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core import stamp
from svalinn.core.errors import TamperedError
from svalinn.core.report import parse_report

runner = CliRunner()


def _accept_all(raw: bytes) -> list[str]:
    return []


def _raw() -> bytes:
    return build_report_from(record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1")).to_bytes()


EDITS = [
    (b'"result":"failed"', b'"result":"ok"'),  # flip the gate
    (b'"FAILURE_OBSERVED"', b'"NOT_ASSESSED"'),  # hide a failure
    (b'"R07"', b'"R08"'),
    (b'"signature":"unsigned"', b'"signature":"signed"'),
]


@pytest.mark.control("svalinn.core.stamp.verify_report_bytes", disabled=_accept_all)
@pytest.mark.parametrize(("old", "new"), EDITS)
def test_tampered_report_fails_verify_and_parse(old: bytes, new: bytes) -> None:
    raw = _raw()
    assert old in raw
    tampered = raw.replace(old, new, 1)
    assert stamp.verify_report_bytes(tampered)
    with pytest.raises(TamperedError):
        parse_report(tampered)


@pytest.mark.control("svalinn.core.stamp.verify_report_bytes", disabled=_accept_all)
def test_cli_verify_and_diff_reject_a_tampered_report(tmp_path: Path) -> None:
    raw = _raw()
    good = tmp_path / "good.json"
    good.write_bytes(raw)
    bad = tmp_path / "bad.json"
    bad.write_bytes(raw.replace(b'"result":"failed"', b'"result":"ok"', 1))
    assert runner.invoke(app, ["verify", str(bad)]).exit_code == 1
    diffed = runner.invoke(app, ["diff", "--baseline", str(good), str(bad)])
    assert diffed.exit_code != 0
