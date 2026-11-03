"""B6 / M1.5: determinism (N1) and tamper detection with `svalinn verify` (T21)."""

from __future__ import annotations

import json
import os
import random
from pathlib import Path

import pytest
from factories import OLD, STUB_REGISTER, record_dict
from typer.testing import CliRunner

from svalinn.cli import app
from svalinn.core.stamp import verify_report_bytes
from svalinn.exitcodes import ExitCode

runner = CliRunner()


def _evidence(tmp_path: Path) -> Path:
    recs = [
        record_dict("PROBE", "LEAK_FULL", "R07", "R07.sc1"),
        record_dict("STATIC_P", "CONTROL_ABSENT", "R14", "R14.sc1", severity="warning"),
        record_dict("PROBE", "ENFORCEMENT_OBSERVED", "R12", "R12.sc1"),
        record_dict(subject={"commit_sha": OLD, "sha_source": "scanned"}),
        record_dict("DETECTOR", "CAPABILITY_NOT_DETECTED", "R36", None),
    ]
    random.Random(7).shuffle(recs)  # noqa: S311 (input order must not matter)
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps({"schema": "svalinn.evidence-file/v1", "records": recs}))
    return path


def _report(tmp_path: Path, out: str, env: dict[str, str] | None = None) -> bytes:
    evidence = _evidence(tmp_path)
    args = [
        "report",
        "--evidence",
        str(evidence),
        "--register",
        str(STUB_REGISTER),
        "--out",
        str(tmp_path / out),
        "--commit",
        record_dict()["subject"]["commit_sha"],
        "--allow-sha-mismatch",
    ]
    result = runner.invoke(app, args, env=env)
    assert result.exit_code == ExitCode.GATE_FAILED, result.output
    return (tmp_path / out / "report.json").read_bytes()


def test_same_inputs_byte_identical_three_times(tmp_path: Path) -> None:
    env = {"SOURCE_DATE_EPOCH": "1793520000"}
    runs = [_report(tmp_path, f"run{i}", env) for i in range(3)]
    assert runs[0] == runs[1] == runs[2]
    for i in range(3):  # sarif and baseline too
        assert (tmp_path / f"run{i}" / "report.sarif").read_bytes() == (
            tmp_path / "run0" / "report.sarif"
        ).read_bytes()


def test_without_fixed_clock_only_timestamps_differ(tmp_path: Path) -> None:
    def strip(raw: bytes) -> dict[str, object]:
        doc = json.loads(raw)
        del doc["generated_at"]
        del doc["stamp"]["digest"], doc["stamp"]["inputs"]["report_body_hash"]
        return doc

    env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
    runs = [strip(_report(tmp_path, f"t{i}", env)) for i in range(3)]
    assert runs[0] == runs[1] == runs[2]


def test_verify_accepts_an_untouched_report(tmp_path: Path) -> None:
    _report(tmp_path, "ok")
    result = runner.invoke(app, ["verify", str(tmp_path / "ok" / "report.json")])
    assert result.exit_code == ExitCode.OK, result.output
    assert "verified" in result.output


def _positions(raw: bytes) -> list[int]:
    """The first and last 64 bytes, every third byte of the stamp, and a stride over the rest.

    An exhaustive run over all 26,201 positions of the example report (flip of the low bit)
    was done once and recorded in TASKS (M1 B6); this sample keeps the suite fast.
    """
    stamp_at = raw.index(b'"stamp":')
    head_tail = set(range(64)) | set(range(len(raw) - 64, len(raw)))
    return sorted(set(range(stamp_at, len(raw), 3)) | head_tail | set(range(0, stamp_at, 97)))


def test_one_byte_edit_anywhere_fails_verify(tmp_path: Path) -> None:
    raw = _report(tmp_path, "edit", {"SOURCE_DATE_EPOCH": "1793520000"})
    undetected = []
    for n, i in enumerate(_positions(raw)):
        flipped = bytearray(raw)
        flipped[i] ^= 0x01
        variants = [bytes(flipped)]
        if n % 4 == 0:
            variants += [raw[:i] + raw[i + 1 :], raw[:i] + b" " + raw[i:]]
        undetected += [i for v in variants if not verify_report_bytes(v)]
    assert not undetected
    assert verify_report_bytes(raw + b"\n")
    assert verify_report_bytes(raw.rstrip(b"\n"))


def test_cli_verify_exit_codes(tmp_path: Path) -> None:
    raw = _report(tmp_path, "cli")
    tampered = tmp_path / "tampered.json"
    tampered.write_bytes(raw.replace(b'"R07"', b'"R08"', 1))
    result = runner.invoke(app, ["verify", str(tampered)])
    assert result.exit_code == ExitCode.GATE_FAILED
    assert "NOT verified" in result.output
    pretty = tmp_path / "pretty.json"
    pretty.write_text(json.dumps(json.loads(raw), indent=2))
    assert runner.invoke(app, ["verify", str(pretty)]).exit_code == ExitCode.GATE_FAILED
    garbage = tmp_path / "garbage.json"
    garbage.write_bytes(b"\xff\xfe not json")
    assert runner.invoke(app, ["verify", str(garbage)]).exit_code == ExitCode.GATE_FAILED
    missing = runner.invoke(app, ["verify", str(tmp_path / "nope.json")])
    assert missing.exit_code == ExitCode.INCOMPLETE


@pytest.mark.parametrize("field", ["signature", "digest", "inputs"])
def test_stamp_fields_are_checked(tmp_path: Path, field: str) -> None:
    from svalinn.core.canonical import canonical_bytes

    doc = json.loads(_report(tmp_path, "f"))
    if field == "signature":
        doc["stamp"]["signature"] = "sigstore"
    elif field == "digest":
        doc["stamp"]["digest"] = "0" * 64
    else:
        doc["stamp"]["inputs"]["commit_sha"] = OLD
    assert verify_report_bytes(canonical_bytes(doc) + b"\n")


def test_s2_restamped_non_report_does_not_verify() -> None:
    """A stamped document that isn't a valid report (no rows, no evidence) is rejected."""
    from svalinn.core import stamp
    from svalinn.core.report import verify_report

    body = {
        "schema": "svalinn.report/v1",
        "svalinn_version": "0.0.0",
        "resolver_hash": "0" * 64,
        "subject": {
            "commit_sha": None,
            "config_hash": None,
            "image_digest": None,
            "rule_pack_digest": "0" * 64,
        },
    }
    raw = stamp.serialise({**body, "stamp": stamp.stamp_for(body)})
    assert stamp.verify_report_bytes(raw) == []
    assert verify_report(raw)
