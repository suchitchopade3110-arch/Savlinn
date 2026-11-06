"""G1/G2: the recorded scans are checked against the pre-registration: every scan later than the
manifest commit, scanned with the frozen image, three identical runs, no crash, draw-order prefix."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import eval_scan
import pytest

IMAGE = "sha256:" + "c" * 64
FREEZE = "2026-11-05T14:30:00+00:00"


def manifest() -> dict[str, Any]:
    pools = {}
    for pool in ("S2", "S4", "S1a", "G"):
        draw = [{"name": f"{pool}/r{i}", "sha": f"{i:040x}", "position": i + 1} for i in range(25)]
        pools[pool] = {"draw": draw, "scan_first": 20, "extend_by": 5 if pool != "G" else 0}
    return {"engine": {"image_id": IMAGE}, "pools": pools}


def row(pool: str, i: int, **over: Any) -> dict[str, Any]:
    base = {
        "pool": pool, "name": f"{pool}/r{i}", "valid_evidence": True, "identical": True,
        "incomplete_markers": [], "capped": {"S2": 1, "S4": 1, "S1a": 1},
        "runs": [{"started": "2026-11-05T15:00:00+00:00", "image_id": IMAGE, "sha256": "a" * 64}] * 3,
    }  # fmt: skip
    return {**base, **over}


def summary() -> dict[str, Any]:
    results = {p: [row(p, i) for i in range(20)] for p in ("S2", "S4", "S1a", "G")}
    return {
        "freeze": {"manifest_commit": "f" * 40, "manifest_commit_time": FREEZE, "image_id": IMAGE},
        "capped_totals": {"S2": 20, "S4": 20, "S1a": 20},
        "results": results,
    }


@pytest.fixture
def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    data = summary()
    path = tmp_path / "summary.json"
    monkeypatch.setattr(eval_scan, "SUMMARY", path)
    monkeypatch.setattr(eval_scan, "load_manifest", manifest)

    def write(d: dict[str, Any]) -> None:
        path.write_text(json.dumps(d))

    write(data)
    return {"data": data, "write": write}


def test_a_clean_record_passes(setup: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    assert eval_scan.check() == 0
    assert "crashes or no valid evidence 0" in capsys.readouterr().out


def fails(setup: dict[str, Any], mutate: Any, capsys: pytest.CaptureFixture[str]) -> str:
    data = copy.deepcopy(setup["data"])
    mutate(data)
    setup["write"](data)
    assert eval_scan.check() == 1
    return capsys.readouterr().out


def test_a_scan_not_later_than_the_manifest_commit_fails(
    setup: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    def early(d: dict[str, Any]) -> None:
        d["results"]["S2"][0]["runs"][0]["started"] = "2026-11-05T14:00:00+00:00"

    assert "not later than the manifest commit" in fails(setup, early, capsys)


def test_a_crash_or_missing_evidence_fails_the_robustness_bar(
    setup: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    def crash(d: dict[str, Any]) -> None:
        d["results"]["S4"][3] = {"pool": "S4", "name": "S4/r3", "crash": "boom"}

    assert "robustness bar not met: 1 crashes" in fails(setup, crash, capsys)


def test_evidence_that_differs_between_runs_fails(
    setup: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    def differ(d: dict[str, Any]) -> None:
        d["results"]["G"][1]["identical"] = False

    assert "1 not identical" in fails(setup, differ, capsys)


def test_a_scan_with_another_image_fails(
    setup: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    def other(d: dict[str, Any]) -> None:
        d["results"]["S1a"][2]["runs"][1] = {
            **d["results"]["S1a"][2]["runs"][1],
            "image_id": "sha256:" + "d" * 64,
        }

    assert "scanned with another image" in fails(setup, other, capsys)


def test_a_pool_that_skipped_draw_positions_fails(
    setup: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    def skip(d: dict[str, Any]) -> None:
        del d["results"]["S2"][5]

    out = fails(setup, skip, capsys)
    assert "not the draw list prefix" in out


def test_a_fetch_failure_is_reported_not_hidden(
    setup: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    data = copy.deepcopy(setup["data"])
    data["results"]["G"][0] = {"pool": "G", "name": "G/r0", "fetch_error": "gone"}
    setup["write"](data)
    assert eval_scan.check() == 0
    assert "could not fetch 1" in capsys.readouterr().out
