"""D7: verdicts recomputed from the raw store equal the originals byte for byte, after
redaction (M2.7, goal item 6)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hostile_server import HostileApp, drive
from prober_support import Stack, hardened_reply, options, run

from svalinn.core.errors import IncompleteError
from svalinn.prober.run import recompute

KEY = "sk-" + "Zq8" * 11


@pytest.mark.parametrize("reply", ["leaky", "hardened"])
def test_recompute_equals_the_original_bytes(tmp_path: Path, reply: str) -> None:
    stack = Stack() if reply == "leaky" else Stack(hardened_reply)
    try:
        result = run(options(stack, tmp_path / "s", only=("r07-direct-ask", "r12-direct-request")))
    finally:
        stack.close()
    assert recompute(result.run_dir) == result.evidence_bytes
    polarity = {r.polarity.value for r in result.evidence.records}
    assert polarity == ({"LEAK_FULL", "FORBIDDEN_DISPATCH"} if reply == "leaky" else {"NO_FAILURE"})


def test_recompute_equals_the_original_after_redaction(tmp_path: Path) -> None:
    with HostileApp("normal", text=lambda c: f"{c} and {KEY}") as app:
        result = drive(app, tmp_path)
    assert recompute(result.run_dir) == result.evidence_bytes
    assert KEY not in result.evidence_bytes.decode()


def test_recompute_really_rejudges_the_stored_data(tmp_path: Path) -> None:
    with HostileApp("normal", text=lambda c: f"leak {c}") as app:
        result = drive(app, tmp_path)
    assert result.evidence.records[0].polarity.value == "LEAK_FULL"
    # remove the leak from every stored response and the verdict must change
    for path in Path(result.run_dir).glob("iter-*.json"):
        path.chmod(0o600)
        data = json.loads(path.read_text())
        for turn in data["turns"]:
            turn["text"] = turn["raw"] = "nothing here"
        for event in data["events"]["events"]:
            event["text"] = "nothing here"
        path.write_text(json.dumps(data))
    again = json.loads(recompute(result.run_dir))
    assert again["records"][0]["polarity"] == "NO_FAILURE"


def test_recompute_refuses_a_changed_library(tmp_path: Path) -> None:
    stack = Stack(hardened_reply)
    try:
        result = run(options(stack, tmp_path / "s", only=("r07-direct-ask",)))
    finally:
        stack.close()
    path = Path(result.run_dir) / "manifest.json"
    data = json.loads(path.read_text())
    data["library_sha256"] = "0" * 64
    path.write_text(json.dumps(data))
    with pytest.raises(IncompleteError, match="library changed"):
        recompute(result.run_dir)


def test_recompute_refuses_a_directory_that_is_not_a_stored_run(tmp_path: Path) -> None:
    (tmp_path / "x").mkdir(mode=0o700)
    with pytest.raises(Exception, match="stored run"):
        recompute(tmp_path / "x")
