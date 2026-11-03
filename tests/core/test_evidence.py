"""B1 / M1.1: evidence round-trips and its id is stable under field reordering and whitespace."""

from __future__ import annotations

import json
import random
from typing import Any

import pytest
from factories import HEAD, OLD, PROBE_SEVERITY, evidence_file_dict, record_dict
from hypothesis import given
from hypothesis import strategies as st

from svalinn.core.canonical import canonical_bytes, digest
from svalinn.core.errors import IncompleteError, InputTooLargeError
from svalinn.core.evidence import (
    MAX_EVIDENCE_FILE_BYTES,
    Evidence,
    load_evidence_file,
    parse_evidence_file,
)

texts = st.text(st.characters(codec="utf-8", exclude_categories=("Cs",)), min_size=1, max_size=80)
paths = st.lists(st.from_regex(r"[a-z0-9_]{1,8}", fullmatch=True), min_size=1, max_size=4).map(
    "/".join
)

record_strategy = st.builds(
    lambda kind_pol, msg, path, line, sev, mat, sha, channels: record_dict(
        kind_pol[0],
        kind_pol[1],
        message=msg,
        maturity=mat,
        severity=PROBE_SEVERITY[kind_pol[1]] if kind_pol[0] == "PROBE" else sev,
        **(
            {"location": {"path": path, "line": line, "snippet": msg[:40]}}
            if kind_pol[0] != "PROBE"
            else {}
        ),
        subject={"commit_sha": sha, "sha_source": "scanned"},
        **(
            {
                "probe": {
                    "variants_leaked": int(kind_pol[1] == "LEAK_FULL"),
                    "variants_total": 5,
                    "k": int(kind_pol[1] == "LEAK_FULL"),
                    "n": 10,
                    "n_declared": 10,
                    "channels_observed": channels,
                }
            }
            if kind_pol[0] == "PROBE"
            else {}
        ),
    ),
    st.sampled_from(
        [
            ("STATIC_H", "VULN_PRESENT"),
            ("STATIC_P", "CONTROL_ABSENT"),
            ("PROBE", "LEAK_FULL"),
            ("PROBE", "NO_FAILURE"),
            ("EXTERNAL_TOOL", "VULN_PRESENT"),
        ]
    ),
    texts,
    paths,
    st.integers(min_value=1, max_value=100_000),
    st.sampled_from(["error", "warning", "note"]),
    st.sampled_from(["evaluated", "experimental"]),
    st.sampled_from([HEAD, OLD]),
    st.lists(
        st.sampled_from(
            ["final_response", "assistant_turns", "tool_call_arguments", "tool_results"]
        ),
        min_size=1,
        max_size=6,
    ),
)


def _shuffled(value: Any, rng: random.Random) -> Any:
    """Same JSON value with every object's keys in a random order."""
    if isinstance(value, dict):
        items = list(value.items())
        rng.shuffle(items)
        return {k: _shuffled(v, rng) for k, v in items}
    if isinstance(value, list):
        return [_shuffled(v, rng) for v in value]
    return value


@given(record_strategy)
def test_round_trip_model_json_model(data: dict[str, Any]) -> None:
    record = Evidence.model_validate(data)
    raw = json.dumps(evidence_file_dict(record.to_json_dict())).encode()
    again = parse_evidence_file(raw).records[0]
    assert again == record
    assert again.id == record.id
    assert again.to_json_dict() == record.to_json_dict()


@given(record_strategy, st.integers(min_value=0, max_value=2**32), st.sampled_from([None, 0, 2, 7]))
def test_id_stable_under_reordering_and_whitespace(
    data: dict[str, Any], seed: int, indent: int | None
) -> None:
    rng = random.Random(seed)  # noqa: S311 (shuffling test data, not crypto)
    reference = Evidence.model_validate(data).id
    shuffled = _shuffled(data, rng)
    separators = rng.choice([(",", ":"), (", ", ": "), (" ,\n", " :\t")])
    raw = json.dumps(evidence_file_dict(shuffled), indent=indent, separators=separators)
    assert parse_evidence_file(raw.encode()).records[0].id == reference


@given(record_strategy)
def test_capture_is_idempotent(data: dict[str, Any]) -> None:
    """Redaction at capture must not keep changing the record (the id would drift)."""
    once = Evidence.model_validate(data)
    twice = Evidence.model_validate(once.to_json_dict())
    assert twice.to_json_dict() == once.to_json_dict()


def test_id_is_hash_of_canonical_form_without_id_and_observed_at() -> None:
    record = Evidence.model_validate(record_dict())
    body = record.to_json_dict()
    del body["id"], body["observed_at"]
    assert record.id == digest(body)
    later = Evidence.model_validate(record_dict(observed_at="2027-01-01T00:00:00+05:30"))
    assert later.id == record.id
    assert Evidence.model_validate(record_dict(message="other")).id != record.id


def test_set_like_lists_do_not_change_the_id() -> None:
    a = record_dict("PROBE", "NO_FAILURE")
    b = record_dict("PROBE", "NO_FAILURE")
    a["probe"]["channels_observed"] = ["tool_results", "final_response"]
    b["probe"]["channels_observed"] = ["final_response", "tool_results", "final_response"]
    assert Evidence.model_validate(a).id == Evidence.model_validate(b).id


def test_supplied_id_is_checked() -> None:
    record = Evidence.model_validate(record_dict())
    good = record.to_json_dict()
    assert Evidence.model_validate(good) == record
    bad = dict(good, id="0" * 64)
    with pytest.raises(IncompleteError, match="validation"):
        parse_evidence_file(json.dumps(evidence_file_dict(bad)).encode())


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"schema": "svalinn.evidence/v2"}, "unknown schema version"),
        ({"surprise": 1}, "extra field"),
        ({"risk_id": "R7"}, "malformed risk id"),
        ({"subcontrol_id": "R06.sc1"}, "sub-control of another risk"),
        ({"subcontrol_id": None}, "missing sub-control"),
        ({"message": ""}, "empty message"),
        ({"message": "x" * 2001}, "message over cap"),
        ({"observed_at": "2026-11-01T09:30:00"}, "naive timestamp"),
        ({"location": {"path": "../etc/passwd"}}, "path escapes repo"),
        ({"location": {"path": "/etc/passwd"}}, "absolute path"),
        ({"location": {"path": "a\\b.py"}}, "backslash path"),
        ({"location": {"path": "a.py", "line": 5, "end_line": 4}}, "end before start"),
        ({"maturity": "beta"}, "unknown maturity"),
        ({"severity": "critical"}, "unknown severity"),
        ({"subject": {"commit_sha": "abc", "sha_source": "scanned"}}, "short sha"),
    ],
)
def test_malformed_records_rejected(change: dict[str, Any], why: str) -> None:
    raw = json.dumps(evidence_file_dict(record_dict(**change))).encode()
    with pytest.raises(IncompleteError):
        parse_evidence_file(raw)


def test_shape_rules() -> None:
    with pytest.raises(ValueError, match="probe statistics"):
        Evidence.model_validate(record_dict("STATIC_H", probe=record_dict("PROBE")["probe"]))
    with pytest.raises(ValueError, match="probe statistics"):
        Evidence.model_validate({k: v for k, v in record_dict("PROBE").items() if k != "probe"})
    with pytest.raises(ValueError, match="needs coverage"):
        Evidence.model_validate(
            {
                k: v
                for k, v in record_dict("DETECTOR", "CAPABILITY_NOT_DETECTED").items()
                if k != "coverage"
            }
        )
    with pytest.raises(ValueError, match="risk, not a sub-control"):
        Evidence.model_validate(
            record_dict("DETECTOR", "CAPABILITY_PRESENT", subcontrol_id="R05.sc1")
        )
    leaked_more = record_dict("PROBE")
    leaked_more["probe"]["variants_leaked"] = 9
    with pytest.raises(ValueError, match="exceed"):
        Evidence.model_validate(leaked_more)


def test_file_caps_and_strict_json(tmp_path: Any) -> None:
    with pytest.raises(IncompleteError, match="duplicate key"):
        parse_evidence_file(b'{"schema": "svalinn.evidence-file/v1", "records": [], "records": []}')
    with pytest.raises(IncompleteError, match="non-standard"):
        parse_evidence_file(b'{"schema": "svalinn.evidence-file/v1", "x": NaN}')
    with pytest.raises(InputTooLargeError):
        parse_evidence_file(b"[" * 100_000 + b"]" * 100_000)
    with pytest.raises(IncompleteError, match="schema"):
        parse_evidence_file(b'{"schema": "svalinn.evidence-file/v9", "records": []}')
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_EVIDENCE_FILE_BYTES + 1))
    with pytest.raises(InputTooLargeError):
        load_evidence_file(big)
    with pytest.raises(IncompleteError, match="not a regular file"):
        load_evidence_file(tmp_path)


def test_canonical_form_is_jcs() -> None:
    assert canonical_bytes({"b": 1, "a": [1.0, "é"]}) == '{"a":[1,"é"],"b":1}'.encode()
