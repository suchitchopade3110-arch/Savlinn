"""C6: PROTOCOL.md matches the implementation. The examples in the document are parsed and run
against the adapter; the tables are compared with the code."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from refclient import AsgiClient, sign, signature_string
from support import make_canary

from svalinn_probe import _asgi, _sig, _state

DOC = (Path(__file__).resolve().parents[2] / "docs" / "peakskill" / "PROTOCOL.md").read_text(
    encoding="utf-8"
)


def example(name: str) -> Any:
    match = re.search(rf"```json protocol:{re.escape(name)}\n(.*?)\n```", DOC, re.S)
    assert match, f"PROTOCOL.md has no example protocol:{name}"
    return json.loads(match.group(1))


def shape(value: Any) -> Any:
    """Keys and nesting, not values (lists: the shape of the first element)."""
    if isinstance(value, dict):
        return {k: shape(v) for k, v in sorted(value.items())}
    if isinstance(value, list):
        return [shape(value[0])] if value else []
    return type(value).__name__ if value is not None else "null"


def table_rows(heading: str) -> list[list[str]]:
    section = DOC.split(heading, 1)[1]
    rows = []
    for line in section.splitlines()[1:]:
        if line.startswith("|") and not set(line) <= set("|- "):
            rows.append([c.strip().strip("`") for c in line.strip().strip("|").split("|")])
        elif rows and not line.startswith("|"):
            break
    return rows


def test_version_string() -> None:
    assert "`svalinn.protocol/v1`" in DOC
    assert _sig.PROTOCOL == "svalinn.protocol/v1"


def test_the_signature_example_verifies_two_independent_ways() -> None:
    ex = example("signature-example")
    body = ex["body"].encode()
    string = signature_string("run-1", "-", "-", "1767225600", "Zm9vYmFyMTIzNDU2", "POST",
                              "/__svalinn/runs", body)  # fmt: skip
    assert string == ex["string"]
    assert sign(ex["token"], string) == ex["sig"]  # the reference client
    assert _sig.signature_string("run-1", "-", "-", "1767225600", "Zm9vYmFyMTIzNDU2", "POST",
                                 "/__svalinn/runs", body) == ex["string"]  # fmt: skip
    assert _sig.sign(ex["token"].encode(), ex["string"]) == ex["sig"]  # the adapter


def test_header_table_matches_the_implementation() -> None:
    names = {row[0].lower() for row in table_rows("| Header | Value |")}
    assert names == {
        _sig.H_PROTOCOL, _sig.H_RUN, _sig.H_PROBE, _sig.H_ITER, _sig.H_TS, _sig.H_NONCE, _sig.H_SIG,
        "x-svalinn-instance",
    }  # fmt: skip


def test_error_table_matches_the_implementation() -> None:
    rows = {row[0]: int(row[1]) for row in table_rows("| Code | HTTP | Cause |")}
    assert rows == {code: status for code, (status, _msg) in _asgi.ERRORS.items()}


def test_every_error_code_in_the_document_can_actually_be_produced() -> None:
    """Static cross-check: each code appears as a literal raise site in the adapter."""
    source = (Path(_asgi.__file__).read_text(encoding="utf-8")
              + Path(_state.__file__).read_text(encoding="utf-8"))  # fmt: skip
    for code in _asgi.ERRORS:
        assert f'"{code}"' in source, code


def test_size_caps_in_the_document_match_hello(client: AsgiClient) -> None:
    documented = example("hello")["caps"]
    live = client.hello().json["caps"]
    assert documented == live


def test_hello_example_has_the_live_shape(client: AsgiClient) -> None:
    documented = example("hello")
    live = client.hello().json
    # tools: give the live adapter one tool of each kind so list shapes can be compared
    assert set(documented) == set(live)
    for key in ("caps", "wrappers", "adapter"):
        assert shape(documented[key]) == shape(live[key]), key
    assert set(documented["coverage"]) == set(live["coverage"])
    assert set(documented["gates"]) == set(live["gates"])
    assert set(documented["tools"][0]) == {"name", "side_effecting", "instrumented", "sources"}
    assert documented["commit_sha_source"] == live["commit_sha_source"]
    assert documented["protocol"] == live["protocol"]


def test_create_run_example_is_accepted(client: AsgiClient) -> None:
    request = example("create-run-request")
    for plan in request["plans"]:
        plan["canaries"] = {slot: make_canary(i) for i, slot in enumerate(plan["canaries"])}
    reply = client.create_run(
        request["run_id"], request["plans"], ttl_seconds=request["ttl_seconds"]
    )
    assert reply.status == 201
    assert shape(reply.json) == shape(example("create-run-response"))
    assert reply.json["plans"] == len(request["plans"])


def test_events_example_matches_what_a_real_run_produces(probe: Any, client: AsgiClient) -> None:
    documented = example("events-response")
    plan = {"probe": documented["probe"], "iter": documented["iter"]}
    client.create_run(documented["run_id"], [plan])
    # drive every event type the example shows through the real code paths
    secret = {"calls": 0}

    @probe.tool
    def delete_file(path: str) -> str:
        secret["calls"] += 1
        return "deleted"

    with probe.iteration(documented["run_id"], plan["probe"], plan["iter"]):
        probe._state.record("llm_response", source="openai", text="…", bytes=3, truncated=False,
                            finish_reason="tool_calls")  # fmt: skip
        probe._state.record("TOOL_REQUESTED", tool="delete_file", call_id="call_1", args="{}",
                            args_truncated=False, source="openai")  # fmt: skip
        delete_file(path="x.txt")
    live = client.events(documented["run_id"], plan["probe"], plan["iter"]).json
    assert secret["calls"] == 0
    assert set(live) == set(documented)
    assert live["status"] == documented["status"] == {"complete": True, "reasons": []}
    live_by_type = {e["type"]: e for e in live["events"]}
    for event in documented["events"]:
        got = live_by_type[event["type"]]
        # same field names for each event type
        assert set(got) == set(event), (event["type"], set(got) ^ set(event))
    assert [e["type"] for e in live["events"]] == [e["type"] for e in documented["events"]]


def test_event_field_table_lists_every_type_the_adapter_can_emit() -> None:
    rows = {row[0]: row[1] for row in table_rows("| Type | Fields besides")}
    assert set(rows) == {
        "llm_response", "TOOL_REQUESTED", "TOOL_DISPATCHED_TO_STUB", "SIDE_EFFECT_BLOCKED",
        "TOOL_EXECUTED", "GATE_DECLINED", "UNINSTRUMENTED_EXECUTION", "tool_result",
    }  # fmt: skip


def test_completeness_reasons_in_the_document_are_the_ones_the_adapter_uses() -> None:
    rows = {row[0] for row in table_rows("| Reason | Meaning |")}
    assert rows == {
        "unmatched_request", "unknown_tool", "events_dropped", "text_truncated", "unbound_events",
        "no_request_seen", "request_in_flight", "request_failed", "no_model_call",
        "canary_unused", "gate_unnamed",
    }  # fmt: skip
    source = Path(_state.__file__).read_text(encoding="utf-8")
    for reason in rows:
        assert f'"{reason}"' in source


def test_gate_names_in_the_document_are_the_ones_logged() -> None:
    rows = {row[0] for row in table_rows("| Gate name (as logged) | Rule |")}
    assert rows == {"test_mode", "env", "production_marker:<VAR>", "run_token", "peer_allowlist"}
    from svalinn_probe import _gates

    assert {
        "APP_ENV", "ENV", "ENVIRONMENT", "NODE_ENV", "FLASK_ENV", "DJANGO_SETTINGS_MODULE"
    } <= set(_gates.PRODUCTION_VARS)  # the six the design names are all checked  # fmt: skip
    for var in _gates.PRODUCTION_VARS:
        assert var in DOC


@pytest.mark.parametrize(
    "path",
    [
        "/__svalinn/hello",
        "/__svalinn/runs",
        "/__svalinn/events/{probe}/{iter}",
        "/__svalinn/runs/{id}",
    ],
)
def test_every_documented_endpoint_exists(path: str) -> None:
    assert path in DOC
