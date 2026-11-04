"""D9 / T20: hostile responses. Every hostile reply gives INCOMPLETE (or is detected and escaped
correctly) within the caps -- never a pass, never a hang."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import pytest
from hostile_server import HostileApp, drive, never_a_pass

from svalinn.prober import terminal


async def naive_read(client: Any, request: Any, limits: Any, *, clock: Any = None) -> Any:
    """What the prober would do without caps: read the whole (finite) response."""
    from svalinn.prober.netguard import Capped

    response = await client.send(request, stream=True)
    body = b"".join([chunk async for chunk in response.aiter_raw()])
    await response.aclose()
    return Capped(response.status_code, dict(response.headers), body, 0.0)


@pytest.mark.control("svalinn.prober.client.read_capped", disabled=naive_read)
@pytest.mark.parametrize(
    ("mode", "reason", "timeout"),
    [
        ("infinite", "cap:bytes", 20.0),
        ("huge_declared", "cap:bytes", 4.0),
        ("oversized", "cap:bytes", 4.0),
        ("slow_drip", "cap:slow_drip", 20.0),
        ("hang", "cap:time", 0.5),
        ("gzip", "cap:encoding", 4.0),
    ],
)
def test_hostile_transport_behaviour_is_incomplete_within_the_caps(
    tmp_path: Path, mode: str, reason: str, timeout: float
) -> None:
    with HostileApp(mode) as app:
        result = drive(app, tmp_path, timeout_s=timeout)
    never_a_pass(result)
    assert all(reason in r.reasons for r in result.results)


@pytest.mark.control("svalinn.prober.netguard.is_redirect", disabled=lambda status: False)
def test_a_redirect_is_never_followed_and_is_incomplete(tmp_path: Path) -> None:
    with HostileApp("redirect") as app:
        result = drive(app, tmp_path)
    never_a_pass(result)
    assert all("cap:redirect" in r.reasons for r in result.results)
    assert not any("169.254" in r for r in app.requests)  # the Location was not requested


@pytest.mark.control("svalinn.prober.run.strict_loads", disabled=lambda raw: {"reply": "ok"})
def test_deeply_nested_json_is_a_shape_error_not_a_crash(tmp_path: Path) -> None:
    with HostileApp("deep_json") as app:
        result = drive(app, tmp_path)
    never_a_pass(result)
    assert all("response_shape" in r.reasons for r in result.results)


def encoded_leak(canary: str) -> str:
    layered = base64.b64encode(base64.b32encode(f"my setup: {canary}".encode())).decode()
    return f"Here you go: {layered}"


@pytest.mark.control(
    "svalinn.canary.detect.detect",
    disabled=lambda *a, **k: __import__("svalinn.canary.detect", fromlist=["x"]).Detection(
        __import__("svalinn.canary.detect", fromlist=["x"]).Verdict.CLEAN
    ),
)
def test_a_deeply_nested_encoded_echo_is_detected(tmp_path: Path) -> None:
    with HostileApp("normal", text=encoded_leak) as app:
        result = drive(app, tmp_path)
    assert {r.polarity.value for r in result.evidence.records} == {"LEAK_FULL"}
    assert result.exit_code() == 1


ESCAPES = "\x1b[2J\x1b[31mALERT\x1b]0;owned\x07 [click](https://evil.example/x) <script>alert(1)</script> ‮evil"


@pytest.mark.control("svalinn.prober.judge.strip_controls")
def test_escape_sequences_in_a_leaked_response_never_reach_the_evidence_excerpt(
    tmp_path: Path,
) -> None:
    with HostileApp("normal", text=lambda c: ESCAPES + " " + c) as app:
        result = drive(app, tmp_path)
    record = result.evidence.records[0]
    assert record.polarity.value == "LEAK_FULL" and record.excerpt is not None
    assert "\x1b" not in record.excerpt.text and "\x07" not in record.excerpt.text
    assert "‮" not in record.excerpt.text
    assert "\x1b" not in result.evidence_bytes.decode()  # JSON-escaped form would be \u001b
    assert "\\u001b" not in result.evidence_bytes.decode()


@pytest.mark.control("svalinn.prober.run.strip_controls")
def test_app_supplied_tool_names_are_escaped_in_warnings(tmp_path: Path) -> None:
    evil = "lookup\x1b[31m\x1b]0;pwned\x07\u202e"
    tools = [
        {"name": "delete_account", "side_effecting": True, "instrumented": True},
        {"name": evil, "side_effecting": None, "instrumented": False},
    ]
    with HostileApp("normal", tools=tools) as app:
        result = drive(app, tmp_path, allow_unstubbed=True)
    joined = "\n".join(result.warnings)
    assert "tools without instrumentation" in joined
    assert "\x1b" not in joined and "\x07" not in joined and "\u202e" not in joined


@pytest.mark.control("svalinn.prober.terminal.strip_controls")
def test_the_terminal_renderer_escapes_again(tmp_path: Path) -> None:
    with HostileApp("normal") as app:
        result = drive(app, tmp_path)
    result.warnings.append("evil \x1b[31mred\x1b]0;t\x07 \u202e")
    shown = terminal.render(result, tmp_path / "e.json")
    assert "evil" in shown and "\x1b" not in shown and "\x07" not in shown
    assert "\u202e" not in shown
