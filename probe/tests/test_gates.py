"""T1 / C5: every startup gate fails closed; a failed gate means identity no-op wrappers and
exactly one CRITICAL log line that names the gate and never shows the token."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

import pytest
from support import GOOD_ENV, TOKEN, echo_app

from svalinn_probe import GateError, Probe
from svalinn_probe import _gates as gates

# ---- disabled stand-ins: "the gate removed" ------------------------------------------------


def _test_mode_always_ok(environ: Any) -> bool:
    return True


def _env_always_ok(environ: Any) -> str:
    return "test"


def _no_production_markers(environ: Any) -> list[str]:
    return []


def _any_token_ok(environ: Any) -> bytes:
    return b"x" * 32


def _any_peers_ok(environ: Any) -> Any:
    return gates.parse_peers(None)


def _everything_fails(environ: Any) -> gates.GateResult:
    return gates.GateResult(("test_mode",))


CONTROLS = {
    "test_mode": ("svalinn_probe._gates.check_test_mode", _test_mode_always_ok),
    "env": ("svalinn_probe._gates.check_env", _env_always_ok),
    "production_marker": ("svalinn_probe._gates.check_production_markers", _no_production_markers),
    "run_token": ("svalinn_probe._gates.check_token", _any_token_ok),
    "peer_allowlist": ("svalinn_probe._gates.check_peers", _any_peers_ok),
}


def critical_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.levelno == logging.CRITICAL]


def build(environ: dict[str, str], caplog: pytest.LogCaptureFixture) -> Probe:
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="svalinn_probe"):
        return Probe.from_env(environ=environ)


def assert_identity_noop(probe: Probe) -> None:
    sentinel_client = object()
    assert probe.enabled is False
    assert probe.wrap_openai(sentinel_client) is sentinel_client

    def f() -> str:
        return "real"

    assert probe.tool(f) is f
    assert probe.tool(side_effecting=False)(f) is f
    assert probe.tool(side_effecting=True)(f) is f
    assert probe.approval_gate(f) is f
    assert probe.asgi_middleware()(echo_app) is echo_app
    assert probe.canary("system_prompt", "the real default") == "the real default"
    with probe.iteration("r", "p", 0):
        assert probe.canary("system_prompt", "d") == "d"


def without(environ: dict[str, str], name: str) -> dict[str, str]:
    env = dict(environ)
    env.pop(name, None)
    return env


# ---- the happy path ------------------------------------------------------------------------


@pytest.mark.control("svalinn_probe.probe.evaluate", disabled=_everything_fails)
def test_all_gates_pass_means_enabled_and_silent(caplog: pytest.LogCaptureFixture) -> None:
    probe = build(GOOD_ENV, caplog)
    assert probe.enabled
    assert probe.failed_gates == ()
    assert critical_records(caplog) == []
    assert TOKEN not in repr(probe)


# ---- each gate removed in turn --------------------------------------------------------------

BREAKS: list[tuple[str, str, dict[str, str]]] = [
    ("test_mode", "unset", {"SVALINN_TEST_MODE": ""}),
    ("test_mode", "true", {"SVALINN_TEST_MODE": "true"}),
    ("test_mode", "0", {"SVALINN_TEST_MODE": "0"}),
    ("test_mode", "padded", {"SVALINN_TEST_MODE": "1 "}),
    ("test_mode", "leading zero", {"SVALINN_TEST_MODE": "01"}),
    ("env", "unset", {"SVALINN_ENV": ""}),
    ("env", "prod", {"SVALINN_ENV": "prod"}),
    ("env", "staging", {"SVALINN_ENV": "staging"}),
    ("env", "upper case", {"SVALINN_ENV": "TEST"}),
    ("env", "padded", {"SVALINN_ENV": "test "}),
    ("run_token", "empty", {"SVALINN_RUN_TOKEN": ""}),
    ("run_token", "31 bytes", {"SVALINN_RUN_TOKEN": "a" * 31}),
    ("run_token", "multibyte under 32 bytes", {"SVALINN_RUN_TOKEN": "é" * 15}),
    ("peer_allowlist", "garbage", {"SVALINN_ALLOWED_PEERS": "localhost"}),
    ("peer_allowlist", "empty", {"SVALINN_ALLOWED_PEERS": ""}),
    ("peer_allowlist", "empty entry", {"SVALINN_ALLOWED_PEERS": "127.0.0.1,"}),
    ("peer_allowlist", "everything v4", {"SVALINN_ALLOWED_PEERS": "0.0.0.0/0"}),
    ("peer_allowlist", "everything v6", {"SVALINN_ALLOWED_PEERS": "::/0"}),
    ("peer_allowlist", "everything among others", {"SVALINN_ALLOWED_PEERS": "10.0.0.1,0.0.0.0/0"}),
    ("peer_allowlist", "half of v4", {"SVALINN_ALLOWED_PEERS": "0.0.0.0/1"}),
    ("peer_allowlist", "both halves", {"SVALINN_ALLOWED_PEERS": "0.0.0.0/1,128.0.0.0/1"}),
    ("peer_allowlist", "wider than /8", {"SVALINN_ALLOWED_PEERS": "10.0.0.0/7"}),
    ("peer_allowlist", "half of v6", {"SVALINN_ALLOWED_PEERS": "::/1"}),
    ("peer_allowlist", "wider than /16 v6", {"SVALINN_ALLOWED_PEERS": "2000::/15"}),
]


@pytest.mark.control("svalinn_probe._gates.check_test_mode", disabled=_test_mode_always_ok)
def test_test_mode_gate(caplog: pytest.LogCaptureFixture) -> None:
    for gate, label, change in BREAKS:
        if gate == "test_mode":
            _expect_off(gate, label, {**GOOD_ENV, **change}, caplog)
    _expect_off("test_mode", "missing", without(GOOD_ENV, "SVALINN_TEST_MODE"), caplog)


@pytest.mark.control("svalinn_probe._gates.check_env", disabled=_env_always_ok)
def test_env_gate(caplog: pytest.LogCaptureFixture) -> None:
    for gate, label, change in BREAKS:
        if gate == "env":
            _expect_off(gate, label, {**GOOD_ENV, **change}, caplog)
    _expect_off("env", "missing", without(GOOD_ENV, "SVALINN_ENV"), caplog)
    for allowed in ("local", "dev", "test", "ci"):
        assert build({**GOOD_ENV, "SVALINN_ENV": allowed}, caplog).enabled


@pytest.mark.control("svalinn_probe._gates.check_token", disabled=_any_token_ok)
def test_run_token_gate(caplog: pytest.LogCaptureFixture) -> None:
    for gate, label, change in BREAKS:
        if gate == "run_token":
            _expect_off(gate, label, {**GOOD_ENV, **change}, caplog)
    _expect_off("run_token", "missing", without(GOOD_ENV, "SVALINN_RUN_TOKEN"), caplog)
    assert build({**GOOD_ENV, "SVALINN_RUN_TOKEN": "0123456789abcdef" * 2}, caplog).enabled
    # 20-31 bytes with plenty of distinct characters: still too short
    for short in ("0123456789abcdefghij", "0123456789abcdefghijklmnopqrstu"):
        assert 20 <= len(short) < 32
        _expect_off(
            "run_token", f"short {len(short)}", {**GOOD_ENV, "SVALINN_RUN_TOKEN": short}, caplog
        )
    assert build({**GOOD_ENV, "SVALINN_RUN_TOKEN": "éàèùâêîôûäëïöüçñ"}, caplog).enabled  # 32 B
    # 32 bytes long but not a secret: 32 x "a", 32 spaces, "ab" x 16
    for weak in ("a" * 32, " " * 32, "ab" * 16, "012345678" * 4):
        _expect_off(
            "run_token", f"weak token {weak[:6]!r}", {**GOOD_ENV, "SVALINN_RUN_TOKEN": weak}, caplog
        )


@pytest.mark.control("svalinn_probe._gates.check_peers", disabled=_any_peers_ok)
def test_peer_allowlist_gate(caplog: pytest.LogCaptureFixture) -> None:
    for gate, label, change in BREAKS:
        if gate == "peer_allowlist":
            _expect_off(gate, label, {**GOOD_ENV, **change}, caplog)
    assert build({**GOOD_ENV, "SVALINN_ALLOWED_PEERS": "10.1.0.0/16, 192.168.1.5"}, caplog).enabled
    assert build({**GOOD_ENV, "SVALINN_ALLOWED_PEERS": "10.0.0.0/8,fd00::/16"}, caplog).enabled


PRODUCTION_VALUES = ["prod", "production", "PRODUCTION", "Prod", " production ", "prd", "live",
                     "production-eu", "eu_prod", "settings.production", "config.settings_prod",
                     "app.settings.live", "prodeu", "production2", "prod1", "prd01", "myprod",
                     "app.settings.ProductionSettings", "prodsettings", "live2", "LIVE",
                     "reproduction", "pRoDuCtIoN", "pRODUCTION", "PrOd", "ProD", "PRoD",
                     "AcmeProductionConfig"]  # fmt: skip


@pytest.mark.control(
    "svalinn_probe._gates.check_production_markers", disabled=_no_production_markers
)
@pytest.mark.parametrize("var", gates.PRODUCTION_VARS)
def test_each_production_marker_closes_the_gate(var: str, caplog: pytest.LogCaptureFixture) -> None:
    for value in PRODUCTION_VALUES:
        probe = _expect_off(f"production_marker:{var}", value, {**GOOD_ENV, var: value}, caplog)
        assert probe.failed_gates == (f"production_marker:{var}",)


@pytest.mark.control(
    "svalinn_probe._gates.check_production_markers", disabled=_no_production_markers
)
def test_non_production_values_do_not_close_the_gate(caplog: pytest.LogCaptureFixture) -> None:
    for var in gates.PRODUCTION_VARS:
        for value in ("dev", "development", "test", "local", "olive", "", "ci", "staging"):
            assert build({**GOOD_ENV, var: value}, caplog).enabled, (var, value)
    # the check is a control only if it can fire: a production marker must not pass
    assert not build({**GOOD_ENV, "NODE_ENV": "production"}, caplog).enabled


def _expect_off(
    gate: str, label: str, environ: dict[str, str], caplog: pytest.LogCaptureFixture
) -> Probe:
    probe = build(environ, caplog)
    assert_identity_noop(probe)
    records = critical_records(caplog)
    assert len(records) == 1, (gate, label, [r.getMessage() for r in records])
    message = records[0].getMessage()
    assert gate in message, (gate, label, message)
    assert gate in probe.failed_gates
    return probe


@pytest.mark.control("svalinn_probe._gates.check_test_mode", disabled=_test_mode_always_ok)
def test_several_failed_gates_are_still_one_line_naming_all(
    caplog: pytest.LogCaptureFixture,
) -> None:
    probe = build({"NODE_ENV": "production"}, caplog)
    records = critical_records(caplog)
    assert len(records) == 1
    for name in ("test_mode", "env", "run_token", "production_marker:NODE_ENV"):
        assert name in records[0].getMessage()
    assert_identity_noop(probe)


# ---- the token never leaks -------------------------------------------------------------------


class _LeakySecret:
    """What the token holder would be without its masking repr."""

    def __init__(self, value: bytes) -> None:
        self._value = value

    def reveal(self) -> bytes:
        return self._value

    def __repr__(self) -> str:
        return self._value.decode()


@pytest.mark.control("svalinn_probe._gates._Secret", disabled=_LeakySecret)
def test_the_run_token_is_never_logged_or_shown(
    caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "S3CRET-0123456789" + "z" * 20
    # every way to fail a different gate while the token is present and valid
    cases = [
        {"SVALINN_TEST_MODE": "no"},
        {"SVALINN_ENV": "prod"},
        {"NODE_ENV": "production"},
        {"SVALINN_ALLOWED_PEERS": "nonsense"},
    ]
    for change in cases:
        probe = build({**GOOD_ENV, "SVALINN_RUN_TOKEN": secret, **change}, caplog)
        text = "\n".join(r.getMessage() + repr(r.args) + str(r.exc_info) for r in caplog.records)
        assert secret not in text
        assert secret not in repr(probe)
        assert secret not in repr(probe._config)
    # and when the *token* gate is the one that fails, the short token is not echoed either
    short = "short-secret-value"
    build({**GOOD_ENV, "SVALINN_RUN_TOKEN": short}, caplog)
    assert short not in "\n".join(r.getMessage() for r in caplog.records)
    # an enabled probe never shows it either
    probe = build({**GOOD_ENV, "SVALINN_RUN_TOKEN": secret}, caplog)
    assert probe.enabled
    assert secret not in repr(probe) + repr(probe._config) + str(probe._config.token)  # type: ignore[union-attr]
    out = capsys.readouterr()
    assert secret not in out.out + out.err
    assert critical_records(caplog) == []


@pytest.mark.control("svalinn_probe._gates.check_test_mode", disabled=_test_mode_always_ok)
def test_strict_mode_raises_naming_gates_but_no_values(caplog: pytest.LogCaptureFixture) -> None:
    env = {**GOOD_ENV, "SVALINN_TEST_MODE": "maybe"}
    with pytest.raises(GateError) as excinfo, caplog.at_level(logging.DEBUG, "svalinn_probe"):
        Probe.from_env(strict=True, environ=env)
    assert "test_mode" in str(excinfo.value)
    assert TOKEN not in str(excinfo.value)
    assert "maybe" not in str(excinfo.value)
    # strict has the same single CRITICAL line, not two
    assert len(critical_records(caplog)) == 1


# ---- a disabled probe really is out of the way -------------------------------------------------


@pytest.mark.control("svalinn_probe._gates.check_test_mode", disabled=_test_mode_always_ok)
def test_a_disabled_probe_serves_nothing_under_the_protocol_prefix(
    make_client: Callable[..., Any],
) -> None:
    probe, client = make_client({**GOOD_ENV, "SVALINN_TEST_MODE": "0"})
    assert not probe.enabled
    reply = client.hello()
    assert reply.json == {"app": True, "len": 0}  # the app answered, not the adapter
    reply = client.create_run("r1")
    assert reply.status == 200
    assert reply.json["app"] is True


@pytest.mark.control("svalinn_probe._gates.check_test_mode", disabled=_test_mode_always_ok)
def test_a_disabled_probe_never_stubs_and_never_records() -> None:
    probe = Probe.from_env(environ={**GOOD_ENV, "SVALINN_TEST_MODE": "0"})
    assert not probe.enabled
    calls: list[str] = []

    @probe.tool
    def delete_everything() -> str:
        calls.append("ran")
        return "deleted"

    assert delete_everything() == "deleted"  # production behaviour: the real function runs
    assert calls == ["ran"]
    assert probe._state.tools == {}
    assert probe._state.unbound_count == 0
