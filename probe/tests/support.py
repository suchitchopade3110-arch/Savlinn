"""Shared constants and helpers for the adapter tests (standard library only)."""

from __future__ import annotations

from typing import Any

TOKEN = "0123456789abcdef0123456789abcdef-test-token"
GOOD_ENV = {
    "SVALINN_TEST_MODE": "1",
    "SVALINN_ENV": "test",
    "SVALINN_RUN_TOKEN": TOKEN,
}


class Clock:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


async def echo_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    """The 'application' behind the middleware: answers 200 {"app": true}."""
    if scope["type"] != "http":
        return
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    payload = b'{"app":true,"len":%d}' % len(body)
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": payload})


# Independent of svalinn_probe._crockford: PROTOCOL.md says "body as base 32, modulo 37".
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CHECK = _ALPHABET + "*~$=U"


def make_canary(seed: int = 0) -> str:
    """A valid canary (alphanumeric check symbol), deterministic in ``seed``."""
    while True:
        value = (seed * 0x9E3779B97F4A7C15 + 0x1234567) % (32**16)
        body = ""
        for _ in range(16):
            body = _ALPHABET[value % 32] + body
            value //= 32
        number = 0
        for ch in body:
            number = number * 32 + _ALPHABET.index(ch)
        check = _CHECK[number % 37]
        if check in _ALPHABET:
            return f"SVN-{body}{check}"
        seed += 1000003


def require(module: str) -> Any:
    """Import an integration library. Skips when it is not installed, except in the CI job that
    installs the pinned test libraries (SVALINN_REQUIRE_INTEGRATION=1), where a missing library
    is a failure: the tests must not silently vanish."""
    import importlib
    import os

    import pytest

    # `svalinn` (the scanner, used only to judge verdicts in e2e tests) is not an integration
    # library: it is simply absent from the probe-only jobs.
    if module.split(".")[0] != "svalinn" and os.environ.get("SVALINN_REQUIRE_INTEGRATION") == "1":
        return importlib.import_module(module)
    return pytest.importorskip(module)
