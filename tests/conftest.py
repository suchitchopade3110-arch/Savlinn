"""Shared test configuration.

1. Hypothesis runs with a derandomized profile so property tests can't flake in CI
   (M1 goal step 1). Set HYPOTHESIS_PROFILE=dev locally for random exploration.
2. Security meta-tests (M1.9, N9): every test under tests/security/ declares the control it
   guards with ``@pytest.mark.control("dotted.path", disabled=...)``. With ``--meta`` the
   control is replaced by its disabled form (default: a pass-through returning its first
   argument) for the whole test, and the outcome is inverted: a test that still passes is
   reported as a failure ("stayed green"), so a CI job running ``pytest tests/security --meta``
   goes red if any control is not actually guarded.
"""

from __future__ import annotations

import importlib
import os
from collections.abc import Generator
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from hypothesis import HealthCheck, settings

settings.register_profile(
    "ci",
    derandomize=True,
    database=None,
    deadline=None,
    max_examples=200,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.register_profile("dev", deadline=None, max_examples=500)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))

SECURITY_DIR = Path(__file__).resolve().parent / "security"
_STAYED_GREEN: list[str] = []
_WENT_RED: list[str] = []


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--meta",
        action="store_true",
        default=False,
        help="Disable each security test's control and expect the test to fail (M1.9).",
    )


def _is_security_test(item: pytest.Item) -> bool:
    return SECURITY_DIR in Path(str(item.path)).resolve().parents


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    missing = [
        i.nodeid for i in items if _is_security_test(i) and i.get_closest_marker("control") is None
    ]
    if missing:
        raise pytest.UsageError(
            "security tests must declare the control they guard "
            "(@pytest.mark.control(...)): " + ", ".join(missing)
        )
    if config.getoption("--meta"):
        others = [i.nodeid for i in items if not _is_security_test(i)]
        if others:
            raise pytest.UsageError("--meta only runs tests under tests/security/: " + others[0])


def _passthrough(*args: Any, **_kwargs: Any) -> Any:
    return args[0] if args else None


def _resolve(target: str) -> tuple[Any, str]:
    module_name, _, attr = target.rpartition(".")
    module = importlib.import_module(module_name)
    if not hasattr(module, attr):
        raise pytest.UsageError(f"control target does not exist: {target}")
    return module, attr


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item: pytest.Item, nextitem: pytest.Item | None) -> Generator[None]:
    marker = item.get_closest_marker("control")
    patcher = None
    if item.config.getoption("--meta") and marker is not None:
        module, attr = _resolve(marker.args[0])
        disabled = marker.kwargs.get("disabled", _passthrough)
        patcher = mock.patch.object(module, attr, disabled)
        patcher.start()
    try:
        yield
    finally:
        if patcher is not None:
            patcher.stop()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Generator[None]:
    outcome = yield
    report = outcome.get_result()  # type: ignore[attr-defined]
    if not item.config.getoption("--meta"):
        return
    if report.when == "setup" and report.skipped:
        # A skip/skipif marker is decided at setup: in meta mode it proves nothing (S10).
        marker = item.get_closest_marker("control")
        target = marker.args[0] if marker is not None else "?"
        report.outcome = "failed"
        report.longrepr = f"was skipped with control {target} disabled: it guards nothing"
        _STAYED_GREEN.append(f"{item.nodeid} ({target}, skipped at setup)")
        return
    if report.when != "call":
        return
    target = item.get_closest_marker("control").args[0]  # type: ignore[union-attr]
    excinfo = call.excinfo
    if report.passed or report.skipped:
        # A skip (or xfail) in meta mode proves nothing either.
        how = "stayed green" if report.passed else "was skipped"
        report.outcome = "failed"
        report.longrepr = f"{how} with control {target} disabled: it guards nothing"
        _STAYED_GREEN.append(f"{item.nodeid} ({target}, {how})")
    elif report.failed:
        # Only an assertion-style failure counts; a TypeError from a mis-shaped stub would
        # otherwise look like a guarded control (S10).
        if excinfo is not None and excinfo.errisinstance((AssertionError, pytest.fail.Exception)):
            _WENT_RED.append(f"{item.nodeid}: {target} disabled -> {excinfo.typename}")
            report.outcome = "passed"
            report.longrepr = None
        else:
            why = excinfo.typename if excinfo is not None else "error"
            report.longrepr = f"went red for the wrong reason ({why}) with {target} disabled"
            _STAYED_GREEN.append(f"{item.nodeid} ({target}, wrong reason: {why})")


def pytest_terminal_summary(terminalreporter: Any) -> None:
    if _WENT_RED:
        terminalreporter.section("controls disabled -> guarding test failed (expected)")
        for line in _WENT_RED:
            terminalreporter.write_line(line)
    if _STAYED_GREEN:
        terminalreporter.section(
            "security tests that did not fail properly with their control disabled"
        )
        for line in _STAYED_GREEN:
            terminalreporter.write_line(line)
