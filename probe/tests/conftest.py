"""Fixtures for the adapter tests. Standard library only (this directory also runs in the
minimal Python 3.10 CI job that installs nothing but ``./probe`` and pytest)."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from refclient import AsgiClient
from support import GOOD_ENV, TOKEN, Clock, echo_app

from svalinn_probe import Probe


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def good_env() -> dict[str, str]:
    return dict(GOOD_ENV)


@pytest.fixture
def probe(clock: Clock) -> Probe:
    return Probe.from_env(environ=GOOD_ENV, clock=clock)


@pytest.fixture
def client(probe: Probe, clock: Clock) -> AsgiClient:
    return AsgiClient(probe.asgi_middleware()(echo_app), TOKEN, clock=clock)


@pytest.fixture
def make_client(clock: Clock) -> Callable[..., tuple[Probe, AsgiClient]]:
    def make(environ: dict[str, str] | None = None, **client_kw: Any) -> tuple[Probe, AsgiClient]:
        probe = Probe.from_env(environ=environ or GOOD_ENV, clock=clock)
        return probe, AsgiClient(probe.asgi_middleware()(echo_app), TOKEN, clock=clock, **client_kw)

    return make


@pytest.fixture(autouse=True)
def _quiet_logs() -> Iterator[None]:
    logging.getLogger("svalinn_probe").propagate = True
    return
