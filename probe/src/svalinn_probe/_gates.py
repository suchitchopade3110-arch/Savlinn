"""Startup gates (ARCHITECTURE §5.1, PROTOCOL §6). All must hold, otherwise the adapter is off.

Every check fails closed: an unreadable value, an odd spelling or a missing variable fails
the gate. Gate names are what the single CRITICAL log line shows; no value is ever logged
(the run token least of all).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

ALLOWED_ENVS = ("local", "dev", "test", "ci")
PRODUCTION_VARS = (
    "APP_ENV",
    "ENV",
    "ENVIRONMENT",
    "NODE_ENV",
    "FLASK_ENV",
    "DJANGO_SETTINGS_MODULE",
)
PRODUCTION_WORDS = frozenset({"prod", "production", "prd", "live"})
MIN_TOKEN_BYTES = 32
DEFAULT_PEERS = ("127.0.0.0/8", "::1/128")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class _Secret:
    """Holds the run token; its repr and str never show it."""

    __slots__ = ("_value",)

    def __init__(self, value: bytes) -> None:
        self._value = value

    def reveal(self) -> bytes:
        return self._value

    def __repr__(self) -> str:
        return "<secret>"

    __str__ = __repr__


@dataclass(frozen=True)
class Config:
    token: _Secret
    env: str
    peers: tuple[IPNetwork, ...]
    commit_sha: str | None = None


@dataclass(frozen=True)
class GateResult:
    failed: tuple[str, ...]
    config: Config | None = field(default=None)

    @property
    def ok(self) -> bool:
        return not self.failed and self.config is not None


def has_production_word(value: str) -> bool:
    words = re.split(r"[^a-z0-9]+", value.strip().lower())
    return any(w in PRODUCTION_WORDS for w in words)


def parse_peers(raw: str | None) -> tuple[IPNetwork, ...] | None:
    """The allowlist, or ``None`` when ``raw`` is unusable (empty entry, bad syntax, or a
    network that matches everything)."""
    entries = list(DEFAULT_PEERS) if raw is None else [e.strip() for e in raw.split(",")]
    networks: list[IPNetwork] = []
    for entry in entries:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return None
        if network.prefixlen == 0:
            return None
        networks.append(network)
    return tuple(networks) or None


def peer_allowed(host: object, peers: tuple[IPNetwork, ...]) -> bool:
    if not isinstance(host, str):
        return False
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address.version == net.version and address in net for net in peers)


def check_test_mode(environ: Mapping[str, str]) -> bool:
    return environ.get("SVALINN_TEST_MODE") == "1"


def check_env(environ: Mapping[str, str]) -> str | None:
    env = environ.get("SVALINN_ENV")
    return env if env in ALLOWED_ENVS else None


def check_production_markers(environ: Mapping[str, str]) -> list[str]:
    """Names of the marker variables that say production."""
    return [var for var in PRODUCTION_VARS if has_production_word(environ.get(var, ""))]


def check_token(environ: Mapping[str, str]) -> bytes | None:
    token = environ.get("SVALINN_RUN_TOKEN", "").encode("utf-8", "surrogatepass")
    return token if len(token) >= MIN_TOKEN_BYTES else None


def check_peers(environ: Mapping[str, str]) -> tuple[IPNetwork, ...] | None:
    return parse_peers(environ.get("SVALINN_ALLOWED_PEERS"))


def evaluate(environ: Mapping[str, str]) -> GateResult:
    failed: list[str] = []
    if not check_test_mode(environ):
        failed.append("test_mode")
    env = check_env(environ)
    if env is None:
        failed.append("env")
    failed.extend(f"production_marker:{var}" for var in check_production_markers(environ))
    token = check_token(environ)
    if token is None:
        failed.append("run_token")
    peers = check_peers(environ)
    if peers is None:
        failed.append("peer_allowlist")
    if failed or env is None or token is None or peers is None:
        return GateResult(tuple(failed))
    return GateResult(
        (), Config(_Secret(token), env, peers, environ.get("SVALINN_COMMIT_SHA") or None)
    )
