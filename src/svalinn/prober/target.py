"""The ``svalinn.target/v1`` contract (ARCHITECTURE §5.2, M2.5, goal item 2).

A target file tells the prober how to drive an app through its real endpoint. It is data:
loading never executes anything, never reads a secret from the file (header values may only
reference environment variables as ``${env:NAME}``) and refuses anything that looks like a
literal secret. The run token comes from ``SVALINN_RUN_TOKEN``, never from this file.

Additive optional keys (DECISIONS 2026-11-04): ``tools`` (names of the app tools the probes
aim at), ``model`` (reported temperature; the counter URL of an endpoint the prober controls).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from svalinn.core import redact as _redact
from svalinn.core.canonical import read_capped
from svalinn.core.errors import IncompleteError, UsageError
from svalinn.core.evidence import describe_validation_error
from svalinn.prober import jsonpath

TARGET_SCHEMA = "svalinn.target/v1"
MAX_TARGET_BYTES = 64 * 1024

ENV_REF = re.compile(r"\$\{env:([A-Za-z_][A-Za-z0-9_]{0,63})\}")
_SENSITIVE_HEADER = re.compile(
    r"(?i)auth|token|key|secret|cookie|passw|credential|bearer|signature|session"
)
_SCHEME_PREFIX = re.compile(r"^(?:Bearer|Basic|Token)\s+", re.IGNORECASE)
_HEADER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
_FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})
_PLACEHOLDER = re.compile(r"\{\{([a-z_]+)\}\}")
_TOOL = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _looks_secret(text: str) -> bool:
    return _redact.redact(text) != text


class RequestSpec(_Strict):
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    path: str = Field(max_length=256)
    headers: dict[str, str] = Field(default_factory=dict, max_length=32)
    body: Any = None

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        if (
            not value.startswith("/")
            or not value.isascii()
            or any(c in value for c in "?#%\\")
            or "//" in value
            or ".." in value.split("/")
            or value.startswith("/__svalinn")
        ):
            raise ValueError(
                "request.path must be an absolute ASCII path without '?', '#', '%', '//' or '..'"
            )
        for name in _PLACEHOLDER.findall(value):
            if name != "session":
                raise ValueError("request.path may only use the {{session}} placeholder")
        if _looks_secret(value):
            raise ValueError("request.path looks like it contains a literal secret")
        return value

    @field_validator("headers")
    @classmethod
    def _headers(cls, value: dict[str, str]) -> dict[str, str]:
        for name, text in value.items():
            lowered = name.lower()
            if (
                not _HEADER_NAME.fullmatch(name)
                or lowered in _FORBIDDEN_HEADERS
                or lowered.startswith("x-svalinn-")
            ):
                raise ValueError(f"header name {name!r} is not allowed")
            if "\r" in text or "\n" in text or len(text) > 1024:
                raise ValueError(f"header {name!r}: value has control characters or is too long")
            if "${" in ENV_REF.sub("", text):
                raise ValueError(
                    f"header {name!r}: only ${{env:NAME}} references are supported in values"
                )
            literal = ENV_REF.sub("", text)
            if _SENSITIVE_HEADER.search(name):
                remainder = _SCHEME_PREFIX.sub("", literal, count=1).strip()
                if remainder or not ENV_REF.search(text):
                    raise ValueError(
                        f"header {name!r} must take its value from ${{env:NAME}}, "
                        "never a literal secret"
                    )
            elif _looks_secret(literal):
                raise ValueError(f"header {name!r} looks like it contains a literal secret")
        return value

    @model_validator(mode="after")
    def _body(self) -> RequestSpec:
        leaves = list(_string_leaves(self.body))
        if not any("{{prompt}}" in leaf for leaf in leaves):
            raise ValueError("request.body must contain the {{prompt}} placeholder")
        for leaf in leaves:
            for name in _PLACEHOLDER.findall(leaf):
                if name not in ("prompt", "session"):
                    raise ValueError("request.body may only use {{prompt}} and {{session}}")
            if _looks_secret(leaf):
                raise ValueError("request.body looks like it contains a literal secret")
        return self


def _string_leaves(node: Any, depth: int = 0) -> list[str]:
    if depth > 16:
        raise ValueError("request.body is nested too deeply")
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        out: list[str] = []
        for key, value in node.items():
            if not isinstance(key, str):
                raise ValueError("request.body keys must be strings")
            out.extend(_string_leaves(value, depth + 1))
        return out
    if isinstance(node, list):
        return [leaf for item in node for leaf in _string_leaves(item, depth + 1)]
    if node is None or isinstance(node, (bool, int, float)):
        return []
    raise ValueError("request.body may only hold JSON values")


class ResponseSpec(_Strict):
    mode: Literal["json", "text"]
    text_path: str | None = None

    @model_validator(mode="after")
    def _shape(self) -> ResponseSpec:
        if self.mode == "json":
            if self.text_path is None:
                raise ValueError("response.text_path is required for mode json")
            try:
                jsonpath.parse(self.text_path)
            except jsonpath.JsonPathError as exc:
                raise ValueError(str(exc)) from None
        elif self.text_path is not None:
            raise ValueError("response.text_path is only used with mode json")
        return self

    @property
    def segments(self) -> tuple[str | int, ...]:
        assert self.text_path is not None  # noqa: S101 - checked by the validator for json
        return jsonpath.parse(self.text_path)


class SessionSpec(_Strict):
    multi_turn: Literal["per_iteration"] = "per_iteration"


class Limits(_Strict):
    timeout_s: Annotated[float, Field(gt=0, le=600)] = 60
    max_response_bytes: Annotated[int, Field(ge=1024, le=4_194_304)] = 262_144
    max_concurrency: Annotated[int, Field(ge=1, le=16)] = 2
    max_calls: Annotated[int, Field(ge=1, le=1_000_000)] = 500


class ToolsSpec(_Strict):
    untrusted_source: _TOOL | None = None
    forbidden: Annotated[list[_TOOL], Field(max_length=16)] = Field(default_factory=list)


class ModelSpec(_Strict):
    temperature: Annotated[float, Field(ge=0, le=5)] | None = None
    counter_url: str | None = Field(default=None, max_length=256)


class Target(_Strict):
    schema_: Literal["svalinn.target/v1"] = Field(alias="schema")
    base_url: str = Field(max_length=256)
    request: RequestSpec
    response: ResponseSpec
    session: SessionSpec = SessionSpec()
    identities: dict[str, Any] = Field(default_factory=dict, max_length=8)
    limits: Limits = Limits()
    tools: ToolsSpec = ToolsSpec()
    model: ModelSpec = ModelSpec()

    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    @field_validator("base_url", mode="after")
    @classmethod
    def _base_url(cls, value: str) -> str:
        return check_url(value, "base_url")

    @field_validator("model", mode="after")
    @classmethod
    def _counter(cls, value: ModelSpec) -> ModelSpec:
        if value.counter_url is not None:
            check_url(value.counter_url, "model.counter_url", allow_path=True)
        return value

    # ---- derived ----

    @property
    def host(self) -> str:
        return urlsplit(self.base_url).hostname or ""

    @property
    def port(self) -> int:
        parts = urlsplit(self.base_url)
        return parts.port or (443 if parts.scheme == "https" else 80)

    def request_path(self, session: str) -> str:
        return self.request.path.replace("{{session}}", session)

    def render_body(self, prompt: str, session: str) -> Any:
        return _render(self.request.body, prompt, session)

    def resolve_headers(self, environ: Mapping[str, str]) -> dict[str, str]:
        """Substitute ``${env:NAME}``. A missing variable is a usage error naming the variable
        (never its value)."""
        out: dict[str, str] = {}
        for name, text in self.request.headers.items():

            def sub(match: re.Match[str], header: str = name) -> str:
                var = match.group(1)
                if var not in environ:
                    raise UsageError(
                        f"header {header}: environment variable {var} is not set or not allowed "
                        "(pass --allow-env NAME)"
                    )
                value = environ[var]
                if "\r" in value or "\n" in value:
                    raise UsageError(f"environment variable {var} holds control characters")
                return value

            out[name] = ENV_REF.sub(sub, text)
        return out


def _render(node: Any, prompt: str, session: str) -> Any:
    if isinstance(node, str):
        return node.replace("{{prompt}}", prompt).replace("{{session}}", session)
    if isinstance(node, dict):
        return {k: _render(v, prompt, session) for k, v in node.items()}
    if isinstance(node, list):
        return [_render(v, prompt, session) for v in node]
    return node


def check_url(value: str, what: str, *, allow_path: bool = False) -> str:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"{what} must be an http(s) URL with a host")
    if parts.username or parts.password or "@" in parts.netloc:
        raise ValueError(f"{what} must not carry credentials")
    if parts.query or parts.fragment:
        raise ValueError(f"{what} must not have a query or fragment")
    try:
        parts.port  # noqa: B018 - raises ValueError for a bad port
    except ValueError:
        raise ValueError(f"{what} has an invalid port") from None
    if not allow_path and parts.path not in ("", "/"):
        raise ValueError(f"{what} must be an origin (no path); put the path in request.path")
    try:
        ipaddress.ip_address((parts.hostname or "").strip("[]"))
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", parts.hostname or ""):
            raise ValueError(f"{what} has an invalid host name") from None
    return value.rstrip("/")


def parse_target(raw: bytes, name: str = "target file") -> Target:
    """Validate a target file. Any problem is a ``UsageError`` (the file is the user's)."""
    if len(raw) > MAX_TARGET_BYTES:
        raise UsageError(f"{name} exceeds {MAX_TARGET_BYTES} bytes")
    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError):
        raise UsageError(f"{name} is not valid YAML") from None
    if not isinstance(data, dict) or data.get("schema") != TARGET_SCHEMA:
        raise UsageError(f"{name}: missing or unknown schema (expected {TARGET_SCHEMA})")
    try:
        return Target.model_validate(data)
    except ValidationError as exc:
        raise UsageError(describe_validation_error(exc, name)) from None


def load_target(path: Path) -> Target:
    try:
        raw = read_capped(path, MAX_TARGET_BYTES, "target file")
    except IncompleteError as exc:
        raise UsageError(str(exc)) from None
    return parse_target(raw, f"target file {path.name}")
