"""Canonical JSON (RFC 8785 JCS) and SHA-256 hashing (goal item 5), plus strict parsing.

Every hash in Svalinn (evidence ids, resolver hash, register digest, stamp) is
``sha256_hex(canonical_bytes(obj))``. Parsing is strict: duplicate object keys, NaN and
Infinity are rejected, and oversized or too-deep input fails closed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import rfc8785

from svalinn.core.errors import IncompleteError, InputTooLargeError


def canonical_bytes(obj: Any) -> bytes:
    """RFC 8785 canonical form of a JSON-compatible value."""
    try:
        return rfc8785.dumps(obj)
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise IncompleteError(f"value cannot be canonicalised ({type(exc).__name__})") from None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(obj: Any) -> str:
    """SHA-256 hex of the canonical form."""
    return sha256_hex(canonical_bytes(obj))


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise IncompleteError("duplicate key in JSON object")
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise IncompleteError(f"non-standard JSON constant {name}")


def strict_loads(raw: bytes) -> Any:
    """Parse UTF-8 JSON, rejecting duplicate keys, NaN/Infinity and pathological nesting."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise IncompleteError("input is not valid UTF-8") from None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except RecursionError:
        raise InputTooLargeError("JSON nesting too deep") from None
    except json.JSONDecodeError as exc:
        raise IncompleteError(f"invalid JSON at line {exc.lineno} column {exc.colno}") from None
    except ValueError:  # e.g. integers beyond Python's digit limit (S15)
        raise InputTooLargeError("JSON number too large") from None


def read_capped(path: Path, max_bytes: int, what: str) -> bytes:
    """Read a regular file of at most ``max_bytes`` bytes."""
    try:
        if not path.is_file():
            raise IncompleteError(f"{what} is not a regular file: {path.name}")
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise IncompleteError(f"cannot read {what} {path.name} ({exc.strerror})") from None
    if len(data) > max_bytes:
        raise InputTooLargeError(f"{what} {path.name} exceeds {max_bytes} bytes")
    return data
