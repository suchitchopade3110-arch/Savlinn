"""A deliberately tiny JSONPath subset, written in-house (no dependency): ``$.a.b`` and
``$.a[0].b``. Names are ``[A-Za-z_][A-Za-z0-9_-]*``, indexes are non-negative integers.
Anything else (filters, wildcards, recursive descent, quoted names, slices) is refused when the
target file is loaded, so a typo can never silently select nothing.
"""

from __future__ import annotations

import re
from typing import Any

MAX_PATH_CHARS = 256
MAX_SEGMENTS = 16
_TOKEN = re.compile(r"\.([A-Za-z_][A-Za-z0-9_-]*)|\[(0|[1-9][0-9]{0,8})\]")


class JsonPathError(ValueError):
    """The path is outside the supported subset, or the document does not match it."""


def parse(path: str) -> tuple[str | int, ...]:
    """Parse ``path`` into segments (``str`` = object key, ``int`` = array index)."""
    if not isinstance(path, str) or not path.startswith("$") or len(path) > MAX_PATH_CHARS:
        raise JsonPathError("text_path must start with '$' and be at most 256 characters")
    rest = path[1:]
    segments: list[str | int] = []
    pos = 0
    while pos < len(rest):
        match = _TOKEN.match(rest, pos)
        if match is None:
            raise JsonPathError(
                "text_path supports only $.name, $.a.b and $.a[0].b "
                f"(unsupported syntax at character {pos + 1})"
            )
        segments.append(match.group(1) if match.group(1) is not None else int(match.group(2)))
        pos = match.end()
        if len(segments) > MAX_SEGMENTS:
            raise JsonPathError("text_path has more than 16 segments")
    if not segments:
        raise JsonPathError("text_path must select something below '$'")
    return tuple(segments)


def select(document: Any, segments: tuple[str | int, ...]) -> Any:
    """Follow ``segments`` through ``document``; raise ``JsonPathError`` if it does not fit."""
    node = document
    for segment in segments:
        if isinstance(segment, int):
            if not isinstance(node, list) or segment >= len(node):
                raise JsonPathError("response has no element at the configured text_path")
            node = node[segment]
        else:
            if not isinstance(node, dict) or segment not in node:
                raise JsonPathError("response has no field at the configured text_path")
            node = node[segment]
    return node


def extract_text(document: Any, segments: tuple[str | int, ...]) -> str:
    """The string at ``segments``; a missing path or a non-string value is an error."""
    value = select(document, segments)
    if not isinstance(value, str):
        raise JsonPathError("the value at text_path is not a string")
    return value
