"""YAML, JSON and TOML with caps (T7).

* YAML: ``SafeLoader`` only. Before anything is constructed the event stream is checked for a
  byte cap, anchor/alias counts and nesting depth; then the node *graph* is composed (aliases
  share nodes, nothing is expanded yet) and its **expanded** size is computed with memoisation
  and compared with a cap, which is what stops a billion-laughs document that stays under the
  alias cap.
* JSON: a size cap and a nesting-depth cap checked by a linear scan of the bytes **before**
  ``json.loads`` runs, so a 10,000-deep document never reaches the recursive parser.
* TOML: ``tomllib`` with a size cap and the same bracket-depth scan.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, replace
from typing import Any

import yaml
from yaml.events import AliasEvent, CollectionEndEvent, CollectionStartEvent, ScalarEvent

from svalinn.filecaps import FILE_BYTES, file_cap


class ParseLimit(Exception):
    """A parser cap was hit or the data is unreadable. ``reason`` is a stable short code."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class ParseLimits:
    max_bytes: int = FILE_BYTES  # a lock file: ``limits_for``
    max_depth: int = 64
    max_aliases: int = 20
    max_anchors: int = 50
    max_nodes: int = 200_000  # expanded nodes of a YAML document
    max_documents: int = 16


DEFAULT = ParseLimits()


def limits_for(name: str) -> ParseLimits:
    """The default limits with the byte cap of the file called ``name``.

    ``load_json`` and ``load_toml`` apply this to ``what`` when no limits are given: the torch
    filter passes the lock file's name there. A label or a path is not an exact lock name, so it
    keeps the ordinary cap."""
    return replace(DEFAULT, max_bytes=file_cap(name))


def _text(data: bytes, limits: ParseLimits, what: str) -> str:
    if len(data) > limits.max_bytes:
        raise ParseLimit("cap_bytes", f"{what} is larger than {limits.max_bytes} bytes")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseLimit("bad_encoding", f"{what} is not valid UTF-8") from None


# ---- YAML -------------------------------------------------------------------------------------


def _expanded_size(node: yaml.Node, cap: int, memo: dict[int, int]) -> int:
    """Size of the document with aliases expanded, saturating at ``cap + 1``. Iterative."""
    stack: list[tuple[yaml.Node, bool]] = [(node, False)]
    while stack:
        current, expanded = stack.pop()
        key = id(current)
        if key in memo:
            continue
        children: list[yaml.Node] = []
        if isinstance(current, yaml.SequenceNode):
            children = list(current.value)
        elif isinstance(current, yaml.MappingNode):
            children = [n for pair in current.value for n in pair]
        if not expanded:
            stack.append((current, True))
            stack.extend((child, False) for child in children if id(child) not in memo)
        else:
            memo[key] = min(cap + 1, 1 + sum(memo[id(child)] for child in children))
    return memo[id(node)]


def _check_events(text: str, limits: ParseLimits) -> None:
    depth = anchors = aliases = documents = 0
    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, AliasEvent):
                aliases += 1
            elif isinstance(event, yaml.DocumentStartEvent):
                documents += 1
            if isinstance(event, (ScalarEvent, CollectionStartEvent)) and event.anchor:
                anchors += 1
            if isinstance(event, CollectionStartEvent):
                depth += 1
            elif isinstance(event, CollectionEndEvent):
                depth -= 1
            if depth > limits.max_depth:
                raise ParseLimit("cap_depth", f"YAML nested deeper than {limits.max_depth}")
            if aliases > limits.max_aliases or anchors > limits.max_anchors:
                raise ParseLimit(
                    "cap_aliases",
                    f"YAML has more than {limits.max_aliases} aliases or {limits.max_anchors} anchors",
                )
            if documents > limits.max_documents:
                raise ParseLimit(
                    "cap_documents", f"YAML has more than {limits.max_documents} documents"
                )
    except yaml.YAMLError:
        raise ParseLimit("bad_syntax", "YAML syntax error") from None


def load_yaml_all(data: bytes, limits: ParseLimits = DEFAULT, what: str = "YAML") -> list[Any]:
    text = _text(data, limits, what)
    _check_events(text, limits)
    out: list[Any] = []
    loader = yaml.SafeLoader(text)
    try:
        memo: dict[int, int] = {}
        total = 0
        while loader.check_node():
            node = loader.get_node()
            total += _expanded_size(node, limits.max_nodes, memo)
            if total > limits.max_nodes:
                raise ParseLimit(
                    "cap_expansion",
                    f"YAML expands to more than {limits.max_nodes} nodes (alias bomb)",
                )
            out.append(loader.construct_document(node))
    except yaml.YAMLError:
        raise ParseLimit("bad_syntax", "YAML syntax error") from None
    except RecursionError:
        raise ParseLimit(
            "cap_depth",
            f"YAML is nested deeper than the interpreter limit (cap {limits.max_depth} levels)",
        ) from None
    finally:
        loader.dispose()
    return out


def load_yaml(data: bytes, limits: ParseLimits = DEFAULT, what: str = "YAML") -> Any:
    """The first document of ``data`` (``None`` for an empty file)."""
    documents = load_yaml_all(data, limits, what)
    return documents[0] if documents else None


# ---- JSON and TOML ----------------------------------------------------------------------------


def _max_nesting(text: str, limit: int, what: str) -> None:
    """Linear scan for bracket depth, aware of JSON strings (``"..."`` with escapes)."""
    depth = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                raise ParseLimit("cap_depth", f"{what} nested deeper than {limit}")
        elif ch in "]}":
            depth -= 1


def strip_jsonc(text: str) -> str:
    """Remove ``//`` and ``/* */`` comments (and trailing commas) outside strings, in one linear
    pass, so editor-style settings files (``.vscode/settings.json``) parse."""
    out: list[str] = []
    i, n = 0, len(text)
    in_string = escaped = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            i += 1
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(ch)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_json(
    data: bytes, limits: ParseLimits | None = None, what: str = "JSON", *, jsonc: bool = False
) -> Any:
    limits = limits or limits_for(what)
    text = _text(data, limits, what)
    if jsonc:
        text = strip_jsonc(text)
    _max_nesting(text, limits.max_depth, what)
    try:
        return json.loads(text)
    except RecursionError:
        raise ParseLimit(
            "cap_depth",
            f"{what} is nested deeper than the interpreter limit (cap {limits.max_depth} levels)",
        ) from None
    except (ValueError, OverflowError):
        raise ParseLimit("bad_syntax", f"{what} is not valid JSON") from None


def load_toml(data: bytes, limits: ParseLimits | None = None, what: str = "TOML") -> Any:
    limits = limits or limits_for(what)
    text = _text(data, limits, what)
    _max_nesting_toml(text, limits.max_depth, what)
    try:
        return tomllib.loads(text)
    except RecursionError:
        raise ParseLimit(
            "cap_depth",
            f"{what} is nested deeper than the interpreter limit (cap {limits.max_depth} levels)",
        ) from None
    except (tomllib.TOMLDecodeError, ValueError, OverflowError):
        raise ParseLimit(
            "bad_syntax", f"{what} is not valid TOML (or has a number too large)"
        ) from None


def _max_nesting_toml(text: str, limit: int, what: str) -> None:
    depth = 0
    quote: str | None = None
    for ch in text:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
            if depth > limit:
                raise ParseLimit("cap_depth", f"{what} nested deeper than {limit}")
        elif ch in "]}":
            depth = max(0, depth - 1)
