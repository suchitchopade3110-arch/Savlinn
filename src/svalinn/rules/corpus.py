"""The parsed view of one repository that rules and detectors share. Built by the engine from
the walker's file list and the capped parsers; rules never touch the file system."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any

from svalinn.walker.walk import FileEntry

CONFIG_SUFFIXES = (".json", ".jsonc", ".yaml", ".yml", ".toml")
MAX_LINE_CHARS = 4_000  # longer lines are not scanned by line-oriented rules (ReDoS bait)
TEST_DIRS = frozenset({"test", "tests", "__tests__", "testing"})


@dataclass(frozen=True)
class PySource:
    path: str
    text: str
    lines: list[str]
    tree: ast.Module
    notebook: bool = False


@dataclass(frozen=True)
class TextFile:
    path: str
    text: str
    lines: list[str]


@dataclass(frozen=True)
class Config:
    path: str
    data: Any
    lines: list[str]


@dataclass
class Corpus:
    files: list[FileEntry]
    py: dict[str, PySource] = field(default_factory=dict)
    configs: dict[str, Config] = field(default_factory=dict)
    texts: dict[str, TextFile] = field(default_factory=dict)  # every text file read
    unparsed_python: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)  # TS/JS paths (not parsed)
    requirements: list[Any] = field(default_factory=list)
    lock_versions: dict[str, list[tuple[str, str]]] = field(
        default_factory=dict
    )  # name -> (file, version)
    long_lines: list[str] = field(default_factory=list)
    #: files skipped because no rule can read them as they are (``relevance.SkipCategory`` value ->
    #: paths); reported in the evidence, never silent (M5-B)
    skipped: dict[str, list[str]] = field(default_factory=dict)
    #: bytes of Python / structured files read against the engine's total budgets (M3.9)
    budget_use: dict[str, int] = field(default_factory=dict)

    def in_test_dir(self, path: str) -> bool:
        return any(part.lower() in TEST_DIRS for part in path.split("/")[:-1])
