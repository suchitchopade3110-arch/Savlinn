"""Which torch version does this repository pin? (M0.4 F3, M3-A item 6)

Read from ``uv.lock``, ``poetry.lock``, ``Pipfile.lock``, ``requirements*.txt`` (with includes)
and ``pyproject.toml`` (exact ``==`` pins only: a lower bound is not a version). Everything is
parsed through the capped parsers; ``read`` is the walker's file reader.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from svalinn.parsers import ParseLimit, load_json, load_toml, parse_requirements
from svalinn.parsers.requirements import Parsed
from svalinn.walker.walk import FileEntry

VERSION = re.compile(r"^\s*(\d+)\.(\d+)")
PIN = re.compile(r"==\s*([0-9][0-9A-Za-z.+!_-]*)")


def parse_version(text: str) -> tuple[int, int] | None:
    match = VERSION.match(text)
    return (int(match.group(1)), int(match.group(2))) if match else None


def _from_packages(data: object) -> list[str]:
    out: list[str] = []
    packages = data.get("package") if isinstance(data, dict) else None
    if isinstance(packages, list):
        for pkg in packages:
            if isinstance(pkg, dict) and str(pkg.get("name", "")).lower() == "torch":
                version = pkg.get("version")
                if isinstance(version, str):
                    out.append(version)
    return out


def is_requirements_file(path: str) -> bool:
    """``requirements*.txt``, ``*-requirements.txt`` and any ``.txt`` under a ``requirements`` dir."""
    lower = path.lower()
    name = lower.rsplit("/", 1)[-1]
    if not name.endswith(".txt"):
        return False
    return (
        name.startswith("requirements")
        or name.endswith(("-requirements.txt", "_requirements.txt"))
        or any(part in ("requirements", "reqs") for part in lower.split("/")[:-1])
    )


_DEV_PARTS = frozenset({"dev", "test", "tests", "testing", "doc", "docs", "ci", "lint", "typing"})


def is_dev_only(path: str) -> bool:
    """A requirements file for development, tests or docs says nothing about the runtime pin."""
    lower = path.lower()
    tokens = set(re.split(r"[^a-z0-9]+", lower.rsplit(".", 1)[0]))
    return bool(tokens & _DEV_PARTS)


def find_torch_versions(
    files: list[FileEntry], read: Callable[[str], bytes]
) -> tuple[list[tuple[str, str]], list[tuple[str, ParseLimit]]]:
    """``([(path, version), ...], [(path, ParseLimit), ...])`` for every file that pins torch."""
    found: list[tuple[str, str]] = []
    problems: list[tuple[str, ParseLimit]] = []
    listed = frozenset(f.path for f in files)
    cache: dict[str, Parsed] = {}
    for entry in files:
        name = entry.name.lower()
        try:
            if name in ("uv.lock", "poetry.lock"):
                found += [
                    (entry.path, v) for v in _from_packages(load_toml(read(entry.path), what=name))
                ]
            elif name == "pipfile.lock":
                data = load_json(read(entry.path), what=name)
                for section in ("default", "develop"):
                    pkgs = data.get(section) if isinstance(data, dict) else None
                    spec = pkgs.get("torch") if isinstance(pkgs, dict) else None
                    version = spec.get("version") if isinstance(spec, dict) else None
                    if isinstance(version, str):
                        match = PIN.search(version)
                        if match:
                            found.append((entry.path, match.group(1)))
            elif is_requirements_file(entry.path) and is_dev_only(entry.path):
                continue  # a dev-only pin never justifies a downgrade
            elif is_requirements_file(entry.path):
                reqs, _ = parse_requirements(entry.path, read, listed, cache=cache)
                for req in reqs:
                    if req.name == "torch":
                        match = PIN.search(req.spec)
                        if match:
                            found.append((req.path, match.group(1)))
            elif name == "pyproject.toml":
                data = load_toml(read(entry.path), what=name)
                project = data.get("project", {}) if isinstance(data, dict) else {}
                deps = project.get("dependencies", []) if isinstance(project, dict) else []
                for dep in deps if isinstance(deps, list) else []:
                    if isinstance(dep, str) and re.match(
                        r"^\s*torch\s*(\[.*\])?\s*==", dep, re.IGNORECASE
                    ):
                        match = PIN.search(dep)
                        if match:
                            found.append((entry.path, match.group(1)))
            elif (
                name.endswith((".txt", ".in"))
                and not is_requirements_file(entry.path)
                and re.search(rb"(?im)^\s*torch\s*(\[.*\])?\s*[=<>~!]", read(entry.path))
            ):
                # an unrecognised list that pins torch: its version is unknown, so no downgrade
                found.append((entry.path, "0.0-unrecognised-file"))
        except ParseLimit as exc:
            problems.append((entry.path, exc))
    return sorted(set(found)), problems


def torch_at_least_2_6(versions: list[tuple[str, str]]) -> bool:
    """True only if at least one version is known and **every** known version is >= 2.6."""
    parsed = [parse_version(v) for _p, v in versions]
    return bool(parsed) and all(p is not None and p >= (2, 6) for p in parsed)
