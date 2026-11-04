"""The rule-pack digest (M3-A item 9): SHA-256 over the rule and detector sources, the maturity
manifest, the Bandit configs, the Semgrep rule files and the pinned tool versions. It travels in
every record's ``tool.ruleset_sha``, so the report subject's ``rule_pack_digest`` and the M1
stamp cover it: changing a rule, a maturity entry or a pinned tool changes the digest."""

from __future__ import annotations

import hashlib
from pathlib import Path

from svalinn.core.canonical import digest
from svalinn.rules.tools import PINNED

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = (
    "rules/*.py", "rules/*.yaml", "rules/semgrep/*.yaml", "rules/bandit/*",
    "detectors/*.py", "parsers/*.py", "walker/*.py", "engine.py",
)  # fmt: skip


def pack_files() -> list[Path]:
    seen: dict[str, Path] = {}
    for pattern in PATTERNS:
        for path in ROOT.glob(pattern):
            if path.is_file() and "__pycache__" not in path.parts:
                seen[str(path.relative_to(ROOT))] = path
    return [seen[key] for key in sorted(seen)]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()  # parse-ok: our own package data


def rule_pack_digest() -> str:
    entries = [[str(p.relative_to(ROOT)), _sha(p)] for p in pack_files()]
    return digest({"files": entries, "tools": dict(sorted(PINNED.items()))})
