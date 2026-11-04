"""Read ``maturity.yaml`` (M3-A item 2). Every rule, detector and ingested tool asks this module
for its maturity; nothing hard-codes ``experimental`` or ``evaluated``."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from svalinn.core.errors import IncompleteError
from svalinn.parsers import ParseLimit, load_yaml

MATURITY_FILE = Path(__file__).resolve().parent / "maturity.yaml"
Maturity = Literal["experimental", "evaluated"]
SECTIONS = ("rules", "detectors", "external")


@lru_cache(maxsize=4)
def load_maturity(path: Path = MATURITY_FILE) -> dict[str, dict[str, Maturity]]:
    try:
        data = load_yaml(path.read_bytes(), what="maturity.yaml")  # parse-ok: our own package data
    except (OSError, ParseLimit):
        raise IncompleteError("cannot read the maturity manifest") from None
    if not isinstance(data, dict) or data.get("schema") != "svalinn.maturity/v1":
        raise IncompleteError("the maturity manifest has an unknown schema")
    out: dict[str, dict[str, Maturity]] = {}
    for section in SECTIONS:
        table = data.get(section)
        if not isinstance(table, dict):
            raise IncompleteError(f"the maturity manifest lacks the {section} section")
        for value in table.values():
            if value not in ("experimental", "evaluated"):
                raise IncompleteError("the maturity manifest holds an unknown maturity value")
        out[section] = dict(table)
    return out


def maturity_of(
    section: str, name: str, table: dict[str, dict[str, Maturity]] | None = None
) -> Maturity:
    """Maturity of ``name``; anything not listed is ``experimental`` (the safe side)."""
    entries = (table if table is not None else load_maturity()).get(section, {})
    return entries.get(name, "experimental")
