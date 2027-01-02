"""Shared by tests/core/test_atlas.py and tests/security/test_atlas_pin.py."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from factories import ROOT

from svalinn.core.atlas import ATLAS_FRAMEWORK, ID_LIST

MINI_ATLAS = ROOT / "tests" / "fixtures" / "atlas" / "mini.yaml"
MINI_REFS = ("AML.T9000.001", "AML.M9000")


def pinned_names() -> dict[str, str]:
    return {e["id"]: e["name"] for e in yaml.safe_load(ID_LIST.read_text(encoding="utf-8"))}


def register_data(*atlas_refs: str) -> dict[str, Any]:
    """The shipped register as data, its ATLAS references replaced by ``atlas_refs`` on R01."""
    data: dict[str, Any] = yaml.safe_load(
        ID_LIST.with_name("register.yaml").read_text(encoding="utf-8")
    )
    for risk in data["risks"]:
        if "crosswalk" in risk:
            risk["crosswalk"] = [c for c in risk["crosswalk"] if c["framework"] != ATLAS_FRAMEWORK]
    data["risks"][0]["crosswalk"] += [
        {"framework": ATLAS_FRAMEWORK, "ref": ref} for ref in atlas_refs
    ]
    return data


def write_register(path: Path, *atlas_refs: str) -> Path:
    path.write_text(yaml.safe_dump(register_data(*atlas_refs)), encoding="utf-8")
    return path
