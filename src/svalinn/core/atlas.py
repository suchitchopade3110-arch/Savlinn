"""The pinned MITRE ATLAS release behind the register's ``MITRE ATLAS`` crosswalk.

ATLAS renumbers techniques between releases, so an identifier means something only together with
its release. The register may cite only identifiers listed in ``ID_LIST``, which
``scripts/atlas_ids.py`` generates (identifiers and names, nothing else) from the release file
after checking its SHA-256. The ATLAS data itself is neither shipped nor downloaded. Re-pinning:
see ``docs/atlas.md``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path

from svalinn.core.register import Register

ATLAS_FRAMEWORK = "MITRE ATLAS"
ATLAS_RELEASE = "2026.11"
ID_LIST = Path(__file__).resolve().parents[1] / "data" / f"atlas-{ATLAS_RELEASE}-ids.yaml"

#: The release file the list is built from: where it is in ``mitre-atlas/atlas-data``, and its hash.
SOURCE_COMMIT = "1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e"
SOURCE_PATH = f"dist/v6/ATLAS-{ATLAS_RELEASE}.yaml"
SOURCE_SHA256 = "e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce"
#: Hash of ``ID_LIST`` itself, so that no edit to the list goes in without a visible change here.
ID_LIST_SHA256 = "c129a72103d2e3ebd998eca7a99ac3c974e0d56e53fa95d041d33e5d7617d2ac"


def id_list_problems(raw: bytes) -> list[str]:
    """Whether ``raw`` (the content of ``ID_LIST``) is the list that was pinned."""
    actual = hashlib.sha256(raw).hexdigest()
    if actual == ID_LIST_SHA256:
        return []
    return [f"{ID_LIST.name} has sha256 {actual}, not the pinned {ID_LIST_SHA256}"]


def pin_problems(register: Register, names: Mapping[str, str]) -> list[str]:
    """Every ATLAS reference in ``register`` that the pinned list ``names`` does not hold."""
    return [
        f"{risk.id}: {ref.ref} is not in the pinned ATLAS {ATLAS_RELEASE} list"
        for risk in register.risks
        for ref in risk.crosswalk
        if ref.framework == ATLAS_FRAMEWORK and ref.ref not in names
    ]
