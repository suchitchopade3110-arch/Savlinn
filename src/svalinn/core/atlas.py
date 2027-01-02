"""The pinned MITRE ATLAS release behind the register's ``MITRE ATLAS`` crosswalk.

ATLAS renumbers techniques between releases, so an identifier means something only together with
its release. The register may cite only identifiers listed in ``ID_LIST``, which
``scripts/atlas_ids.py`` generates (identifiers and names, nothing else) from the release file
after checking its SHA-256. The ATLAS data itself is neither shipped nor downloaded. Re-pinning:
see ``docs/atlas.md``.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from svalinn.core.register import Register

ATLAS_FRAMEWORK = "MITRE ATLAS"
ATLAS_RELEASE = "2026.11"
ID_LIST = Path(__file__).resolve().parents[1] / "data" / f"atlas-{ATLAS_RELEASE}-ids.yaml"


def pin_problems(register: Register, names: Mapping[str, str]) -> list[str]:
    """Every ATLAS reference in ``register`` that the pinned list ``names`` does not hold."""
    return [
        f"{risk.id}: {ref.ref} is not in the pinned ATLAS {ATLAS_RELEASE} list"
        for risk in register.risks
        for ref in risk.crosswalk
        if ref.framework == ATLAS_FRAMEWORK and ref.ref not in names
    ]
