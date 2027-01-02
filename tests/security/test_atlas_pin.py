"""M6-A: ATLAS identifiers come only from the one pinned release.

ATLAS renumbers between releases, so a stale or invented identifier would put a wrong pointer
next to a finding.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import atlas_ids
import pytest
import yaml
from atlas_support import MINI_ATLAS, MINI_REFS, pinned_names, register_data, write_register

from svalinn.core import atlas
from svalinn.core.errors import IncompleteError
from svalinn.core.register import parse_register


@pytest.mark.control("svalinn.core.atlas.pin_problems", disabled=lambda *_a: [])
def test_a_removed_atlas_id_fails_the_pin() -> None:
    data = register_data(*pinned_names(), "AML.T0056")
    register = parse_register(yaml.safe_dump(data).encode())
    assert atlas.pin_problems(register, pinned_names()) == [
        "R01: AML.T0056 is not in the pinned ATLAS 2026.11 list"
    ]


@pytest.mark.control(
    "svalinn.core.register._CROSSWALK_FORMS",
    disabled={
        name: re.compile("")
        for name in ("OWASP LLM 2025", "OWASP Agentic 2026", "EU AI Act", "MITRE ATLAS")
    },
)
@pytest.mark.parametrize(
    "ref", ["AML.T56", "ATLAS-T0051", "AML.TA0005", "AML.T0051.1", "AML.M0030.001", "AML.CS0053"]
)
def test_a_malformed_atlas_id_is_rejected_by_the_schema(ref: str) -> None:
    raw = yaml.safe_dump(register_data(ref)).encode()
    with pytest.raises(IncompleteError, match="is not a MITRE ATLAS identifier"):
        parse_register(raw)


@pytest.mark.control("svalinn.core.atlas.id_list_problems", disabled=lambda *_a: [])
def test_an_edited_id_list_is_noticed() -> None:
    edited = atlas.ID_LIST.read_bytes().replace(b"Memory Hardening", b"Memory Softening")
    assert edited != atlas.ID_LIST.read_bytes()
    assert atlas.id_list_problems(edited)


@pytest.mark.control("atlas_ids.check_sha256")
def test_the_id_script_refuses_a_file_with_another_hash(tmp_path: Path) -> None:
    changed = tmp_path / "atlas.yaml"
    changed.write_bytes(MINI_ATLAS.read_bytes() + b"# one byte of difference\n")
    register = write_register(tmp_path / "register.yaml", *MINI_REFS)
    pinned = hashlib.sha256(MINI_ATLAS.read_bytes()).hexdigest()
    out = tmp_path / "ids.yaml"
    code = atlas_ids.main([str(changed), pinned, "--register", str(register), "--out", str(out)])
    assert code == 3
    assert not out.exists()
