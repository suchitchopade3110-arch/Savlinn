"""M6-A: the MITRE ATLAS crosswalk in the register, the pinned ID list and the script."""

from __future__ import annotations

import hashlib
from pathlib import Path

import atlas_ids
from atlas_support import MINI_ATLAS, MINI_REFS, pinned_names, write_register
from factories import ROOT

from svalinn.cli import BUNDLED_REGISTER
from svalinn.core import atlas
from svalinn.core.register import Register, load_register

# The goal's table minus AML.M0043 (R14) and AML.T0102 (R05), dropped as loose fits
# (DECISIONS 2027-01-02). A change here is a mapping decision, not a test fix.
MAPPING = {
    "R01": "T0051.001 T0053 M0030",
    "R03": "T0011.000 T0148 M0014 M0011",
    "R04": "T0080.000 T0011.000 M0031",
    "R05": "T0050 M0033",
    "R06": "T0118.001 M0032",
    "R07": "T0051.000 T0069.002 M0020",
    "R11": "T0051.001 T0099 T0110.002 M0030",
    "R12": "T0053 T0086 T0101 M0029 M0028",
    "R14": "T0010.005 T0109 M0023",
}


def _cited(register: Register) -> dict[str, list[str]]:
    out = {
        risk.id: [c.ref for c in risk.crosswalk if c.framework == atlas.ATLAS_FRAMEWORK]
        for risk in register.risks
    }
    return {risk_id: refs for risk_id, refs in out.items() if refs}


def test_the_shipped_mapping_is_the_reviewed_one_in_order() -> None:
    assert _cited(load_register(BUNDLED_REGISTER)) == {
        risk_id: [f"AML.{ref}" for ref in refs.split()] for risk_id, refs in MAPPING.items()
    }


def test_every_cited_id_is_pinned_and_the_list_holds_nothing_else() -> None:
    register = load_register(BUNDLED_REGISTER)
    names = pinned_names()
    assert atlas.pin_problems(register, names) == []
    assert set(names) == {ref for refs in _cited(register).values() for ref in refs}
    assert list(names) == sorted(names)
    assert all(names.values())


def test_the_release_is_recorded_in_the_header_and_the_constant() -> None:
    assert atlas.ATLAS_RELEASE == "2026.11"
    assert atlas.ID_LIST.name == "atlas-2026.11-ids.yaml"
    head = BUNDLED_REGISTER.read_text(encoding="utf-8").split("schema:")[0]
    assert "release 2026.11" in head


def test_the_script_writes_ids_and_names_only_and_rebuilds_byte_identically(
    tmp_path: Path,
) -> None:
    register = write_register(tmp_path / "register.yaml", *MINI_REFS)
    digest = hashlib.sha256(MINI_ATLAS.read_bytes()).hexdigest()
    outputs = [tmp_path / "a.yaml", tmp_path / "b.yaml"]
    for out in outputs:
        args = [str(MINI_ATLAS), digest, "--register", str(register), "--out", str(out)]
        assert atlas_ids.main(args) == 0
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    assert outputs[0].read_text(encoding="utf-8").splitlines()[3:] == [
        '- {id: AML.M9000, name: "A mitigation"}',
        '- {id: AML.T9000.001, name: "Parent technique: Child \\"quoted\\""}',
    ]


def test_the_script_refuses_an_id_the_release_does_not_define(tmp_path: Path) -> None:
    register = write_register(tmp_path / "register.yaml", "AML.T0056")
    digest = hashlib.sha256(MINI_ATLAS.read_bytes()).hexdigest()
    out = tmp_path / "ids.yaml"
    args = [str(MINI_ATLAS), digest, "--register", str(register), "--out", str(out)]
    assert atlas_ids.main(args) == 3
    assert not out.exists()


def test_the_published_table_matches_the_register_and_the_pinned_names() -> None:
    page = (ROOT / "docs" / "atlas.md").read_text(encoding="utf-8")
    names = pinned_names()
    for risk_id, refs in _cited(load_register(BUNDLED_REGISTER)).items():
        row = next(line for line in page.splitlines() if line.startswith(f"| {risk_id} "))
        _, _, techniques, mitigations, _ = (cell.strip() for cell in row.split("|"))
        expected = {"T": [], "M": []}  # type: dict[str, list[str]]
        for ref in refs:
            expected[ref[4]].append(f"{ref} {names[ref]}")
        assert techniques.split("<br>") == expected["T"], risk_id
        assert mitigations.split("<br>") == expected["M"], risk_id
