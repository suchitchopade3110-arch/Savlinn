"""Goal step 3: register schema, loader and stub."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
from factories import STUB_REGISTER

from svalinn.core.errors import IncompleteError, InputTooLargeError
from svalinn.core.register import (
    MAX_REGISTER_BYTES,
    RISK_IDS,
    load_register,
    parse_register,
)

ASSESSABLE = {"R01", "R03", "R04", "R05", "R06", "R07", "R11", "R12", "R14", "R15", "R36"}


def _yaml(risks: list[dict[str, Any]]) -> bytes:
    import yaml

    return yaml.safe_dump({"schema": "svalinn.register/v1", "risks": risks}).encode()


def _risks() -> list[dict[str, Any]]:
    out = []
    for rid in RISK_IDS:
        risk: dict[str, Any] = {"id": rid, "title": f"Risk {rid}", "assessable": rid in ASSESSABLE}
        if rid in ASSESSABLE:
            risk["subcontrols"] = [{"id": f"{rid}.sc1", "title": "x"}]
        out.append(risk)
    return out


def test_stub_has_37_risks_and_11_assessable() -> None:
    register = load_register(STUB_REGISTER)
    assert [r.id for r in register.risks] == list(RISK_IDS)
    assert {r.id for r in register.risks if r.assessable} == ASSESSABLE
    assert all(r.weight is None for r in register.risks), "stub must carry no workbook weights"
    assert all(r.title == f"Risk {r.id}" for r in register.risks), "neutral titles only"
    for risk in register.risks:
        assert (1 <= len(risk.subcontrols) <= 4) == risk.assessable


def test_minimal_register_parses() -> None:
    assert len(parse_register(_yaml(_risks())).risks) == 37


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda rs: rs.insert(1, copy.deepcopy(rs[0])), "duplicate"),
        (lambda rs: rs.pop(10), "missing"),
        (lambda rs: rs[1].update(subcontrols=[{"id": "R02.sc1", "title": "x"}]), "only allowed"),
        (lambda rs: rs[0].pop("subcontrols"), "need 1-4"),
        (
            lambda rs: rs[0].update(
                subcontrols=[{"id": f"R01.sc{i}", "title": "x"} for i in range(5)]
            ),
            "validation",
        ),
        (lambda rs: rs[0].update(subcontrols=[{"id": "R03.sc1", "title": "x"}]), "start with"),
        (lambda rs: rs[0].update(weight=4), "validation"),
        (lambda rs: rs.reverse(), "id order"),
        (lambda rs: rs[0].update(extra=True), "validation"),
    ],
)
def test_loader_rejects_bad_registers(mutate: Any, message: str) -> None:
    risks = _risks()
    mutate(risks)
    with pytest.raises(IncompleteError, match=message):
        parse_register(_yaml(risks))


def test_loader_rejects_yaml_aliases_and_unsafe_tags() -> None:
    bomb = b'schema: svalinn.register/v1\na: &a ["x","x"]\nb: [*a, *a]\n'
    with pytest.raises(IncompleteError, match="not valid YAML"):
        parse_register(bomb)
    with pytest.raises(IncompleteError, match="not valid YAML"):
        parse_register(b"!!python/object/apply:os.system ['true']\n")


def test_loader_size_cap(tmp_path: Path) -> None:
    big = tmp_path / "register.yaml"
    big.write_bytes(b"#" * (MAX_REGISTER_BYTES + 1))
    with pytest.raises(InputTooLargeError):
        load_register(big)


def test_unknown_schema_rejected() -> None:
    with pytest.raises(IncompleteError, match="schema"):
        parse_register(b"schema: svalinn.register/v2\nrisks: []\n")
