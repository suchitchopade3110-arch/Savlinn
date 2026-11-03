"""T9 groundwork: strict JSON (no duplicate keys) and alias-free YAML for inputs M1 reads."""

from __future__ import annotations

import json

import pytest
import yaml
from factories import STUB_REGISTER, evidence_file_dict, record_dict

from svalinn.core.errors import IncompleteError
from svalinn.core.evidence import parse_evidence_file
from svalinn.core.register import parse_register


@pytest.mark.control("svalinn.core.canonical._no_duplicates", disabled=dict)
def test_duplicate_json_keys_are_rejected() -> None:
    body = json.dumps(evidence_file_dict(record_dict()))
    smuggled = body.replace('"severity": "error"', '"severity": "note", "severity": "error"', 1)
    assert smuggled != body
    with pytest.raises(IncompleteError, match="duplicate key"):
        parse_evidence_file(smuggled.encode())


@pytest.mark.control("svalinn.core.register._NoAliasSafeLoader", disabled=yaml.SafeLoader)
def test_yaml_aliases_are_rejected() -> None:
    text = STUB_REGISTER.read_text(encoding="utf-8")
    aliased = text.replace('title: "Risk R01"', 'title: &t "Risk R01"', 1).replace(
        'title: "Risk R02"', "title: *t", 1
    )
    assert "*t" in aliased
    with pytest.raises(IncompleteError, match="not valid YAML"):
        parse_register(aliased.encode())


@pytest.mark.control("svalinn.core.register._NoAliasSafeLoader", disabled=yaml.SafeLoader)
def test_yaml_duplicate_keys_are_rejected() -> None:
    from svalinn.core.applicability import parse_config

    smuggled = (
        b"schema: svalinn.config/v1\n"
        b"not_applicable: [{risk: R11, reason: shown}]\n"
        b"not_applicable: []\n"
    )
    with pytest.raises(IncompleteError, match="not valid YAML"):
        parse_config(smuggled)
