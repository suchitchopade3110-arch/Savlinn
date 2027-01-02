"""M5-B J5: the register shipped with Svalinn is register-lite (option c), and
``svalinn register validate`` really validates (exit 0 or 1, never 3 for a bad file)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from svalinn.cli import BUNDLED_REGISTER, app
from svalinn.core.register import RISK_IDS, load_register
from svalinn.exitcodes import ExitCode

ROOT = Path(__file__).resolve().parents[2]
runner = CliRunner()
ASSESSED = {"R01", "R03", "R04", "R05", "R06", "R07", "R11", "R12", "R14", "R15", "R36"}
FRAMEWORKS = {"OWASP LLM 2025", "OWASP Agentic 2026", "NIST AI 600-1", "EU AI Act", "MITRE ATLAS"}
NIST_CATEGORIES = {
    "CBRN Information or Capabilities", "Confabulation", "Dangerous, Violent or Hateful Content",
    "Data Privacy", "Environmental Impacts", "Harmful Bias and Homogenization",
    "Human-AI Configuration", "Information Integrity", "Information Security",
    "Intellectual Property", "Obscene, Degrading and/or Abusive Content",
    "Value Chain and Component Integration",
}  # fmt: skip
REF_FORMS = {
    "OWASP LLM 2025": re.compile(r"^LLM(0[1-9]|10)$"),
    "OWASP Agentic 2026": re.compile(r"^ASI(0[1-9]|10)$"),
    "EU AI Act": re.compile(r"^Art\. \d{1,3}$"),
    "MITRE ATLAS": re.compile(r"^AML\.(T\d{4}(\.\d{3})?|M\d{4})$"),
}


def test_the_shipped_register_is_register_lite() -> None:
    register = load_register(BUNDLED_REGISTER)
    assert [r.id for r in register.risks] == list(RISK_IDS)
    assert {r.id for r in register.risks if r.assessable} == ASSESSED
    for risk in register.risks:
        if risk.assessable:
            assert 1 <= len(risk.subcontrols) <= 4
            assert risk.crosswalk, f"{risk.id} cites no public framework"
        else:
            assert risk.title == f"Reserved {risk.id}: not assessed in v0.1"
            assert not risk.subcontrols
            assert not risk.crosswalk


def test_it_carries_no_weights_and_no_placeholder_titles() -> None:
    register = load_register(BUNDLED_REGISTER)
    assert all(r.weight is None for r in register.risks), "weights come from a workbook"
    assert not [r.id for r in register.risks if re.fullmatch(r"Risk R\d\d", r.title)]
    assert not [
        s.id for r in register.risks for s in r.subcontrols if s.title.startswith("Placeholder")
    ]


def test_it_cites_public_identifiers_only() -> None:
    for risk in load_register(BUNDLED_REGISTER).risks:
        for ref in risk.crosswalk:
            assert ref.framework in FRAMEWORKS, (risk.id, ref)
            if ref.framework == "NIST AI 600-1":
                assert ref.ref in NIST_CATEGORIES, (risk.id, ref)
            else:
                assert REF_FORMS[ref.framework].match(ref.ref), (risk.id, ref)


def test_every_risk_and_sub_control_the_engine_can_emit_exists() -> None:
    """Rules, detectors and probes name risks and sub-controls in source; none may be missing from
    the shipped register (the report would turn such a record into INCOMPLETE)."""
    register = load_register(BUNDLED_REGISTER)
    known = {r.id for r in register.risks} | {s.id for r in register.risks for s in r.subcontrols}
    pattern = re.compile(r"""["'](R\d\d(?:\.sc\d)?)["']|(?:risk|subcontrol): (R\d\d(?:\.sc\d)?)""")
    found: dict[str, str] = {}
    for base in (ROOT / "src" / "svalinn", ROOT / "probe" / "src"):
        for path in base.rglob("*"):
            if path.suffix not in (".py", ".yaml") or "data" in path.parts:
                continue
            for match in pattern.finditer(path.read_text(encoding="utf-8")):
                found[match.group(1) or match.group(2)] = path.name
    assert found, "found nothing: the search is broken"
    assert {i: p for i, p in found.items() if i not in known} == {}


def test_the_stub_is_not_part_of_the_package() -> None:
    assert not (ROOT / "src" / "svalinn" / "data" / "stub-register.yaml").exists()
    assert BUNDLED_REGISTER.name == "register.yaml"


def test_the_shipped_register_travels_with_the_cc_by_sa_text() -> None:
    beside = BUNDLED_REGISTER.with_name("register-LICENSE").read_bytes()
    assert beside == (ROOT / "register" / "LICENSE").read_bytes()
    assert beside.startswith(b"Creative Commons Attribution-ShareAlike 4.0")


def test_register_lite_names_what_it_is_in_its_header() -> None:
    head = BUNDLED_REGISTER.read_text(encoding="utf-8").split("schema:")[0]
    assert "register-lite" in head
    assert "no titles, descriptions" in head
    assert "reserved" in head.lower()


# ---- svalinn register validate --------------------------------------------------------------------


def test_validate_exits_0_on_the_shipped_register() -> None:
    result = runner.invoke(app, ["register", "validate"])
    assert result.exit_code == ExitCode.OK, result.output
    assert "37 risks, 11 with sub-controls" in result.output
    assert "26 reserved" in result.output


def test_validate_exits_0_on_an_explicit_valid_file() -> None:
    assert runner.invoke(app, ["register", "validate", str(BUNDLED_REGISTER)]).exit_code == 0
    stub = ROOT / "tests" / "fixtures" / "register" / "stub.yaml"
    assert runner.invoke(app, ["register", "validate", str(stub)]).exit_code == 0


def _broken(tmp_path: Path, name: str, text: str | bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return path


def _data() -> dict:  # type: ignore[type-arg]
    return yaml.safe_load(BUNDLED_REGISTER.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _with_crosswalk(framework: str, ref: str) -> dict:  # type: ignore[type-arg]
    data = _data()
    data["risks"][0]["crosswalk"].append({"framework": framework, "ref": ref})
    return data


def _cases(tmp_path: Path) -> dict[str, Path]:
    dup = _data()
    dup["risks"].insert(1, dict(dup["risks"][0]))
    missing = _data()
    missing["risks"].pop(5)
    extra = _data()
    extra["risks"].append({"id": "R38", "title": "x", "assessable": False})
    noscs = _data()
    noscs["risks"][0]["subcontrols"] = []
    reserved_with_sc = _data()
    reserved_with_sc["risks"][1]["subcontrols"] = [{"id": "R02.sc1", "title": "x"}]
    wrong_schema = _data()
    wrong_schema["schema"] = "svalinn.register/v0"
    unknown_key = _data()
    unknown_key["risks"][0]["weights"] = 3
    bad_weight = _data()
    bad_weight["risks"][0]["weight"] = 9
    out = {
        name: _broken(tmp_path, f"{name}.yaml", yaml.safe_dump(doc))
        for name, doc in {
            "made-up-framework": _with_crosswalk("Made Up", "X1"),
            "short-atlas-id": _with_crosswalk("MITRE ATLAS", "AML.T56"),
            "wrong-atlas-prefix": _with_crosswalk("MITRE ATLAS", "ATLAS-T0051"),
            "atlas-tactic-id": _with_crosswalk("MITRE ATLAS", "AML.TA0005"),
            "made-up-owasp-id": _with_crosswalk("OWASP LLM 2025", "LLM99"),
            "made-up-asi-id": _with_crosswalk("OWASP Agentic 2026", "ASI11"),
            "made-up-eu-article": _with_crosswalk("EU AI Act", "Section 5"),
            "article-beyond-the-act": _with_crosswalk("EU AI Act", "Art. 999"),
            "made-up-nist-category": _with_crosswalk("NIST AI 600-1", "Vibes"),
            "duplicate": dup,
            "missing": missing,
            "extra": extra,
            "no-subcontrols": noscs,
            "reserved-with-subcontrols": reserved_with_sc,
            "wrong-schema": wrong_schema,
            "unknown-key": unknown_key,
            "bad-weight": bad_weight,
        }.items()
    }
    out["not-yaml"] = _broken(tmp_path, "not-yaml.yaml", "risks: [unclosed\n")
    out["not-utf8"] = _broken(tmp_path, "not-utf8.yaml", b"\xff\xfe\x00 schema")
    out["alias"] = _broken(tmp_path, "alias.yaml", "schema: &a x\nrisks: *a\n")
    out["empty"] = _broken(tmp_path, "empty.yaml", "")
    out["list"] = _broken(tmp_path, "list.yaml", "- a\n- b\n")
    out["oversize"] = _broken(tmp_path, "big.yaml", "x: " + "a" * (2 * 1024 * 1024))
    out["missing-file"] = tmp_path / "does-not-exist.yaml"
    return out


def test_validate_exits_1_on_every_broken_register(tmp_path: Path) -> None:
    for name, path in _cases(tmp_path).items():
        result = runner.invoke(app, ["register", "validate", str(path)])
        assert result.exit_code == ExitCode.GATE_FAILED, (name, result.exit_code, result.output)
        assert "NOT valid" in result.output, name
        assert "valid." not in result.output.replace("NOT valid", ""), name


def test_validate_never_says_it_is_not_implemented() -> None:
    out = runner.invoke(app, ["register", "validate"]).output
    assert "not implemented" not in out
    assert "INCOMPLETE" not in out


def test_report_and_scan_default_to_the_shipped_register(tmp_path: Path) -> None:
    ev = tmp_path / "e.json"
    ev.write_text('{"schema": "svalinn.evidence-file/v1", "records": [], "incomplete": []}')
    out = tmp_path / "out"
    result = runner.invoke(app, ["report", "--evidence", str(ev), "--out", str(out)])
    assert result.exit_code == ExitCode.INCOMPLETE  # nothing assessed, never a pass
    report = (out / "report.json").read_text(encoding="utf-8")
    assert "Reserved R02: not assessed in v0.1" in report
    assert "Risk R02" not in report


@pytest.mark.parametrize("risk", sorted(ASSESSED))
def test_every_assessed_risk_has_a_written_title(risk: str) -> None:
    title = load_register(BUNDLED_REGISTER).risk(risk).title
    assert len(title) > 12
    assert not title.startswith(("Risk ", "Reserved"))
