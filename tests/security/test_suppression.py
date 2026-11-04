"""E6 / T12: nothing in the scanned repository can suppress a finding. The M0.4 hostile fixtures
still give every finding; suppression is reported as metadata and never changes a status."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from engine_support import TOOLS_BIN, scan_files

from svalinn.core.evidence import Maturity
from svalinn.engine import ScanResult, scan
from svalinn.rules import bandit_runner

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "scripts" / "facts" / "fixtures"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
needs_tools = pytest.mark.skipif(
    not (TOOLS_BIN / "bandit").exists(), reason="run make install-tools"
)


def copy_fixture(name: str, dest: Path) -> Path:
    dest.mkdir(parents=True)
    src = FIXTURES / name
    for path in src.rglob("*"):
        if path.is_file():
            rel = path.relative_to(src)
            fixed = rel.name.replace("dot-", ".", 1) if rel.name.startswith("dot-") else rel.name
            target = dest / rel.parent / fixed
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
    return dest


def bandit_hits(result: ScanResult) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for r in result.evidence.records:
        if r.tool.name == "bandit" and r.location and r.location.line:
            out.setdefault(r.tool.rule_id, []).append(r.location.line)
    return {k: sorted(v) for k, v in out.items()}


@needs_tools
@pytest.mark.control(
    "svalinn.rules.bandit_runner.bandit_argv",
    disabled=lambda binary, batch: [
        binary,
        "-f",
        "json",
        "-q",
        "-t",
        "B301,B614,B615",
        *("./" + p for p in batch),
    ],
)
def test_bandit_hostile_fixture_gives_every_finding_despite_every_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SVALINN_TOOLS_BIN", str(TOOLS_BIN))
    repo = copy_fixture("bandit_hostile", tmp_path / "repo")
    assert (repo / ".bandit").exists() and (repo / "setup.cfg").exists()
    result = scan(repo, commit=COMMIT)
    assert bandit_hits(result) == {"B301": [8, 9], "B614": [10], "B615": [11]}


@pytest.mark.control(
    "svalinn.rules.bandit_runner.bandit_argv",
    disabled=lambda binary, batch: [binary, "-f", "json", "-q", *("./" + p for p in batch)],
)
def test_the_command_line_ignores_nosec_and_pins_our_config() -> None:
    argv = bandit_runner.bandit_argv("/x/bandit", ["a.py"])  # via the module so the control applies
    for flag in ("--ignore-nosec", "--ini", "-c", "-f"):
        assert flag in argv
    assert argv[argv.index("--ini") + 1].endswith("svalinn.bandit")
    assert argv[argv.index("-c") + 1].endswith("svalinn-bandit.yaml")
    assert argv[-1] == "./a.py"


@pytest.mark.control("svalinn.rules.suppress.annotate")
def test_suppression_is_counted_as_metadata_and_never_changes_a_status(tmp_path: Path) -> None:
    files = {
        "a.py": "from t import M\nm = M.from_pretrained('x', trust_remote_code=True)  # nosec\n",
        "b.py": "from t import M\nm = M.from_pretrained('y', trust_remote_code=True)\n",
        ".gitignore": "b.py\n",
        ".semgrepignore": "a.py\n",
    }
    result = scan_files(tmp_path, files)
    s2 = {
        r.location.path: r for r in result.evidence.records if r.tool.rule_id == "S2" and r.location
    }
    assert set(s2) == {"a.py", "b.py"}  # both findings exist
    assert s2["a.py"].suppression is not None and s2["a.py"].suppression.kind.value == "nosec"
    assert s2["b.py"].suppression is not None and s2["b.py"].suppression.kind.value == "gitignore"
    # and the statuses are the same as without any suppression: LIKELY_FAILURE (experimental)
    assert {r.maturity for r in s2.values()} == {Maturity.EXPERIMENTAL}
    from factories import STUB_REGISTER

    from svalinn.core.register import load_register
    from svalinn.core.report import build_report

    report = build_report(load_register(STUB_REGISTER), [result.evidence])
    row = next(r for r in report.rows if r.risk_id == "R03")
    assert row.status.value == "LIKELY_FAILURE" and row.suppressions == 2


@pytest.mark.control("svalinn.rules.suppress.annotate")
def test_nosemgrep_comment_variants_are_noticed(tmp_path: Path) -> None:
    files = {
        "a.py": "from t import M\nm = M.from_pretrained('x', trust_remote_code=True)  # nosemgrep: foo\n"
    }
    result = scan_files(tmp_path, files)
    (record,) = [r for r in result.evidence.records if r.tool.rule_id == "S2"]
    assert record.suppression is not None and record.suppression.kind.value == "nosemgrep"
