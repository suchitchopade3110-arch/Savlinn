"""M6-E: the pip-audit gate (``scripts/pip_audit_gate.py``, CI job ``advisories``, ``image.yml``).

* any advisory in either lock file fails the gate; a clean audit passes;
* an ignore exists only as a valid row of ``docs/peakskill/ADVISORY-EXCEPTIONS.md``: expired,
  malformed, over-long or undocumented ones fail; no workflow, Makefile or script carries its own
  ``--ignore-vuln``;
* it fails closed: unusable output, an empty audit, a pinned package pip-audit did not audit, or
  pip-audit itself failing is exit 3, never a pass;
* the real exceptions file is valid today (a renewal that lapses fails the build);
* CI and the release workflow run it, nothing can skip it, and the image is not pushed without it.

The tests marked ``control`` also run under ``--meta`` with their control disabled and must fail.
"""

from __future__ import annotations

import copy
import json
import subprocess
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pip_audit_gate as g
import pytest
import workflow_check as wc

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
CI, IMAGE = WORKFLOWS / "ci.yml", WORKFLOWS / "image.yml"
TODAY = date(2026, 12, 16)
GATE_RUN = "python scripts/pip_audit_gate.py"


def row(
    id_: str = "CVE-2026-0001",
    *,
    why: str = "semgrep never imports this module on the scan path (traced)",
    accepted_on: str = "2026-12-01",
    review_by: str = "2027-02-01",
    who: str = "suchitchopade3110-arch",
    package: str = "mcp",
) -> str:
    return f"| {id_} | {package} | {why} | {who} | {accepted_on} | {review_by} |"


def table(*rows: str) -> str:
    head = "| ID | Package | Why it is not reachable | Accepted by | Accepted on | Review by |"
    body = "\n".join([head, "|---|---|---|---|---|---|", *rows])
    return f"intro\n{g.BEGIN}\n{body}\n{g.END}\nouter text\n"


def audit_json(*deps: dict[str, Any]) -> str:
    return json.dumps({"dependencies": list(deps), "fixes": []})


def dep(name: str, *vulns: str, skip: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name, "version": "1.0"}
    if skip:
        out["skip_reason"] = skip
    else:
        out["vulns"] = [{"id": v, "fix_versions": ["2.0"], "aliases": []} for v in vulns]
    return out


def fake_locks(tmp: Path, names: tuple[str, ...] = ("alpha", "beta")) -> Path:
    (tmp / "docker").mkdir(parents=True)
    for lock in g.LOCKS:
        pins = "".join(f"{n}==1.0 \\\n    --hash=sha256:{'0' * 64}\n" for n in names)
        (tmp / lock).write_text(pins, encoding="utf-8")
    return tmp


def gate(
    tmp: Path, outputs: list[tuple[int, str]], text: str | None = None, today: date = TODAY
) -> tuple[int, list[str], list[list[str]]]:
    calls: list[list[str]] = []
    queue = iter(outputs)

    def runner(argv: list[str]) -> tuple[int, str]:
        calls.append(argv)
        return next(queue)

    code, lines = g.run_gate(
        today=today, exceptions_text=table() if text is None else text, runner=runner,
        root=fake_locks(tmp),
    )  # fmt: skip
    return code, lines, calls


CLEAN = (0, audit_json(dep("alpha"), dep("beta")))


# ---- the audit ------------------------------------------------------------------------------------


@pytest.mark.control("pip_audit_gate.audit_lock", disabled=lambda *a, **k: [])
def test_an_advisory_in_either_lock_fails_the_gate(tmp_path: Path) -> None:
    dirty = (1, audit_json(dep("alpha", "CVE-2026-1111"), dep("beta")))
    for first, second in ((dirty, CLEAN), (CLEAN, dirty)):
        code, lines, _ = gate(tmp_path / f"{first is dirty}", [first, second])
        assert code == 1, lines
        assert any("CVE-2026-1111" in line for line in lines)


def test_a_clean_audit_of_both_locks_passes(tmp_path: Path) -> None:
    code, lines, calls = gate(tmp_path, [CLEAN, CLEAN])
    assert code == 0, lines
    assert [Path(a[a.index("-r") + 1]).name for a in calls] == [
        "requirements-tools.lock",
        "requirements-runtime.lock",
    ]
    for argv in calls:
        assert {"--require-hashes", "--disable-pip", "--strict"} <= set(argv)
        assert "--ignore-vuln" not in argv


def test_a_dependency_pip_audit_could_not_audit_is_a_failure(tmp_path: Path) -> None:
    skipped = (0, audit_json(dep("alpha", skip="not on PyPI"), dep("beta")))
    code, lines, _ = gate(tmp_path, [skipped, CLEAN])
    assert code == 1 and any("not audited" in line for line in lines)


@pytest.mark.parametrize(
    "bad",
    [
        (0, ""),
        (0, "not json"),
        (0, '{"dependencies": 3}'),
        (0, audit_json()),  # an empty audit proves nothing
        (0, audit_json(dep("alpha"))),  # `beta` is pinned in the lock but was not audited
        (1, "Traceback"),
    ],
    ids=["empty", "garbage", "wrong-shape", "no-deps", "a-pin-missing", "crash"],
)
def test_unusable_output_is_incomplete_not_a_pass(tmp_path: Path, bad: tuple[int, str]) -> None:
    code, lines, _ = gate(tmp_path, [bad, CLEAN])
    assert code == 3, lines


def test_pip_audit_failing_to_run_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(argv: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 2, "", "No module named pip_audit")

    monkeypatch.setattr(subprocess, "run", broken)
    code, lines = g.run_gate(
        today=TODAY, exceptions_text=table(), runner=g.run_pip_audit, root=fake_locks(tmp_path)
    )
    assert code == 3 and "could not run" in lines[0]


# ---- the exceptions -------------------------------------------------------------------------------


def test_a_documented_unexpired_exception_is_ignored_and_only_that_one(tmp_path: Path) -> None:
    text = table(row("CVE-2026-0001"))
    ok = (0, audit_json(dep("alpha"), dep("beta")))
    code, lines, calls = gate(tmp_path, [ok, ok], text)
    assert code == 0, lines
    for argv in calls:
        assert argv.count("--ignore-vuln") == 1 and argv[argv.index("--ignore-vuln") + 1] == (
            "CVE-2026-0001"
        )
    # another advisory in the same package is not covered by it
    other = (1, audit_json(dep("alpha", "CVE-2026-0002"), dep("beta")))
    code, lines, _ = gate(tmp_path / "x", [other, ok], text)
    assert code == 1


@pytest.mark.control("pip_audit_gate.validate_exceptions", disabled=lambda *a, **k: [])
def test_an_expired_exception_fails_the_gate_without_running_the_audit(tmp_path: Path) -> None:
    text = table(row(accepted_on="2026-09-01", review_by="2026-12-01"))
    code, lines, calls = gate(tmp_path, [CLEAN, CLEAN], text)
    assert code == 1 and calls == []
    assert any("expired" in line for line in lines)
    # the day it is due is the last day it holds
    code, _, _ = gate(tmp_path / "due", [CLEAN, CLEAN], table(row(review_by="2026-12-16")))
    assert code == 0


@pytest.mark.control("pip_audit_gate.validate_exceptions", disabled=lambda *a, **k: [])
@pytest.mark.parametrize(
    ("bad_row", "why"),
    [
        (row(review_by="2027-03-02"), "more than 90 days"),
        (row(review_by="2026-12-01"), "not after"),
        (row(accepted_on="2027-01-01", review_by="2027-02-01"), "in the future"),
        (row(why="n/a"), "too short"),
        (row(who=""), "accepted_by is empty"),
        (row(package=""), "package is empty"),
        (row("not-an-id"), "not an advisory ID"),
        (row(accepted_on="2026-12-1"), "YYYY-MM-DD"),
        (row(review_by="2027-13-01"), "YYYY-MM-DD"),
    ],
)
def test_an_incomplete_or_over_long_exception_fails(tmp_path: Path, bad_row: str, why: str) -> None:
    code, lines, calls = gate(tmp_path, [CLEAN, CLEAN], table(bad_row))
    assert code == 1 and calls == [], lines
    assert any(why in line for line in lines), lines


def test_a_malformed_or_missing_table_fails_closed(tmp_path: Path) -> None:
    for text in (
        table("| CVE-2026-0001 | mcp | only three cells |"),
        "no markers at all",
        table().replace(g.END, g.END + "\n" + g.END),
        table().replace("|---|---|---|---|---|---|", "nonsense"),
    ):
        code, lines, calls = gate(tmp_path / str(abs(hash(text))), [CLEAN, CLEAN], text)
        assert code == 1 and calls == [], (text, lines)


def test_the_same_advisory_twice_fails() -> None:
    entries, _ = g.parse_exceptions(table(row(), row()))
    assert any("twice" in p for p in g.validate_exceptions(entries, TODAY))


def test_the_ninety_day_limit_is_inclusive() -> None:
    accepted = TODAY - timedelta(days=1)
    entries, _ = g.parse_exceptions(
        table(
            row(accepted_on=accepted.isoformat(), review_by=(accepted + timedelta(90)).isoformat())
        )
    )
    assert g.validate_exceptions(entries, TODAY) == []


def test_the_real_exceptions_file_is_well_formed_and_none_has_expired() -> None:
    """Rows still ``PENDING`` Suchit's approval keep the gate itself red (the next test) but are
    not a malformed or expired row: this test fails on those, and on an approved row that lapsed."""
    entries, problems = g.parse_exceptions(g.EXCEPTIONS.read_text(encoding="utf-8"))
    assert problems == []
    left = [p for p in g.validate_exceptions(entries, date.today()) if "awaiting approval" not in p]
    assert left == []


@pytest.mark.control("pip_audit_gate.validate_exceptions", disabled=lambda *a, **k: [])
def test_a_row_awaiting_approval_is_not_an_exception(tmp_path: Path) -> None:
    pending = row(who="PENDING: Suchit", accepted_on="PENDING")
    code, lines, calls = gate(tmp_path, [CLEAN, CLEAN], table(pending))
    assert code == 1 and calls == []
    assert any("awaiting approval" in line for line in lines)


def test_no_ignore_exists_outside_the_exceptions_file() -> None:
    """Every ``--ignore-vuln <ID>`` anywhere in the repository (outside this script, which builds
    them from the table, and the docs and tests that describe them) names a row of the table."""
    entries, _ = g.parse_exceptions(g.EXCEPTIONS.read_text(encoding="utf-8"))
    documented = {e.id for e in entries}
    assert undocumented_ignores(repo_texts(), documented) == []


def test_the_detector_of_undocumented_ignores_can_fail() -> None:
    texts = {
        ".github/workflows/ci.yml": "run: pip-audit -r x.lock --ignore-vuln CVE-2026-9999",
        "Makefile": "pip-audit --ignore-vuln=GHSA-abcd-efgh-ijkl",
    }
    assert len(undocumented_ignores(texts, set())) == 2
    assert undocumented_ignores(texts, {"CVE-2026-9999", "GHSA-abcd-efgh-ijkl"}) == []


def undocumented_ignores(texts: dict[str, str], documented: set[str]) -> list[str]:
    import re

    found = []
    for name, text in texts.items():
        for m in re.finditer(r"--ignore-vuln[ =]+([A-Za-z0-9-]+)", text):
            if m.group(1) not in documented:
                found.append(f"{name}: --ignore-vuln {m.group(1)}")
    return found


def repo_texts() -> dict[str, str]:
    texts: dict[str, str] = {}
    for pattern in (".github/workflows/*.yml", "Makefile", "scripts/*.py", "action/**/*.yml"):
        for path in ROOT.glob(pattern):
            if path.name in ("pip_audit_gate.py",):
                continue  # builds the flag from the table; checked by the tests above
            texts[str(path.relative_to(ROOT))] = path.read_text(encoding="utf-8")
    return texts


# ---- CI and the release run the gate; nothing can skip it ----------------------------------------


def load(path: Path) -> dict[str, Any]:
    data = wc.load(path)
    assert isinstance(data, dict)
    return data


def gate_problems(ci: dict[str, Any], image: dict[str, Any]) -> list[str]:
    """Why the gate could be skipped, bypassed or weakened in ``ci.yml`` or ``image.yml``."""
    problems: list[str] = []
    for name, data, job in (("ci.yml", ci, "advisories"), ("image.yml", image, "audit")):
        spec = data["jobs"].get(job)
        if spec is None:
            problems.append(f"{name}: no job {job}")
            continue
        if "if" in spec or spec.get("continue-on-error"):
            problems.append(f"{name}: job {job} can be skipped or ignored")
        if "permissions" in spec or "environment" in spec or "env" in spec:
            problems.append(f"{name}: job {job} changes its permissions, environment or env")
        steps = spec.get("steps", [])
        runs = [s for s in steps if str(s.get("run", "")).strip() == GATE_RUN]
        if len(runs) != 1:
            problems.append(f"{name}: job {job} does not run exactly '{GATE_RUN}'")
        for s in runs:
            if "if" in s or s.get("continue-on-error") or "env" in s or "shell" in s:
                problems.append(f"{name}: the gate step can be skipped or changed")
        install = [s for s in steps if "requirements-audit.lock" in str(s.get("run", ""))]
        if len(install) != 1 or "--require-hashes" not in str(install[0]["run"]):
            problems.append(f"{name}: pip-audit is not installed from its hashed lock")
        if steps.index(runs[0]) < steps.index(install[0]) if runs and install else True:
            problems.append(f"{name}: the gate runs before pip-audit is installed")
        if data.get("permissions") != {"contents": "read"}:
            problems.append(f"{name}: top-level permissions are not contents: read")
    needs = image["jobs"]["push"].get("needs")
    if needs not in ("audit", ["audit"]):
        problems.append("image.yml: push does not need audit")
    audit_steps = (image["jobs"].get("audit") or {}).get("steps", [])
    if any("docker" in str(s.get("run", "")) + str(s.get("uses", "")) for s in audit_steps):
        problems.append("image.yml: the audit job builds or logs in to docker")
    return problems


def test_ci_and_the_release_workflow_run_the_gate_and_nothing_can_skip_it() -> None:
    assert gate_problems(load(CI), load(IMAGE)) == []


def mutate(change: Any) -> list[str]:
    ci, image = copy.deepcopy(load(CI)), copy.deepcopy(load(IMAGE))
    change(ci, image)
    return gate_problems(ci, image)


@pytest.mark.parametrize(
    ("change", "expect"),
    [
        (lambda ci, im: im["jobs"]["push"].pop("needs"), "push does not need audit"),
        (lambda ci, im: im["jobs"]["push"].update(needs=["build"]), "push does not need audit"),
        (lambda ci, im: im["jobs"]["audit"].update({"if": "false"}), "can be skipped"),
        (lambda ci, im: ci["jobs"]["advisories"].update({"continue-on-error": True}), "ignored"),
        (lambda ci, im: ci["jobs"].pop("advisories"), "no job advisories"),
        (lambda ci, im: im["jobs"].pop("audit"), "no job audit"),
        (lambda ci, im: im["jobs"]["audit"]["steps"].pop(), "does not run exactly"),
        (
            lambda ci, im: im["jobs"]["audit"]["steps"][-1].update({"run": GATE_RUN + " || true"}),
            "does not run exactly",
        ),
        (
            lambda ci, im: ci["jobs"]["advisories"]["steps"][-1].update(
                {"continue-on-error": True}
            ),
            "can be skipped",
        ),
        (
            lambda ci, im: ci["jobs"]["advisories"]["steps"][-1].update({"if": "false"}),
            "can be skipped",
        ),
        (lambda ci, im: ci["jobs"]["advisories"].update(permissions={"contents": "write"}), "perm"),
        (
            lambda ci, im: im["jobs"]["audit"]["steps"].__setitem__(
                -2, {"run": "pip install pip-audit"}
            ),
            "hashed lock",
        ),
        (
            lambda ci, im: im["jobs"]["audit"]["steps"].append(
                im["jobs"]["audit"]["steps"].pop(-2)
            ),
            "before pip-audit is installed",
        ),
    ],
    ids=[
        "push-no-needs", "push-needs-other", "audit-if", "ci-continue", "ci-job-gone",
        "image-job-gone", "step-gone", "or-true", "step-continue", "step-if", "job-write",
        "unpinned-install", "wrong-order",
    ],
)  # fmt: skip
def test_the_workflow_check_catches_a_weakened_gate(change: Any, expect: str) -> None:
    assert any(expect in p for p in mutate(change)), mutate(change)


def test_the_release_workflow_checks_still_pass_with_the_audit_job() -> None:
    assert wc.check_release(load(IMAGE), "image.yml") == []
    assert wc.check_workflow(load(CI), "ci.yml", wc.Policy()) == []


def test_pip_audit_is_pinned_with_hashes_and_is_not_a_shipped_dependency() -> None:
    lock = (ROOT / "release" / "requirements-audit.lock").read_text(encoding="utf-8")
    assert "\npip-audit==" in "\n" + lock
    pins = [ln for ln in lock.splitlines() if ln and ln[0].isalpha()]
    assert pins and all("==" in ln for ln in pins)
    assert lock.count("--hash=sha256:") >= len(pins)
    for shipped in ("docker/requirements-tools.lock", "docker/requirements-runtime.lock"):
        assert "pip-audit" not in (ROOT / shipped).read_text(encoding="utf-8")
