"""M3-B step 7 / F8: ``make policy-check`` (scripts/policy_check.py) fails on fixtures that add a
denylisted package, a GPL package, or a Semgrep-registry / CodeQL rule; and passes on the real
repository and (with Docker and the built image) on the real image."""

from __future__ import annotations

import subprocess
import textwrap
from pathlib import Path

import policy_check as pc
import pytest
from docker_support import docker_ready

ROOT = Path(__file__).resolve().parents[1]
real_image = pytest.mark.skipif(not docker_ready(), reason="needs Docker and `make image`")


def fake_dist(
    site: Path, name: str, licence: str, *, classifier: str = "", file_text: str = ""
) -> None:
    info = site / f"{name.replace('-', '_')}-1.0.dist-info"
    info.mkdir(parents=True)
    lines = [f"Name: {name}", "Version: 1.0"]
    if licence:
        lines.append(f"License-Expression: {licence}")
    if classifier:
        lines.append(f"Classifier: License :: {classifier}")
    (info / "METADATA").write_text("\n".join(lines) + "\n")
    if file_text:
        (info / "licenses").mkdir()
        (info / "licenses" / "LICENSE").write_text(file_text)


def problems_for(site: Path) -> list[str]:
    return pc.check_dists(pc.inventory_from_dirs([site]), "fixture")


# ---- N2 -------------------------------------------------------------------------------------


@pytest.mark.control("policy_check.denied_name", disabled=lambda *_a, **_k: None)
@pytest.mark.parametrize(
    "name",
    [
        "openai", "anthropic", "langchain", "langchain-core", "langchain_openai", "langgraph",
        "transformers", "torch", "tensorflow", "google-generativeai", "cohere", "mistralai",
        "vllm", "ollama", "llama-cpp-python", "huggingface-hub", "OpenAI", "LangChain_Community",
    ],
)  # fmt: skip
def test_a_denylisted_package_fails_the_check(tmp_path: Path, name: str) -> None:
    fake_dist(tmp_path, name, "MIT")
    found = problems_for(tmp_path)
    assert any("N2" in p for p in found), found


@pytest.mark.parametrize("name", ["pydantic", "httpx", "semgrep", "requests", "mcp", "rich"])
def test_ordinary_packages_pass_the_denylist(tmp_path: Path, name: str) -> None:
    fake_dist(tmp_path, name, "MIT")
    assert not [p for p in problems_for(tmp_path) if "N2" in p]


# ---- N10: licences --------------------------------------------------------------------------


@pytest.mark.control("policy_check.licence_problem", disabled=lambda *_a, **_k: None)
@pytest.mark.parametrize(
    "licence",
    [
        "GPL-3.0-only", "GPL-2.0-or-later", "AGPL-3.0-only", "SSPL-1.0", "MIT OR GPL-2.0",
        "GNU General Public License v3 (GPLv3)", "Server Side Public License",
        "GNU Affero General Public License v3",
    ],
)  # fmt: skip
def test_a_gpl_agpl_or_sspl_package_fails_the_check(tmp_path: Path, licence: str) -> None:
    fake_dist(tmp_path, "some-lib", licence)
    found = problems_for(tmp_path)
    assert any("N10" in p for p in found), found


@pytest.mark.parametrize(
    "licence",
    ["MIT", "Apache-2.0", "BSD-3-Clause", "MPL-2.0", "LGPL-2.1-or-later", "ISC", "PSF-2.0"],
)
def test_permissive_and_lgpl_licences_pass(tmp_path: Path, licence: str) -> None:
    fake_dist(tmp_path, "some-lib", licence)
    assert problems_for(tmp_path) == []


def test_a_package_with_no_licence_fails_closed(tmp_path: Path) -> None:
    fake_dist(tmp_path, "mystery", "")
    assert any("no licence" in p for p in problems_for(tmp_path))


def test_a_licence_file_stands_in_when_metadata_is_silent(tmp_path: Path) -> None:
    fake_dist(
        tmp_path / "a", "mit-like", "", file_text="MIT License\n\nPermission is hereby granted"
    )
    fake_dist(tmp_path / "b", "gpl-like", "", file_text="GNU GENERAL PUBLIC LICENSE Version 3")
    fake_dist(tmp_path / "c", "odd", "", file_text="All rights reserved. Do not copy.")
    assert problems_for(tmp_path / "a") == []
    assert any("GPL" in p for p in problems_for(tmp_path / "b"))
    assert any("unrecognised licence file" in p for p in problems_for(tmp_path / "c"))


@pytest.mark.parametrize("name", ["base-files", "ca-certificates"])
def test_only_the_reviewed_copyright_is_accepted(name: str) -> None:
    reviewed_sha256, _ = pc.BASE_IMAGE_COPYRIGHT_ACKNOWLEDGED[name]
    assert pc.copyright_problem(name, reviewed_sha256, affero_or_sspl=True) is None


@pytest.mark.control("policy_check.copyright_problem", disabled=lambda *_a, **_k: None)
@pytest.mark.parametrize(
    ("name", "file_from", "affero_or_sspl"),
    [
        ("base-files", "ca-certificates", True),
        ("ca-certificates", "base-files", True),
        ("base-files", "changed", True),
        ("ca-certificates", "changed", False),
        ("base-files", None, False),
        ("libc-bin", "base-files", True),
    ],
)
def test_other_copyright_files_fail_n10(
    name: str, file_from: str | None, affero_or_sspl: bool
) -> None:
    sha256 = pc.BASE_IMAGE_COPYRIGHT_ACKNOWLEDGED.get(file_from or "", ("0" * 64, ""))[0]
    problem = pc.copyright_problem(name, sha256 if file_from else None, affero_or_sspl)
    assert problem is not None
    assert problem.startswith(f"N10 [image/os] {name}:")


def test_a_stale_base_package_acknowledgement_fails_n10(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pc, "BASE_IMAGE_GPL_ACKNOWLEDGED", frozenset({"libreadline8"}))
    monkeypatch.setattr(pc, "BASE_IMAGE_COPYRIGHT_ACKNOWLEDGED", {})
    data = {
        "os": [
            {
                "name": "libreadline8t64",
                "version": "8.2-6",
                "licences": ["GPL-3+"],
                "copyright_sha256": "0" * 64,
                "affero_or_sspl": False,
            }
        ],
        "python": [],
        "doc": {},
    }
    problems = pc.check_image(data, ROOT / "NOTICE")
    assert "N10 [image/os] libreadline8: acknowledged package is missing from the image" in problems


# ---- N10: the rules directory ---------------------------------------------------------------


def rules_dir(tmp_path: Path, name: str, text: str) -> Path:
    rules = tmp_path / "rules"
    path = rules / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text))
    return rules


@pytest.mark.control("policy_check.check_rules_dir", disabled=lambda *_a, **_k: [])
@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("r.yaml", "rules:\n  - id: python.lang.security.audit.eval-detected.eval-detected\n    languages: [python]\n"),
        ("r.yaml", "# source: https://semgrep.dev/r/python.lang.security.audit.exec-detected\nrules: []\n"),
        ("r.yaml", "# License: Semgrep Rules License v1.0\nrules: []\n"),
        ("r.yaml", "rules:\n  - id: generic.secrets.security.detected-aws-access-key-id-value\n"),
        ("query.ql", "from Call c select c\n"),
        ("qlpack.yml", "name: x/python-queries\n"),
        ("r.yaml", "# from returntocorp/semgrep-rules\nrules: []\n"),
    ],
)  # fmt: skip
def test_a_registry_rule_or_codeql_query_fails_the_check(
    tmp_path: Path, name: str, text: str
) -> None:
    found = pc.check_rules_dir(rules_dir(tmp_path, name, text))
    assert found
    assert all("N10" in p for p in found), found


def test_our_own_rule_ids_are_not_flagged(tmp_path: Path) -> None:
    rules = rules_dir(
        tmp_path,
        "ours.yaml",
        "rules:\n  - id: svalinn-s3-llm-output-to-sink\n    languages: [python]\n",
    )
    assert pc.check_rules_dir(rules) == []


def test_the_real_rules_directory_is_clean() -> None:
    assert pc.check_rules_dir(ROOT / "src" / "svalinn" / "rules") == []


# ---- NOTICE ---------------------------------------------------------------------------------


def test_notice_must_name_semgrep_lgpl_and_source(tmp_path: Path) -> None:
    empty = tmp_path / "NOTICE"
    empty.write_text("Svalinn\n")
    assert pc.check_notice(empty)
    assert pc.check_notice(ROOT / "NOTICE") == []


# ---- the real thing -------------------------------------------------------------------------


def test_the_closure_of_both_packages_is_clean() -> None:
    closure, problems = pc.installed_closure(("svalinn-scan", "svalinn-probe"))
    assert problems == []
    assert pc.check_dists(closure, "closure") == []
    assert {d.name.lower() for d in closure} >= {"svalinn-scan", "svalinn-probe", "pydantic"}


def test_the_lock_files_pass_without_an_image() -> None:
    assert pc.check_dists(pc.locks_closure(), "locks", names_only=True) == []


def test_probe_stays_dependency_free_in_the_closure() -> None:
    closure, _ = pc.installed_closure(("svalinn-probe",))
    assert [d.name for d in closure] == ["svalinn-probe"]


@real_image
def test_policy_check_passes_on_the_real_image() -> None:
    result = pc.run("svalinn-scanner:dev", ROOT / "src" / "svalinn" / "rules", ROOT / "NOTICE")
    assert result.problems == []


def _derived_image(tmp_path: Path, tag: str, name: str, licence: str) -> None:
    """A throwaway image = the real image + one fake package directory (never pushed)."""
    ctx = tmp_path / tag
    site = ctx / "fixture"
    fake_dist(site, name, licence)
    (ctx / "Dockerfile").write_text("FROM svalinn-scanner:dev\nCOPY fixture/ /opt/svalinn/\n")
    subprocess.run(
        ["docker", "build", "-q", "-t", tag, str(ctx)], check=True, capture_output=True, timeout=300
    )


@real_image
@pytest.mark.parametrize(
    ("name", "licence", "needle"),
    [
        ("openai", "MIT", "N2"),
        ("langchain-core", "MIT", "N2"),
        ("evil-gpl-lib", "GPL-3.0-only", "N10"),
        ("evil-agpl", "AGPL-3.0-only", "N10"),
    ],
)
def test_the_check_fails_on_a_real_image_that_adds_a_bad_package(
    tmp_path: Path, name: str, licence: str, needle: str
) -> None:
    tag = f"svalinn-policy-fixture-{name}:test"
    _derived_image(tmp_path, tag, name, licence)
    try:
        result = pc.run(tag, ROOT / "src" / "svalinn" / "rules", ROOT / "NOTICE")
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, check=False)
    assert any(needle in p and name in p for p in result.problems), result.problems


def test_the_script_exits_1_on_a_violation_and_0_on_a_clean_tree(tmp_path: Path) -> None:
    site = tmp_path / "site"
    fake_dist(site, "openai", "MIT")
    bad = subprocess.run(
        ["python", str(ROOT / "scripts" / "policy_check.py"), "--no-image", "--site", str(site)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert bad.returncode == 1
    assert "openai" in bad.stdout
    good = subprocess.run(
        ["python", str(ROOT / "scripts" / "policy_check.py"), "--no-image"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert good.returncode == 0, good.stdout


@pytest.mark.parametrize("name", ["A.YML", "Q.QL", "rules.json", "r.semgrep", "noext"])
def test_odd_file_names_do_not_hide_a_registry_rule(tmp_path: Path, name: str) -> None:
    body = "# source: https://semgrep.dev/r/python.lang.security.audit.exec-detected\n"
    if name.lower().endswith(".ql"):
        body = "from Call c select c\n"
    assert pc.check_rules_dir(rules_dir(tmp_path, name, body))
