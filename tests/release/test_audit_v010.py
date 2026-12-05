"""M5-D audit of v0.1.0: findings that a test can show (docs/peakskill/AUDIT-v0.1.0.md).

Each `xfail(strict=True)` names its finding ID. It records a defect that is still in the tree:
when v0.1.1 fixes it the test starts to pass, strict mode turns that into a failure, and the
fixer removes the marker so it becomes a normal regression test. The tests that are not marked
check docs-only fixes made in the audit PR itself.

Nothing here reads the network: the evidence for each finding is in `audit/v0.1.0/`.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def project(path: str) -> dict[str, object]:
    data = tomllib.loads(read(path))
    return dict(data["project"])


def relative_links(markdown: str) -> list[str]:
    """Links PyPI cannot resolve: anything that is not an absolute URL, an anchor or a mailto."""
    found = re.findall(r"(?<!!)\]\(([^)\s]+)\)", markdown)
    return [u for u in found if not u.startswith(("http://", "https://", "#", "mailto:"))]


# --- fixed in the audit PR (docs only) -------------------------------------------------------


def test_a5_user_guide_does_not_say_nothing_is_published() -> None:
    """A5: v0.1.0 is on PyPI; docs/README.md and docs/quickstart.md still said it was not."""
    for doc in ("docs/README.md", "docs/quickstart.md"):
        text = read(doc)
        assert "nothing is published yet" not in text, doc
        assert "not on PyPI yet" not in text, doc
        assert "before the first release" not in text, doc


def test_c2_documented_probe_commands_never_pass_non_prod_alone() -> None:
    """C2: `svalinn probe ... --non-prod` without `--i-own-this-target` exits 2 ("must be given
    together"); the README Usage block did exactly that for a localhost app."""
    for doc in (
        "README.md",
        "docs/quickstart.md",
        "docs/probe-guide.md",
        "docs/ci.md",
        "examples/INTEGRATION.md",
    ):
        for line in read(doc).splitlines():
            command = line.split("#", 1)[0]
            if "svalinn probe" in command and ("--non-prod" in command) != (
                "--i-own-this-target" in command
            ):
                pytest.fail(f"{doc}: {line.strip()}")


# --- open findings: v0.1.1 ---------------------------------------------------------------------


@pytest.mark.xfail(strict=True, reason="A2: the probe README on PyPI still says M2-A / M2-B")
def test_a2_probe_readme_is_not_a_milestone_note() -> None:
    text = read("probe/README.md")
    assert "M2-A" not in text
    assert "arrives in M2-B" not in text


@pytest.mark.xfail(strict=True, reason="A2: the probe README links to ../README.md, broken on PyPI")
def test_a2_probe_readme_has_no_relative_links() -> None:
    assert relative_links(read("probe/README.md")) == []


@pytest.mark.xfail(
    strict=True, reason="A2: svalinn-probe is classified 'Development Status :: 1 - Planning'"
)
def test_a2_probe_is_not_classified_as_planning() -> None:
    classifiers = project("probe/pyproject.toml")["classifiers"]
    assert isinstance(classifiers, list)
    assert "Development Status :: 1 - Planning" not in classifiers


@pytest.mark.xfail(
    strict=True, reason="A1: the root README (the PyPI page of svalinn-scan) has relative links"
)
def test_a1_scan_readme_has_no_relative_links() -> None:
    assert relative_links(read("README.md")) == []


@pytest.mark.xfail(
    strict=True, reason="A3: neither package declares [project.urls], so PyPI shows no links"
)
@pytest.mark.parametrize("pyproject", ["pyproject.toml", "probe/pyproject.toml"])
def test_a3_packages_declare_project_urls(pyproject: str) -> None:
    urls = project(pyproject).get("urls")
    assert isinstance(urls, dict)
    assert {"Source", "Issues"} <= set(urls)


@pytest.mark.xfail(
    strict=True,
    reason="E1: INTEGRATION.md says the static R1 check is 'planned (M3.6)'; it shipped",
)
def test_e1_integration_guide_does_not_call_the_static_check_planned() -> None:
    assert "is planned (M3.6)" not in read("examples/INTEGRATION.md")


@pytest.mark.xfail(
    strict=True,
    reason="E2: action.yml says the image is built 'until it is published'; it is published",
)
def test_e2_action_comment_is_not_stale() -> None:
    assert "Until the scanner image is published" not in read("action.yml")


@pytest.mark.xfail(
    strict=True, reason="E3: CHANGELOG dates 0.1.0 2026-12-01; PyPI and the tag are 2026-12-02"
)
def test_e3_changelog_date_is_the_release_date() -> None:
    assert re.search(r"^## \[0\.1\.0\] - 2026-12-02$", read("CHANGELOG.md"), re.MULTILINE)
