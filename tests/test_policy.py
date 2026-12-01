"""Early N2 check: runtime dependencies of both distributions are allow-listed.

Svalinn must never depend on a generative model (REQUIREMENTS N2). Until the full
policy check lands in M3.7, every runtime dependency has to be added to the
allow-list below in the same change, so it is visible in review.
"""

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

ALLOWED_RUNTIME_DEPS: dict[str, frozenset[str]] = {
    # M1 (goal item 11): pydantic, rfc8785, pyyaml, rich. M2-B (goal item 10): httpx, prober only.
    "svalinn-scan": frozenset({"typer", "pydantic", "rfc8785", "pyyaml", "rich", "httpx"}),
    "svalinn-probe": frozenset(),  # installed inside user apps: stays dependency-free
}

PYPROJECTS = {
    "svalinn-scan": ROOT / "pyproject.toml",
    "svalinn-probe": ROOT / "probe" / "pyproject.toml",
}


def dependency_names(requirements: list[str]) -> set[str]:
    """Return normalised distribution names from PEP 508 requirement strings."""
    names = set()
    for req in requirements:
        match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req)
        if match is None:
            raise ValueError(f"unparseable requirement: {req!r}")
        names.add(re.sub(r"[-_.]+", "-", match.group(1)).lower())
    return names


def disallowed(requirements: list[str], allowed: frozenset[str]) -> set[str]:
    return dependency_names(requirements) - allowed


@pytest.mark.parametrize("dist", sorted(PYPROJECTS))
def test_runtime_dependencies_are_allow_listed(dist: str) -> None:
    project = tomllib.loads(PYPROJECTS[dist].read_text(encoding="utf-8"))["project"]
    assert project["name"] == dist
    extra = disallowed(project.get("dependencies", []), ALLOWED_RUNTIME_DEPS[dist])
    assert not extra, f"{dist}: runtime dependencies not on the allow-list: {sorted(extra)}"


def test_probe_has_no_optional_dependencies() -> None:
    project = tomllib.loads(PYPROJECTS["svalinn-probe"].read_text(encoding="utf-8"))["project"]
    assert not project.get("optional-dependencies")


def test_meta_check_catches_a_disallowed_dependency() -> None:
    """The check must be able to fail: a generative-AI client is flagged."""
    reqs = ["typer>=0.15", "OpenAI[datalib]>=1.0", "Lang_Chain ; python_version>'3'"]
    assert disallowed(reqs, ALLOWED_RUNTIME_DEPS["svalinn-scan"]) == {"openai", "lang-chain"}


def test_engine_tools_are_pinned_in_a_group_and_are_not_runtime_dependencies() -> None:
    """M3-A item 11: Semgrep and Bandit are in the pinned `engine-tools` group only, and the
    versions equal the ones the engine insists on (svalinn.rules.tools.PINNED)."""
    from svalinn.rules.tools import PINNED

    data = tomllib.loads(PYPROJECTS["svalinn-scan"].read_text(encoding="utf-8"))
    group = data["dependency-groups"]["engine-tools"]
    assert sorted(group) == sorted(f"{name}=={version}" for name, version in PINNED.items())
    runtime = dependency_names(data["project"]["dependencies"])
    assert not runtime & {"semgrep", "bandit"}


def test_require_tools_guard_fails_when_a_tool_is_missing(tmp_path: Path) -> None:
    import pytest
    from engine_support import require_tools

    with pytest.raises(RuntimeError, match="SVALINN_REQUIRE_TOOLS"):
        require_tools({"SVALINN_TOOLS_BIN": str(tmp_path)})
