"""Repository invariants that hold from day one (TASKS M0.2, M0.7)."""

import importlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

# Owned module areas from TASKS "Parallelisable" (src layout, DECISIONS 2026-11-01).
PACKAGES = [
    "svalinn",
    "svalinn.core",
    "svalinn.canary",
    "svalinn.prober",
    "svalinn.walker",
    "svalinn.detectors",
    "svalinn.rules",
    "svalinn_probe",
]

# Test areas named by the verify commands in TASKS.
TEST_AREAS = ["core", "security", "canary", "rules", "detectors", "prober", "cli", "action"]

REQUIRED_FILES = [
    "README.md",
    "LICENSE",
    "NOTICE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "CLAUDE.md",
    "probe/README.md",
    "probe/LICENSE",
    "register/README.md",
    "register/LICENSE",
    "bench/README.md",
    ".github/workflows/ci.yml",
    ".github/dependabot.yml",
    ".github/pull_request_template.md",
    ".github/ISSUE_TEMPLATE/config.yml",
    "docs/peakskill/PROJECT.md",
    "docs/peakskill/REQUIREMENTS.md",
    "docs/peakskill/ARCHITECTURE.md",
    "docs/peakskill/TASKS.md",
    "docs/peakskill/PROGRESS.md",
    "docs/peakskill/DECISIONS.md",
    "docs/peakskill/SECURITY-REVIEW.md",
]


@pytest.mark.parametrize("name", PACKAGES)
def test_package_importable_and_typed(name: str) -> None:
    module = importlib.import_module(name)
    assert module.__doc__, f"{name} needs a docstring saying what it owns"
    top = importlib.import_module(name.split(".")[0])
    assert top.__file__ is not None
    assert (Path(top.__file__).parent / "py.typed").is_file()


@pytest.mark.parametrize("area", TEST_AREAS)
def test_test_area_exists(area: str) -> None:
    assert (ROOT / "tests" / area).is_dir()


@pytest.mark.parametrize("rel", REQUIRED_FILES)
def test_required_file_present(rel: str) -> None:
    assert (ROOT / rel).is_file(), f"missing {rel}"


def test_licences() -> None:
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").startswith("Apache License")
    assert (ROOT / "probe" / "LICENSE").read_text(encoding="utf-8").startswith("Apache License")
    register = (ROOT / "register" / "LICENSE").read_text(encoding="utf-8")
    assert register.startswith("Creative Commons Attribution-ShareAlike 4.0")
