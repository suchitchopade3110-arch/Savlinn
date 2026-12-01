"""The PyPI distribution names are the ones the Trusted Publishers are registered for.

`svalinn` on PyPI belongs to someone else (an empty project), so the scanner is published as
`svalinn-scan`; the import package and the command stay `svalinn` (DECISIONS 2026-12-01).
A rename here without new publishers on PyPI and TestPyPI would fail on release day.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def project_name(pyproject: Path) -> str:
    return str(tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["name"])


def test_distribution_names_match_the_registered_publishers() -> None:
    assert project_name(ROOT / "pyproject.toml") == "svalinn-scan"
    assert project_name(ROOT / "probe" / "pyproject.toml") == "svalinn-probe"


def test_install_docs_use_the_distribution_name() -> None:
    for doc in ("README.md", "docs/quickstart.md"):
        text = (ROOT / doc).read_text(encoding="utf-8")
        assert "pipx install svalinn-scan" in text, doc
        assert "pipx install svalinn\n" not in text, doc


def test_installed_version_is_read_from_the_distribution_name() -> None:
    init = (ROOT / "src" / "svalinn" / "__init__.py").read_text(encoding="utf-8")
    assert 'version("svalinn-scan")' in init
