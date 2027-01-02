"""M5-B J6: NOTICE lists every bundled source with its URL, licence and changes, and says what the
register does and does not contain."""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import policy_check  # noqa: E402

from svalinn.rules.tools import PINNED  # noqa: E402

NOTICE = (ROOT / "NOTICE").read_text(encoding="utf-8")


def test_the_notice_has_no_unfinished_section() -> None:
    for stale in (
        "To be completed",
        "licence to be confirmed",
        "are included only if",
        "TASKS M0.5",
    ):
        assert stale not in NOTICE, stale


def test_the_pinned_tool_versions_in_the_notice_are_the_ones_the_image_uses() -> None:
    group = tomllib.loads((ROOT / "pyproject.toml").read_text())["dependency-groups"][
        "engine-tools"
    ]
    assert f"semgrep=={PINNED['semgrep']}" in group
    assert f"bandit=={PINNED['bandit']}" in group
    assert f"Semgrep Community Edition {PINNED['semgrep']}" in NOTICE
    assert f"(tag v{PINNED['semgrep']})" in NOTICE
    assert f"Bandit {PINNED['bandit']} (Apache-2.0)" in NOTICE
    lock = (ROOT / "docker" / "requirements-tools.lock").read_text()
    assert f"semgrep=={PINNED['semgrep']} " in lock
    assert f"bandit=={PINNED['bandit']} " in lock
    assert f"semgrep=={PINNED['semgrep']}" in (ROOT / "docker" / "SEMGREP-SOURCE.txt").read_text()


def test_every_bundled_source_has_a_url_and_a_licence() -> None:
    for needle in (
        "LGPL-2.1",
        "https://github.com/semgrep/semgrep",
        "Apache-2.0",
        "https://pypi.org/project/bandit/",
        "https://genai.owasp.org/llm-top-10/",
        "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
        "https://doi.org/10.6028/NIST.AI.600-1",
        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "https://atlas.mitre.org",
        "Copyright 2021-2026 MITRE",
        "CC BY-SA 4.0",
        "Changes made",
    ):
        assert needle in NOTICE, needle


def test_every_base_os_package_on_the_reviewed_list_is_named() -> None:
    missing = [p for p in sorted(policy_check.BASE_IMAGE_GPL_ACKNOWLEDGED) if p not in NOTICE]
    assert not missing, missing


def test_the_notice_says_what_the_register_contains() -> None:
    assert "register-lite" in NOTICE
    assert "No text, weights or wording of any third-party register" in NOTICE
    assert "26 are reserved" in NOTICE
    assert "register-LICENSE" in NOTICE
