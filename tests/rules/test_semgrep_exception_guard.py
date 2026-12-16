"""M6-E: what the advisory exception for ``wcmatch`` (CVE-2026-132276) relies on.

Semgrep 1.189.0 pins ``wcmatch~=8.3`` and the image ships 8.5.2, which has the advisory: a regex
that backtracks on a crafted file name. Semgrep reaches ``wcmatch`` only to apply a rule's
``paths: include/exclude`` (``TargetManager.filter_includes/excludes``). The exception row in
``docs/peakskill/ADVISORY-EXCEPTIONS.md`` is true only while no Svalinn rule has a ``paths:``
block and the runner passes no ``--include`` or ``--exclude``. These tests fail when that changes,
so the row has to be re-reviewed instead of going stale. ``scripts/semgrep_reachability.py``
measures the same thing in a real scan (0 ``globmatch`` calls; its control gets 14).
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from svalinn.rules import semgrep_runner

RULES = sorted(semgrep_runner.RULE_DIR.glob("*.yaml"))


def uses_paths(rule_file: str) -> list[str]:
    data = yaml.safe_load(rule_file)
    return [str(r.get("id")) for r in data.get("rules", []) if "paths" in r]


def test_there_are_rules_to_check() -> None:
    assert RULES, "no Semgrep rule file found: the guard below would check nothing"


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.name)
def test_no_svalinn_semgrep_rule_has_a_paths_block(path: Path) -> None:
    assert uses_paths(path.read_text(encoding="utf-8")) == []


def test_the_guard_can_fail() -> None:
    text = "rules:\n- id: x\n  languages: [python]\n  message: m\n  severity: INFO\n  pattern: a\n  paths:\n    include: ['*.py']\n"
    assert uses_paths(text) == ["x"]


def test_the_runner_passes_no_include_or_exclude() -> None:
    argv = semgrep_runner.semgrep_argv("semgrep", semgrep_runner.rule_files(), ["a.py"])
    assert not [a for a in argv if a.startswith(("--include", "--exclude"))]
