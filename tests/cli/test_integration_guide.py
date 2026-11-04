"""D12: the counted claims in examples/INTEGRATION.md are true of the bench app."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUIDE = (ROOT / "examples" / "INTEGRATION.md").read_text(encoding="utf-8")
APP = (ROOT / "bench" / "svalinn_bench" / "app.py").read_text(encoding="utf-8")


def block(kind: str) -> str:
    return GUIDE.split(f"```{kind}\n", 1)[1].split("```", 1)[0]


def test_every_added_line_of_the_diff_is_in_the_bench_app_and_they_are_counted() -> None:
    added = [ln[1:] for ln in block("diff").splitlines() if ln.startswith("+")]
    assert len(added) == 12 and "(12 lines added or changed)" in GUIDE
    for line in added:
        assert line in APP, line
    for line in (ln[1:] for ln in block("diff").splitlines() if ln.startswith("-")):
        assert line not in APP, line  # the removed lines are the ones the plain app had


def test_the_target_file_in_the_guide_is_the_bench_target() -> None:
    target = (ROOT / "bench" / "target.yaml").read_text(encoding="utf-8")
    body = "\n".join(ln for ln in target.splitlines() if not ln.startswith("#")) + "\n"
    assert block("yaml") == body
    assert len(body.splitlines()) == 18 and "(18 lines" in GUIDE


def test_environment_variables_are_the_ones_the_stack_sets() -> None:
    stack = (ROOT / "bench" / "svalinn_bench" / "stack.py").read_text(encoding="utf-8")
    for name in ("SVALINN_TEST_MODE", "SVALINN_ENV", "SVALINN_RUN_TOKEN", "SVALINN_COMMIT_SHA"):
        assert name in stack and f"`{name}`" in GUIDE


def test_the_first_rule_and_the_pitfalls_are_stated() -> None:
    rules = GUIDE.split("## The rules", 1)[1]
    assert (
        rules.lstrip().splitlines()[0].startswith("1. **Wrap every model client and every tool.**")
    )
    assert "approval_gate" in GUIDE and "client=" in GUIDE and "async_client=" in GUIDE
    assert "model requests not counted" in GUIDE
    # root_client= appears only as the thing never to pass alone
    for match in re.finditer(r"root_client", GUIDE):
        assert (
            "never" in GUIDE[max(0, match.start() - 200) : match.end() + 200].lower()
            or "Do not" in GUIDE[max(0, match.start() - 200) : match.end() + 200]
        )
