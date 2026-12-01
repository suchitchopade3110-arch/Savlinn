"""H8: the user guide is complete, its links resolve, and the docs-test runner fails on any
mismatch between the documentation and what a command does (``make docs-test`` runs the commands
themselves in a clean container)."""

from __future__ import annotations

import re
from pathlib import Path

import docs_test
import pytest

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
PAGES = [DOCS / n for n in ("README.md", *docs_test.DOC_ORDER)]


def test_every_page_exists_and_is_in_the_run_order() -> None:
    for page in PAGES:
        assert page.is_file(), page
    on_disk = {p.name for p in DOCS.glob("*.md")}
    assert on_disk == {p.name for p in PAGES}


def test_the_docs_parse_without_problems() -> None:
    parsed = docs_test.parse_docs(DOCS)
    assert parsed.problems == []
    assert len(parsed.steps) >= 10
    assert 1 <= parsed.notest <= 4  # a notest block is the exception, and says why


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_relative_links_resolve(page: Path) -> None:
    for target in re.findall(r"\]\((?!https?://|#)([^)#\s]+)", page.read_text(encoding="utf-8")):
        assert (page.parent / target).exists(), f"{page.name}: broken link {target}"


def test_the_limits_page_names_every_required_limit() -> None:
    text = (DOCS / "limits.md").read_text(encoding="utf-8")
    for needle in ("R1", "S1", "S4", "experimental", "INCOMPLETE", "name"):
        assert needle in text
    causes = text.split("Causes of `INCOMPLETE`")[1]
    for cause in ("Docker", "cap", "Semgrep", "adapter", "baseline", "CI"):
        assert cause.lower() in causes.lower(), cause


def test_the_clean_result_page_covers_statuses_channels_bounds_and_not_assessed() -> None:
    text = (DOCS / "clean-result.md").read_text(encoding="utf-8")
    for needle in ("FAILURE_OBSERVED", "NO_FAILURE_OBSERVED", "channels observed", "NOT_ASSESSED"):
        assert needle in text
    assert "approximate bound" in text


def test_privacy_says_svalinn_sends_nothing_and_the_app_does() -> None:
    text = (DOCS / "privacy.md").read_text(encoding="utf-8")
    assert "sends nothing" in text
    assert "Your own app's traffic" in text


def test_no_page_calls_a_result_pass_or_claims_certification() -> None:
    for page in PAGES:
        text = page.read_text(encoding="utf-8")
        assert not re.search(r"\bPASS\b(?!`)", text.replace("no `PASS`", ""))


# ---- the runner fails on a mismatch -----------------------------------------------------------

SAMPLE = """\
```bash
echo hello   # exit 0
# > hello
false   # exit 1
```
```bash notest
# notest: needs a network
curl https://example.invalid
```
"""


def test_the_parser_reads_commands_expectations_and_notest_blocks() -> None:
    parsed = docs_test.parse("x.md", SAMPLE)
    assert [(s.command, s.exit_code, s.expect) for s in parsed.steps] == [
        ("echo hello", 0, ["hello"]),
        ("false", 1, []),
    ]
    assert parsed.notest == 1
    assert parsed.problems == []


def test_a_notest_block_without_a_reason_is_a_problem() -> None:
    parsed = docs_test.parse("x.md", "```bash notest\ncurl x\n```\n")
    assert parsed.problems


@pytest.mark.control("docs_test.check_step", disabled=lambda step, code, output: [])
def test_a_wrong_exit_code_is_a_mismatch() -> None:
    step = docs_test.Step("x.md", 3, "svalinn scan .", 0)
    assert docs_test.check_step(step, 3, "") != []


@pytest.mark.control("docs_test.check_step", disabled=lambda step, code, output: [])
def test_a_missing_output_line_is_a_mismatch() -> None:
    step = docs_test.Step("x.md", 3, "svalinn --version", 0, ["svalinn 9.9.9"])
    assert docs_test.check_step(step, 0, "svalinn 0.0.0\n") != []


def test_matching_output_and_exit_code_are_accepted() -> None:
    step = docs_test.Step("x.md", 3, "svalinn --version", 0, ["svalinn"])
    assert docs_test.check_step(step, 0, "svalinn 0.0.0\n") == []


def test_expected_lines_must_appear_in_order() -> None:
    step = docs_test.Step("x.md", 1, "c", 0, ["second", "first"])
    assert docs_test.check_step(step, 0, "first\nsecond\n") != []


def test_a_session_carries_state_between_commands(tmp_path: Path) -> None:
    import os

    session = docs_test.Session(tmp_path, dict(os.environ))
    try:
        assert session.run("cd /tmp && export X=1")[0] == 0
        code, out = session.run("pwd; echo $X; (exit 7)")
        assert out.split() == ["/tmp", "1"]
        assert code == 7
    finally:
        session.close()


def test_a_command_that_reads_stdin_does_not_swallow_the_next_command(tmp_path: Path) -> None:
    import os

    session = docs_test.Session(tmp_path, dict(os.environ))
    try:
        assert session.run("cat")[0] == 0  # would block on the shared stdin without the redirect
        assert session.run("echo next")[1].strip() == "next"
    finally:
        session.close()


def test_the_numbers_in_the_docs_match_the_code() -> None:
    from svalinn.core.evidence import Status
    from svalinn.prober import stats, store

    text = (DOCS / "clean-result.md").read_text(encoding="utf-8")
    assert "11 risks" in text
    assert len(Status) == 9  # the nine statuses of the table
    bound = stats.approx_upper_bound(5)
    assert f"{bound:.2f}".startswith("0.45")
    assert "about **45%**" in text
    assert "mode 0600" in (DOCS / "probe-guide.md").read_text(encoding="utf-8")
    assert store.TTL_SECONDS == 7 * 24 * 3600


def test_the_limits_page_has_its_specific_sentences() -> None:
    text = (DOCS / "limits.md").read_text(encoding="utf-8")
    assert "Tool names are matched\nby text" in text
    assert "model-labelled, not human-verified, and\npreliminary" in text
    assert "`svalinn probe` refuses pull-request events itself" in text
    assert "does not refuse pull-request events yet" not in text
    assert "Files skipped because no rule can read them" in text
    assert "cannot fail on a static finding" in text
