"""B5 / T15 groundwork: the job summary escapes Markdown, HTML and `::` workflow commands."""

from __future__ import annotations

import re

import pytest
from factories import HOSTILE, build_report_from, record_dict, register_with_title

from svalinn.core.outputs import summary


@pytest.mark.control("svalinn.core.escape.markdown_text")
def test_markdown_html_and_workflow_commands_are_neutralised() -> None:
    register = register_with_title("R05", HOSTILE)
    out = summary.render(build_report_from(record_dict(), register=register))
    assert "::" not in out
    assert not any(line.lstrip().startswith("::") for line in out.splitlines())
    assert re.search(r"(?<!\\)[<>]", out.replace("`", "")) is None, "unescaped HTML"
    assert "](" not in out
    assert "**bold**" not in out
    assert "\x1b" not in out
    assert "‮" not in out
    row = next(line for line in out.splitlines() if line.startswith("| R05 |"))
    assert row.count(" | ") == 4, "a pipe in the title must not add table cells"
    assert "evil\\.example" in row  # the text is still there, escaped
