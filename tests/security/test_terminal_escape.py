"""T13 (terminal part) / B5: no escape sequence or rich markup from data reaches the terminal."""

from __future__ import annotations

import pytest
from factories import HOSTILE, build_report_from, record_dict, register_with_title
from rich.text import Text

from svalinn.core import escape
from svalinn.core.outputs import terminal


def _markup_cell(text: str) -> Text:
    return Text.from_markup(escape.terminal_text(text))


def _render(color: bool) -> str:
    register = register_with_title("R05", HOSTILE)
    return terminal.render(
        build_report_from(record_dict(), register=register), color=color, width=400
    )


@pytest.mark.control("svalinn.core.escape.terminal_text")
def test_ansi_osc_c1_and_bidi_controls_are_removed() -> None:
    out = _render(color=True)
    for seq in ("\x1b[2J", "\x1b]8;;https://evil", "\x9b31m", "‮", "\x07", "\r"):
        assert seq not in out, repr(seq)
    assert "OSC-link" in out  # the visible text survives


@pytest.mark.control("svalinn.core.outputs.terminal.cell", disabled=_markup_cell)
def test_rich_markup_in_data_stays_literal() -> None:
    plain = _render(color=False)
    assert "[bold]markup[/bold]" in plain
    assert "[link=https://evil.example]rich-link[/link]" in plain
    colored = _render(color=True)
    assert "\x1b]8;" not in colored  # no hyperlink was created


@pytest.mark.control("svalinn.core.escape.strip_controls", disabled=lambda t: t)
def test_invisible_format_and_tag_characters_are_removed() -> None:
    hidden = "a\u180eb\U000e0041\U000e0042c\u00adD\ufe0f\u2060"
    assert escape.terminal_text(hidden) == "abcD"
    assert escape.sarif_text(hidden) == "abcD"
    assert escape.markdown_text(hidden) == "abcD"
