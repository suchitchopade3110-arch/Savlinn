"""Jupyter notebooks (nbformat 4): only the **code cells' source** is used. Outputs (often
megabytes of base64) and metadata are ignored. The same JSON caps apply, plus a cell cap and a
total-source cap."""

from __future__ import annotations

from typing import Any

from svalinn.parsers.safe import DEFAULT, ParseLimit, ParseLimits, load_json

MAX_CELLS = 5_000
MAX_SOURCE_CHARS = 2_000_000


def load_notebook(
    data: bytes, limits: ParseLimits = DEFAULT, what: str = "notebook"
) -> list[tuple[int, str]]:
    """``[(cell_index, source), ...]`` of the code cells."""
    doc = load_json(data, limits, what)
    cells = doc.get("cells") if isinstance(doc, dict) else None
    if not isinstance(cells, list):
        raise ParseLimit("bad_shape", f"{what} has no cells list")
    if len(cells) > MAX_CELLS:
        raise ParseLimit("cap_cells", f"{what} has more than {MAX_CELLS} cells")
    out: list[tuple[int, str]] = []
    total = 0
    for index, cell in enumerate(cells):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source: Any = cell.get("source", "")
        if isinstance(source, list):
            source = "".join(part for part in source if isinstance(part, str))
        if not isinstance(source, str):
            raise ParseLimit("bad_shape", f"{what}: a code cell has a non-text source")
        total += len(source)
        if total > MAX_SOURCE_CHARS:
            raise ParseLimit(
                "cap_source", f"{what} has more than {MAX_SOURCE_CHARS} characters of code"
            )
        out.append((index, source))
    return out


def notebook_source(cells: list[tuple[int, str]]) -> str:
    """One Python source for rules: code cells joined by newlines. Lines refer to this joined
    text (documented for notebook findings)."""
    return "\n".join(_magic_safe(source) for _index, source in cells) + "\n"


def notebook_python(cells: list[tuple[int, str]]) -> tuple[str, list[int]]:
    """Like ``notebook_source`` but a code cell that is not Python (placeholders such as
    ``<your-api-key>``, shell cells) is replaced by blank lines of the same count, and its index
    is returned. Line numbers of the other cells are unchanged."""
    import ast

    parts: list[str] = []
    bad: list[int] = []
    for index, source in cells:
        text = _magic_safe(source)
        try:
            ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            bad.append(index)
            text = "\n".join("" for _ in source.split("\n"))
        parts.append(text)
    return "\n".join(parts) + "\n", bad


def _magic_safe(source: str) -> str:
    """Comment out IPython magics and shell escapes so ``ast`` can parse the cell. The line
    count is unchanged."""
    lines = []
    if source.lstrip().startswith("%%") and not source.lstrip().startswith("%%python"):
        return "\n".join("# " + line for line in source.split("\n"))  # a whole-cell magic
    for line in source.split("\n"):
        stripped = line.lstrip()
        lines.append("# " + line if stripped.startswith(("%", "!", "?")) else line)
    return "\n".join(lines)
