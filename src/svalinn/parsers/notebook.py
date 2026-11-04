"""Jupyter notebooks (nbformat 4): only the **code cells' source** is used. Outputs (often
megabytes of base64) and metadata are ignored. The same JSON caps apply, plus a cell cap and a
total-source cap."""

from __future__ import annotations

import ast
import re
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


#: Cell magics whose body is not Python. Anything else (``%%time``, ``%%capture``, an unknown
#: magic ...) keeps its body: a cell magic line is removed, the code below it still runs.
NON_PYTHON_CELL_MAGICS = frozenset(
    {"bash", "sh", "script", "writefile", "file", "html", "javascript", "js", "latex", "markdown",
     "sql", "perl", "ruby", "svg", "cmd", "powershell", "pypy", "capture_shell"}
)  # fmt: skip
_ASSIGN_MAGIC = re.compile(r"^(\s*[\w.,\[\]\s]+?=\s*)[!%].*$")


def notebook_python(cells: list[tuple[int, str]]) -> tuple[str, list[int]]:
    """One Python source from the code cells, plus the indexes of cells that are **not** Python
    after IPython syntax is neutralised (placeholders such as ``<your-api-key>``). Such a cell is
    blanked with its line count kept; the engine reports every one as INCOMPLETE, because code
    that cannot be read cannot be declared clean. Line numbers refer to the joined text."""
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
    """Neutralise IPython syntax without losing Python: line magics and shell escapes become
    comments (``x = !ls`` becomes ``x = None``); a cell magic line is commented, and its body is
    kept unless the magic names a non-Python language. The line count never changes."""
    lines = source.split("\n")
    first = lines[0].lstrip() if lines else ""
    if first.startswith("%%"):
        name = first[2:].split(None, 1)[0] if first[2:].strip() else ""
        if name.lower() in NON_PYTHON_CELL_MAGICS:
            return "\n".join("# " + line for line in lines)
        lines[0] = "# " + lines[0]
    out = []
    for line in lines:
        stripped = line.lstrip()
        assign = _ASSIGN_MAGIC.match(line)
        if assign:
            out.append(assign.group(1) + "None")
        elif stripped.startswith(("%", "!", "?")) or (
            stripped.endswith("?") and " " not in stripped
        ):
            out.append("# " + line)
        else:
            out.append(line)
    return "\n".join(out)
