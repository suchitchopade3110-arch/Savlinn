import ast
from pathlib import Path

import svalinn_probe

PKG = Path(svalinn_probe.__file__).parent


def test_version_present() -> None:
    assert svalinn_probe.__version__


def test_probe_never_imports_svalinn() -> None:
    """The adapter is installed inside user apps; it must not pull in the scanner."""
    for path in PKG.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                assert name.split(".")[0] != "svalinn", f"{path}: imports {name}"
