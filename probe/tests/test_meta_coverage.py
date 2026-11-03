"""C12: every adapter security test declares the control it guards. ``make meta`` then disables
that control and the test must fail (root conftest.py)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

HERE = Path(__file__).parent
SECURITY_FILES = [
    "test_gates.py",
    "test_protocol.py",
    "test_replay.py",
    "test_stubbing.py",
    "test_uninstrumented.py",
    "test_iteration_evidence.py",
]


def _is_control(decorator: ast.expr) -> bool:
    call = decorator
    return (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "control"
        and isinstance(call.func.value, ast.Attribute)
        and call.func.value.attr == "mark"
    )


@pytest.mark.parametrize("name", SECURITY_FILES)
def test_every_test_in_a_security_file_declares_its_control(name: str) -> None:
    tree = ast.parse((HERE / name).read_text(encoding="utf-8"))
    unmarked = [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name.startswith("test_")
        and not any(_is_control(d) for d in node.decorator_list)
    ]
    assert unmarked == [], f"{name}: tests without @pytest.mark.control: {unmarked}"


def test_the_control_targets_exist() -> None:
    """A mistyped target would make --meta fail for the wrong reason (UsageError)."""
    import importlib

    for name in [*SECURITY_FILES, "test_wrappers.py", "test_events.py"]:
        tree = ast.parse((HERE / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _is_control(node):
                target = ast.literal_eval(node.args[0])
                module, _, attr = target.rpartition(".")
                assert hasattr(importlib.import_module(module), attr), target
