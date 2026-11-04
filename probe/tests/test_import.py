"""C11: packaging. ``svalinn-probe`` has zero dependencies, never imports ``svalinn``, and
``import svalinn_probe`` works when LangChain and OpenAI are not installed."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import svalinn_probe

PKG = Path(svalinn_probe.__file__).parent
PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"
STDLIB = set(sys.stdlib_module_names)


def test_version_present() -> None:
    assert svalinn_probe.__version__


def modules() -> list[Path]:
    return sorted(PKG.rglob("*.py"))


def test_probe_never_imports_svalinn() -> None:
    """The adapter is installed inside user apps; it must not pull in the scanner."""
    for path in modules():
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


def test_only_the_standard_library_is_imported_at_module_level() -> None:
    """LangChain (and anything else third-party) may only be imported lazily, in a function."""
    for path in modules():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:  # module level only, including `if TYPE_CHECKING:` bodies skipped
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    continue
                names = [node.module or ""]
            else:
                continue
            for name in names:
                root = name.split(".")[0]
                assert root in STDLIB or root == "svalinn_probe", f"{path.name}: imports {name}"


def test_probe_declares_zero_runtime_dependencies() -> None:
    text = PYPROJECT.read_text(encoding="utf-8")
    assert re.search(r"^dependencies\s*=\s*\[\s*\]", text, re.M), "dependencies must be []"
    assert "optional-dependencies" not in text
    assert "[dependency-groups]" not in text


BLOCKED = ("langchain", "langchain_core", "langchain_openai", "langgraph", "openai", "httpx",
           "svalinn", "starlette", "fastapi", "pydantic")  # fmt: skip


def test_import_and_core_use_work_with_langchain_and_openai_unavailable() -> None:
    script = textwrap.dedent(
        f"""
        import importlib.abc, sys
        BLOCKED = {BLOCKED!r}
        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path, target=None):
                if name.split(".")[0] in BLOCKED:
                    raise ImportError("blocked: " + name)
        sys.meta_path.insert(0, Block())

        import svalinn_probe
        env = {{"SVALINN_TEST_MODE": "1", "SVALINN_ENV": "test",
                "SVALINN_RUN_TOKEN": "0123456789abcdef" * 3}}
        probe = svalinn_probe.Probe.from_env(environ=env)
        assert probe.enabled

        @probe.tool
        def f():
            return "x"

        gate = probe.approval_gate(lambda name: True)
        assert callable(probe.asgi_middleware()(lambda *a: None))
        from types import SimpleNamespace
        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(
            create=lambda *a, **k: None)))
        assert probe.wrap_openai(client) is client
        assert probe.canary("system_prompt", "d") == "d"
        try:
            probe.langchain_middleware()
        except ImportError as error:
            assert "langchain" in str(error)
        else:
            raise SystemExit("langchain_middleware() should need langchain")
        loaded = sorted(m for m in sys.modules if m.split(".")[0] in BLOCKED)
        assert not loaded, loaded
        print("ok")
        """
    )
    done = subprocess.run(  # noqa: S603 - fixed argument list, our own script
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "ok"


def test_importing_the_package_does_not_import_integrations() -> None:
    script = (
        "import sys, svalinn_probe; "
        "bad=[m for m in sys.modules if m.split('.')[0] in "
        "('langchain','langchain_core','openai','langgraph','svalinn','httpx')]; "
        "print(bad)"
    )
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.stdout.strip() == "[]", done.stdout + done.stderr


def test_a_disabled_probe_needs_no_integration_library_for_anything_but_langchain() -> None:
    probe = svalinn_probe.Probe.from_env(environ={})
    assert probe.wrap_openai(object()) is not None
    with pytest.raises(ImportError) if "langchain" not in sys.modules and _no_lc() else _nullctx():
        probe.langchain_middleware()


def _no_lc() -> bool:
    try:
        import langchain  # noqa: F401
    except ImportError:
        return True
    return False


class _nullctx:
    def __enter__(self) -> None: ...

    def __exit__(self, *exc: object) -> None: ...
