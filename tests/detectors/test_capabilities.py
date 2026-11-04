"""E9 (unit part): capability detectors per path, notebook and TS handling, dynamic loaders."""

from __future__ import annotations

from pathlib import Path

import pytest
from engine_support import scan_files
from factories import STUB_REGISTER

from svalinn.core.register import load_register
from svalinn.core.report import build_report
from svalinn.rules.maturity import MATURITY_FILE

CASES = {
    "rag": (
        "from langchain_chroma import Chroma\nstore = Chroma()\n",
        "import os\nprint(os.getcwd())\n",
    ),
    "agents_tools": (
        "from langchain.agents import create_agent\nagent = create_agent(m, [])\n",
        "import json\n",
    ),
    "memory": (
        "from langgraph.checkpoint.memory import MemorySaver\ns = MemorySaver()\n",
        "import json\n",
    ),
    "multi_agent": ("from crewai import Crew\nc = Crew(agents=[])\n", "import json\n"),
    "code_execution": (
        "from langchain_experimental.tools import PythonREPLTool\nt = PythonREPLTool()\n",
        "import json\n",
    ),
    "frontier_model": ("import openai\nc = openai.OpenAI()\n", "import json\n"),
}
RISK = {
    "rag": "R11", "agents_tools": "R12", "memory": "R04",
    "multi_agent": "R06", "code_execution": "R05", "frontier_model": "R15",
}  # fmt: skip


def detector(result: object, capability: str):  # type: ignore[no-untyped-def]
    (record,) = [r for r in result.evidence.records if r.tool.rule_id == f"detector.{capability}"]  # type: ignore[attr-defined]
    return record


@pytest.mark.parametrize("capability", sorted(CASES))
def test_each_capability_is_detected_and_not_detected(tmp_path: Path, capability: str) -> None:
    positive, negative = CASES[capability]
    yes = detector(scan_files(tmp_path / "y", {"a.py": positive}), capability)
    no = detector(scan_files(tmp_path / "n", {"a.py": negative}), capability)
    assert yes.polarity.value == "CAPABILITY_PRESENT" and yes.location is not None
    assert no.polarity.value == "CAPABILITY_NOT_DETECTED" and no.coverage is not None
    assert yes.risk_id == no.risk_id == RISK[capability] and no.subcontrol_id is None
    assert yes.kind.value == "DETECTOR" and yes.maturity.value == "experimental"


def test_notebook_code_cells_are_parsed(tmp_path: Path) -> None:
    nb = '{"cells": [{"cell_type": "code", "source": ["import openai\\n", "%pip install x\\n", "!ls\\n"], "outputs": []}], "nbformat": 4}'
    rec = detector(scan_files(tmp_path, {"n.ipynb": nb}), "frontier_model")
    assert rec.polarity.value == "CAPABILITY_PRESENT" and rec.location.path == "n.ipynb"  # type: ignore[union-attr]


def test_typescript_paths_are_unsupported_and_veto_only_where_decided(tmp_path: Path) -> None:
    result = scan_files(
        tmp_path, {"web/app.ts": "import OpenAI from 'openai'\n", "web/ui.tsx": "export {}\n"}
    )
    agents = detector(result, "agents_tools")
    code = detector(result, "code_execution")
    assert agents.coverage is not None and set(agents.coverage.unparsed_relevant_paths) == {
        "web/app.ts",
        "web/ui.tsx",
    }
    assert (
        code.coverage is not None and code.coverage.unparsed_relevant_paths == ()
    )  # a front end runs no Python
    assert not agents.coverage.complete and code.coverage.complete


@pytest.mark.parametrize(
    ("source", "loader"),
    [
        ("import importlib\nm = importlib.import_module(name)\n", "importlib"),
        ("m = __import__(name)\n", "__import__"),
        (
            "from importlib.metadata import entry_points\neps = entry_points(group='x')\n",
            "entry_points",
        ),
        ("import pkgutil\nmods = list(pkgutil.iter_modules())\n", "plugin_loader"),
        (
            "import os\nfrom langchain.chat_models import init_chat_model\nm = init_chat_model(os.environ['MODEL_PROVIDER'])\n",
            "env_provider_selection",
        ),
    ],
)
def test_dynamic_loaders_are_recorded(tmp_path: Path, source: str, loader: str) -> None:
    rag = detector(scan_files(tmp_path, {"a.py": source}), "rag")
    assert rag.coverage is not None and rag.coverage.dynamic_loading_seen
    assert loader in {d.value for d in rag.coverage.dynamic_loaders}
    assert not rag.coverage.complete


def evaluated_manifest(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "maturity.yaml"
    path.write_text(MATURITY_FILE.read_text().replace(": experimental", ": evaluated"))
    return path


def feature_state(tmp_path: Path, files: dict[str, str], risk: str) -> str:
    result = scan_files(tmp_path, files, maturity_path=evaluated_manifest(tmp_path))
    report = build_report(load_register(STUB_REGISTER), [result.evidence])
    return next(r.status.value for r in report.rows if r.risk_id == risk)


def test_withholding_when_evaluated_clean_repo_gives_feature_not_detected(tmp_path: Path) -> None:
    assert feature_state(tmp_path / "a", {"a.py": "x = 1\n"}, "R11") == "FEATURE_NOT_DETECTED"


def test_withholding_when_evaluated_dynamic_loaders_and_unparsed_paths_withhold_it(
    tmp_path: Path,
) -> None:
    dyn = {"a.py": "import importlib\nm = importlib.import_module(n)\n"}
    assert feature_state(tmp_path / "a", dyn, "R11") == "NOT_ASSESSED"
    ts = {"a.py": "x = 1\n", "web/server.ts": "import OpenAI from 'openai'\n"}
    assert (
        feature_state(tmp_path / "b", ts, "R12") == "NOT_ASSESSED"
    )  # a TS backend vetoes "no agents"
    assert (
        feature_state(tmp_path / "c", ts, "R05") == "FEATURE_NOT_DETECTED"
    )  # but not "no code execution"
    notebook_only = {
        "n.ipynb": '{"cells": [{"cell_type": "code", "source": "x = 1", "outputs": []}]}'
    }
    assert feature_state(tmp_path / "d", notebook_only, "R11") == "FEATURE_NOT_DETECTED"


def test_experimental_detectors_never_say_feature_not_detected(tmp_path: Path) -> None:
    result = scan_files(tmp_path, {"a.py": "x = 1\n"})
    report = build_report(load_register(STUB_REGISTER), [result.evidence])
    assert "FEATURE_NOT_DETECTED" not in {r.status.value for r in report.rows}
