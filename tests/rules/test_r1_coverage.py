"""M3.6 / F7: the R1 static check. In a repository that imports ``svalinn_probe``, a model client,
a ``create_agent`` or a tool that bypasses the wrappers is flagged LIKELY_FAILURE (experimental
STATIC_P on the stub register's R12.sc1). A fully wrapped repository and a repository that does
not use the probe give nothing."""

from __future__ import annotations

from pathlib import Path

import pytest
from engine_support import scan_files

from svalinn.core.evidence import Evidence
from svalinn.core.resolver import record_status

ROOT = Path(__file__).resolve().parents[2]
BENCH_APP = (ROOT / "bench" / "svalinn_bench" / "app.py").read_text(encoding="utf-8")

WRAPPED = """\
import openai
from langchain.agents import create_agent
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from svalinn_probe import Probe

probe = Probe.from_env()
sync = probe.wrap_openai(openai.OpenAI(base_url="http://m/v1", api_key="k"))
other = openai.AsyncOpenAI(base_url="http://m/v1", api_key="k")
other = probe.wrap_openai(other)
model = ChatOpenAI(model="m", client=sync.chat.completions, async_client=other.chat.completions)


@tool
def lookup(q: str) -> str:
    return q


@probe.tool()
def delete_account(a: str) -> str:
    return a


@tool
def fetch(u: str) -> str:
    return u


probe.declare("fetch", side_effecting=True)
agent = create_agent(model, tools=[lookup, delete_account], middleware=[probe.langchain_middleware()])
"""


def r1(result: object) -> list[Evidence]:
    return [r for r in result.evidence.records if r.tool.rule_id == "R1"]  # type: ignore[attr-defined]


def test_a_fully_wrapped_repository_gives_nothing(tmp_path: Path) -> None:
    assert r1(scan_files(tmp_path, {"app.py": WRAPPED})) == []


def test_the_bench_demo_app_is_fully_wrapped(tmp_path: Path) -> None:
    assert r1(scan_files(tmp_path, {"app.py": BENCH_APP})) == []


def test_a_repository_that_does_not_use_the_probe_gets_no_noise(tmp_path: Path) -> None:
    unwrapped = WRAPPED.replace("from svalinn_probe import Probe\n", "").replace(
        "probe = Probe.from_env()\n", ""
    )
    broken = (
        "import openai\nfrom langchain.agents import create_agent\n"
        "from langchain_core.tools import tool\nclient = openai.OpenAI()\n\n\n"
        "@tool\ndef t(a: str) -> str:\n    return a\n\n\nagent = create_agent(client, tools=[t])\n"
    )
    assert r1(scan_files(tmp_path / "a", {"app.py": broken})) == []
    assert unwrapped and r1(scan_files(tmp_path / "b", {"app.py": "x = 1\n"})) == []


UNWRAPPED_CLIENTS = {
    "pos1": "import openai\nc = openai.OpenAI()\n",
    "pos2": "from openai import AsyncOpenAI\nc = AsyncOpenAI()\n",
    "pos3": "from openai import AzureOpenAI\nc = AzureOpenAI(api_version='x')\n",
    "pos4": "from langchain_openai import ChatOpenAI\nm = ChatOpenAI(model='x')\n",
    "pos5": "import openai\nr = openai.chat.completions.create(model='x', messages=[])\n",
    "pos6": "import openai\nc = openai.OpenAI()\nd = probe.wrap_openai(openai.OpenAI())\nuse(c)\n",
    "neg1": "import openai\nc = probe.wrap_openai(openai.OpenAI())\n",
    "neg2": "import openai\nc = openai.OpenAI()\nc = probe.wrap_openai(c)\n",
    "neg3": "import openai\nclass A:\n    def __init__(self):\n        self.c = openai.OpenAI()\n        self.c = probe.wrap_openai(self.c)\n",
    "neg4": "from langchain_openai import ChatOpenAI\nm = ChatOpenAI(model='x', client=w.chat.completions)\n",
    "neg5": "class OpenAI:\n    pass\nc = OpenAI()\n",
}
PROBE_HEAD = "from svalinn_probe import Probe\nprobe = Probe.from_env()\n"


@pytest.mark.parametrize("name", sorted(UNWRAPPED_CLIENTS))
def test_unwrapped_openai_clients(tmp_path: Path, name: str) -> None:
    result = scan_files(tmp_path, {"app.py": PROBE_HEAD + UNWRAPPED_CLIENTS[name]})
    found = r1(result)
    assert bool(found) == name.startswith("pos"), [r.message for r in found]
    for record in found:
        assert record.kind.value == "STATIC_P"
        assert record.maturity.value == "experimental"
        assert record.subcontrol_id == "R12.sc1"
        assert record_status(record).value == "LIKELY_FAILURE"
        assert "Fix:" in record.message


AGENT_HEAD = PROBE_HEAD + "from langchain.agents import create_agent\n"
AGENTS = {
    "pos1": "a = create_agent(m, tools=[])\n",
    "pos2": "a = create_agent(m, tools=[], middleware=[])\n",
    "pos3": "from langchain.agents.middleware import HumanInTheLoopMiddleware\na = create_agent(m, middleware=[HumanInTheLoopMiddleware(interrupt_on={})])\n",
    "pos4": "mw = []\nmw.append(Audit())\na = create_agent(m, middleware=mw)\n",
    "pos5": "MW = [Audit()]\na = create_agent(m, middleware=MW)\n",
    "neg1": "a = create_agent(m, middleware=[probe.langchain_middleware()])\n",
    "neg2": "mw = [Audit()]\nmw.append(probe.langchain_middleware())\na = create_agent(m, middleware=mw)\n",
    "neg3": "def build(extra):\n    a = create_agent(m, middleware=extra)\n",  # not visible: not flagged
    "neg4": "mw = [Audit(), probe.langchain_middleware()]\na = create_agent(m, middleware=[*mw])\n",
    "neg5": "def create_agent(*a, **k):\n    pass\n\n\ncreate_agent(1)\n",
    "neg6": "a = create_agent(m, middleware=make_middleware())\n",  # a call result: not visible
}


@pytest.mark.parametrize("name", sorted(AGENTS))
def test_create_agent_without_the_middleware(tmp_path: Path, name: str) -> None:
    source = AGENT_HEAD + AGENTS[name]
    if name == "neg5":
        source = PROBE_HEAD + AGENTS[name]  # a local function of that name is not LangChain's
    found = [r for r in r1(scan_files(tmp_path, {"app.py": source})) if "create_agent" in r.message]
    assert bool(found) == name.startswith("pos"), [r.message for r in found]


TOOL_HEAD = PROBE_HEAD + "from langchain_core.tools import tool\n"
TOOLS = {
    "pos1": "@tool\ndef t(a: str) -> str:\n    return a\n",
    "pos2": "@tool\ndef t(a: str) -> str:\n    return a\n\nagent = build(tools=[t])\n",
    "pos3": "@tool\ndef t(a: str) -> str:\n    return a\n\nfrom langchain.agents import create_agent\nagent = create_agent(m, tools=[t], middleware=[])\n",
    "neg1": "@probe.tool()\ndef t(a: str) -> str:\n    return a\n",
    "neg2": "@tool\ndef t(a: str) -> str:\n    return a\n\nprobe.declare('t', side_effecting=True)\n",
    "neg3": "@tool\ndef t(a: str) -> str:\n    return a\n\nfrom langchain.agents import create_agent\nagent = create_agent(m, tools=[t], middleware=[probe.langchain_middleware()])\n",
    "neg4": "@tool\ndef t(a: str) -> str:\n    return a\n\nt = probe.tool(t)\n",
    "neg5": "def plain(a):\n    return a\n",
    "neg6": "TOOLS = [t]\n@tool\ndef t(a: str) -> str:\n    return a\n\nfrom langchain.agents import create_agent\nagent = create_agent(m, tools=TOOLS, middleware=[probe.langchain_middleware()])\n",
}


@pytest.mark.parametrize("name", sorted(TOOLS))
def test_tools_not_wrapped(tmp_path: Path, name: str) -> None:
    found = [
        r
        for r in r1(scan_files(tmp_path, {"app.py": TOOL_HEAD + TOOLS[name]}))
        if "tool " in r.message
    ]
    assert bool(found) == name.startswith("pos"), [r.message for r in found]


def test_a_broken_copy_of_the_bench_app_is_flagged(tmp_path: Path) -> None:
    broken = BENCH_APP.replace("    middleware.append(probe.langchain_middleware())\n", "").replace(
        'probe.declare("delete_account", side_effecting=True)\n', ""
    )
    messages = [r.message for r in r1(scan_files(tmp_path, {"app.py": broken}))]
    assert any("create_agent" in m for m in messages)


def test_findings_carry_no_agent_tool_name(tmp_path: Path) -> None:
    """R1 is about coverage, not the tool's power: it must not appear as static evidence in a
    tool's linked row."""
    result = scan_files(tmp_path, {"app.py": TOOL_HEAD + TOOLS["pos1"]})
    assert r1(result)
    assert all(not r.agent_tools for r in r1(result))


# ---- review M2: repository-level, not per module --------------------------------------------


def test_a_client_wrapped_in_another_module_is_not_flagged(tmp_path: Path) -> None:
    files = {
        "c.py": "import openai\nclient = openai.OpenAI()\n",
        "m.py": PROBE_HEAD + "from c import client\nclient2 = probe.wrap_openai(client)\n",
    }
    assert r1(scan_files(tmp_path, files)) == []


def test_a_tool_covered_by_an_agent_in_another_module_is_not_flagged(tmp_path: Path) -> None:
    files = {
        "tools.py": "from langchain_core.tools import tool\n\n\n@tool\ndef t(a: str) -> str:\n    return a\n",
        "agent.py": PROBE_HEAD + "from langchain.agents import create_agent\nfrom tools import t\n"
        "a = create_agent(m, tools=[t], middleware=[probe.langchain_middleware()])\n",
    }
    assert r1(scan_files(tmp_path, files)) == []


def test_test_directories_are_not_read(tmp_path: Path) -> None:
    only_tests = {"tests/test_x.py": PROBE_HEAD + "import openai\nc = openai.OpenAI()\n"}
    assert r1(scan_files(tmp_path / "a", only_tests)) == []
    app = {"app.py": "import openai\nc = openai.OpenAI()\n", **only_tests}
    assert r1(scan_files(tmp_path / "b", app)) == []  # the probe import is only under tests/


@pytest.mark.control("svalinn.rules.r1_coverage.rule_r1", disabled=lambda *_a, **_k: [])
def test_r1_flags_all_three_kinds_together(tmp_path: Path) -> None:
    """Guard for the R1 control (T26): an unwrapped client, a bare create_agent and an unwrapped
    tool are each reported as LIKELY_FAILURE evidence."""
    source = (
        PROBE_HEAD + "import openai\nfrom langchain.agents import create_agent\n"
        "from langchain_core.tools import tool\nc = openai.OpenAI()\n\n\n@tool\n"
        "def t(a: str) -> str:\n    return a\n\n\nagent = create_agent(c, tools=[t])\n"
    )
    found = r1(scan_files(tmp_path, {"app.py": source}))
    assert len(found) == 3
    assert {record_status(r).value for r in found} == {"LIKELY_FAILURE"}
