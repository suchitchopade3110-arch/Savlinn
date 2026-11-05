"""M3-B step 2 (F6, M3.8): S4 approval detection is per tool. A gate counts for a tool only when
it is bound to that tool; every other execution-capable tool gets "approval not detected". The
repository-wide wording of M3-A is gone."""

from __future__ import annotations

from pathlib import Path

import pytest
from engine_support import scan_files

from svalinn.core.evidence import Evidence

TOOLS = """\
from langchain_core.tools import tool


@tool
def run_shell(cmd: str) -> str:
    return eval(cmd)


@tool
def run_python(code: str) -> str:
    return str(exec(code))
"""


def sc2(result: object) -> dict[str, Evidence]:
    records = [
        r
        for r in result.evidence.records  # type: ignore[attr-defined]
        if r.tool.rule_id == "S4" and r.subcontrol_id == "R12.sc2"
    ]
    return {r.agent_tools[0]: r for r in records if r.agent_tools}


def test_one_gated_and_one_ungated_tool(tmp_path: Path) -> None:
    gate = (
        "from langchain.agents.middleware import HumanInTheLoopMiddleware\n"
        "mw = HumanInTheLoopMiddleware(interrupt_on={'run_shell': True})\n"
    )
    got = sc2(scan_files(tmp_path, {"tools.py": TOOLS, "agent.py": gate}))
    assert got["run_shell"].polarity.value == "CONTROL_DETECTED"
    assert got["run_shell"].location and got["run_shell"].location.path == "agent.py"
    assert got["run_python"].polarity.value == "CONTROL_ABSENT"
    assert got["run_python"].kind.value == "STATIC_P"
    assert "approval not detected" in got["run_python"].message
    # the gate exists in the repository but is not bound to the second tool: said so
    assert "not bound to this tool" in got["run_python"].message


@pytest.mark.parametrize(
    ("form", "files"),
    [
        (
            "interrupt_on",
            {
                "agent.py": "create_agent(m, tools, middleware=[HumanInTheLoopMiddleware(interrupt_on={'run_shell': {'allowed_decisions': ['approve']}})])\n"
            },
        ),
        (
            "interrupt_on via a module-level dict",
            {
                "agent.py": "POLICY = {'run_shell': True}\nmw = HumanInTheLoopMiddleware(interrupt_on=POLICY)\n"
            },
        ),
        (
            "interrupt_before",
            {"agent.py": "graph = builder.compile(interrupt_before=['run_shell'])\n"},
        ),
        (
            "approval_gate(tool=)",
            {"agent.py": "ask = probe.approval_gate(human_check, tool='run_shell')\n"},
        ),
    ],
)
def test_each_gate_form_binds_to_the_named_tool(
    tmp_path: Path, form: str, files: dict[str, str]
) -> None:
    got = sc2(scan_files(tmp_path, {"tools.py": TOOLS, **files}))
    assert got["run_shell"].polarity.value == "CONTROL_DETECTED", form
    assert got["run_python"].polarity.value == "CONTROL_ABSENT", form


def test_approval_gate_wrapping_the_call_path_inside_the_tool(tmp_path: Path) -> None:
    source = """\
from langchain_core.tools import tool

ask = probe.approval_gate(human_check)


@tool
def run_shell(cmd: str) -> str:
    if not ask(cmd):
        return "declined"
    return eval(cmd)


@tool
def run_python(code: str) -> str:
    return str(exec(code))
"""
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_DETECTED"
    assert got["run_python"].polarity.value == "CONTROL_ABSENT"


def test_langgraph_interrupt_inside_a_tool_binds_to_that_tool(tmp_path: Path) -> None:
    source = TOOLS.replace(
        "    return eval(cmd)",
        "    interrupt('ok?')\n    return eval(cmd)",
        1,
    ).replace(
        "from langchain_core.tools import tool",
        "from langchain_core.tools import tool\nfrom langgraph.types import interrupt",
    )
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_DETECTED"
    assert got["run_python"].polarity.value == "CONTROL_ABSENT"


def test_a_gate_naming_another_tool_or_a_generic_node_binds_nothing(tmp_path: Path) -> None:
    gate = "g = b.compile(interrupt_before=['tools'])\nmw = HumanInTheLoopMiddleware(interrupt_on={'send_email': True})\n"
    got = sc2(scan_files(tmp_path, {"tools.py": TOOLS, "agent.py": gate}))
    assert {t: r.polarity.value for t, r in got.items()} == {
        "run_shell": "CONTROL_ABSENT",
        "run_python": "CONTROL_ABSENT",
    }


def test_gates_in_test_directories_do_not_count(tmp_path: Path) -> None:
    gate = "mw = HumanInTheLoopMiddleware(interrupt_on={'run_shell': True})\n"
    got = sc2(scan_files(tmp_path, {"tools.py": TOOLS, "tests/test_agent.py": gate}))
    assert got["run_shell"].polarity.value == "CONTROL_ABSENT"


def test_named_tool_decorators_use_the_agent_visible_name(tmp_path: Path) -> None:
    source = "from langchain_core.tools import tool\n\n\n@tool('delete-account')\ndef f(a: str) -> str:\n    return eval(a)\n"
    gate = "mw = HumanInTheLoopMiddleware(interrupt_on={'delete-account': True})\n"
    got = sc2(scan_files(tmp_path, {"tools.py": source, "agent.py": gate}))
    assert list(got) == ["delete-account"]
    assert got["delete-account"].polarity.value == "CONTROL_DETECTED"


def test_class_tools_use_their_default_names(tmp_path: Path) -> None:
    gate = "mw = HumanInTheLoopMiddleware(interrupt_on={'terminal': True})\n"
    got = sc2(
        scan_files(
            tmp_path,
            {
                "tools.py": "from langchain_community.tools import ShellTool\nt = ShellTool()\n",
                "agent.py": gate,
            },
        )
    )
    assert got["terminal"].polarity.value == "CONTROL_DETECTED"


def test_the_repository_wide_limit_text_is_gone(tmp_path: Path) -> None:
    gate = "mw = HumanInTheLoopMiddleware(interrupt_on={'run_shell': True})\n"
    result = scan_files(tmp_path, {"tools.py": TOOLS, "agent.py": gate})
    messages = " ".join(r.message for r in result.evidence.records if r.tool.rule_id == "S4")
    assert "repository-wide" not in messages and "not per tool" not in messages


# ---- review M1: gates that do not gate ------------------------------------------------------


@pytest.mark.parametrize(
    "gate",
    [
        "mw = HumanInTheLoopMiddleware(interrupt_on={'run_shell': False})\n",  # False: no interrupt
        "x = other_function(interrupt_on={'run_shell': True})\n",  # not a gate host
        "x = other_function(interrupt_before=['run_shell'])\n",
    ],
)
def test_gates_that_do_not_gate_bind_nothing(tmp_path: Path, gate: str) -> None:
    got = sc2(scan_files(tmp_path, {"tools.py": TOOLS, "agent.py": gate}))
    assert got["run_shell"].polarity.value == "CONTROL_ABSENT"


@pytest.mark.parametrize(
    "body",
    [
        "    r = eval(cmd)\n    interrupt('ok?')\n    return r\n",  # the gate comes after the call
        "    if False:\n        interrupt('ok?')\n    return eval(cmd)\n",  # a dead branch
    ],
)
def test_an_approval_after_the_call_or_in_a_dead_branch_does_not_count(
    tmp_path: Path, body: str
) -> None:
    source = (
        "from langchain_core.tools import tool\nfrom langgraph.types import interrupt\n\n\n"
        f"@tool\ndef run_shell(cmd: str) -> str:\n{body}"
    )
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_ABSENT"


@pytest.mark.control("svalinn.rules.python_rules.rule_s4", disabled=lambda *_a, **_k: [])
def test_s4_reports_gated_and_ungated_tools_separately(tmp_path: Path) -> None:
    gate = "mw = HumanInTheLoopMiddleware(interrupt_on={'run_shell': True})\n"
    got = sc2(scan_files(tmp_path, {"tools.py": TOOLS, "agent.py": gate}))
    assert {t: r.polarity.value for t, r in got.items()} == {
        "run_shell": "CONTROL_DETECTED",
        "run_python": "CONTROL_ABSENT",
    }


def test_deep_agents_interrupt_on_binds(tmp_path: Path) -> None:
    gate = "a = create_deep_agent(tools=[run_shell], interrupt_on={'run_shell': True})\n"
    got = sc2(scan_files(tmp_path, {"tools.py": TOOLS, "agent.py": gate}))
    assert got["run_shell"].polarity.value == "CONTROL_DETECTED"


def test_a_gate_in_the_if_test_that_guards_the_call_counts(tmp_path: Path) -> None:
    source = (
        "from langchain_core.tools import tool\nfrom langgraph.types import interrupt\n\n\n"
        "@tool\ndef run_shell(cmd: str) -> str:\n    if interrupt('ok?') == 'yes':\n"
        "        return eval(cmd)\n    return 'no'\n"
    )
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_DETECTED"


def test_a_gate_in_a_nested_function_that_is_never_called_does_not_count(tmp_path: Path) -> None:
    source = (
        "from langchain_core.tools import tool\nfrom langgraph.types import interrupt\n\n\n"
        "@tool\ndef run_shell(cmd: str) -> str:\n    def never():\n        interrupt('ok?')\n"
        "    return eval(cmd)\n"
    )
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_ABSENT"


@pytest.mark.parametrize(
    "test",
    [
        "eval(cmd) and interrupt('ok?')",  # the dangerous call runs first
        "flag or interrupt('ok?')",  # the gate is skipped when flag is true
        "(interrupt('ok?') if flag else True)",  # only one branch gates
    ],
)
def test_short_circuited_or_late_gates_in_an_if_test_do_not_count(
    tmp_path: Path, test: str
) -> None:
    source = (
        "from langchain_core.tools import tool\nfrom langgraph.types import interrupt\n\n\n"
        f"@tool\ndef run_shell(cmd: str, flag: bool = False) -> str:\n    if {test}:\n"
        "        return eval(cmd)\n    return 'no'\n"
    )
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_ABSENT"


def test_a_dangerous_call_in_a_class_body_is_not_skipped(tmp_path: Path) -> None:
    source = (
        "from langchain_core.tools import tool\nfrom langgraph.types import interrupt\n\n\n"
        "@tool\ndef run_shell(cmd: str) -> str:\n    class _:\n        y = eval(cmd)\n"
        "    interrupt('ok?')\n    return 'x'\n"
    )
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_ABSENT"


def test_a_with_block_whose_context_manager_is_the_gate_counts(tmp_path: Path) -> None:
    source = (
        "from langchain_core.tools import tool\n\n\n@tool\ndef run_shell(cmd: str) -> str:\n"
        "    with require_approval(cmd):\n        return eval(cmd)\n"
    )
    got = sc2(scan_files(tmp_path, {"tools.py": source}))
    assert got["run_shell"].polarity.value == "CONTROL_DETECTED"
