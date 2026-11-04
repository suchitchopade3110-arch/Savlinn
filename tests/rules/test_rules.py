"""E7: rules S1a, S1b, S2, S3, S4, SX -- at least five positive and five negative fixtures each,
fix text, file:line, and a fingerprint that survives a line shift."""

from __future__ import annotations

from pathlib import Path

import pytest
from engine_support import TOOLS_BIN, rule_hits, scan_files
from factories import STUB_REGISTER

from svalinn.core.register import load_register
from svalinn.core.report import build_report

DIGEST = "sha256:" + "a" * 64
REV = "0123456789abcdef0123456789abcdef01234567"
needs_semgrep = pytest.mark.skipif(
    not (TOOLS_BIN / "semgrep").exists(), reason="run make install-tools"
)


def hits_by_file(result: object, rule: str) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    for path, line, severity in rule_hits(result, rule):  # type: ignore[arg-type]
        out.setdefault(path, []).append((line, severity))
    return out


def check(
    files: dict[str, str], rule: str, tmp_path: Path, tools: bool = False
) -> dict[str, list[tuple[int, str]]]:
    got = hits_by_file(scan_files(tmp_path, files, tools=tools), rule)
    positives = {p for p in files if p.startswith("pos")}
    negatives = {p for p in files if p.startswith("neg")}
    assert set(got) & negatives == set(), f"false positives: {sorted(set(got) & negatives)}"
    assert positives <= set(got), f"missed: {sorted(positives - set(got))}"
    return got


def mcp(command: str, args: list[str]) -> str:
    import json

    return json.dumps({"mcpServers": {"srv": {"command": command, "args": args}}}, indent=2)


S1A = {
    "pos1/.mcp.json": mcp("npx", ["-y", "@modelcontextprotocol/server-filesystem"]),
    "pos2/.mcp.json": mcp("npx", ["-y", "some-server@latest"]),
    "pos3/mcp.json": mcp("uvx", ["mcp-server-git"]),
    "pos4/mcp.json": mcp("docker", ["run", "-i", "--rm", "ghcr.io/org/server:1.0"]),
    "pos5/mcp.yaml": "mcp_servers:\n  srv:\n    command: npx\n    args: ['-y', 'pkg@^1.2.3']\n",
    "pos6/agent.py": "client = MultiServerMCPClient({'fs': {'command': 'npx', 'args': ['-y', 'server-fs'], 'transport': 'stdio'}})\n",
    "pos7/mcp.json": mcp("pipx", ["run", "mcp-tool"]),
    "pos8/mcp.json": mcp("npx", ["-y", "@scope/pkg"]),
    "neg1/.mcp.json": mcp("npx", ["-y", "@modelcontextprotocol/server-filesystem@2025.1.2"]),
    "neg2/.mcp.json": mcp("uvx", ["mcp-server-git==0.6.2"]),
    "neg3/mcp.json": mcp("docker", ["run", "-i", "--rm", f"ghcr.io/org/server@{DIGEST}"]),
    "neg4/mcp.json": mcp("python", ["-m", "my_server"]),
    "neg5/mcp.json": mcp("node", ["server.js"]),
    "neg6/mcp.json": mcp("uvx", ["--from", "mcp-tool==1.0.0", "mcp-tool"]),
    "neg7/other.json": '{"command": "npx", "args": ["pkg"]}',
    "tests/mcp.json": mcp("npx", ["unpinned-in-tests"]),
}


def test_s1a_unpinned_mcp_launch_specs(tmp_path: Path) -> None:
    got = check(S1A, "S1a", tmp_path)
    assert "tests/mcp.json" not in got
    assert all(sev == "error" for hits in got.values() for _l, sev in hits)


S1B = {
    "pos1/mcp.json": '{"mcpServers": {"w": {"url": "http://example.com/mcp"}}}',
    "pos2/mcp.json": '{"mcpServers": {"w": {"url": "http://10.0.0.5:8000/sse"}}}',
    "pos3/mcp.json": '{"mcpServers": {"w": {"serverUrl": "http://mcp.internal.example/sse"}}}',
    "pos4/mcp.yaml": "mcp_servers:\n  w:\n    url: http://tools.example.org:8080/mcp\n",
    "pos5/agent.py": "c = MultiServerMCPClient({'w': {'url': 'http://api.example.net/mcp', 'transport': 'sse'}})\n",
    "pos6/mcp.json": '{"servers": {"w": {"url": "HTTP://Remote.Example.com/mcp"}}}',
    "neg1/mcp.json": '{"mcpServers": {"w": {"url": "https://example.com/mcp"}}}',
    "neg2/mcp.json": '{"mcpServers": {"w": {"url": "http://localhost:3000/mcp"}}}',
    "neg3/mcp.json": '{"mcpServers": {"w": {"url": "http://127.0.0.1:8080/mcp"}}}',
    "neg4/mcp.json": '{"mcpServers": {"w": {"url": "http://[::1]:9000/mcp"}}}',
    "neg5/mcp.json": '{"mcpServers": {"w": {"command": "python", "args": ["s.py"]}}}',
    "tests/mcp.json": '{"mcpServers": {"w": {"url": "http://example.com/mcp"}}}',
}


def test_s1b_non_local_http_mcp(tmp_path: Path) -> None:
    got = check(S1B, "S1b", tmp_path)
    assert "tests/mcp.json" not in got
    assert all(sev == "warning" for hits in got.values() for _l, sev in hits)


S2 = {
    "pos1/a.py": "m = AutoModel.from_pretrained('x', trust_remote_code=True)\n",
    "pos2/a.py": "m = AutoModel.from_pretrained('x', trust_remote_code=True, revision='main')\n",
    "pos3/a.py": "m = AutoModel.from_pretrained('x', trust_remote_code=True, revision='abc123')\n",
    "pos4/a.py": "db = FAISS.load_local('idx', emb, allow_dangerous_deserialization=True)\n",
    "pos5/a.py": "t = AutoTokenizer.from_pretrained('x', trust_remote_code=True)\nx = 1\n",
    "pos6/n.ipynb": '{"cells": [{"cell_type": "code", "source": ["m = AutoModel.from_pretrained(\'x\', trust_remote_code=True)\\n"], "outputs": []}], "nbformat": 4}',
    "neg1/a.py": "m = AutoModel.from_pretrained('x', trust_remote_code=False)\n",
    "neg2/a.py": "m = AutoModel.from_pretrained('x')\n",
    "neg3/a.py": "flag = get()\nm = AutoModel.from_pretrained('x', trust_remote_code=flag)\n",
    "neg4/a.py": "db = FAISS.load_local('idx', emb, allow_dangerous_deserialization=False)\n",
    "neg5/a.py": "# trust_remote_code=True is dangerous\ns = 'allow_dangerous_deserialization=True'\n",
}


def test_s2_remote_code_and_dangerous_deserialization(tmp_path: Path) -> None:
    got = check(S2, "S2", tmp_path)
    assert got["pos1/a.py"] == [(1, "error")]
    assert (
        got["pos6/n.ipynb"][0][1] == "error"
    )  # notebooks are parsed (lines refer to the joined code cells)
    pinned = scan_files(
        tmp_path / "p",
        {"a.py": f"m = AutoModel.from_pretrained('x', trust_remote_code=True, revision='{REV}')\n"},
    )
    assert hits_by_file(pinned, "S2")["a.py"] == [(1, "warning")]  # downgraded, not dropped


S3 = {
    "pos1.py": "import subprocess\ndef f(c):\n    r = c.chat.completions.create(model='m', messages=[])\n    subprocess.run(r.choices[0].message.content, shell=True)\n",
    "pos2.py": "def f(c):\n    r = c.chat.completions.create(model='m', messages=[])\n    return eval(r.choices[0].message.content)\n",
    "pos3.py": "def f(c):\n    r = c.responses.create(model='m', input='x')\n    exec(r.output_text)\n",
    "pos4.py": "import os\ndef f(c):\n    r = c.chat.completions.create(model='m', messages=[])\n    os.system(r.choices[0].message.content)\n",
    "pos5.py": "def f(c, cur):\n    r = c.chat.completions.create(model='m', messages=[])\n    q = 'select * from t where a=' + r.choices[0].message.content\n    cur.execute(q)\n",
    "pos6.py": "import subprocess\ndef f(model, p):\n    out = model.invoke(p)\n    subprocess.Popen(out.content, shell=True)\n",
    "pos7.py": "def f(c):\n    m = c.messages.create(model='m', max_tokens=5, messages=[])\n    eval(m.content[0].text)\n",
    "neg1.py": "def f(c):\n    r = c.chat.completions.create(model='m', messages=[])\n    print(r.choices[0].message.content)\n",
    "neg2.py": "import subprocess, shlex\ndef f(c):\n    r = c.chat.completions.create(model='m', messages=[])\n    subprocess.run(['echo', shlex.quote(r.choices[0].message.content)])\n",
    "neg3.py": "def f(c, cur):\n    r = c.chat.completions.create(model='m', messages=[])\n    cur.execute('select * from t where a=%s', (int(r.choices[0].message.content),))\n",
    "neg4.py": "import subprocess\ndef f(c):\n    c.chat.completions.create(model='m', messages=[])\n    subprocess.run(['ls', '-l'])\n",
    "neg5.py": "def f():\n    return eval('1 + 1')\n",
    "neg6.py": "import subprocess\ndef get(c):\n    return c.chat.completions.create(model='m', messages=[]).choices[0].message.content\ndef use(c):\n    subprocess.run(get(c), shell=True)\n",
}


@needs_semgrep
def test_s3_llm_output_to_sink_within_one_function(tmp_path: Path) -> None:
    result = scan_files(tmp_path, S3, tools=True)
    got = hits_by_file(result, "S3")
    assert {p for p in S3 if p.startswith("pos")} <= set(got), sorted(got)
    assert not {p for p in got if p.startswith("neg")}, sorted(got)  # incl. the cross-function case
    record = next(r for r in result.evidence.records if r.tool.rule_id == "S3")
    assert "cross-function flows are not" in record.message and "Fix:" in record.message


S4_TOOLS = {
    "pos1/a.py": "from langchain_community.tools import ShellTool\ntool = ShellTool()\n",
    "pos2/a.py": "from langchain_experimental.tools import PythonREPLTool\nt = PythonREPLTool()\n",
    "pos3/a.py": "tk = FileManagementToolkit(root_dir='/')\n",
    "pos4/a.py": "a = Agent(role='x', allow_code_execution=True)\n",
    "pos5/a.py": "u = UserProxyAgent('u', code_execution_config={'work_dir': 'w', 'use_docker': False})\n",
    "pos6/a.py": "import subprocess\nfrom langchain_core.tools import tool\n@tool\ndef run(cmd: str) -> str:\n    return subprocess.check_output(cmd, shell=True)\n",
    "pos7/a.py": "from langchain_core.tools import tool\n@tool\ndef calc(expr: str) -> str:\n    return str(eval(expr))\n",
    "pos8/a.py": "t = PythonAstREPLTool()\n",
    "neg1/a.py": "from langchain_core.tools import tool\n@tool\ndef add(a: int, b: int) -> int:\n    return a + b\n",
    "neg2/a.py": "import subprocess\ndef helper():\n    subprocess.run(['ls'])\n",
    "neg3/a.py": "s = 'ShellTool PythonREPLTool allow_code_execution=True'\n",
    "neg4/a.py": "u = UserProxyAgent('u', code_execution_config={'use_docker': True})\n",
    "neg5/a.py": "a = Agent(role='x', allow_code_execution=False)\n",
    "neg6/a.py": "def plain(x):\n    return eval(x)\n",
}


def test_s4_execution_capable_tools_without_approval(tmp_path: Path) -> None:
    result = scan_files(tmp_path, S4_TOOLS)
    sc1 = {
        r.location.path: r
        for r in result.evidence.records
        if r.tool.rule_id == "S4" and r.subcontrol_id == "R12.sc1" and r.location
    }
    assert {p for p in S4_TOOLS if p.startswith("pos")} <= set(sc1)
    assert not {p for p in sc1 if p.startswith("neg")}
    assert all(r.kind.value == "STATIC_H" and r.severity.value == "error" for r in sc1.values())


def test_s4_gate_absence_is_static_p_approval_not_detected(tmp_path: Path) -> None:
    result = scan_files(tmp_path, {"a.py": "t = ShellTool()\n"})
    (gate,) = [
        r
        for r in result.evidence.records
        if r.tool.rule_id == "S4" and r.subcontrol_id == "R12.sc2"
    ]
    assert gate.kind.value == "STATIC_P" and gate.polarity.value == "CONTROL_ABSENT"
    assert "approval not detected" in gate.message


@pytest.mark.parametrize(
    "gate",
    [
        "from langchain.agents.middleware import HumanInTheLoopMiddleware\nmw = HumanInTheLoopMiddleware(interrupt_on={'shell': True})\n",
        "agent = create_agent(m, tools, interrupt_on={'shell': True})\n",
        "from svalinn_probe import Probe\nask = probe.approval_gate(human_check)\n",
        "def require_approval(name):\n    return False\n\n\nrequire_approval('shell')\n",
        "from langgraph.types import interrupt\nx = interrupt('ok?')\n",
    ],
)
def test_s4_a_detected_gate_is_control_detected(tmp_path: Path, gate: str) -> None:
    result = scan_files(tmp_path, {"a.py": "t = ShellTool()\n", "gate.py": gate})
    (sc2,) = [
        r
        for r in result.evidence.records
        if r.tool.rule_id == "S4" and r.subcontrol_id == "R12.sc2"
    ]
    assert sc2.polarity.value == "CONTROL_DETECTED" and sc2.kind.value == "STATIC_H"


SX = {
    "pos1/.env.production": "SVALINN_TEST_MODE=1\nAPP_ENV=production\n",
    "pos2/docker-compose.prod.yml": "services:\n  app:\n    environment:\n      - SVALINN_TEST_MODE=1\n",
    "pos3/values-prod.yaml": 'env:\n  SVALINN_TEST_MODE: "1"\n',
    "pos4/Dockerfile": "FROM python:3.12\nENV APP_ENV=production\nENV SVALINN_TEST_MODE=1\n",
    "pos5/.github/workflows/deploy.yml": "env:\n  SVALINN_TEST_MODE: 1\n",
    "pos6/k8s.yaml": "env:\n  - name: ENVIRONMENT\n    value: production\n  - name: SVALINN_TEST_MODE\n    value: '1'\n",
    "neg1/.env.test": "SVALINN_TEST_MODE=1\nAPP_ENV=test\n",
    "neg2/.env.development": "SVALINN_TEST_MODE=1\n",
    "neg3/.env.production": "APP_ENV=production\nLOG=info\n",
    "neg4/.env.production": "SVALINN_TEST_MODE=0\nAPP_ENV=production\n",
    "neg5/Dockerfile": "FROM python:3.12\nENV SVALINN_TEST_MODE=1\n",
    "tests/.env.production": "SVALINN_TEST_MODE=1\nAPP_ENV=production\n",
}


def test_sx_test_mode_in_production_config(tmp_path: Path) -> None:
    got = check(SX, "SX", tmp_path)
    assert "tests/.env.production" not in got
    result = scan_files(tmp_path / "e", {".env.production": "SVALINN_TEST_MODE=1\n"})
    (record,) = [r for r in result.evidence.records if r.tool.rule_id == "SX"]
    assert record.kind.value == "POLICY_H" and record.severity.value == "error"
    assert "Fix:" in record.message


@pytest.mark.parametrize("rule", ["S1a", "S1b", "S2", "S4", "SX"])
def test_every_finding_has_file_line_fix_text_and_risk_ids(tmp_path: Path, rule: str) -> None:
    source = {**S1A, **S1B, **S2, **S4_TOOLS, **SX}
    result = scan_files(tmp_path, {k.replace("/", "__", 0): v for k, v in source.items()})
    records = [r for r in result.evidence.records if r.tool.rule_id == rule]
    assert records
    register = load_register(STUB_REGISTER)
    valid = {s for risk in register.risks for s in register.subcontrol_ids(risk.id)}
    for r in records:
        assert r.location is not None and r.location.line and r.location.path
        assert "Fix:" in r.message
        assert r.subcontrol_id in valid and r.risk_id == r.subcontrol_id.split(".")[0]


def test_the_fingerprint_survives_a_line_shift(tmp_path: Path) -> None:
    body = "m = AutoModel.from_pretrained('x', trust_remote_code=True)\n"
    first = build_report(
        load_register(STUB_REGISTER), [scan_files(tmp_path / "a", {"a.py": body}).evidence]
    )
    shifted = build_report(
        load_register(STUB_REGISTER),
        [scan_files(tmp_path / "b", {"a.py": "import os\n\n\n\n" + body}).evidence],
    )
    fp = lambda rep: {f.fingerprint for f in rep.findings}  # noqa: E731
    assert fp(first) and fp(first) == fp(shifted)
    assert first.findings[0].line != shifted.findings[0].line
