"""M3-B step 1 (F10): the call and keyword forms M3-A's review found S4 and S2 missing.

S4: ``getattr(module, "name")(...)``, ``__import__("os").system(...)`` and
``importlib.import_module`` forms of the dangerous functions inside an agent tool.
S2: ``**{"trust_remote_code": True}``, ``**dict(...)``, ``**kw`` bound once to such a dict, and
truthy constants other than ``True``. Each form has positive and negative fixtures.
"""

from __future__ import annotations

from pathlib import Path

from engine_support import rule_hits, scan_files

TOOL = "from langchain_core.tools import tool\n\n\n@tool\ndef run(cmd: str) -> str:\n    {body}\n"
HEAD = "import os\nimport subprocess\nimport builtins\nimport importlib\n"


def tool(body: str) -> str:
    return HEAD + TOOL.format(body=body)


S4_MISSES = {
    "pos1/a.py": tool("return getattr(os, 'system')(cmd)"),
    "pos2/a.py": tool("return __import__('os').system(cmd)"),
    "pos3/a.py": tool("return __import__('subprocess').run(cmd, shell=True)"),
    "pos4/a.py": tool("return getattr(subprocess, 'check_output')(cmd, shell=True)"),
    "pos5/a.py": tool("return getattr(builtins, 'eval')(cmd)"),
    "pos6/a.py": tool("return getattr(__import__('os'), 'popen')(cmd)"),
    "pos7/a.py": tool("return importlib.import_module('os').system(cmd)"),
    "pos8/a.py": tool("name = cmd.split()[0]\n    return getattr(os, name)(cmd)"),
    "pos9/a.py": "from os import system as s\nfrom langchain_core.tools import tool\n\n\n@tool\ndef run(c: str) -> str:\n    return getattr(__import__('builtins'), 'exec')(c)\n",
    "neg1/a.py": tool("return getattr(os, 'getcwd')()"),
    "neg2/a.py": tool("return __import__('json').dumps(cmd)"),
    "neg3/a.py": tool("return getattr(cmd, 'upper')()"),
    "neg4/a.py": tool("return importlib.import_module('json').dumps(cmd)"),
    # not inside a tool: S4 only reads agent tools
    "neg5/a.py": HEAD + "def helper(c):\n    return getattr(os, 'system')(c)\n",
    "neg6/a.py": tool("return getattr(os.path, 'join')(cmd, 'x')"),
    "neg7/a.py": tool("return str(__import__('math').sqrt(2))"),
}


def test_s4_catches_getattr_and_import_forms(tmp_path: Path) -> None:
    result = scan_files(tmp_path, S4_MISSES)
    sc1 = {
        path
        for path, _line, _sev in rule_hits(result, "S4")
        if any(
            r.subcontrol_id == "R12.sc1" and r.location and r.location.path == path
            for r in result.evidence.records
            if r.tool.rule_id == "S4"
        )
    }
    positives = {p for p in S4_MISSES if p.startswith("pos")}
    negatives = {p for p in S4_MISSES if p.startswith("neg")}
    assert positives <= sc1, f"missed: {sorted(positives - sc1)}"
    assert not sc1 & negatives, f"false positives: {sorted(sc1 & negatives)}"


def test_s4_dynamic_attribute_message_is_honest(tmp_path: Path) -> None:
    result = scan_files(tmp_path, {"a.py": S4_MISSES["pos8/a.py"]})
    (record,) = [
        r
        for r in result.evidence.records
        if r.tool.rule_id == "S4" and r.subcontrol_id == "R12.sc1"
    ]
    assert "chosen at run time" in record.message
    assert record.agent_tools == ("run",)


def model(args: str) -> str:
    return f"from transformers import AutoModel\n\nAutoModel.from_pretrained('x', {args})\n"


S2_MISSES = {
    "pos1/a.py": model("**{'trust_remote_code': True}"),
    "pos2/a.py": model("trust_remote_code=1"),
    "pos3/a.py": model("trust_remote_code='yes'"),
    "pos4/a.py": model("**dict(trust_remote_code=True)"),
    "pos5/a.py": "from transformers import AutoModel\n\nopts = {'trust_remote_code': True}\nAutoModel.from_pretrained('x', **opts)\n",
    "pos6/a.py": model("trust_remote_code=-1"),
    "pos7/a.py": model("trust_remote_code=[1]"),
    "pos8/a.py": model("trust_remote_code=not False"),
    "pos9/a.py": "from langchain_community.vectorstores import FAISS\n\nFAISS.load_local('p', e, allow_dangerous_deserialization=1)\n",
    "neg1/a.py": model("**{'trust_remote_code': False}"),
    "neg2/a.py": model("trust_remote_code=0"),
    "neg3/a.py": model("trust_remote_code=''"),
    "neg4/a.py": model("trust_remote_code=None"),
    "neg5/a.py": model("trust_remote_code=[]"),
    "neg6/a.py": model("**{'revision': 'main'}"),
    # a name bound twice is ambiguous: not guessed at
    "neg7/a.py": "from transformers import AutoModel\n\nopts = {'trust_remote_code': True}\nopts = {}\nAutoModel.from_pretrained('x', **opts)\n",
    "neg8/a.py": model("trust_remote_code=not True"),
}


def test_s2_catches_dict_and_truthy_forms(tmp_path: Path) -> None:
    result = scan_files(tmp_path, S2_MISSES)
    hit = {path for path, _l, _s in rule_hits(result, "S2")}
    positives = {p for p in S2_MISSES if p.startswith("pos")}
    negatives = {p for p in S2_MISSES if p.startswith("neg")}
    assert positives <= hit, f"missed: {sorted(positives - hit)}"
    assert not hit & negatives, f"false positives: {sorted(hit & negatives)}"
