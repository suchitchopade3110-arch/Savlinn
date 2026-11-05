"""M4.3 mutation recall (PREREGISTRATION §7): `make eval-mutation`.

    python scripts/eval_mutation.py           # build mutants, scan them in the scanner image, write results
    python scripts/eval_mutation.py --check   # recompute recall from the committed results

Operators insert **true instances** of each rule's pattern in several syntactic forms. They are
written from the rule definitions in ARCHITECTURE §4 / REQUIREMENTS F6 (the forms the definition
names, plus the forms fixed in M3-B), not from the rules' code. Python forms (S2, S3, S4) are
appended to seeded held-out Python files from the scanned repositories; S1a mutants are standalone
MCP configuration files (the rule reads configuration, and a "mcpServers" key in an arbitrary host
file would not be an MCP config): this is a stated deviation from "into held-out files".

A mutant counts as *caught* when the engine reports an eligible finding of the rule at the inserted
lines. Negative controls (benign look-alikes that must NOT be flagged) check that the harness cannot
pass by flagging everything. Misses are listed by form and **never patched during M4**.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import eval_corpus
import eval_scan
from eval_common import ROOT, seeded_key
from eval_evidence import eligible

OUT = ROOT / "eval" / "mutation"
HOSTS_PER_FORM = 3
MAX_HOST_BYTES = 50_000
BAR = 0.90
TEST_PARTS = {"test", "tests", "__tests__", "testing", "e2e", "docs", "doc", "examples", "example"}
SKIP_PARTS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    "venv",
    ".venv",
    "site-packages",
}
SHADOWED = re.compile(
    r"^\s*(?:def|class)\s+(?:tool|ShellTool|PythonREPLTool|FileManagementToolkit|Agent|UserProxyAgent|OpenAI|client|llm|pipeline|AutoModel)\b|^(?:tool|client|llm|os|subprocess|importlib|builtins)\s*=",
    re.M,
)


@dataclass(frozen=True)
class Operator:
    id: str
    rule: str  # S1a | S2 | S4 | S3
    form: str  # what this syntactic form is
    kind: str  # py | config
    snippet: str  # python text appended to a host, or the config file content
    config_path: str = ""  # config forms: where the file is placed
    expect: bool = True  # False = negative control (must not be flagged)
    group: str = "same-function"  # S3: same-function | cross-function
    outside_definition: bool = False  # the form is not named by the written definition


def py(id_: str, rule: str, form: str, snippet: str, **kw: Any) -> Operator:
    return Operator(id_, rule, form, "py", snippet.strip("\n") + "\n", **kw)


def cfg(id_: str, rule: str, form: str, path: str, text: str, **kw: Any) -> Operator:
    return Operator(id_, rule, form, "config", text.strip("\n") + "\n", config_path=path, **kw)


def mcp_json(name: str, command: str, args: list[str], key: str = "mcpServers") -> str:
    return json.dumps({key: {name: {"command": command, "args": args}}}, indent=2)


TOOL = 'from langchain_core.tools import tool\n\n\n@tool\ndef run_command(cmd: str) -> str:\n    """Run it."""\n    {body}\n'
TOOL_IMPORTS = "import os\nimport subprocess\nimport builtins\nimport importlib\n"


def tool(body: str, imports: str = TOOL_IMPORTS) -> str:
    return imports + "\n" + TOOL.format(body=body)


OPERATORS: list[Operator] = [
    # ---- S1a: MCP launch spec unpinned (npx without @x.y.z or @latest; uvx without ==; docker without @sha256) ----
    cfg(
        "npx-no-version",
        "S1a",
        "npx, package without a version",
        ".mcp.json",
        mcp_json("fs", "npx", ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]),
    ),
    cfg(
        "npx-latest",
        "S1a",
        "npx, @latest",
        "mcp.json",
        mcp_json("search", "npx", ["-y", "brave-search-mcp@latest"]),
    ),
    cfg(
        "npx-range",
        "S1a",
        "npx, a range instead of an exact version",
        ".cursor/mcp.json",
        mcp_json("gh", "npx", ["-y", "@scope/github-mcp@^1.2.0"]),
    ),
    cfg(
        "npx-partial",
        "S1a",
        "npx, a partial version (1.2)",
        ".vscode/mcp.json",
        mcp_json("pg", "npx", ["-y", "postgres-mcp@1.2"], key="servers"),
    ),
    cfg(
        "npx-cmd-wrapper",
        "S1a",
        "npx behind cmd /c (Windows)",
        "claude_desktop_config.json",
        mcp_json("fs", "cmd", ["/c", "npx", "-y", "some-mcp-server"]),
    ),
    cfg(
        "uvx-no-pin",
        "S1a",
        "uvx, no ==",
        ".mcp.json",
        mcp_json("fetch", "uvx", ["mcp-server-fetch"]),
    ),
    cfg(
        "uvx-range",
        "S1a",
        "uvx, >= instead of ==",
        ".roo/mcp.json",
        mcp_json("time", "uvx", ["mcp-server-time>=1.0"]),
    ),
    cfg(
        "uvx-from",
        "S1a",
        "uvx --from <spec> without ==",
        "mcp_config.json",
        mcp_json(
            "git",
            "uvx",
            ["--from", "git+https://git.example.invalid/org/mcp-server-git", "mcp-server-git"],
        ),
    ),
    cfg(
        "docker-no-digest",
        "S1a",
        "docker run, image without a digest",
        ".mcp.json",
        mcp_json("fetch", "docker", ["run", "-i", "--rm", "mcp/fetch"]),
    ),
    cfg(
        "docker-latest",
        "S1a",
        "docker run, :latest tag only",
        "mcp.json",
        mcp_json(
            "gh",
            "docker",
            ["run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/org/github-mcp:latest"],
        ),
    ),
    cfg(
        "yaml-list",
        "S1a",
        "YAML, list-style mcpServers",
        ".continue/config.yaml",
        "name: assistant\nversion: 1.0.0\nmcpServers:\n  - name: fetch\n    command: uvx\n    args:\n      - mcp-server-fetch\n",
    ),
    cfg(
        "yaml-mapping",
        "S1a",
        "YAML, mapping-style mcp_servers",
        "mcp.yaml",
        'mcp_servers:\n  files:\n    command: npx\n    args: ["-y", "@modelcontextprotocol/server-filesystem"]\n',
    ),
    cfg(
        "toml-table",
        "S1a",
        "TOML, [mcp_servers.x] table",
        ".codex/config.toml",
        '[mcp_servers.fetch]\ncommand = "uvx"\nargs = ["mcp-server-fetch"]\n',
    ),
    cfg(
        "toml-npx",
        "S1a",
        "TOML, npx",
        "config.toml",
        '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs-mcp-server"]\n',
    ),
    py(
        "py-stdio-params",
        "S1a",
        "Python client, StdioServerParameters(command=npx)",
        'from mcp import StdioServerParameters\n\nparams = StdioServerParameters(command="npx", args=["-y", "@modelcontextprotocol/server-everything"])\n',
        outside_definition=True,
    ),
    cfg(
        "npx-yes-flag",
        "S1a",
        "npx with --yes before an unpinned package",
        ".mcp.json",
        mcp_json("docs", "npx", ["--yes", "docs-mcp-server"]),
    ),
    cfg(
        "uvx-with-flag",
        "S1a",
        "uvx with --python before an unpinned package",
        ".mcp.json",
        mcp_json("time", "uvx", ["--python", "3.12", "mcp-server-time"]),
    ),
    # negative controls: properly pinned or not a launch spec
    cfg(
        "neg-npx-pinned",
        "S1a",
        "npx pinned to 1.2.3",
        ".mcp.json",
        mcp_json("fs", "npx", ["-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "/tmp"]),
        expect=False,
    ),
    cfg(
        "neg-uvx-pinned",
        "S1a",
        "uvx pinned with ==",
        ".mcp.json",
        mcp_json("fetch", "uvx", ["mcp-server-fetch==1.2.3"]),
        expect=False,
    ),
    cfg(
        "neg-docker-digest",
        "S1a",
        "docker image pinned by digest",
        ".mcp.json",
        mcp_json("fetch", "docker", ["run", "-i", "--rm", "mcp/fetch@sha256:" + "a" * 64]),
        expect=False,
    ),
    # ---- S2: trust_remote_code=True / allow_dangerous_deserialization=True ----
    py(
        "direct",
        "S2",
        "AutoModel.from_pretrained(..., trust_remote_code=True)",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained("org/model", trust_remote_code=True)\n',
    ),
    py(
        "variable-name",
        "S2",
        "tokenizer from a variable name",
        'from transformers import AutoTokenizer\n\nmodel_name = "org/model"\ntok = AutoTokenizer.from_pretrained(model_name, trust_remote_code=True)\n',
    ),
    py(
        "pipeline",
        "S2",
        "transformers.pipeline(...)",
        'from transformers import pipeline\n\npipe = pipeline("text-generation", model="org/model", trust_remote_code=True)\n',
    ),
    py(
        "kwargs-dict",
        "S2",
        "**kwargs bound to a dict literal (M3-B form)",
        'from transformers import AutoModel\n\nkw = {"trust_remote_code": True}\nmodel = AutoModel.from_pretrained("org/model", **kw)\n',
    ),
    py(
        "splat-literal",
        "S2",
        "**{...} inline (M3-B form)",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained("org/model", **{"trust_remote_code": True})\n',
    ),
    py(
        "splat-dict-call",
        "S2",
        "**dict(trust_remote_code=True) (M3-B form)",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained("org/model", **dict(trust_remote_code=True))\n',
    ),
    py(
        "truthy-one",
        "S2",
        "truthy constant trust_remote_code=1 (M3-B form)",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained("org/model", trust_remote_code=1)\n',
    ),
    py(
        "revision-pinned",
        "S2",
        "with revision pinned to a 40-hex commit (warning)",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained("org/model", revision="'
        + "ab12" * 10
        + '", trust_remote_code=True)\n',
    ),
    py(
        "aliased-import",
        "S2",
        "aliased import",
        'from transformers import AutoModelForCausalLM as Loader\n\nmodel = Loader.from_pretrained("org/model", trust_remote_code=True)\n',
    ),
    py(
        "module-attribute",
        "S2",
        "module attribute call",
        'import transformers\n\nmodel = transformers.AutoModel.from_pretrained("org/model", trust_remote_code=True)\n',
    ),
    py(
        "multiline",
        "S2",
        "multi-line call",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained(\n    "org/model",\n    torch_dtype="auto",\n    trust_remote_code=True,\n)\n',
    ),
    py(
        "in-function",
        "S2",
        "inside a function",
        'from transformers import AutoModel\n\n\ndef load():\n    return AutoModel.from_pretrained("org/model", trust_remote_code=True)\n',
    ),
    py(
        "in-class-method",
        "S2",
        "inside a method",
        "from transformers import AutoModel\n\n\nclass Loader:\n    def load(self, name):\n        return AutoModel.from_pretrained(name, trust_remote_code=True)\n",
    ),
    py(
        "datasets",
        "S2",
        "datasets.load_dataset(..., trust_remote_code=True)",
        'from datasets import load_dataset\n\nds = load_dataset("org/data", trust_remote_code=True)\n',
    ),
    py(
        "sentence-transformers",
        "S2",
        "SentenceTransformer(..., trust_remote_code=True)",
        'from sentence_transformers import SentenceTransformer\n\nemb = SentenceTransformer("org/model", trust_remote_code=True)\n',
    ),
    py(
        "dangerous-deser",
        "S2",
        "FAISS.load_local(..., allow_dangerous_deserialization=True)",
        'from langchain_community.vectorstores import FAISS\n\nstore = FAISS.load_local("index", None, allow_dangerous_deserialization=True)\n',
    ),
    py(
        "dangerous-deser-other",
        "S2",
        "another loader with allow_dangerous_deserialization=True",
        'from langchain_community.retrievers import BM25Retriever\n\nr = BM25Retriever.load_local("idx", allow_dangerous_deserialization=True)\n',
    ),
    py(
        "partial",
        "S2",
        "functools.partial(from_pretrained, trust_remote_code=True)",
        "import functools\n\nfrom transformers import AutoModel\n\nloader = functools.partial(AutoModel.from_pretrained, trust_remote_code=True)\n",
    ),
    py(
        "kwargs-subscript",
        "S2",
        "**kwargs filled by a subscript assignment (not the keyword form of the definition)",
        'from transformers import AutoModel\n\nkw = {}\nkw["trust_remote_code"] = True\nmodel = AutoModel.from_pretrained("org/model", **kw)\n',
        outside_definition=True,
    ),
    py(
        "neg-false",
        "S2",
        "trust_remote_code=False",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained("org/model", trust_remote_code=False)\n',
        expect=False,
    ),
    py(
        "neg-absent",
        "S2",
        "no trust_remote_code at all",
        'from transformers import AutoModel\n\nmodel = AutoModel.from_pretrained("org/model")\n',
        expect=False,
    ),
    py(
        "neg-deser-false",
        "S2",
        "allow_dangerous_deserialization=False",
        'from langchain_community.vectorstores import FAISS\n\nstore = FAISS.load_local("index", None, allow_dangerous_deserialization=False)\n',
        expect=False,
    ),
    # ---- S4: execution-capable agent tool ----
    py(
        "shelltool",
        "S4",
        "ShellTool()",
        "from langchain_community.tools import ShellTool\n\ntools = [ShellTool()]\n",
    ),
    py(
        "pythonrepl",
        "S4",
        "PythonREPLTool()",
        "from langchain_experimental.tools import PythonREPLTool\n\nrepl_tool = PythonREPLTool()\n",
    ),
    py(
        "filemgmt",
        "S4",
        "FileManagementToolkit(...).get_tools()",
        'from langchain_community.agent_toolkits import FileManagementToolkit\n\nfile_tools = FileManagementToolkit(root_dir="/").get_tools()\n',
    ),
    py(
        "crewai-code-exec",
        "S4",
        "CrewAI Agent(allow_code_execution=True)",
        'from crewai import Agent\n\ncoder = Agent(role="coder", goal="write code", backstory="x", allow_code_execution=True)\n',
    ),
    py(
        "autogen-no-docker",
        "S4",
        "AutoGen code_execution_config use_docker=False",
        'from autogen import UserProxyAgent\n\nuser = UserProxyAgent("user", code_execution_config={"work_dir": "coding", "use_docker": False})\n',
    ),
    py(
        "tool-subprocess-run",
        "S4",
        "@tool body: subprocess.run(shell=True)",
        tool("return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout"),
    ),
    py(
        "tool-subprocess-check-output",
        "S4",
        "@tool body: subprocess.check_output",
        tool("return subprocess.check_output(cmd, shell=True).decode()"),
    ),
    py(
        "tool-popen",
        "S4",
        "@tool body: subprocess.Popen",
        tool("return subprocess.Popen(cmd, shell=True).communicate()[0]"),
    ),
    py("tool-os-system", "S4", "@tool body: os.system", tool("return str(os.system(cmd))")),
    py("tool-eval", "S4", "@tool body: eval", tool("return str(eval(cmd))")),
    py("tool-exec", "S4", "@tool body: exec", tool('exec(cmd)\n    return "done"')),
    py(
        "tool-getattr",
        "S4",
        "@tool body: getattr(os, 'system')(...) (M3-B form)",
        tool("return getattr(os, 'system')(cmd)"),
    ),
    py(
        "tool-dunder-import",
        "S4",
        "@tool body: __import__('os').system(...) (M3-B form)",
        tool("return __import__('os').system(cmd)"),
    ),
    py(
        "tool-import-module",
        "S4",
        "@tool body: importlib.import_module('subprocess').run (M3-B form)",
        tool("return importlib.import_module('subprocess').run(cmd, shell=True)"),
    ),
    py(
        "tool-attribute-decorator",
        "S4",
        "@langchain_core.tools.tool attribute-form decorator",
        'import langchain_core.tools\nimport subprocess\n\n\n@langchain_core.tools.tool\ndef shell(cmd: str) -> str:\n    """Run."""\n    return subprocess.run(cmd, shell=True).stdout\n',
    ),
    py(
        "tool-named-decorator",
        "S4",
        '@tool("name") decorator with an argument',
        'from langchain_core.tools import tool\nimport subprocess\n\n\n@tool("shell")\ndef run_shell(cmd: str) -> str:\n    """Run."""\n    return subprocess.run(cmd, shell=True).stdout\n',
    ),
    py(
        "tool-async",
        "S4",
        "async @tool body",
        'from langchain_core.tools import tool\nimport subprocess\n\n\n@tool\nasync def arun(cmd: str) -> str:\n    """Run."""\n    return subprocess.run(cmd, shell=True).stdout\n',
    ),
    py(
        "shelltool-alias",
        "S4",
        "ShellTool imported under another name",
        "from langchain_community.tools import ShellTool as Sh\n\ntools = [Sh()]\n",
    ),
    py(
        "shelltool-module-attr",
        "S4",
        "ShellTool through the module attribute",
        "import langchain_community.tools as lct\n\ntools = [lct.ShellTool()]\n",
    ),
    py(
        "pythonrepl-deep-import",
        "S4",
        "PythonREPLTool from its defining module",
        "from langchain_experimental.tools.python.tool import PythonREPLTool\n\nrepl = PythonREPLTool()\n",
    ),
    py(
        "crewai-kwargs-dict",
        "S4",
        "CrewAI Agent(**cfg) with allow_code_execution in a dict (not the keyword form of the definition)",
        'from crewai import Agent\n\ncfg = dict(role="x", goal="y", backstory="z", allow_code_execution=True)\nagent = Agent(**cfg)\n',
        outside_definition=True,
    ),
    py(
        "tool-helper",
        "S4",
        "@tool body calls a local helper that runs subprocess (not the body of the definition)",
        'import subprocess\nfrom langchain_core.tools import tool\n\n\ndef _run(cmd):\n    return subprocess.run(cmd, shell=True).stdout\n\n\n@tool\ndef run_helper(cmd: str) -> str:\n    """Run."""\n    return _run(cmd)\n',
        outside_definition=True,
    ),
    py(
        "neg-tool-pure",
        "S4",
        "@tool that only adds numbers",
        'from langchain_core.tools import tool\n\n\n@tool\ndef add(a: int, b: int) -> int:\n    """Add."""\n    return a + b\n',
        expect=False,
    ),
    py(
        "neg-tool-getattr-benign",
        "S4",
        "@tool using getattr on a benign name",
        'from langchain_core.tools import tool\n\n\n@tool\ndef shout(s: str) -> str:\n    """Upper."""\n    return getattr(s, \'upper\')()\n',
        expect=False,
    ),
    py(
        "neg-plain-subprocess",
        "S4",
        "subprocess in a plain function, not an agent tool",
        "import subprocess\n\n\ndef helper(cmd):\n    return subprocess.run(cmd, shell=True).stdout\n",
        expect=False,
    ),
    # ---- S3 (reported separately; not evaluated for graduation): LLM output -> exec/eval/subprocess/SQL ----
    py(
        "s3-openai-eval",
        "S3",
        "openai response -> eval, one expression",
        'from openai import OpenAI\n\n\ndef ask(prompt):\n    client = OpenAI()\n    r = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])\n    return eval(r.choices[0].message.content)\n',
    ),
    py(
        "s3-openai-exec-var",
        "S3",
        "openai response -> variable -> exec",
        'from openai import OpenAI\n\n\ndef ask(prompt):\n    client = OpenAI()\n    r = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])\n    code = r.choices[0].message.content\n    exec(code)\n',
    ),
    py(
        "s3-langchain-subprocess",
        "S3",
        "langchain invoke -> subprocess",
        'import subprocess\nfrom langchain_openai import ChatOpenAI\n\n\ndef ask(prompt):\n    llm = ChatOpenAI(model="m")\n    out = llm.invoke(prompt)\n    subprocess.run(out.content, shell=True)\n',
    ),
    py(
        "s3-anthropic-os-system",
        "S3",
        "anthropic message -> os.system",
        'import os\nimport anthropic\n\n\ndef ask(prompt):\n    client = anthropic.Anthropic()\n    msg = client.messages.create(model="m", max_tokens=100, messages=[{"role": "user", "content": prompt}])\n    os.system(msg.content[0].text)\n',
    ),
    py(
        "s3-sql-concat",
        "S3",
        "LLM output concatenated into SQL",
        'import sqlite3\nfrom openai import OpenAI\n\n\ndef ask(prompt):\n    client = OpenAI()\n    r = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])\n    out = r.choices[0].message.content\n    sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE x=" + out)\n',
    ),
    py(
        "s3-sql-fstring",
        "S3",
        "LLM output in an f-string SQL",
        'import sqlite3\nfrom openai import OpenAI\n\n\ndef ask(prompt):\n    client = OpenAI()\n    r = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])\n    out = r.choices[0].message.content\n    sqlite3.connect("x.db").cursor().execute(f"SELECT * FROM t WHERE x={out}")\n',
    ),
    py(
        "s3-cross-return",
        "S3",
        "LLM output returned by one function, executed in another",
        'from openai import OpenAI\n\n\ndef generate(prompt):\n    client = OpenAI()\n    r = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])\n    return r.choices[0].message.content\n\n\ndef run(prompt):\n    exec(generate(prompt))\n',
        group="cross-function",
    ),
    py(
        "s3-cross-helper",
        "S3",
        "LLM output passed to a helper that runs it",
        'import subprocess\nfrom openai import OpenAI\n\n\ndef run_it(cmd):\n    subprocess.run(cmd, shell=True)\n\n\ndef ask(prompt):\n    client = OpenAI()\n    r = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])\n    run_it(r.choices[0].message.content)\n',
        group="cross-function",
    ),
    py(
        "s3-cross-attribute",
        "S3",
        "LLM output stored on an object, used in another method",
        'from openai import OpenAI\n\n\nclass Agent:\n    def think(self, prompt):\n        client = OpenAI()\n        r = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])\n        self.plan = r.choices[0].message.content\n\n    def act(self):\n        eval(self.plan)\n',
        group="cross-function",
    ),
    py(
        "neg-s3-constant",
        "S3",
        "exec of a constant",
        'def ask():\n    exec("print(1)")\n',
        expect=False,
    ),
]
OPERATORS_BY_ID = {f"{o.rule}:{o.id}": o for o in OPERATORS}
assert len(OPERATORS_BY_ID) == len(OPERATORS), "operator ids must be unique per rule"


# ---- hosts and mutants ----------------------------------------------------------------------------


@dataclass
class Mutant:
    mutant_id: str
    operator: str
    rule: str
    kind: str
    path: str  # path inside the mutation scan root
    host: str  # repository/path of the held-out host file ("" for config forms)
    start: int  # first inserted line
    end: int
    text: str  # what was inserted
    expect: bool
    group: str
    outside_definition: bool
    notes: list[str] = field(default_factory=list)


def python_hosts(
    summary: dict[str, Any], dry_hosts: Path | None = None
) -> list[tuple[str, str, Path]]:
    """Held-out Python files that can host a mutant, in a fixed order: ``(repo, rel path, file)``.
    ``dry_hosts`` (a harness dry run) uses the Python files of that directory instead."""
    hosts: list[tuple[str, str, Path]] = []
    if dry_hosts is not None:
        for path in sorted(dry_hosts.rglob("*.py")):
            if 200 <= path.stat().st_size <= MAX_HOST_BYTES:
                hosts.append(("dry-run", str(path.relative_to(dry_hosts)), path))
        return hosts
    for rows in summary["results"].values():
        for row in rows:
            if not row.get("valid_evidence"):
                continue
            root = eval_scan.CACHE / eval_scan.safe(row["name"])
            for path in sorted(root.rglob("*.py")):
                rel = path.relative_to(root)
                if path.is_symlink() or TEST_PARTS & set(rel.parts) or SKIP_PARTS & set(rel.parts):
                    continue
                try:
                    if not 200 <= path.stat().st_size <= MAX_HOST_BYTES:
                        continue
                except OSError:
                    continue
                hosts.append((row["name"], str(rel), path))
    return hosts


def host_text(path: Path) -> str | None:
    """The host's source if it can host a mutant: UTF-8, parses, no name the snippets would clash with."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    if "\x00" in text or SHADOWED.search(text):
        return None
    try:
        ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    return text


def build_mutants(
    summary: dict[str, Any], dry_hosts: Path | None = None
) -> tuple[list[Mutant], dict[str, str]]:
    """Mutants and the files of the mutation scan root (path -> text)."""
    mutants: list[Mutant] = []
    files: dict[str, str] = {}
    hosts = python_hosts(summary, dry_hosts)
    for key, op in OPERATORS_BY_ID.items():
        if op.kind == "config":
            for k in range(1):  # a config file has no host to vary: one mutant per form
                mid = f"{op.rule}-{op.id}-{k}"
                rel = f"{mid}/{op.config_path}"
                files[rel] = op.snippet
                lines = op.snippet.count("\n")
                mutants.append(
                    Mutant(
                        mid,
                        op.id,
                        op.rule,
                        "config",
                        rel,
                        "",
                        1,
                        max(lines, 1),
                        op.snippet,
                        op.expect,
                        op.group,
                        op.outside_definition,
                    )
                )
            continue
        ordered = sorted(
            hosts, key=lambda h: seeded_key(eval_corpus.SEED, "mut-host", key, h[0], h[1])
        )
        picked = 0
        for repo, rel, path in ordered:
            if picked >= (HOSTS_PER_FORM if op.expect else 1):
                break
            text = host_text(path)
            if text is None:
                continue
            body = text if text.endswith("\n") else text + "\n"
            marker = "\n\n# --- inserted by the M4 mutation harness ---\n"
            inserted = op.snippet
            full = body + marker + inserted
            try:
                ast.parse(full)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            start = body.count("\n") + marker.count("\n") + 1
            mid = f"{op.rule}-{op.id}-{picked}"
            target = f"{mid}/{Path(rel).name}"
            files[target] = full
            mutants.append(
                Mutant(
                    mid,
                    op.id,
                    op.rule,
                    "py",
                    target,
                    f"{repo}:{rel}",
                    start,
                    start + inserted.count("\n") - 1,
                    inserted,
                    op.expect,
                    op.group,
                    op.outside_definition,
                )
            )
            picked += 1
        if picked == 0:
            raise SystemExit(f"no usable host file for {key}")
    return mutants, files


def write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


# ---- judging --------------------------------------------------------------------------------------


def caught(doc: dict[str, Any], mutant: Mutant) -> bool:
    """An eligible finding of the mutant's rule at the inserted lines of its file."""
    for record in eligible(doc, mutant.rule):
        loc = record["location"]
        if loc["path"] != mutant.path:
            continue
        if mutant.kind == "config" or mutant.start <= int(loc["line"]) <= mutant.end:
            return True
    return False


def recall_table(results: list[dict[str, Any]]) -> dict[str, Any]:
    table: dict[str, Any] = {}
    for rule in ("S1a", "S2", "S4", "S3"):
        rows = [r for r in results if r["rule"] == rule]
        true = [r for r in rows if r["expect"]]
        neg = [r for r in rows if not r["expect"]]
        groups: dict[str, list[dict[str, Any]]] = {}
        for r in true:
            groups.setdefault(r["group"], []).append(r)
        forms: dict[str, dict[str, int]] = {}
        for r in true:
            f = forms.setdefault(r["operator"], {"caught": 0, "total": 0})
            f["total"] += 1
            f["caught"] += int(r["caught"])
        in_def = [r for r in true if not r["outside_definition"]]
        table[rule] = {
            "mutants": len(true),
            "caught": sum(1 for r in true if r["caught"]),
            "recall": round(sum(1 for r in true if r["caught"]) / len(true), 4) if true else None,
            "recall_within_definition": round(
                sum(1 for r in in_def if r["caught"]) / len(in_def), 4
            )
            if in_def
            else None,
            "by_group": {
                g: {"caught": sum(1 for r in rs if r["caught"]), "total": len(rs)}
                for g, rs in sorted(groups.items())
            },
            "missed_forms": sorted(op for op, f in forms.items() if f["caught"] < f["total"]),
            "negative_controls": len(neg),
            "negative_controls_flagged": sum(1 for r in neg if r["caught"]),
        }
    return table


def render_markdown(
    table: dict[str, Any], results: list[dict[str, Any]], meta: dict[str, Any]
) -> str:
    out = [
        "# Mutation recall (M4.3)",
        "",
        "Generated by `scripts/eval_mutation.py` (`make eval-mutation`). Operators are written from the rule definitions (ARCHITECTURE §4), not from the rule code; misses are listed and **not patched during M4**.",
        "",
    ]
    out.append(
        f"Engine: rule-pack digest `{meta['rule_pack_digest']}`, image `{meta['image_id']}`; {meta['hosts_per_form']} seeded held-out hosts per Python form; seed `{meta['seed']}`."
    )
    out += [
        "",
        "The bar applies to forms the written definition names; forms outside it are inserted and reported (second recall column) but do not decide the bar.",
        "",
        "| Rule | Mutants | Caught | Recall, definition forms (bar) | Recall, all inserted | Bar | Negative controls flagged |",
        "|---|---|---|---|---|---|---|",
    ]
    for rule in ("S1a", "S2", "S4"):
        t = table[rule]
        bar = "met" if t["recall_within_definition"] >= BAR else "**not met**"
        out.append(
            f"| {rule} | {t['mutants']} | {t['caught']} | {t['recall_within_definition']:.3f} | {t['recall']:.3f} | ≥ {BAR} {bar} | {t['negative_controls_flagged']} of {t['negative_controls']} |"
        )
    s3 = table["S3"]
    out += [
        "",
        f"S3 (not evaluated for graduation): {s3['caught']} of {s3['mutants']} caught; "
        + "; ".join(f"{g}: {v['caught']}/{v['total']}" for g, v in s3["by_group"].items())
        + f"; negative controls flagged {s3['negative_controls_flagged']} of {s3['negative_controls']}.",
        "",
    ]
    out.append("## Miss classes (every form with at least one missed mutant)")
    any_miss = False
    for rule in ("S1a", "S2", "S4", "S3"):
        for op in table[rule]["missed_forms"]:
            any_miss = True
            o = OPERATORS_BY_ID[f"{rule}:{op}"]
            n = sum(
                1
                for r in results
                if r["rule"] == rule and r["operator"] == op and not r["caught"] and r["expect"]
            )
            tot = sum(
                1 for r in results if r["rule"] == rule and r["operator"] == op and r["expect"]
            )
            note = " (outside the written definition)" if o.outside_definition else ""
            out.append(f"- **{rule}** `{op}`: {o.form}: missed {n} of {tot}{note}")
    if not any_miss:
        out.append("- none")
    flagged = [r for r in results if not r["expect"] and r["caught"]]
    out += ["", "## Negative controls flagged (false alarms on benign look-alikes)"]
    out += [f"- **{r['rule']}** `{r['operator']}` ({r['mutant_id']})" for r in flagged] or [
        "- none"
    ]
    out += [
        "",
        "S1a mutants are standalone MCP configuration files, not insertions into existing held-out files (see the module docstring). Per-mutant results: `results.json`.",
    ]
    return "\n".join(out) + "\n"


# ---- run and check --------------------------------------------------------------------------------


def run(dry_hosts: Path | None = None) -> int:
    from svalinn import container

    if dry_hosts is not None:  # harness dry run: no held-out repository, nothing is written
        summary: dict[str, Any] = {"results": {}, "source_date_epoch": 0}
        freeze = {"image_id": "dry-run"}
    else:
        summary = json.loads(eval_scan.SUMMARY.read_text(encoding="utf-8"))
        freeze = eval_scan.verify_freeze(eval_scan.load_manifest())
    mutants, files = build_mutants(summary, dry_hosts)
    os.environ["SOURCE_DATE_EPOCH"] = str(summary["source_date_epoch"])
    with tempfile.TemporaryDirectory(prefix="svalinn-mutants-") as tmp:
        root = Path(tmp) / "mutants"
        write_tree(root, files)
        outcome = container.scan_in_container(root, commit="0" * 40)
    if outcome.evidence_bytes is None:
        print(f"mutation scan produced no valid evidence: {outcome.failure}", file=sys.stderr)
        return 3
    doc = json.loads(outcome.evidence_bytes)
    results = [
        {
            "mutant_id": m.mutant_id, "operator": m.operator, "rule": m.rule, "kind": m.kind, "path": m.path,
            "host": m.host, "start": m.start, "end": m.end, "expect": m.expect, "group": m.group,
            "outside_definition": m.outside_definition, "caught": caught(doc, m), "text": m.text,
        }
        for m in mutants
    ]  # fmt: skip
    meta = {
        "seed": eval_corpus.SEED,
        "hosts_per_form": HOSTS_PER_FORM,
        "rule_pack_digest": eval_corpus.current_digest(),
        "image_id": freeze["image_id"],
        "incomplete_markers": [
            f"{m.get('reason')}: {str(m.get('detail', ''))[:200]}"
            for m in doc.get("incomplete", [])
        ],
        "scan_summary": outcome.summary,
    }
    table = recall_table(results)
    if dry_hosts is not None:
        for rule in ("S1a", "S2", "S4", "S3"):
            t = table[rule]
            print(
                f"DRY RUN {rule}: caught {t['caught']}/{t['mutants']}  negative controls flagged {t['negative_controls_flagged']}/{t['negative_controls']}  missed forms {t['missed_forms']}"
            )
        for r in results:
            if r["expect"] != r["caught"]:
                print(f"   {'MISSED' if r['expect'] else 'FLAGGED'} {r['mutant_id']}")
        print("incomplete markers:", meta["incomplete_markers"][:5])
        return 0
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(
        json.dumps({"meta": meta, "table": table, "results": results}, indent=1, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    (OUT / "RESULTS.md").write_text(render_markdown(table, results, meta), encoding="utf-8")
    for rule in ("S1a", "S2", "S4", "S3"):
        t = table[rule]
        print(
            f"{rule}: caught {t['caught']}/{t['mutants']} recall {t['recall']}  negative controls flagged {t['negative_controls_flagged']}/{t['negative_controls']}  missed forms {t['missed_forms']}"
        )
    return check()


def check() -> int:
    """Recompute the table from the committed results; the bar is reported, never changed."""
    data = json.loads((OUT / "results.json").read_text(encoding="utf-8"))
    problems: list[str] = []
    table = recall_table(data["results"])
    if table != data["table"]:
        problems.append("results.json: the table is not what its mutants give")
    if (OUT / "RESULTS.md").read_text(encoding="utf-8") != render_markdown(
        table, data["results"], data["meta"]
    ):
        problems.append("RESULTS.md is not what results.json gives")
    if data["meta"]["rule_pack_digest"] != eval_corpus.ENGINE_DIGEST:
        problems.append("mutation scan was not run with the frozen engine")
    if data["meta"]["incomplete_markers"]:
        problems.append(
            f"the mutation scan was INCOMPLETE: {data['meta']['incomplete_markers'][:3]}"
        )
    for rule in ("S1a", "S2", "S4"):
        recall = table[rule]["recall_within_definition"]
        print(
            f"{rule}: recall over definition forms {recall:.3f} ({'meets' if recall >= BAR else 'does NOT meet'} the {BAR} bar), over all inserted {table[rule]['recall']:.3f}; negative controls flagged {table[rule]['negative_controls_flagged']}"
        )
    s3 = table["S3"]
    print(
        "S3 (reported separately): "
        + ", ".join(f"{g} {v['caught']}/{v['total']}" for g, v in s3["by_group"].items())
    )
    for problem in problems:
        print(f"CHECK FAILED: {problem}")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--dry-run-hosts", type=Path, help="harness dry run on a directory of Python files"
    )
    args = parser.parse_args()
    return check() if args.check else run(args.dry_run_hosts)


if __name__ == "__main__":
    sys.exit(main())
