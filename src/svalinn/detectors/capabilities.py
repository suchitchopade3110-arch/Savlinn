"""Capability detectors (M3.2, ARCHITECTURE §3, goal item 8): RAG, agents/tools, memory,
multi-agent, code execution, frontier model.

Evaluated **per path**: Python files and notebook code cells are parsed with ``ast``; TS/JS
paths are recorded as *unsupported* and veto "not detected" only for capabilities whose
evidence could live there (a TS backend calling an LLM vetoes "no agents"; a TS frontend does
not veto "no Python code execution"). Dynamic loaders (``importlib``, ``__import__``, entry
points, plugin loaders, env-driven provider selection) are recorded so applicability withholds
FEATURE_NOT_DETECTED. Every detector is ``experimental`` until M4 (maturity.yaml), which means
its output is shown but cannot decide applicability.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from svalinn.rules.common import dotted
from svalinn.rules.corpus import Corpus

#: Stub-register placeholders (M0.3 has not delivered the real register): the risk each
#: capability's applicability attaches to.
CAPABILITY_RISK = {
    "rag": "R11",
    "agents_tools": "R12",
    "memory": "R04",
    "multi_agent": "R06",
    "code_execution": "R05",
    "frontier_model": "R15",
}
#: TS/JS paths can veto "not detected" for these (server-side TS can use them); a front end
#: does not execute Python code.
TS_VETOES = frozenset({"rag", "agents_tools", "memory", "multi_agent", "frontier_model"})
TS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

IMPORT_PREFIXES: dict[str, tuple[str, ...]] = {
    "rag": (
        "chromadb",
        "faiss",
        "pinecone",
        "qdrant_client",
        "weaviate",
        "lancedb",
        "pgvector",
        "llama_index",
        "langchain_chroma",
        "langchain_pinecone",
        "langchain_qdrant",
        "langchain_community.vectorstores",
        "langchain.vectorstores",
        "langchain_postgres",
        "haystack",
        "milvus",
        "pymilvus",
    ),
    "agents_tools": (
        "crewai",
        "autogen",
        "smolagents",
        "pydantic_ai",
        "mcp",
        "langchain_mcp_adapters",
        "langgraph.prebuilt",
        "langchain.agents",
        "agents",  # OpenAI Agents SDK
        "langchain_core.tools",
        "langchain.tools",
        "semantic_kernel",
        "phidata",
        "agno",
    ),
    "memory": (
        "mem0",
        "zep_cloud",
        "langgraph.checkpoint",
        "langchain.memory",
        "langchain_community.chat_message_histories",
        "langmem",
    ),
    "multi_agent": ("langgraph_supervisor", "langgraph_swarm", "autogen_agentchat", "swarm"),
    "code_execution": (
        "e2b",
        "e2b_code_interpreter",
        "langchain_experimental",
        "interpreter",
        "docker",
        "langchain_community.tools.shell",
        "langchain_community.utilities.python",
    ),
    "frontier_model": (
        "openai",
        "anthropic",
        "google.generativeai",
        "google.genai",
        "cohere",
        "mistralai",
        "groq",
        "langchain_openai",
        "langchain_anthropic",
        "langchain_google_genai",
        "litellm",
        "together",
        "vertexai",
        "ollama",
        "langchain_ollama",
        "langchain_groq",
        "langchain_mistralai",
    ),
}
CALL_NAMES: dict[str, frozenset[str]] = {
    "rag": frozenset(
        {
            "VectorStoreIndex",
            "RetrievalQA",
            "create_retrieval_chain",
            "as_retriever",
            "similarity_search",
        }
    ),
    "agents_tools": frozenset(
        {
            "create_agent",
            "create_react_agent",
            "AgentExecutor",
            "StateGraph",
            "ToolNode",
            "initialize_agent",
            "FastMCP",
        }
    ),
    "memory": frozenset(
        {
            "ConversationBufferMemory",
            "ConversationSummaryMemory",
            "ChatMessageHistory",
            "MemorySaver",
            "InMemorySaver",
            "SqliteSaver",
            "PostgresSaver",
        }
    ),
    "multi_agent": frozenset(
        {"Crew", "GroupChat", "GroupChatManager", "create_supervisor", "create_swarm"}
    ),
    "code_execution": frozenset(
        {
            "PythonREPLTool",
            "PythonAstREPLTool",
            "ShellTool",
            "CodeInterpreter",
            "Sandbox",
            "exec",
            "eval",
        }
    ),
    "frontier_model": frozenset(
        {
            "ChatOpenAI",
            "ChatAnthropic",
            "OpenAI",
            "AsyncOpenAI",
            "Anthropic",
            "AsyncAnthropic",
            "init_chat_model",
            "completion",
            "acompletion",
        }
    ),
}
DYNAMIC_CALLS = {
    "importlib.import_module": "importlib",
    "importlib.__import__": "importlib",
    "__import__": "__import__",
    "importlib.metadata.entry_points": "entry_points",
    "entry_points": "entry_points",
    "pkg_resources.iter_entry_points": "entry_points",
    "importlib.util.spec_from_file_location": "plugin_loader",
    "pkgutil.iter_modules": "plugin_loader",
    "pkgutil.walk_packages": "plugin_loader",
    "pluggy.PluginManager": "plugin_loader",
    "stevedore.driver.DriverManager": "plugin_loader",
}
ENV_PROVIDER_KEYS = ("PROVIDER", "MODEL", "LLM_BACKEND", "MODEL_PROVIDER")


@dataclass
class CapabilityResult:
    capability: str
    risk: str
    present: bool
    locations: list[tuple[str, int]] = field(default_factory=list)  # first few path:line
    paths_total: int = 0
    paths_parsed: int = 0
    unparsed_relevant: list[str] = field(default_factory=list)
    dynamic_loaders: list[str] = field(default_factory=list)


def _imports(tree: ast.Module) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.extend((alias.name, node.lineno) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            out.append((node.module, node.lineno))
    return out


def _matches(module: str, prefixes: tuple[str, ...]) -> bool:
    return any(module == p or module.startswith(p + ".") for p in prefixes)


def scan_source(tree: ast.Module) -> tuple[dict[str, int], set[str]]:
    """``({capability: first_line}, {dynamic loaders})`` for one parsed source."""
    found: dict[str, int] = {}
    loaders: set[str] = set()
    for module, line in _imports(tree):
        for capability, prefixes in IMPORT_PREFIXES.items():
            if _matches(module, prefixes):
                found.setdefault(capability, line)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and node.value == "code_interpreter":
            found.setdefault("code_execution", node.lineno)
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            last = name.rsplit(".", 1)[-1]
            for capability, names in CALL_NAMES.items():
                if last in names:
                    found.setdefault(capability, node.lineno)
            if name.startswith("subprocess.") or name in ("os.system", "os.popen"):
                found.setdefault("code_execution", node.lineno)
            if name in DYNAMIC_CALLS:
                loaders.add(DYNAMIC_CALLS[name])
            elif last in ("import_module", "entry_points", "iter_entry_points"):
                loaders.add("importlib" if last == "import_module" else "entry_points")
            if (
                last == "init_chat_model"
                and node.args
                and not isinstance(node.args[0], ast.Constant)
            ):
                loaders.add("env_provider_selection")
            if last in ("getenv", "get") and node.args:
                first = node.args[0]
                if (
                    isinstance(first, ast.Constant)
                    and isinstance(first.value, str)
                    and any(k in first.value.upper() for k in ENV_PROVIDER_KEYS)
                    and name in ("os.getenv", "os.environ.get")
                ):
                    loaders.add("env_provider_selection")
            for kw in node.keywords:
                if kw.arg in ("tools", "functions") and isinstance(
                    kw.value, (ast.List, ast.Name, ast.Attribute)
                ):
                    found.setdefault("agents_tools", node.lineno)
        elif isinstance(node, ast.Subscript) and dotted(node.value) == "os.environ":
            key = node.slice
            if (
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and any(k in key.value.upper() for k in ENV_PROVIDER_KEYS)
            ):
                loaders.add("env_provider_selection")
    return found, loaders


def detect(corpus: Corpus) -> list[CapabilityResult]:
    per_file: dict[str, tuple[dict[str, int], set[str]]] = {
        path: scan_source(src.tree) for path, src in sorted(corpus.py.items())
    }
    loaders = sorted({ld for _f, lds in per_file.values() for ld in lds})
    ts_paths = sorted(corpus.unsupported)
    results: list[CapabilityResult] = []
    for capability, risk in CAPABILITY_RISK.items():
        locations = [
            (path, hits[capability]) for path, (hits, _l) in per_file.items() if capability in hits
        ]
        ts = ts_paths if capability in TS_VETOES else []
        unparsed = sorted(set(corpus.unparsed_python) | set(ts))
        total = len(corpus.py) + len(corpus.unparsed_python) + len(ts)
        results.append(
            CapabilityResult(
                capability=capability,
                risk=risk,
                present=bool(locations),
                locations=locations[:5],
                paths_total=total,
                paths_parsed=len(corpus.py),
                unparsed_relevant=unparsed,
                dynamic_loaders=loaders,
            )
        )
    return results
