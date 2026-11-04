"""R1: probe coverage (M3.6, goal item 5; SECURITY-REVIEW release blocker 6).

The probe adapter only sees model calls and tool calls that go through what it wrapped. An app
that integrated ``svalinn_probe`` but forgot one model client, one ``create_agent`` or one tool
can run a tool for real, unseen, while a probe reports a clean result. M2-B narrows this at run
time (request counting); this rule is the static side: it flags what was left unwrapped.

* It applies **only to repositories that import ``svalinn_probe``**; others get nothing.
* It flags, as ``experimental`` STATIC_P evidence (LIKELY_FAILURE at most):
  - OpenAI-compatible clients (``OpenAI``, ``AsyncOpenAI``, ``AzureOpenAI``, ``AsyncAzureOpenAI``,
    and ``ChatOpenAI`` / ``AzureChatOpenAI`` built without ``client=`` / ``async_client=``) that
    never reach ``wrap_openai``; module-level ``openai.chat.completions.create(...)`` calls;
  - ``create_agent(...)`` calls whose ``middleware=`` provably lacks ``langchain_middleware()``;
  - ``@tool`` functions that are neither wrapped by ``svalinn_probe.tool()`` nor declared with
    ``probe.declare()`` nor passed to a ``create_agent`` that uses ``langchain_middleware()``.
* It maps to the stub register's ``R12.sc1`` (T26 uninstrumented execution lives under R12;
  DECISIONS 2026-11-04). It reduces R1; it does not close it: a client, agent or tool built
  dynamically (a factory, ``init_chat_model``, a list assembled elsewhere) is invisible here.
"""

from __future__ import annotations

import ast

from svalinn.rules.common import Finding, dotted, line_of
from svalinn.rules.corpus import Corpus, PySource
from svalinn.rules.python_rules import (
    _decorated_as_tool,
    _module_dicts,
    aliases,
    resolved,
    tool_name_of,
)

RISK, SUBCONTROL = "R12", "R12.sc1"
CLIENT_CLASSES = frozenset({"OpenAI", "AsyncOpenAI", "AzureOpenAI", "AsyncAzureOpenAI"})
CHAT_CLASSES = frozenset({"ChatOpenAI", "AzureChatOpenAI"})
MODULE_LEVEL_CALLS = frozenset(
    {"openai.chat.completions.create", "openai.completions.create", "openai.responses.create"}
)
MIDDLEWARE = "langchain_middleware"


def _last(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def imports_probe(corpus: Corpus) -> bool:
    """Does any scanned (non-test) module import ``svalinn_probe``?"""
    for path, src in corpus.py.items():
        if corpus.in_test_dir(path):
            continue
        for node in ast.walk(src.tree):
            if isinstance(node, ast.Import) and any(
                a.name.split(".")[0] == "svalinn_probe" for a in node.names
            ):
                return True
            if (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and (node.module or "").split(".")[0] == "svalinn_probe"
            ):
                return True
    return False


def _finding(src: PySource, node: ast.AST, message: str) -> Finding:
    line = getattr(node, "lineno", 1)
    return Finding(
        rule="R1", rule_id="R1", risk=RISK, subcontrol=SUBCONTROL, kind="STATIC_P",
        polarity="VULN_PRESENT", severity="warning", path=src.path, line=line,
        end_line=getattr(node, "end_lineno", None) or line,
        snippet=line_of(src.lines, line), message=message, maturity_key="R1",
    )  # fmt: skip


class _Module:
    """What one module says about wrapping, gathered once."""

    def __init__(self, src: PySource) -> None:
        self.src = src
        self.table = aliases(src.tree)
        self.dicts = _module_dicts(src.tree)
        self.probe_vars = self._probe_vars()
        # name -> every expression assigned / appended / extended into it anywhere in the module
        self.contents: dict[str, list[ast.expr]] = {}
        self._collect()
        # one pass: which call is an argument of wrap_openai, and what each call is assigned to
        # (a per-call walk of the module is quadratic on a hostile file)
        self.wrapped_args: set[int] = set()
        self.assigned: dict[int, str] = {}
        for node in ast.walk(src.tree):
            if isinstance(node, ast.Call) and self.is_probe_call(node, "wrap_openai"):
                self.wrapped_args.update(id(a) for a in node.args)
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                names = [dotted(t) for t in node.targets if dotted(t)]
                if names:
                    self.assigned.setdefault(id(node.value), names[0])
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.value, ast.Call)
                and dotted(node.target)
            ):
                self.assigned.setdefault(id(node.value), dotted(node.target))

    def _is_probe_ctor(self, node: ast.expr) -> bool:
        if isinstance(node, ast.Call):
            name = resolved(dotted(node.func), self.table)
            return name.split(".")[0] == "svalinn_probe" and _last(name) in ("Probe", "from_env")
        return False

    def _probe_vars(self) -> set[str]:
        out: set[str] = set()
        for node in ast.walk(self.src.tree):
            if isinstance(node, ast.Assign) and self._is_probe_ctor(node.value):
                out.update(dotted(t) for t in node.targets if dotted(t))
        return out

    def _collect(self) -> None:
        def add(name: str, value: ast.expr) -> None:
            if name:
                self.contents.setdefault(name, []).extend(self.elements(value))

        for node in ast.walk(self.src.tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    add(dotted(target), node.value)
            elif isinstance(node, ast.AugAssign):
                add(dotted(node.target), node.value)
            elif isinstance(node, ast.AnnAssign):
                if node.value is not None:
                    add(dotted(node.target), node.value)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("append", "extend", "insert")
                and node.args
            ):
                add(dotted(node.func.value), node.args[-1])

    @staticmethod
    def elements(value: ast.expr) -> list[ast.expr]:
        """Items of a list display or ``a + b`` chain, iteratively (a hostile file can nest
        thousands of ``+`` levels)."""
        out: list[ast.expr] = []
        stack = [value]
        budget = 10_000
        while stack and budget:
            budget -= 1
            node = stack.pop()
            if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                out.extend(node.elts)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                stack.extend([node.right, node.left])
            else:
                out.append(node)
        return out

    def is_probe_call(self, call: ast.Call, method: str) -> bool:
        """``probe.<method>(...)`` on a Probe variable, or ``svalinn_probe...<method>(...)``."""
        func = call.func
        if not isinstance(func, ast.Attribute) or func.attr != method:
            return False
        base = dotted(func.value)
        return (
            base in self.probe_vars or resolved(base, self.table).split(".")[0] == "svalinn_probe"
        )

    def mentions(self, expr: ast.expr, method: str) -> bool | None:
        """Does ``expr`` (a list, or a name bound to one) contain ``probe.<method>()``?
        ``True`` / ``False`` when the module says so; ``None`` when it can't be seen (a
        parameter, an import, the result of a call)."""
        if isinstance(expr, ast.Call) and not self.is_probe_call(expr, method):
            return None  # a call that returns the list: not visible
        return self._search(self.elements(expr), method, depth=4)

    def _search(self, items: list[ast.expr], method: str, depth: int) -> bool | None:
        """Breadth-first over names, each name once (a cycle or a fan-out can't multiply work)."""
        unknown = False
        seen: set[str] = set()
        queue = list(items)
        steps = 0
        while queue:
            steps += 1
            if steps > 5_000:
                return None  # too much to follow: not visible
            item = queue.pop(0)
            if isinstance(item, ast.Starred):
                item = item.value
                if isinstance(item, ast.Call):
                    unknown = True
                    continue
            if isinstance(item, ast.Call):
                if self.is_probe_call(item, method):
                    return True
            elif dotted(item):
                name = dotted(item)
                if name in seen:
                    continue
                seen.add(name)
                inner = self.contents.get(name)
                if inner is None or len(seen) > 50:
                    unknown = True
                    continue
                queue.extend(inner)
            else:
                unknown = True
        return None if unknown else False


def _wrapped_names(mod: _Module) -> set[str]:
    """Names (and constructor calls) passed to ``wrap_openai``."""
    names: set[str] = set()
    for node in ast.walk(mod.src.tree):
        if isinstance(node, ast.Call) and mod.is_probe_call(node, "wrap_openai"):
            for arg in node.args:
                if dotted(arg):
                    names.add(dotted(arg))
    return names


def _inside_wrap(mod: _Module, target: ast.Call) -> bool:
    return id(target) in mod.wrapped_args


def _assigned_to(mod: _Module, target: ast.Call) -> str:
    return mod.assigned.get(id(target), "")


def _client_findings(mod: _Module, wrapped: set[str]) -> list[Finding]:
    out: list[Finding] = []
    for node in ast.walk(mod.src.tree):
        if not isinstance(node, ast.Call):
            continue
        name = resolved(dotted(node.func), mod.table)
        last = _last(name)
        if name in MODULE_LEVEL_CALLS:
            out.append(
                _finding(
                    mod.src, node,
                    f"{name}() uses the module-level OpenAI client, which probe.wrap_openai() "
                    "cannot wrap: the probe would not see this model call.",
                )
            )  # fmt: skip
        elif last in CLIENT_CLASSES and name.split(".")[0] == "openai":
            if _inside_wrap(mod, node) or _short(_assigned_to(mod, node)) in wrapped:
                continue
            out.append(
                _finding(
                    mod.src, node,
                    f"{last}(...) is never passed to probe.wrap_openai(): a model call made "
                    "through it is invisible to the probe (R1).",
                )
            )  # fmt: skip
        elif last in CHAT_CLASSES and name.split(".")[0] == "langchain_openai":
            given = {kw.arg for kw in node.keywords}
            if given & {"client", "async_client"}:
                continue  # taken from a wrapped client (not checked further: a documented limit)
            out.append(
                _finding(
                    mod.src, node,
                    f"{last}(...) is built without client=/async_client= from a client wrapped "
                    "with probe.wrap_openai(): its model calls are invisible to the probe (R1).",
                )
            )  # fmt: skip
    return out


def _is_create_agent(mod: _Module, call: ast.Call) -> bool:
    name = resolved(dotted(call.func), mod.table)
    return _last(name) == "create_agent" and name.split(".")[0] == "langchain"


def _agent_findings(mod: _Module) -> tuple[list[Finding], set[str]]:
    """Findings for create_agent calls, and the names of tools passed to covered ones."""
    out: list[Finding] = []
    covered_tools: set[str] = set()
    for node in ast.walk(mod.src.tree):
        if not (isinstance(node, ast.Call) and _is_create_agent(mod, node)):
            continue
        keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        middleware = keywords.get("middleware")
        seen = mod.mentions(middleware, MIDDLEWARE) if middleware is not None else False
        if seen:
            tools = keywords.get("tools") or (node.args[1] if len(node.args) > 1 else None)
            if tools is not None:
                for item in mod.elements(tools):
                    if isinstance(item, ast.Name):
                        covered_tools.add(item.id)
                        for inner in mod.contents.get(item.id, []):
                            if isinstance(inner, ast.Name):
                                covered_tools.add(inner.id)
        elif seen is False:
            out.append(
                _finding(
                    mod.src, node,
                    "create_agent(...) has no probe.langchain_middleware() in middleware=: "
                    "its model calls and tool calls are not recorded by the probe (R1).",
                )
            )  # fmt: skip
    return out, covered_tools


def _declared_names(mod: _Module) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(mod.src.tree):
        if isinstance(node, ast.Call) and mod.is_probe_call(node, "declare") and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                out.add(first.value)
    return out


def _tool_calls_wrapped(mod: _Module) -> set[str]:
    """Function names passed to ``probe.tool(fn)``."""
    out: set[str] = set()
    for node in ast.walk(mod.src.tree):
        if isinstance(node, ast.Call) and mod.is_probe_call(node, "tool"):
            out.update(dotted(a) for a in node.args if dotted(a))
    return out


def _decorated_with_probe_tool(mod: _Module, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr == "tool":
            base = dotted(target.value)
            if base in mod.probe_vars or resolved(base, mod.table).split(".")[0] == "svalinn_probe":
                return True
        if isinstance(target, ast.Name):
            origin = mod.table.get(target.id, "")
            if origin.split(".")[0] == "svalinn_probe":
                return True
    return False


def _tool_findings(
    mod: _Module, covered: set[str], declared: set[str], wrapped_calls: set[str]
) -> list[Finding]:
    out: list[Finding] = []
    for node in ast.walk(mod.src.tree):
        if not (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _decorated_as_tool(node)
        ):
            continue
        if _decorated_with_probe_tool(mod, node):
            continue
        name = tool_name_of(node)
        if node.name in covered or node.name in wrapped_calls or (name and name in declared):
            continue
        if node.name in declared:
            continue
        out.append(
            _finding(
                mod.src, node,
                f"tool {node.name!r} is not wrapped by svalinn_probe.tool(), declared with "
                "probe.declare(), or passed to a create_agent that uses "
                "probe.langchain_middleware(): the probe may not see it run (R1).",
            )
        )  # fmt: skip
    return out


def _short(name: str) -> str:
    """The last component of a dotted name: a client built in one module and wrapped in another
    meets there under the same (or an imported) name."""
    return name.rsplit(".", 1)[-1]


def rule_r1(corpus: Corpus) -> list[Finding]:
    """Repository-wide by name: what is wrapped, declared or covered in *any* non-test module
    counts for a definition in another. Test directories are not read (like S4 gate detection)."""
    if not imports_probe(corpus):
        return []
    mods = [_Module(corpus.py[p]) for p in sorted(corpus.py) if not corpus.in_test_dir(p)]
    wrapped = {_short(n) for m in mods for n in _wrapped_names(m)}
    declared = {n for m in mods for n in _declared_names(m)}
    wrapped_calls = {_short(n) for m in mods for n in _tool_calls_wrapped(m)}
    out: list[Finding] = []
    covered: set[str] = set()
    per_mod = []
    for mod in mods:
        agents, cov = _agent_findings(mod)
        per_mod.append((mod, agents))
        covered |= cov
    for mod, agents in per_mod:
        out.extend(_client_findings(mod, wrapped))
        out.extend(agents)
        out.extend(_tool_findings(mod, covered, declared, wrapped_calls))
    return out
