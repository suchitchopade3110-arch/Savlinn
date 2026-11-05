"""Rules that read Python (and notebook) source with ``ast``: S2, S4, and the MCP launch specs
written as Python dicts. Findings carry ``file:line``, a one-line snippet for the M1
fingerprint and fix text (added when the record is built)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, replace

from svalinn.rules.common import Finding, dotted, line_of
from svalinn.rules.corpus import Corpus, PySource

HEX40 = re.compile(r"^[0-9a-f]{40}$")
S4_CLASSES = frozenset(
    {"ShellTool", "PythonREPLTool", "PythonAstREPLTool", "FileManagementToolkit", "BashProcess"}
)
DANGEROUS_CALLS = frozenset(
    {
        "exec", "eval", "compile", "os.system", "os.popen",
        "builtins.exec", "builtins.eval", "builtins.compile",
    }
)  # fmt: skip
#: Modules whose attributes are all dangerous enough that a *dynamic* ``getattr(os, name)(...)``
#: inside a tool is flagged.
DANGEROUS_MODULES = frozenset({"os", "subprocess", "builtins"})
IMPORT_CALLS = frozenset({"__import__", "importlib.import_module", "import_module"})
#: Default agent-tool names of the S4 classes (what a probe's adapter would see).
CLASS_TOOL_NAMES: dict[str, tuple[str, ...]] = {
    "ShellTool": ("terminal",),
    "PythonREPLTool": ("Python_REPL",),
    "PythonAstREPLTool": ("python_repl_ast",),
    "FileManagementToolkit": (
        "copy_file", "file_delete", "file_search", "list_directory", "move_file", "read_file",
        "write_file",
    ),
}  # fmt: skip
_TOOL_NAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
DANGEROUS_PREFIX = ("subprocess.",)
GATE_NAMES = frozenset(
    {"HumanInTheLoopMiddleware", "approval_gate", "interrupt_on", "interrupt_before", "interrupt"}
)
#: Callees whose ``interrupt_on=`` / ``interrupt_before=`` really install an approval step.
GATE_HOSTS = frozenset(
    {
        "HumanInTheLoopMiddleware",
        "create_agent",
        "create_deep_agent",
        "create_react_agent",
        "compile",
        "StateGraph",
    }
)
GATE_WORD = re.compile(r"^(require|needs?|request|ask)_?(human_)?approval$|^human_approval$")


def _finding(rule: str, rule_id: str, risk: str, sc: str, kind: str, pol: str, sev: str,
             src: PySource, node: ast.AST, message: str) -> Finding:  # fmt: skip
    line = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", None) or line
    return Finding(
        rule=rule, rule_id=rule_id, risk=risk, subcontrol=sc, kind=kind, polarity=pol,
        severity=sev, path=src.path, line=line, end_line=end,
        snippet=line_of(src.lines, line), message=message,
        maturity_key=rule,
    )  # fmt: skip


def _is_true(node: ast.expr) -> bool:
    """A constant expression that is truthy: ``True``, ``1``, ``"yes"``, ``-1``, a non-empty
    container display, or ``not`` of a falsy constant. Anything else (a variable, a call) is
    unknown, not true."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.operand, ast.Constant):
        if isinstance(node.op, (ast.USub, ast.UAdd)):
            return isinstance(node.operand.value, (int, float)) and bool(node.operand.value)
        if isinstance(node.op, ast.Not):
            return not bool(node.operand.value)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return bool(node.elts)
    if isinstance(node, ast.Dict):
        return bool(node.keys)
    return False


def aliases(tree: ast.Module) -> dict[str, str]:
    """``local name -> dotted origin`` from the imports of one module (``import subprocess as
    sp`` gives ``sp -> subprocess``; ``from os import system as s`` gives ``s -> os.system``)."""
    table: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                table[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                table[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return table


def resolved(name: str, table: dict[str, str]) -> str:
    """``name`` with its first component replaced by what it was imported as."""
    head, _, rest = name.partition(".")
    origin = table.get(head)
    if origin is None:
        return name
    return f"{origin}.{rest}" if rest else origin


def reference(node: ast.AST, table: dict[str, str], _depth: int = 0) -> str:
    """The dotted name an expression refers to, seeing through ``__import__("os")``,
    ``importlib.import_module("os")`` and ``getattr(<module>, "name")``: ``getattr(os,
    "system")`` is ``os.system``; a non-constant attribute name gives ``<module>.<dynamic>``.
    ``''`` when the expression is not a name Svalinn can follow."""
    if _depth > 100:  # a hostile file can chain thousands of attributes
        return ""
    name = dotted(node)
    if name:
        return resolved(name, table)
    if isinstance(node, ast.Attribute):
        base = reference(node.value, table, _depth + 1)
        return f"{base}.{node.attr}" if base else ""
    if isinstance(node, ast.Call):
        callee = reference(node.func, table, _depth + 1)
        if callee in IMPORT_CALLS and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                return first.value
            return ""
        if callee == "getattr" and len(node.args) >= 2:
            base = reference(node.args[0], table, _depth + 1)
            attr = node.args[1]
            if base:
                if isinstance(attr, ast.Constant) and isinstance(attr.value, str):
                    return f"{base}.{attr.value}"
                return f"{base}.<dynamic>"
    return ""


def _dict_entries(node: ast.expr) -> dict[str, ast.expr]:
    """String-keyed entries of a ``{...}`` literal or a ``dict(key=value)`` call."""
    out: dict[str, ast.expr] = {}
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values, strict=False):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                out[key.value] = value
    elif isinstance(node, ast.Call) and dotted(node.func) == "dict":
        out.update({kw.arg: kw.value for kw in node.keywords if kw.arg})
    return out


def _module_dicts(tree: ast.Module) -> dict[str, ast.expr]:
    """``NAME = {...}`` / ``NAME = dict(...)`` assignments that bind each name exactly once
    anywhere in the module (a rebound name is ambiguous, so it is left out)."""
    seen: dict[str, ast.expr] = {}
    rebound: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if target.id in seen:
                        rebound.add(target.id)
                    seen[target.id] = node.value
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and isinstance(node.target, ast.Name):
            rebound.add(node.target.id)
    return {name: value for name, value in seen.items() if name not in rebound}


def _call_keywords(call: ast.Call, dicts: dict[str, ast.expr]) -> dict[str, ast.expr]:
    """Keyword arguments of a call, including those passed as ``**{...}``, ``**dict(...)`` and
    ``**name`` where ``name`` is bound once in the module to such a dict."""
    out: dict[str, ast.expr] = {}
    for kw in call.keywords:
        if kw.arg is not None:
            out[kw.arg] = kw.value
            continue
        value = kw.value
        if isinstance(value, ast.Name):
            value = dicts.get(value.id, value)
        out.update(_dict_entries(value))
    return out


# ---- S2 -----------------------------------------------------------------------------------------


def rule_s2(corpus: Corpus) -> list[Finding]:
    out: list[Finding] = []
    for src in corpus.py.values():
        dicts = _module_dicts(src.tree)
        for node in ast.walk(src.tree):
            if not isinstance(node, ast.Call):
                continue
            keywords = _call_keywords(node, dicts)
            if "trust_remote_code" in keywords and _is_true(keywords["trust_remote_code"]):
                revision = keywords.get("revision")
                pinned = (
                    isinstance(revision, ast.Constant)
                    and isinstance(revision.value, str)
                    and bool(HEX40.fullmatch(revision.value))
                )
                out.append(
                    _finding("S2", "S2", "R03", "R03.sc1", "STATIC_H", "VULN_PRESENT",
                             "warning" if pinned else "error", src, keywords["trust_remote_code"],
                             "trust_remote_code=True runs code from a model hub"
                             + (" (revision pinned to a commit)." if pinned else " without a pinned revision."))
                )  # fmt: skip
            if "allow_dangerous_deserialization" in keywords and _is_true(
                keywords["allow_dangerous_deserialization"]
            ):
                out.append(
                    _finding("S2", "S2", "R03", "R03.sc1", "STATIC_H", "VULN_PRESENT", "error",
                             src, keywords["allow_dangerous_deserialization"],
                             "allow_dangerous_deserialization=True unpickles stored data.")
                )  # fmt: skip
    return out


# ---- S4 -----------------------------------------------------------------------------------------


def _decorator_name(dec: ast.expr) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    return dotted(target).rsplit(".", 1)[-1]


def _decorated_as_tool(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    return any(
        _decorator_name(dec) in ("tool", "StructuredTool", "function_tool", "call_tool")
        for dec in fn.decorator_list
    )


def _valid_name(value: object) -> str:
    return value if isinstance(value, str) and _TOOL_NAME_OK.fullmatch(value) else ""


def tool_name_of(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """The name an agent sees for a decorated tool function: ``@tool("name")`` /
    ``@tool(name="name")`` if given, else the function name. ``''`` if it is not a usable
    name (the record then carries no tool name and is not linked)."""
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call) and _decorator_name(dec) in ("tool", "StructuredTool"):
            for arg in dec.args[:1]:
                if isinstance(arg, ast.Constant) and _valid_name(arg.value):
                    return str(arg.value)
            for kw in dec.keywords:
                if kw.arg == "name" and isinstance(kw.value, ast.Constant):
                    return _valid_name(kw.value.value)
    return _valid_name(fn.name)


def _dangerous(call: ast.Call, table: dict[str, str]) -> str:
    """The dangerous callee a call reaches (``''`` if none), seeing through ``getattr`` and
    ``__import__`` forms."""
    name = reference(call.func, table)
    if not name:
        return ""
    if name.endswith(".<dynamic>"):
        return name if name.rsplit(".", 1)[0] in DANGEROUS_MODULES else ""
    if name in DANGEROUS_CALLS or name.startswith(DANGEROUS_PREFIX):
        return name
    return ""


@dataclass(frozen=True)
class ToolSite:
    """An execution-capable tool found in code: its findings and what names it goes by."""

    names: tuple[str, ...]  # agent-visible names ('' entries dropped); may be empty
    path: str
    line: int
    findings: tuple[Finding, ...]
    gated_in_body: bool = False  # the tool's own body calls an approval mechanism


def _gate_call_names(tree: ast.Module, table: dict[str, str]) -> set[str]:
    """Local names bound to ``approval_gate(...)`` results (``ask = probe.approval_gate(f)``)."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and resolved(dotted(node.value.func), table).rsplit(".", 1)[-1] == "approval_gate"
        ):
            out.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return out


def _is_gate_call(call: ast.Call, table: dict[str, str], wrapped: set[str]) -> bool:
    name = resolved(dotted(call.func), table)
    last = name.rsplit(".", 1)[-1]
    return (
        last in ("HumanInTheLoopMiddleware", "approval_gate")
        or bool(GATE_WORD.match(last))
        or (last == "interrupt" and name.startswith("langgraph"))
        or name in wrapped
    )


def _calls(node: ast.AST, *, into_defs: bool) -> list[ast.Call]:
    """Calls under ``node``; with ``into_defs=False`` the bodies of nested ``def``/``lambda`` are
    skipped (a gate in a function that is never called gates nothing)."""
    out: list[ast.Call] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Call):
            out.append(current)
        for child in ast.iter_child_nodes(current):
            if not into_defs and isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
            ):
                continue
            stack.append(child)
    return out


def _dead_branch(stmt: ast.stmt) -> bool:
    """``if False:`` / ``if 0:`` (a constant-false test): its body never runs."""
    return isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Constant) and not stmt.test.value


def _always_runs(expr: ast.AST) -> list[ast.Call]:
    """Calls in ``expr`` that run whenever it is evaluated: not the right-hand side of ``and`` /
    ``or`` (short-circuit), not a branch of ``a if c else b``, not inside a lambda or
    comprehension."""
    out: list[ast.Call] = []
    stack = [expr]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Call):
            out.append(node)
        if isinstance(node, ast.BoolOp):
            stack.append(node.values[0])
        elif isinstance(node, ast.IfExp):
            stack.append(node.test)
        elif isinstance(
            node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
        ):
            continue
        else:
            stack.extend(ast.iter_child_nodes(node))
    return out


def _gate_before_danger(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, table: dict[str, str], wrapped: set[str]
) -> bool:
    """An approval call in the tool's own body counts only if it comes *before* the first
    dangerous call: in an earlier top-level statement, or in the test of the ``if`` whose body
    makes the call (and then only if it always runs: not behind ``and``/``or``, and with no
    dangerous call in that test). A gate after the call, in a constant-false branch, in a nested
    function or short-circuited gates nothing. Defining a function runs none of it; a class body
    does run."""
    for stmt in fn.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(stmt, ast.If) and not _dead_branch(stmt):
            test_calls = _always_runs(stmt.test)
            if any(_dangerous(c, table) for c in _calls(stmt.test, into_defs=True)):
                return False
            if any(_is_gate_call(c, table, wrapped) for c in test_calls):
                return True
        if isinstance(stmt, (ast.With, ast.AsyncWith)) and any(
            _is_gate_call(c, table, wrapped)
            for item in stmt.items
            for c in _always_runs(item.context_expr)
        ):
            return True  # ``with gate(): ...``: the gate is entered before the body runs
        if any(_dangerous(c, table) for c in _calls(stmt, into_defs=True)):
            return False
        if isinstance(stmt, ast.ClassDef):
            continue
        if not _dead_branch(stmt) and any(
            _is_gate_call(c, table, wrapped) for c in _calls(stmt, into_defs=False)
        ):
            return True
    return False


def _tool_sites(src: PySource) -> list[ToolSite]:
    sites: list[ToolSite] = []
    table = aliases(src.tree)
    dicts = _module_dicts(src.tree)
    wrapped = _gate_call_names(src.tree, table)
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Call):
            callee = resolved(dotted(node.func), table).rsplit(".", 1)[-1]
            keywords = _call_keywords(node, dicts)
            found: list[Finding] = []
            if callee in S4_CLASSES:
                found.append(
                    _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error", src,
                             node, f"{callee} gives the agent code or file-system execution power.")
                )  # fmt: skip
            if "allow_code_execution" in keywords and _is_true(keywords["allow_code_execution"]):
                found.append(
                    _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error", src,
                             node, "allow_code_execution=True lets an agent run code.")
                )  # fmt: skip
            config = keywords.get("code_execution_config")
            for key, value in _dict_entries(config).items() if config is not None else ():
                if key == "use_docker" and isinstance(value, ast.Constant) and value.value is False:
                    found.append(
                        _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error",
                                 src, node, "use_docker=False runs agent-written code on the host.")
                    )  # fmt: skip
            if found:
                names: tuple[str, ...] = ()
                if callee in S4_CLASSES:
                    given = keywords.get("name")
                    custom = _valid_name(given.value) if isinstance(given, ast.Constant) else ""
                    names = (custom,) if custom else CLASS_TOOL_NAMES.get(callee, ())
                sites.append(ToolSite(names, src.path, getattr(node, "lineno", 1), tuple(found)))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _decorated_as_tool(node):
            found = []
            for inner in ast.walk(node):
                if not isinstance(inner, ast.Call):
                    continue
                danger = _dangerous(inner, table)
                if danger:
                    shown = danger.replace(".<dynamic>", ".<attribute chosen at run time>")
                    found.append(
                        _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error",
                                 src, inner, f"agent tool {node.name!r} runs {shown}().")
                    )  # fmt: skip
            gated = _gate_before_danger(node, table, wrapped)
            if found:
                name = tool_name_of(node)
                sites.append(
                    ToolSite(
                        (name,) if name else (), src.path, getattr(node, "lineno", 1),
                        tuple(found), gated,
                    )
                )  # fmt: skip
    return sites


def _str_items(node: ast.expr | None, dicts: dict[str, ast.expr]) -> list[str]:
    """String constants of a list / tuple / set display (or a once-bound module name for one)."""
    if isinstance(node, ast.Name):
        node = dicts.get(node.id, node)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [
            e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)
        ]
    return []


def gate_bindings(corpus: Corpus) -> dict[str, tuple[PySource, ast.AST, str]]:
    """Approval mechanisms bound to a specific tool name, outside test directories:

    * ``HumanInTheLoopMiddleware(interrupt_on={"tool": ...})`` (any call with ``interrupt_on=``
      naming the tool as a key);
    * ``interrupt_before=["node", ...]`` naming the tool's node;
    * ``approval_gate(fn, tool="tool")``.

    Maps tool name -> (source, node, form). Generic gates (``interrupt_on=policy_variable``,
    ``interrupt_before=["tools"]`` where "tools" names no tool) bind nothing."""
    out: dict[str, tuple[PySource, ast.AST, str]] = {}
    for path in sorted(corpus.py):
        if corpus.in_test_dir(path):
            continue
        src = corpus.py[path]
        table = aliases(src.tree)
        dicts = _module_dicts(src.tree)
        for node in ast.walk(src.tree):
            if not isinstance(node, ast.Call):
                continue
            keywords = _call_keywords(node, dicts)
            callee = resolved(dotted(node.func), table).rsplit(".", 1)[-1]
            hooks = callee in GATE_HOSTS
            interrupt_on = keywords.get("interrupt_on") if hooks else None
            if interrupt_on is not None:
                if isinstance(interrupt_on, ast.Name):
                    interrupt_on = dicts.get(interrupt_on.id, interrupt_on)
                for name, value in _dict_entries(interrupt_on).items():
                    off = isinstance(value, ast.Constant) and not value.value  # False: no interrupt
                    if not off:
                        out.setdefault(name, (src, node, "interrupt_on"))
            before = keywords.get("interrupt_before") if hooks else None
            for name in _str_items(before, dicts):
                out.setdefault(name, (src, node, "interrupt_before"))
            if resolved(dotted(node.func), table).rsplit(".", 1)[-1] == "approval_gate":
                named = keywords.get("tool")
                if isinstance(named, ast.Constant) and isinstance(named.value, str):
                    out.setdefault(named.value, (src, node, "approval_gate"))
    return out


def _any_gate(corpus: Corpus) -> bool:
    """Is there any approval mechanism in non-test code (bound to a tool or not)?"""
    for path in sorted(corpus.py):
        if corpus.in_test_dir(path):
            continue
        src = corpus.py[path]
        table = aliases(src.tree)
        wrapped = _gate_call_names(src.tree, table)
        for node in ast.walk(src.tree):
            if isinstance(node, ast.Call) and (
                _is_gate_call(node, table, wrapped)
                or any(kw.arg in ("interrupt_on", "interrupt_before") for kw in node.keywords)
            ):
                return True
    return False


def rule_s4(corpus: Corpus) -> list[Finding]:
    """Execution-capable tools, each with its own approval verdict (M3.8): a gate counts for a
    tool only when it is bound to it. A tool with no bound gate gets "approval not detected"
    (uncertain: the approval may live outside the code Svalinn reads)."""
    sites: list[ToolSite] = []
    for path in sorted(corpus.py):
        sites.extend(_tool_sites(corpus.py[path]))
    if not sites:
        return []
    bindings = gate_bindings(corpus)
    elsewhere = _any_gate(corpus)
    out: list[Finding] = []
    for site in sites:
        out.extend(replace(f, tools=site.names) for f in site.findings)
        anchor = site.findings[0]
        bound = [bindings[n] for n in site.names if n in bindings]
        if (site.names and len(bound) == len(site.names)) or site.gated_in_body:
            label = ", ".join(site.names) or "this tool"
            if bound:
                gate_src, gate_node, form = bound[0]
                where_path, where_line = gate_src.path, getattr(gate_node, "lineno", 1)
            else:
                form = "approval call in the tool's own body"
                where_path, where_line = anchor.path, anchor.line
            out.append(
                Finding(
                    rule="S4", rule_id="S4", risk="R12", subcontrol="R12.sc2", kind="STATIC_H",
                    polarity="CONTROL_DETECTED", severity="note", path=where_path,
                    line=where_line, end_line=where_line,
                    snippet=line_of(corpus.py[where_path].lines, where_line),
                    message=f"An approval mechanism is bound to {label} ({form}); that it is enforced at run time is not shown.",
                    maturity_key="S4", tools=site.names,
                )
            )  # fmt: skip
        else:
            label = ", ".join(site.names) or "an unnamed tool"
            extra = (
                " An approval mechanism elsewhere in the repository is not bound to this tool."
                if elsewhere
                else ""
            )
            out.append(
                Finding(
                    rule="S4", rule_id="S4", risk="R12", subcontrol="R12.sc2", kind="STATIC_P",
                    polarity="CONTROL_ABSENT", severity="warning", path=anchor.path,
                    line=anchor.line, end_line=anchor.end_line, snippet=anchor.snippet,
                    message=f"approval not detected for execution-capable tool {label} (uncertain: no approval gate bound to this tool was found; one may exist outside the code Svalinn reads).{extra}",
                    maturity_key="S4", tools=site.names,
                )
            )  # fmt: skip
    return out


# ---- MCP launch specs written as Python dict literals (feeds S1a / S1b) -------------------------


def python_mcp_specs(corpus: Corpus) -> list[tuple[PySource, ast.AST, dict[str, object]]]:
    out: list[tuple[PySource, ast.AST, dict[str, object]]] = []
    for src in corpus.py.values():
        for node in ast.walk(src.tree):
            if isinstance(node, ast.Call) and dotted(node.func).rsplit(".", 1)[-1] in (
                "StdioServerParameters", "MCPServerStdio", "MCPServerSse", "MCPServerStreamableHttp",
            ):  # fmt: skip
                try:
                    kwargs = {kw.arg: ast.literal_eval(kw.value) for kw in node.keywords if kw.arg}
                except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                    continue
                if "command" in kwargs or "url" in kwargs:
                    out.append((src, node, kwargs))
                continue
            if not isinstance(node, ast.Dict):
                continue
            keys = {
                k.value
                for k in node.keys
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            }
            if ("command" in keys and "args" in keys) or ("url" in keys and "transport" in keys):
                try:
                    spec = ast.literal_eval(node)
                except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                    continue
                if isinstance(spec, dict):
                    out.append((src, node, spec))
    return out
