"""Rules that read Python (and notebook) source with ``ast``: S2, S4, and the MCP launch specs
written as Python dicts. Findings carry ``file:line``, a one-line snippet for the M1
fingerprint and fix text (added when the record is built)."""

from __future__ import annotations

import ast
import re

from svalinn.rules.common import Finding, dotted, line_of
from svalinn.rules.corpus import Corpus, PySource

HEX40 = re.compile(r"^[0-9a-f]{40}$")
S4_CLASSES = frozenset(
    {"ShellTool", "PythonREPLTool", "PythonAstREPLTool", "FileManagementToolkit", "BashProcess"}
)
DANGEROUS_CALLS = frozenset({"exec", "eval", "compile", "os.system", "os.popen"})
DANGEROUS_PREFIX = ("subprocess.",)
GATE_NAMES = frozenset(
    {"HumanInTheLoopMiddleware", "approval_gate", "interrupt_on", "interrupt_before", "interrupt"}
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
    return isinstance(node, ast.Constant) and node.value is True


# ---- S2 -----------------------------------------------------------------------------------------


def rule_s2(corpus: Corpus) -> list[Finding]:
    out: list[Finding] = []
    for src in corpus.py.values():
        for node in ast.walk(src.tree):
            if not isinstance(node, ast.Call):
                continue
            keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            if "trust_remote_code" in keywords and _is_true(keywords["trust_remote_code"]):
                revision = keywords.get("revision")
                pinned = (
                    isinstance(revision, ast.Constant)
                    and isinstance(revision.value, str)
                    and bool(HEX40.fullmatch(revision.value))
                )
                out.append(
                    _finding("S2", "S2", "R03", "R03.sc1", "STATIC_H", "VULN_PRESENT",
                             "warning" if pinned else "error", src, node,
                             "trust_remote_code=True runs code from a model hub"
                             + (" (revision pinned to a commit)." if pinned else " without a pinned revision."))
                )  # fmt: skip
            if "allow_dangerous_deserialization" in keywords and _is_true(
                keywords["allow_dangerous_deserialization"]
            ):
                out.append(
                    _finding("S2", "S2", "R03", "R03.sc1", "STATIC_H", "VULN_PRESENT", "error",
                             src, node, "allow_dangerous_deserialization=True unpickles stored data.")
                )  # fmt: skip
    return out


# ---- S4 -----------------------------------------------------------------------------------------


def _decorated_as_tool(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in fn.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        name = dotted(target).rsplit(".", 1)[-1]
        if name in ("tool", "StructuredTool", "function_tool"):
            return True
    return False


def _dangerous(call: ast.Call) -> bool:
    name = dotted(call.func)
    return name in DANGEROUS_CALLS or name.startswith(DANGEROUS_PREFIX)


def _tool_findings(src: PySource) -> list[Finding]:
    out: list[Finding] = []
    for node in ast.walk(src.tree):
        if isinstance(node, ast.Call):
            callee = dotted(node.func).rsplit(".", 1)[-1]
            keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            if callee in S4_CLASSES:
                out.append(
                    _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error", src,
                             node, f"{callee} gives the agent code or file-system execution power.")
                )  # fmt: skip
            if "allow_code_execution" in keywords and _is_true(keywords["allow_code_execution"]):
                out.append(
                    _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error", src,
                             node, "allow_code_execution=True lets an agent run code.")
                )  # fmt: skip
            config = keywords.get("code_execution_config")
            if isinstance(config, ast.Dict):
                for key, value in zip(config.keys, config.values, strict=False):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value == "use_docker"
                        and isinstance(value, ast.Constant)
                        and value.value is False
                    ):
                        out.append(
                            _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error",
                                     src, node, "use_docker=False runs agent-written code on the host.")
                        )  # fmt: skip
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _decorated_as_tool(node):
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call) and _dangerous(inner):
                    out.append(
                        _finding("S4", "S4", "R12", "R12.sc1", "STATIC_H", "VULN_PRESENT", "error",
                                 src, inner, f"agent tool {node.name!r} runs {dotted(inner.func)}().")
                    )  # fmt: skip
    return out


def _first_gate(corpus: Corpus) -> tuple[PySource, ast.AST] | None:
    for path in sorted(corpus.py):
        src = corpus.py[path]
        for node in ast.walk(src.tree):
            names: list[str] = []
            if isinstance(node, ast.Name):
                names.append(node.id)
            elif isinstance(node, ast.Attribute):
                names.append(node.attr)
            elif isinstance(node, ast.keyword) and node.arg:
                names.append(node.arg)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.append(node.name)
            for name in names:
                if name in GATE_NAMES or GATE_WORD.match(name):
                    return src, node
    return None


def rule_s4(corpus: Corpus) -> list[Finding]:
    tools: list[Finding] = []
    for path in sorted(corpus.py):
        tools.extend(_tool_findings(corpus.py[path]))
    if not tools:
        return []
    gate = _first_gate(corpus)
    anchor = tools[0]
    if gate is not None:
        src, node = gate
        tools.append(
            _finding("S4", "S4", "R12", "R12.sc2", "STATIC_H", "CONTROL_DETECTED", "note", src, node,
                     "An approval or interrupt mechanism exists in the code (enforcement is not shown).")
        )  # fmt: skip
    else:
        tools.append(
            Finding(
                rule="S4", rule_id="S4", risk="R12", subcontrol="R12.sc2", kind="STATIC_P",
                polarity="CONTROL_ABSENT", severity="warning", path=anchor.path, line=anchor.line,
                end_line=anchor.end_line, snippet=anchor.snippet,
                message="approval not detected for an execution-capable tool (uncertain: an approval may exist elsewhere).",
                maturity_key="S4",
            )
        )  # fmt: skip
    return tools


# ---- MCP launch specs written as Python dict literals (feeds S1a / S1b) -------------------------


def python_mcp_specs(corpus: Corpus) -> list[tuple[PySource, ast.Dict, dict[str, object]]]:
    out: list[tuple[PySource, ast.Dict, dict[str, object]]] = []
    for src in corpus.py.values():
        for node in ast.walk(src.tree):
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
