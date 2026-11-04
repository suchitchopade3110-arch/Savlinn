"""What a rule produces and how it becomes an M1 evidence record."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from svalinn.parsers import ParseLimit

#: Fix text shown next to each rule's findings.
FIX_TEXT = {
    "S1a": "Pin the MCP server: npx package@x.y.z, uvx package==x.y.z, or a docker image digest (@sha256:...).",
    "S1b": "Use https:// (or a local socket) for remote MCP servers.",
    "S2": "Do not load remote code: remove trust_remote_code=True or pin revision= to a 40-character commit; never set allow_dangerous_deserialization=True on data you do not control.",
    "S3": "Never pass model output to eval/exec/subprocess/SQL; parse it as data and use an allow-list or parameterised queries.",
    "S4": "Gate execution-capable tools behind human approval (LangChain HumanInTheLoopMiddleware, interrupt_on=, or probe.approval_gate).",
    "SX": "Remove SVALINN_TEST_MODE from production configuration; it disables safety gates only in test environments.",
    "R1": "Wrap every model client with probe.wrap_openai(), put probe.langchain_middleware() in every create_agent(middleware=[...]), and wrap or declare every tool (probe.tool(), probe.declare()). See examples/INTEGRATION.md.",
    "bandit": "See the Bandit finding for this check.",
}


@dataclass(frozen=True)
class Finding:
    rule: str  # S1a ... SX | bandit
    rule_id: str  # tool.rule_id, e.g. "S2" or "B614"
    risk: str
    subcontrol: str
    kind: str  # STATIC_H | STATIC_P | POLICY_H | EXTERNAL_TOOL
    polarity: str  # VULN_PRESENT | CONTROL_ABSENT | CONTROL_DETECTED
    severity: str  # error | warning | note
    path: str
    line: int
    end_line: int
    snippet: str
    message: str
    tool: str = "svalinn-static"
    maturity_section: str = "rules"
    maturity_key: str = ""
    suppression: tuple[str, str] | None = None  # (kind, text): metadata only, never a status
    tools: tuple[str, ...] = ()  # agent tool names this finding is about (M3-B linking)


def parse_python(source: str, what: str) -> ast.Module:
    """``ast.parse`` with hostile input in mind: deep nesting or huge expressions become
    ``ParseLimit``, never a crash."""
    try:
        return ast.parse(source)
    except (RecursionError, MemoryError):
        raise ParseLimit("cap_depth", f"{what}: Python source is nested too deeply") from None
    except (SyntaxError, ValueError):
        raise ParseLimit("bad_syntax", f"{what}: Python source does not parse") from None


def dotted(node: ast.AST) -> str:
    """``a.b.c`` for Name/Attribute chains, '' otherwise."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def line_of(lines: list[str], number: int) -> str:
    return lines[number - 1].strip() if 1 <= number <= len(lines) else ""


def record_dict(
    finding: Finding,
    *,
    commit: str,
    tool_version: str,
    ruleset_sha: str,
    maturity: str,
    observed_at: datetime,
    image_digest: str | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "schema": "svalinn.evidence/v1",
        "risk_id": finding.risk,
        "subcontrol_id": finding.subcontrol,
        "kind": finding.kind,
        "polarity": finding.polarity,
        "maturity": maturity,
        "severity": finding.severity,
        "subject": {
            "commit_sha": commit,
            "sha_source": "scanned",
            **({"image_digest": image_digest} if image_digest else {}),
        },
        "tool": {
            "name": finding.tool,
            "version": tool_version,
            "ruleset_sha": ruleset_sha,
            "rule_id": finding.rule_id,
        },
        "message": f"{finding.message} Fix: {FIX_TEXT.get(finding.rule, '')}".strip(),
        "location": {
            "path": finding.path,
            "line": finding.line,
            "end_line": max(finding.end_line, finding.line),
            "snippet": finding.snippet[:900],
        },
        "observed_at": observed_at.isoformat(),
    }
    if finding.tools:
        record["agent_tools"] = sorted(set(finding.tools))
    if finding.suppression is not None:
        record["suppression"] = {
            "kind": finding.suppression[0],
            "text": finding.suppression[1][:900],
        }
    return record
