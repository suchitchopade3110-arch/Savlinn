"""Version-aware Bandit ingestion (M0.4 F2, F3; goal item 6).

``bandit -f json --ignore-nosec -c <ours> --ini <svalinn.bandit>`` on the walker's explicit file
list: ``--ini`` stops any ``.bandit`` in the scanned repository from suppressing findings or
aborting the scan (F2.2, F2.9), ``--ignore-nosec`` reports ``# nosec`` lines (F2.7). Only the
three checks Svalinn ingests run (B301, B614, B615). Findings are capped at LIKELY_FAILURE by
the resolver (kind EXTERNAL_TOOL).

B614 (``torch.load``) is **never dropped**. On torch >= 2.6 (from lock files) it is downgraded
to ``note`` with the reason, and only when the call has no ``weights_only=False`` and no
``pickle_module=`` and the repository never mentions ``TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD``.
"""

from __future__ import annotations

import ast
import posixpath
from dataclasses import dataclass
from pathlib import Path

from svalinn.parsers import ParseLimit, load_json
from svalinn.parsers.safe import ParseLimits
from svalinn.rules.common import Finding, dotted
from svalinn.rules.corpus import Corpus
from svalinn.rules.tools import (
    MAX_OUTPUT_BYTES,
    ToolFailure,
    check_version,
    find_tool,
    run_tool,
    safe_arg,
)

CONFIG_DIR = Path(__file__).resolve().parent / "bandit"
TESTS = "B301,B614,B615"
JSON_LIMITS = ParseLimits(max_bytes=MAX_OUTPUT_BYTES, max_depth=128)
BATCH = 300
WALL_S = 600
ENV_OVERRIDE = "TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD"
RISKS = {
    "B301": ("R04", "R04.sc1"),
    "B614": ("R03", "R03.sc2"),
    "B615": ("R03", "R03.sc2"),
}
SEVERITY = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


@dataclass(frozen=True)
class BanditHit:
    test_id: str
    path: str
    line: int
    end_line: int
    severity: str
    text: str


def bandit_argv(binary: str, batch: list[str]) -> list[str]:
    return [
        binary, "-f", "json", "--ignore-nosec", "-q",
        "-c", str(CONFIG_DIR / "svalinn-bandit.yaml"),
        "--ini", str(CONFIG_DIR / "svalinn.bandit"),
        "-t", TESTS,
        *(safe_arg(p) for p in batch),
    ]  # fmt: skip


def run_bandit(
    root: str, paths: list[str], *, binary: str | None = None, batch_size: int = BATCH
) -> tuple[list[BanditHit], list[tuple[str, str]]]:
    """``(hits, file_errors)``; ``file_errors`` are files Bandit could not parse (INCOMPLETE for
    that file). Raises ``ToolFailure`` for anything that makes the whole run untrustworthy."""
    python_paths = [p for p in paths if p.endswith(".py")]
    if not python_paths:
        return [], []
    exe = binary or find_tool("bandit")
    check_version("bandit", exe)
    hits: list[BanditHit] = []
    file_errors: list[tuple[str, str]] = []
    for start in range(0, len(python_paths), batch_size):
        batch = python_paths[start : start + batch_size]
        out = run_tool("bandit", bandit_argv(exe, batch), cwd=root, timeout_s=WALL_S)
        if out.returncode not in (0, 1):  # 1 = issues found
            raise ToolFailure("bandit", "TOOL_ERROR", f"bandit exited {out.returncode}")
        try:
            data = load_json(out.stdout, JSON_LIMITS, "bandit output")
        except ParseLimit as exc:
            raise ToolFailure(
                "bandit", "TOOL_ERROR", f"bandit output unusable: {exc.reason}"
            ) from None
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ToolFailure("bandit", "TOOL_ERROR", "bandit output has no results list")
        for error in data.get("errors") or []:
            if isinstance(error, dict):
                file_errors.append(
                    (
                        posixpath.normpath(str(error.get("filename", "?"))),
                        str(error.get("reason", "error"))[:80],
                    )
                )
        for item in data["results"]:
            try:
                hits.append(
                    BanditHit(
                        str(item["test_id"]),
                        posixpath.normpath(str(item["filename"])),
                        int(item["line_number"]),
                        int((item.get("line_range") or [item["line_number"]])[-1]),
                        str(item["issue_severity"]).upper(),
                        str(item["issue_text"])[:300],
                    )
                )
            except (KeyError, TypeError, ValueError):
                raise ToolFailure(
                    "bandit", "TOOL_ERROR", "bandit result has an unexpected shape"
                ) from None
    return hits, file_errors


# ---- B614 downgrade -----------------------------------------------------------------------------


def _load_calls_on(tree: ast.Module, line: int, end_line: int) -> list[ast.Call]:
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and dotted(node.func).rsplit(".", 1)[-1] == "load"
        and line <= getattr(node, "lineno", -1) <= end_line
    ]


def call_keeps_pickle(call: ast.Call) -> bool:
    """True if this ``torch.load`` call may still unpickle: ``weights_only`` present and not the
    literal True, ``pickle_module=``, or ``**kwargs`` (unknowable)."""
    for kw in call.keywords:
        if kw.arg is None:
            return True
        if kw.arg == "pickle_module":
            return True
        if kw.arg == "weights_only" and not (
            isinstance(kw.value, ast.Constant) and kw.value.value is True
        ):
            return True
    return False


def downgrade_b614(
    hit: BanditHit, corpus: Corpus, torch_ok: bool, env_mentioned: bool
) -> str | None:
    """The reason B614 may be downgraded to a note, or ``None`` to keep its level."""
    if hit.test_id != "B614" or not torch_ok or env_mentioned:
        return None
    src = corpus.py.get(hit.path)
    if src is None:
        return None
    calls = _load_calls_on(src.tree, hit.line, hit.end_line)
    if not calls or any(call_keeps_pickle(c) for c in calls):
        return None
    return (
        "torch >= 2.6 is pinned and torch.load defaults to weights_only=True here "
        "(no weights_only=False, no pickle_module=, no TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD in the repository)"
    )


def ingest(hits: list[BanditHit], corpus: Corpus, torch_ok: bool) -> list[Finding]:
    env_mentioned = any(ENV_OVERRIDE in t.text for t in corpus.texts.values())
    out: list[Finding] = []
    for hit in hits:
        risk = RISKS.get(hit.test_id)
        if risk is None:
            continue
        severity = SEVERITY.get(hit.severity, "warning")
        message = f"Bandit {hit.test_id}: {hit.text}"
        reason = downgrade_b614(hit, corpus, torch_ok, env_mentioned)
        if reason is not None:
            severity = "note"
            message += f" [downgraded to note: {reason}]"
        src = corpus.py.get(hit.path)
        snippet = src.lines[hit.line - 1].strip() if src and 1 <= hit.line <= len(src.lines) else ""
        out.append(
            Finding(
                rule="bandit",
                rule_id=hit.test_id,
                risk=risk[0],
                subcontrol=risk[1],
                kind="EXTERNAL_TOOL",
                polarity="VULN_PRESENT",
                severity=severity,
                path=hit.path,
                line=hit.line,
                end_line=hit.end_line,
                snippet=snippet,
                message=message,
                tool="bandit",
                maturity_section="external",
                maturity_key="bandit",
            )
        )
    return out
