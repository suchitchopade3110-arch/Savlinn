"""Semgrep for S3 only (M0.4 F1, goal item 5).

Pinned 1.183.0; ``--metrics=off --disable-version-check --disable-nosem``; local clean-room rule
files only; an integer ``--timeout``; the files are an **explicit list in batches**, never a
directory (so no ``.semgrepignore``, ``.gitignore`` or built-in ignore can hide a file). A JSON
``errors`` entry (Semgrep exits 0 on a Timeout!), a non-zero exit or unparseable output is a
``ToolFailure`` -> INCOMPLETE.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from svalinn.parsers import ParseLimit, load_json
from svalinn.parsers.safe import ParseLimits
from svalinn.rules.tools import (
    MAX_OUTPUT_BYTES,
    ToolFailure,
    check_version,
    find_tool,
    run_tool,
    safe_arg,
)

RULE_DIR = Path(__file__).resolve().parent / "semgrep"
JSON_LIMITS = ParseLimits(max_bytes=MAX_OUTPUT_BYTES, max_depth=128)
BATCH = 200
PER_RULE_TIMEOUT_S = 20
BATCH_WALL_S = 600


@dataclass(frozen=True)
class SemgrepHit:
    check_id: str
    path: str
    line: int
    end_line: int
    message: str


def rule_files() -> list[Path]:
    return sorted(RULE_DIR.glob("*.yaml"))


def semgrep_argv(binary: str, rules: list[Path], batch: list[str]) -> list[str]:
    argv = [
        binary, "scan", "--json", "--quiet",
        "--metrics=off", "--disable-version-check", "--disable-nosem",
        "--timeout", str(PER_RULE_TIMEOUT_S), "--max-memory", "2000",
    ]  # fmt: skip
    for rule in rules:
        argv += ["--config", str(rule)]
    return [*argv, *(safe_arg(p) for p in batch)]


def _check_errors(data: dict[str, object]) -> None:
    """Any ``errors`` entry is INCOMPLETE. A Timeout is reported here with exit code 0 (F1.10)."""
    errors = data.get("errors")
    if errors:
        entries = errors if isinstance(errors, list) else [errors]
        kinds = sorted({str(e.get("type", "error"))[:30] for e in entries if isinstance(e, dict)})
        reason = "TIMEOUT" if any("Timeout" in k for k in kinds) else "TOOL_ERROR"
        raise ToolFailure(
            "semgrep", reason, f"semgrep reported errors: {', '.join(kinds) or 'unknown'}"
        )


def run_semgrep(
    root: str,
    paths: list[str],
    *,
    binary: str | None = None,
    batch_size: int = BATCH,
    rules: list[Path] | None = None,
    wall_s: int = BATCH_WALL_S,
) -> list[SemgrepHit]:
    """Run S3 on ``paths`` (repository-relative, from the walker). Raises ``ToolFailure``."""
    python_paths = [p for p in paths if p.lower().endswith((".py", ".pyi", ".pyw"))]
    if not python_paths:
        return []
    exe = binary or find_tool("semgrep")
    check_version("semgrep", exe)
    hits: list[SemgrepHit] = []
    failure: ToolFailure | None = None
    for start in range(0, len(python_paths), batch_size):
        batch = python_paths[start : start + batch_size]
        try:
            hits.extend(_run_batch(exe, root, batch, rules, wall_s))
        except ToolFailure as exc:
            hits.extend(h for h in exc.partial if isinstance(h, SemgrepHit))
            failure = failure or exc
    if failure is not None:
        failure.partial = list(hits)  # every confirmed hit survives the failure
        raise failure
    return hits


def _run_batch(
    exe: str, root: str, batch: list[str], rules: list[Path] | None, wall_s: int
) -> list[SemgrepHit]:
    out = run_tool(
        "semgrep", semgrep_argv(exe, rules or rule_files(), batch), cwd=root, timeout_s=wall_s,
        env_extra={"SEMGREP_SEND_METRICS": "off"},
    )  # fmt: skip
    if out.returncode != 0:
        raise ToolFailure("semgrep", "TOOL_ERROR", f"semgrep exited {out.returncode}")
    try:
        data = load_json(out.stdout, JSON_LIMITS, "semgrep output")
    except ParseLimit as exc:
        raise ToolFailure(
            "semgrep", "TOOL_ERROR", f"semgrep output unusable: {exc.reason}"
        ) from None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ToolFailure("semgrep", "TOOL_ERROR", "semgrep output has no results list")
    found: list[SemgrepHit] = []
    for result in data["results"]:
        try:
            path = str(result["path"]).removeprefix("./")
            found.append(
                SemgrepHit(
                    str(result["check_id"]).rsplit(".", 1)[-1], path,
                    int(result["start"]["line"]), int(result["end"]["line"]), "",
                )
            )  # fmt: skip
        except (KeyError, TypeError, ValueError):
            raise ToolFailure(
                "semgrep", "TOOL_ERROR", "semgrep result has an unexpected shape"
            ) from None
    try:
        _check_errors(data)
    except ToolFailure as exc:
        exc.partial = list(found)
        raise
    return found
