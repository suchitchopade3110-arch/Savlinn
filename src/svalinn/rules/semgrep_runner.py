"""Semgrep for S3 only (M0.4 F1, goal item 5).

Pinned 1.185.0; ``--metrics=off --disable-version-check --disable-nosem``; local clean-room rule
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
    Run,
    ToolFailure,
    check_version,
    error_type,
    excerpt,
    find_tool,
    run_tool,
    safe_arg,
    settle,
)

RULE_DIR = Path(__file__).resolve().parent / "semgrep"
JSON_LIMITS = ParseLimits(max_bytes=MAX_OUTPUT_BYTES, max_depth=128)
BATCH = 200
PER_RULE_TIMEOUT_S = 20
BATCH_WALL_S = 600
MAX_DETAIL = 1400
#: Worker count, the same on every host (M6-F). Semgrep's default follows the CPU count, and each
#: worker takes about 1 GiB of address space under the engine's 10 GiB RLIMIT_AS, which the tool
#: inherits: from about 10 workers it exits 2. Two is within ~10% of the best wall time on both 2
#: and 4 CPUs. Measurements: docs/peakskill/facts/M6F-semgrep-many-core.md.
JOBS = 2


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
        "--metrics=off", "--disable-version-check", "--disable-nosem", "--jobs", str(JOBS),
        "--timeout", str(PER_RULE_TIMEOUT_S), "--max-memory", "2000",
    ]  # fmt: skip
    for rule in rules:
        argv += ["--config", str(rule)]
    return [*argv, *(safe_arg(p) for p in batch)]


def _failure(reason: str, detail: str, out: Run, errors: object, root: str) -> ToolFailure:
    said = excerpt(out.stderr, errors, root)
    return ToolFailure(
        "semgrep", reason, settle(f"{detail}; {said}" if said else detail, MAX_DETAIL)
    )


def _json_errors(stdout: bytes) -> object:
    """The ``errors`` list of a failed run, if its output can be read. Only shown, never judged."""
    try:
        data = load_json(stdout, JSON_LIMITS, "semgrep output")
    except ParseLimit:
        return None
    return data.get("errors") if isinstance(data, dict) else None


def _check_errors(data: dict[str, object], out: Run, root: str) -> None:
    """Any ``errors`` entry is INCOMPLETE. A Timeout is reported here with exit code 0 (F1.10)."""
    errors = data.get("errors")
    if errors:
        entries = errors if isinstance(errors, list) else [errors]
        kinds = sorted({str(e.get("type", "error"))[:30] for e in entries if isinstance(e, dict)})
        reason = "TIMEOUT" if any("Timeout" in k for k in kinds) else "TOOL_ERROR"
        named = sorted({error_type(e, root) for e in entries if isinstance(e, dict)})[:8]
        detail = f"semgrep reported errors: {', '.join(named) or 'unknown'}"
        raise _failure(reason, detail, out, entries, root)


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
        detail = f"semgrep exited {out.returncode}"
        raise _failure("TOOL_ERROR", detail, out, _json_errors(out.stdout), root)
    try:
        data = load_json(out.stdout, JSON_LIMITS, "semgrep output")
    except ParseLimit as exc:
        detail = f"semgrep output unusable: {exc.reason}"
        raise _failure("TOOL_ERROR", detail, out, None, root) from None
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        detail = "semgrep output has no results list"
        raise _failure("TOOL_ERROR", detail, out, _json_errors(out.stdout), root)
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
        _check_errors(data, out, root)
    except ToolFailure as exc:
        exc.partial = list(found)
        raise
    return found
