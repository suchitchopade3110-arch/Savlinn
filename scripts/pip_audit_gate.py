"""The advisory gate (M6-E): pip-audit on both lock files, any advisory fails.

    python scripts/pip_audit_gate.py            # needs network (the PyPI advisory API)

Audits ``docker/requirements-tools.lock`` and ``docker/requirements-runtime.lock`` with
``pip-audit --require-hashes --disable-pip --strict``. A known advisory may be ignored only by a
row of ``docs/peakskill/ADVISORY-EXCEPTIONS.md``; this script builds every ``--ignore-vuln`` from
that table after validating it (all fields, a review-by date at most 90 days after the date
accepted, not past). Install pip-audit from ``release/requirements-audit.lock`` (hashes).

Exit codes: 0 no advisory left, the exceptions valid; 1 an advisory, or an invalid or expired
exception; 3 could not run (pip-audit missing, no network, unparseable output, an empty audit):
never a pass by default.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ("docker/requirements-tools.lock", "docker/requirements-runtime.lock")
EXCEPTIONS = ROOT / "docs" / "peakskill" / "ADVISORY-EXCEPTIONS.md"
MAX_DAYS = 90
ID_RE = re.compile(
    r"(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|OSV-[\w-]+)"
)
BEGIN, END = "<!-- exceptions:begin -->", "<!-- exceptions:end -->"
FIELDS = ("id", "package", "why", "accepted_by", "accepted_on", "review_by")

Runner = Callable[[list[str]], tuple[int, str]]


@dataclass(frozen=True)
class ExceptionRow:
    id: str
    package: str
    why: str
    accepted_by: str
    accepted_on: str
    review_by: str


class GateError(Exception):
    """Could not run (exit 3)."""


def parse_exceptions(text: str) -> tuple[list[ExceptionRow], list[str]]:
    """The rows of the table between the markers, and every problem found parsing them."""
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) > text.index(END):
        return [], ["the exceptions table markers are missing, duplicated or out of order"]
    body = text.split(BEGIN, 1)[1].split(END, 1)[0]
    rows = [line.strip() for line in body.splitlines() if line.strip()]
    problems: list[str] = []
    if len(rows) < 2 or not rows[0].startswith("|") or not set(rows[1]) <= set("|-: "):
        return [], ["the exceptions table has no header and separator row"]
    entries: list[ExceptionRow] = []
    for row in rows[2:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        if not row.startswith("|") or not row.endswith("|") or len(cells) != len(FIELDS):
            problems.append(f"malformed exception row: {row[:80]!r}")
            continue
        entries.append(ExceptionRow(*cells))
    return entries, problems


def _day(value: str) -> date | None:
    try:
        return date.fromisoformat(value) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) else None
    except ValueError:
        return None


def validate_exceptions(entries: list[ExceptionRow], today: date) -> list[str]:
    """Every reason an exception may not be used. An empty list means every ignore is valid."""
    problems: list[str] = []
    seen: set[str] = set()
    for e in entries:
        where = f"exception {e.id or '?'}"
        if not ID_RE.fullmatch(e.id):
            problems.append(f"{where}: not an advisory ID")
        if e.id in seen:
            problems.append(f"{where}: listed twice")
        seen.add(e.id)
        if e.accepted_by.strip().upper().startswith("PENDING"):
            problems.append(f"{where}: awaiting approval (accepted by is {e.accepted_by!r})")
            continue
        for name in ("package", "accepted_by"):
            if not getattr(e, name):
                problems.append(f"{where}: {name} is empty")
        if len(e.why) < 30:
            problems.append(f"{where}: 'why it is not reachable' is missing or too short")
        accepted, review = _day(e.accepted_on), _day(e.review_by)
        if accepted is None or review is None:
            problems.append(f"{where}: dates must be YYYY-MM-DD")
            continue
        if accepted > today:
            problems.append(f"{where}: accepted in the future ({e.accepted_on})")
        if review <= accepted:
            problems.append(f"{where}: review-by is not after the date accepted")
        if review - accepted > timedelta(days=MAX_DAYS):
            problems.append(f"{where}: review-by is more than {MAX_DAYS} days after acceptance")
        if review < today:
            problems.append(f"{where}: expired on {e.review_by}; re-check it, then renew or remove")
    return problems


def audit_argv(lock: str, ignores: list[str]) -> list[str]:
    argv = [
        sys.executable, "-m", "pip_audit", "-r", lock, "--require-hashes", "--disable-pip",
        "--strict", "--progress-spinner", "off", "--format", "json",
    ]  # fmt: skip
    for vuln_id in ignores:
        argv += ["--ignore-vuln", vuln_id]
    return argv


def run_pip_audit(argv: list[str]) -> tuple[int, str]:
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv, no shell
            argv, capture_output=True, text=True, timeout=900, check=False, cwd=ROOT
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GateError(f"could not run pip-audit: {type(exc).__name__}") from None
    if done.returncode not in (0, 1):
        raise GateError(f"pip-audit failed ({done.returncode}): {done.stderr.strip()[-300:]}")
    return done.returncode, done.stdout


def pinned_names(lock: Path) -> set[str]:
    """Names pinned without an environment marker: pip-audit must have audited each of them."""
    text = lock.read_text(encoding="utf-8")
    return {
        m.group(1).lower().replace("_", "-")
        for m in re.finditer(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==\S+(?= \\|$)", text, re.M)
    }


def audit_lock(lock: str, ignores: list[str], runner: Runner, root: Path = ROOT) -> list[str]:
    """The advisories left in ``lock`` after the valid ignores (empty: clean). Raises GateError."""
    code, out = runner(audit_argv(str(root / lock), ignores))
    try:
        data = json.loads(out)
        deps = data["dependencies"]
        if not isinstance(deps, list):
            raise TypeError
    except (ValueError, KeyError, TypeError):
        raise GateError(f"{lock}: pip-audit printed no usable JSON (exit {code})") from None
    audited = {
        str(d.get("name", "")).lower().replace("_", "-") for d in deps if isinstance(d, dict)
    }
    missing = pinned_names(root / lock) - audited
    if not deps or missing:
        raise GateError(f"{lock}: pip-audit did not audit {sorted(missing)[:5] or 'anything'}")
    found: list[str] = []
    for dep in deps:
        if dep.get("skip_reason"):
            found.append(f"{dep.get('name')}: not audited ({dep['skip_reason']})")
        for vuln in dep.get("vulns", []):
            if vuln.get("id") not in ignores:
                found.append(f"{dep.get('name')} {dep.get('version')}: {vuln.get('id')}")
    return found


def run_gate(
    *, today: date, exceptions_text: str, runner: Runner = run_pip_audit,
    locks: tuple[str, ...] = LOCKS, root: Path = ROOT,
) -> tuple[int, list[str]]:  # fmt: skip
    """Returns (exit code, lines to print)."""
    entries, problems = parse_exceptions(exceptions_text)
    problems += validate_exceptions(entries, today)
    if problems:
        return 1, [f"advisory exceptions invalid: {p}" for p in problems]
    ignores = [e.id for e in entries]
    lines: list[str] = []
    failed = False
    try:
        for lock in locks:
            left = audit_lock(lock, ignores, runner, root)
            failed = failed or bool(left)
            lines += [f"{lock}: {item}" for item in left]
            if not left:
                note = f" after ignoring {ignores}" if ignores else ""
                lines.append(f"{lock}: no known advisories left{note}")
    except GateError as exc:
        return 3, [f"pip-audit gate: could not run: {exc}"]
    return (1 if failed else 0), lines


def main() -> int:
    code, lines = run_gate(
        today=date.today(), exceptions_text=EXCEPTIONS.read_text(encoding="utf-8")
    )
    print("\n".join(lines))
    return code


if __name__ == "__main__":
    sys.exit(main())
