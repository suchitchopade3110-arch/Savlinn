"""M5-B: re-scan the 90 held-out repositories and measure the INCOMPLETE rate (goal J2, J4).

    python scripts/eval_incomplete.py scan --label <name>     # scan each repository once
    python scripts/eval_incomplete.py report --label <name>   # compare with the M4 scans
    python scripts/eval_incomplete.py check                   # `make eval-incomplete`: verify the recorded runs

The repositories, their pinned SHAs and the M4 evidence come from ``eval/scans/summary.json`` and
``eval/scans/evidence/`` (frozen). Each repository is fetched at its pinned commit (data, never
code) and scanned once in the hardened container with the engine of the current tree; the evidence
is written to ``eval/incomplete/<label>/``. Nothing here changes the M4 record.

``eval/incomplete/CURRENT`` names the one label whose evidence must have been made by the engine in
this tree (``make eval-incomplete`` checks it, ``scripts/release_notes.py`` reads its rate). Every
other label, ``final`` (the v0.1.0 record) included, is only checked against its own report. A change
of engine (a Semgrep bump) therefore needs a new recorded run and a new CURRENT, never an edit of the
check.

``report`` writes the before/after INCOMPLETE breakdown and, for the Semgrep bump, the findings that
changed between the M4 scans (Semgrep 1.183.0) and a scan with the same engine plus Semgrep 1.185.0.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from eval_common import ROOT
from eval_scan import checkout, safe

EVAL = ROOT / "eval"
M4_SUMMARY = EVAL / "scans" / "summary.json"
M4_EVIDENCE = EVAL / "scans" / "evidence"
OUT = EVAL / "incomplete"
LABEL_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
WORKERS = 2
EPOCH = "1764374400"  # fixed: 2025-11-29T00:00:00Z, so evidence is comparable run to run
TARGET = 0.10


def repositories() -> list[dict[str, Any]]:
    """The scanned repositories (90), exactly as M4 scanned them."""
    summary = json.loads(M4_SUMMARY.read_text(encoding="utf-8"))
    manifest = json.loads((EVAL / "manifest.json").read_text(encoding="utf-8"))
    urls = {r["name"]: r["url"] for body in manifest["pools"].values() for r in body["draw"]}
    seen: dict[str, dict[str, Any]] = {}
    for pool, rows in summary["results"].items():
        for row in rows:
            if "fetch_error" in row:
                continue
            seen.setdefault(
                row["name"],
                {"name": row["name"], "sha": row["sha"], "pool": pool, "url": urls[row["name"]]},
            )
    return sorted(seen.values(), key=lambda r: str(r["name"]))


def load(path: Path) -> dict[str, Any]:
    with gzip.open(path, "rb") as handle:
        return json.loads(handle.read())  # type: ignore[no-any-return]  # parse-ok: our own file


def worker(name: str, label: str) -> int:
    from svalinn import container

    repo = next(r for r in repositories() if r["name"] == name)
    target = checkout(repo)
    started = time.monotonic()
    outcome = container.scan_in_container(target, commit=repo["sha"])
    row: dict[str, Any] = {"name": name, "wall_s": round(time.monotonic() - started, 1)}
    if outcome.evidence_bytes is None:
        row["failure"] = outcome.failure
    else:
        out = OUT / label
        out.mkdir(parents=True, exist_ok=True)
        with (out / f"{safe(name)}.json.gz").open("wb") as raw:
            raw.write(gzip.compress(outcome.evidence_bytes, mtime=0))
    print(json.dumps(row))
    return 0


def run_worker(name: str, label: str) -> dict[str, Any]:
    done = subprocess.run(
        [sys.executable, str(Path(__file__)), "--worker", name, "--label", label],
        capture_output=True, text=True, env={**os.environ, "SOURCE_DATE_EPOCH": EPOCH},
        timeout=3 * 3600, check=False,
    )  # fmt: skip
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    if done.returncode != 0 or not lines:
        return {"name": name, "crash": (done.stderr or done.stdout)[-400:]}
    return json.loads(lines[-1])  # type: ignore[no-any-return]


def scan(label: str, only: list[str] | None = None) -> int:
    repos = [r for r in repositories() if not only or r["name"] in only]
    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for row in pool.map(lambda r: run_worker(r["name"], label), repos):
            rows.append(row)
            print(row, flush=True)
    (OUT / label).mkdir(parents=True, exist_ok=True)
    (OUT / label / "run.json").write_text(
        json.dumps({"label": label, "rows": rows}, indent=1, sort_keys=True) + "\n"
    )
    return 0 if all("crash" not in r and "failure" not in r for r in rows) else 3


# ---- the numbers ---------------------------------------------------------------------------------


#: Bandit and Svalinn's own parser both report a Python file the scanner image's Python 3.11 cannot
#: parse: newer syntax (3.12+), a template with `{% %}` in a `.py` file, or a real syntax error. The
#: marker does not say which; the split is in docs/peakskill/PROGRESS.md (checked by hand).
PYTHON_CAUSE = "Python that does not parse (3.12+ syntax, a template or a syntax error)"


def cause(marker: dict[str, Any]) -> str:
    """A short, path-free cause for one INCOMPLETE marker."""
    tool, reason, detail = marker["tool"], marker["reason"], marker["detail"]
    text = detail.split(": ", 1)[-1]
    if tool == "bandit":
        return PYTHON_CAUSE
    if tool == "semgrep":
        return "Semgrep reported errors"
    if "Python source does not parse" in text:
        return PYTHON_CAUSE
    if "syntax error" in text.lower() or "is not valid JSON" in text or "not valid TOML" in text:
        return "configuration file that does not parse"
    if "aliases or" in text:
        return "YAML over the alias/anchor cap"
    if "bytes of Python source" in detail:
        return "Python source over the 16 MiB total budget"
    if "bytes of configuration files" in detail:
        return "configuration files over the total budget"
    if "bytes of notebook files" in detail:
        return "notebooks over the total budget"
    if "are not Python and were not scanned" in text:
        return "notebook cell that is not Python"
    if reason == "CAP_EXCEEDED" and " bytes > " in text:
        return "file over the 2 MiB size cap"
    if "requirements include" in text:
        return "requirements include that cannot be read"
    return f"other ({tool}/{reason})"


def breakdown(directory: Path) -> dict[str, Any]:
    repos = repositories()
    incomplete = 0
    by_cause: Counter[str] = Counter()
    repos_by_cause: dict[str, set[str]] = {}
    skipped: Counter[str] = Counter()
    ruleset: set[str] = set()
    missing = []
    for repo in repos:
        path = directory / f"{safe(repo['name'])}.json.gz"
        if not path.exists():
            missing.append(repo["name"])
            continue
        doc = load(path)
        ruleset.update(r["tool"]["ruleset_sha"] for r in doc["records"])
        if doc["incomplete"]:
            incomplete += 1
        for marker in doc["incomplete"]:
            c = cause(marker)
            by_cause[c] += 1
            repos_by_cause.setdefault(c, set()).add(repo["name"])
        for group in doc.get("skipped", []):
            skipped[group["category"]] += group["count"]
    total = len(repos) - len(missing)
    return {
        "repositories": total,
        "missing": missing,
        "incomplete_repositories": incomplete,
        "rate": round(incomplete / total, 4) if total else None,
        "markers_by_cause": dict(by_cause.most_common()),
        "repositories_by_cause": {k: len(v) for k, v in sorted(repos_by_cause.items())},
        "skipped_files_by_category": dict(skipped),
        "ruleset_sha": sorted(ruleset),
    }


def key(record: dict[str, Any]) -> tuple[str, ...]:
    loc = record.get("location") or {}
    return (
        record["tool"]["rule_id"],
        str(loc.get("path")),
        str(loc.get("line")),
        record["polarity"],
        record["severity"],
        record["message"],
    )


def finding_diff(label: str) -> dict[str, Any]:
    """Findings (not detector rows) that differ between the M4 scans and ``label``."""
    changes: list[dict[str, Any]] = []
    for repo in repositories():
        old_path = M4_EVIDENCE / f"{safe(repo['name'])}.json.gz"
        new_path = OUT / label / f"{safe(repo['name'])}.json.gz"
        if not (old_path.exists() and new_path.exists()):
            continue
        old = {key(r): r for r in load(old_path)["records"] if r["kind"] != "DETECTOR"}
        new = {key(r): r for r in load(new_path)["records"] if r["kind"] != "DETECTOR"}
        for k in sorted(set(old) - set(new)):
            changes.append(
                {
                    "repository": repo["name"],
                    "change": "gone",
                    "rule": k[0],
                    "path": k[1],
                    "line": k[2],
                }
            )
        for k in sorted(set(new) - set(old)):
            changes.append(
                {
                    "repository": repo["name"],
                    "change": "new",
                    "rule": k[0],
                    "path": k[1],
                    "line": k[2],
                }
            )
    by_rule = Counter((c["rule"], c["change"]) for c in changes)
    return {
        "count": len(changes),
        "by_rule_and_change": {f"{r}/{c}": n for (r, c), n in sorted(by_rule.items())},
        "changes": changes,
    }


FACTS = ROOT / "docs" / "peakskill" / "facts" / "M5B-incomplete.md"


def remaining(label: str) -> dict[str, list[str]]:
    """Repositories still INCOMPLETE after the change, with the causes of each."""
    out: dict[str, list[str]] = {}
    for repo in repositories():
        doc = load(OUT / label / f"{safe(repo['name'])}.json.gz")
        causes = sorted({cause(m) for m in doc["incomplete"]})
        if causes:
            out[repo["name"]] = causes
    return out


def facts_markdown(result: dict[str, Any], left: dict[str, list[str]]) -> str:
    before, after = result["before_m4"], result["after"]
    lines = [
        "# M5-B: the INCOMPLETE rate of the 90 held-out repositories (J2)",
        "",
        "Generated by `python scripts/eval_incomplete.py report --label "
        f"{result['label']}` from `eval/incomplete/{result['label']}/` and the M4 scans "
        "(`eval/scans/evidence/`). Nothing here is typed by hand.",
        "",
        f"* Before (M4 engine): **{before['incomplete_repositories']} of {before['repositories']} = "
        f"{before['rate'] * 100:.1f}%** INCOMPLETE.",
        f"* After (this branch): **{after['incomplete_repositories']} of {after['repositories']} = "
        f"{after['rate'] * 100:.1f}%** INCOMPLETE.",
        f"* Target: at most {result['target'] * 100:.0f}%. **"
        + ("Met." if result["target_met"] else "Not met.")
        + "**",
        f"* Findings that changed between the M4 scans and this run (all rules): "
        f"{result['findings_changed_vs_m4']['count']}.",
        "",
        "## Causes, before and after (INCOMPLETE markers; repositories in brackets)",
        "",
        "| Cause | Before | After |",
        "|---|---|---|",
    ]
    causes = sorted(set(before["markers_by_cause"]) | set(after["markers_by_cause"]))
    for name in causes:
        b, a = before["markers_by_cause"].get(name), after["markers_by_cause"].get(name)
        fb = f"{b} ({before['repositories_by_cause'].get(name, 0)})" if b else "0"
        fa = f"{a} ({after['repositories_by_cause'].get(name, 0)})" if a else "0"
        lines.append(f"| {name} | {fb} | {fa} |")
    lines += ["", "## Files skipped because no rule can read them", ""]
    skipped = after["skipped_files_by_category"]
    lines += [f"* `{c}`: {n} files" for c, n in sorted(skipped.items())] or ["* none"]
    lines += ["", "## Repositories that are still INCOMPLETE", ""]
    lines += [f"* `{name}`: " + "; ".join(c) for name, c in sorted(left.items())]
    return "\n".join(lines) + "\n"


def report(label: str) -> int:
    before = breakdown(M4_EVIDENCE)
    after = breakdown(OUT / label)
    result = {
        "schema": "svalinn.eval-incomplete/v1",
        "label": label,
        "target": TARGET,
        "before_m4": before,
        "after": after,
        "findings_changed_vs_m4": finding_diff(label),
        "target_met": after["rate"] is not None and after["rate"] <= TARGET,
    }
    (OUT / label / "report.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    if label == "final":  # the Semgrep-only run must not overwrite the J2 facts
        FACTS.write_text(facts_markdown(result, remaining(label)), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("label", "target_met")}))
    print("before:", before["incomplete_repositories"], "/", before["repositories"], before["rate"])
    print("after: ", after["incomplete_repositories"], "/", after["repositories"], after["rate"])
    for name, n in after["markers_by_cause"].items():
        print(f"  {n:4d} marker(s), {after['repositories_by_cause'][name]:2d} repo(s): {name}")
    print("skipped:", after["skipped_files_by_category"])
    print("finding changes vs M4:", result["findings_changed_vs_m4"]["by_rule_and_change"])
    return 0


def current_label(out: Path = OUT) -> str:
    """The label named by ``<out>/CURRENT``. Raises ValueError: a missing, malformed or dangling
    CURRENT is never a pass."""
    path = out / "CURRENT"
    if not path.is_file():
        raise ValueError(f"{path.name} is missing: it names the run that must match this engine")
    label = path.read_text(encoding="utf-8").strip()
    if not LABEL_RE.fullmatch(label):
        raise ValueError(f"CURRENT is not a run label: {label[:40]!r}")
    if not (out / label / "report.json").is_file():
        raise ValueError(f"CURRENT names {label!r}, which has no recorded report.json")
    return label


def check_runs(
    out: Path, engine: str, measure: Callable[[Path], dict[str, Any]] = breakdown
) -> tuple[list[str], list[str]]:
    """(problems, summary lines) for every recorded run under ``out``; the run named by CURRENT
    must also come from ``engine`` (the digest of this tree's rule pack and pinned tools)."""
    runs = sorted(p for p in out.glob("*/report.json")) if out.exists() else []
    if not runs:
        return ["no recorded run under eval/incomplete/"], []
    problems: list[str] = []
    lines: list[str] = []
    try:
        current = current_label(out)
    except ValueError as exc:
        problems.append(str(exc))
        current = ""
    for path in runs:
        name = path.parent.name
        recorded = json.loads(path.read_text(encoding="utf-8"))
        fresh = measure(path.parent)
        if fresh != recorded["after"]:
            problems.append(f"{name}: the report does not match the evidence")
        if len(fresh["ruleset_sha"]) != 1:
            problems.append(f"{name}: the evidence comes from {len(fresh['ruleset_sha'])} engines")
        elif name == current and fresh["ruleset_sha"] != [engine]:
            problems.append(
                f"{name}: CURRENT names this run, but its evidence was made by another engine "
                "than this tree (record a new run with `scripts/eval_incomplete.py scan --label "
                "<new>` and `report --label <new>`, then point CURRENT at it; do not overwrite "
                "the v0.1.0 record `final`)"
            )
        if fresh["missing"]:
            problems.append(f"{name}: {len(fresh['missing'])} repositories missing")
        lines.append(
            f"{name}{' (CURRENT)' if name == current else ''}: "
            f"{fresh['incomplete_repositories']} of {fresh['repositories']} INCOMPLETE ({fresh['rate']})"
        )
    return problems, lines


def check() -> int:
    """`make eval-incomplete`: the recorded runs are complete, their reports match their evidence,
    and the run named by CURRENT was made by the engine in this tree."""
    sys.path.insert(0, str(ROOT / "src"))
    from svalinn.rules.pack import rule_pack_digest

    problems, lines = check_runs(OUT, rule_pack_digest())
    print("\n".join(lines))
    for problem in problems:
        print(f"CHECK FAILED: {problem}", file=sys.stderr)
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("command", nargs="?", choices=["scan", "report", "check"])
    parser.add_argument("--label", default="")
    parser.add_argument("--worker", default="")
    parser.add_argument("--only", action="append", default=[])
    args = parser.parse_args()
    if args.worker:
        return worker(args.worker, args.label)
    if args.command == "check":
        return check()
    if not args.label:
        parser.error("--label is required")
    if args.command == "scan":
        return scan(args.label, args.only or None)
    if args.command == "report":
        return report(args.label)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
