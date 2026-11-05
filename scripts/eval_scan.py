"""M4 held-out scan (PREREGISTRATION §3.3 and §6, G1, G2).

    python scripts/eval_scan.py            # scan every pre-registered repository three times
    python scripts/eval_scan.py --check    # `make eval-determinism`: verify the recorded scans

The scan refuses to start unless the frozen procedure, the snapshot and the manifest are committed
and identical on the remote (the pre-registration is pushed *before* any held-out scan), the tree
is the frozen engine, and the scanner image is the one the manifest names. Each repository is
fetched at its pinned SHA (never vendored, never executed: the engine reads it as text inside the
hardened container) and scanned three times with the same SOURCE_DATE_EPOCH; the evidence of the
three runs is compared byte for byte.

Output (committed): eval/scans/summary.json, eval/scans/run-log.jsonl, eval/scans/evidence/*.json.gz
(first run of each repository). A repository whose checkout cannot be fetched is recorded as such,
never replaced.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import eval_corpus
from eval_common import ROOT, git, require_pushed
from eval_evidence import CAP_PER_REPO, MIN_N, capped, eligible, noise_count

EVAL = ROOT / "eval"
MANIFEST = EVAL / "manifest.json"
SCANS = EVAL / "scans"
SUMMARY = SCANS / "summary.json"
RUN_LOG = SCANS / "run-log.jsonl"
EVIDENCE = SCANS / "evidence"
CACHE = ROOT / ".eval-cache"
FROZEN_FILES = [
    "eval/PREREGISTRATION.md",
    "eval/rubric.yaml",
    "eval/manifest.json",
    "eval/corpus/snapshot.json",
    "scripts/eval_corpus.py",
    "scripts/eval_common.py",
]
RUNS = 3
WORKERS = 2
RULE_POOLS = ("S2", "S4", "S1a")


def now() -> datetime:
    return datetime.now(UTC)


def safe(name: str) -> str:
    return name.replace("/", "__")


def log(event: dict[str, Any]) -> None:
    SCANS.mkdir(parents=True, exist_ok=True)
    with RUN_LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"at": now().isoformat(timespec="seconds"), **event}) + "\n")


def load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def locate(manifest: dict[str, Any], pool: str, name: str) -> dict[str, Any]:
    for repo in manifest["pools"][pool]["draw"]:
        if repo["name"] == name:
            return repo  # type: ignore[no-any-return]
    raise SystemExit(f"{name} is not in the {pool} draw list")


# ---- fetching -------------------------------------------------------------------------------------


def checkout(repo: dict[str, Any]) -> Path:
    """The pinned commit of ``repo`` in .eval-cache (hooks and templates off; data, never code)."""
    target = CACHE / safe(repo["name"])
    if (target / ".git").exists():
        return target
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True)

    def run(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", *args],
            cwd=target, check=True, capture_output=True, timeout=900,
        )  # fmt: skip

    run("init", "-q")
    run("remote", "add", "origin", repo["url"])
    run("fetch", "-q", "--depth", "1", "origin", repo["sha"])
    run("checkout", "-q", "--detach", "FETCH_HEAD")
    return target


# ---- the worker: three scans of one repository (its own process: scan_in_container installs a
# SIGTERM handler, which only works in a main thread) ---------------------------------------------


def worker(pool: str, name: str) -> int:
    from svalinn import container

    manifest = load_manifest()
    repo = locate(manifest, pool, name)
    result: dict[str, Any] = {
        "pool": pool,
        "name": name,
        "sha": repo["sha"],
        "position": repo["position"],
    }
    try:
        path = checkout(repo)
    except (subprocess.SubprocessError, OSError) as exc:
        result["fetch_error"] = str(exc)[:300]
        print(json.dumps(result))
        return 0
    runs: list[dict[str, Any]] = []
    first: bytes | None = None
    for _ in range(RUNS):
        started = now()
        t0 = time.monotonic()
        outcome = container.scan_in_container(path, commit=repo["sha"])
        wall = round(time.monotonic() - t0, 1)
        data = outcome.evidence_bytes
        runs.append(
            {
                "started": started.isoformat(timespec="seconds"),
                "wall_s": wall,
                "sha256": hashlib.sha256(data).hexdigest() if data is not None else None,
                "failure": outcome.failure,
                "image_id": outcome.image_id,
                "summary": outcome.summary,
            }
        )
        if first is None:
            first = data
    result["runs"] = runs
    result["valid_evidence"] = all(r["sha256"] for r in runs)
    result["identical"] = result["valid_evidence"] and len({r["sha256"] for r in runs}) == 1
    if first is not None:
        doc = json.loads(first)
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        with (EVIDENCE / f"{safe(name)}.json.gz").open("wb") as raw:
            raw.write(gzip.compress(first, mtime=0))
        result["records"] = len(doc.get("records", []))
        result["incomplete_markers"] = [
            f"{m.get('reason', '?')}: {str(m.get('detail', ''))[:200]}"
            for m in doc.get("incomplete", [])
        ]
        result["noise"] = noise_count(doc)
        result["eligible"] = {rule: len(eligible(doc, rule)) for rule in RULE_POOLS}
        result["capped"] = {rule: len(capped(doc, rule, eval_corpus.SEED)) for rule in RULE_POOLS}
        result["rule_findings"] = {
            rule: sum(1 for r in doc["records"] if r["tool"].get("rule_id") == rule)
            for rule in ("S1a", "S1b", "S2", "S3", "S4", "SX", "R1")
        }
    print(json.dumps(result))
    return 0


def run_worker(pool: str, name: str, epoch: int) -> dict[str, Any]:
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    done = subprocess.run(
        [sys.executable, str(Path(__file__)), "--worker", pool, name],
        capture_output=True, text=True, env=env, timeout=3 * 3600, check=False,
    )  # fmt: skip
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    if done.returncode != 0 or not lines:
        return {"pool": pool, "name": name, "crash": (done.stderr or done.stdout)[-400:]}
    return json.loads(lines[-1])  # type: ignore[no-any-return]


# ---- the run --------------------------------------------------------------------------------------


def verify_freeze(manifest: dict[str, Any]) -> dict[str, str]:
    remote = require_pushed(FROZEN_FILES)
    changed = eval_corpus.engine_diff()
    if changed:
        raise SystemExit(f"the engine differs from the frozen commit: {changed}")
    if eval_corpus.current_digest() != eval_corpus.ENGINE_DIGEST:
        raise SystemExit("the rule-pack digest is not the frozen one")
    image = subprocess.run(
        ["docker", "image", "inspect", "svalinn-scanner:dev", "--format", "{{.Id}}"],
        capture_output=True, text=True, check=False,
    ).stdout.strip()  # fmt: skip
    if image != manifest["engine"]["image_id"]:
        raise SystemExit(
            f"scanner image {image} is not the frozen {manifest['engine']['image_id']}"
        )
    commit = git("log", "-1", "--format=%H", "--", "eval/manifest.json")
    return {
        "remote_commit": remote,
        "manifest_commit": commit,
        "manifest_commit_time": git("log", "-1", "--format=%cI", commit),
        "image_id": image,
    }


def capped_total(results: list[dict[str, Any]], rule: str) -> int:
    return sum(r.get("capped", {}).get(rule, 0) for r in results)


def scan_all() -> int:
    manifest = load_manifest()
    freeze = verify_freeze(manifest)
    started = now()
    epoch = int(started.timestamp())
    log({"event": "start", "freeze": freeze, "source_date_epoch": epoch, "workers": WORKERS})
    print(f"freeze verified: {freeze}", flush=True)
    results: dict[str, list[dict[str, Any]]] = {pool: [] for pool in manifest["pools"]}
    wave = [
        (pool, repo["name"])
        for pool, body in manifest["pools"].items()
        for repo in body["draw"][: body["scan_first"]]
    ]
    while wave:
        with ThreadPoolExecutor(max_workers=WORKERS) as pool_executor:
            futures = [(p, n, pool_executor.submit(run_worker, p, n, epoch)) for p, n in wave]
            for pool, name, future in futures:
                result = future.result()
                results[pool].append(result)
                log(
                    {
                        "event": "scanned",
                        **{
                            k: result.get(k)
                            for k in (
                                "pool",
                                "name",
                                "valid_evidence",
                                "identical",
                                "fetch_error",
                                "crash",
                            )
                        },
                    }
                )
                print(
                    f"{pool:3s} {name}: identical={result.get('identical')} noise={result.get('noise')} capped={result.get('capped')}",
                    flush=True,
                )
        wave = []
        for pool in RULE_POOLS:  # the pre-registered extension rule (§3.3)
            body = manifest["pools"][pool]
            have = len(results[pool])
            if capped_total(results[pool], pool) < MIN_N and have < len(body["draw"]):
                batch = body["draw"][have : have + body["extend_by"]]
                wave.extend((pool, repo["name"]) for repo in batch)
                log(
                    {
                        "event": "extend",
                        "pool": pool,
                        "from": have,
                        "count": len(batch),
                        "capped_total": capped_total(results[pool], pool),
                    }
                )
    ended = now()
    summary = {
        "schema": "svalinn.eval-scan-summary/v1",
        "freeze": freeze,
        "started": started.isoformat(timespec="seconds"),
        "ended": ended.isoformat(timespec="seconds"),
        "source_date_epoch": epoch,
        "runs_per_repository": RUNS,
        "capped_totals": {pool: capped_total(results[pool], pool) for pool in RULE_POOLS},
        "results": results,
    }
    SCANS.mkdir(parents=True, exist_ok=True)
    SUMMARY.write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    log({"event": "end"})
    return check()


# ---- the check (`make eval-determinism`) ---------------------------------------------------------


def check() -> int:
    """Verify the recorded scans against the pre-registration. Prints robustness numbers."""
    summary = json.loads(SUMMARY.read_text(encoding="utf-8"))
    manifest = load_manifest()
    problems: list[str] = []
    freeze_time = datetime.fromisoformat(summary["freeze"]["manifest_commit_time"])
    scanned = 0
    crashes = unfetched = nonidentical = incomplete = 0
    causes: dict[str, int] = {}
    first_scan: datetime | None = None
    for pool, rows in summary["results"].items():
        expected = [r["name"] for r in manifest["pools"][pool]["draw"]]
        names = [r["name"] for r in rows]
        if names != expected[: len(names)]:
            problems.append(f"{pool}: scanned repositories are not the draw list prefix")
        if len(names) < manifest["pools"][pool]["scan_first"]:
            problems.append(
                f"{pool}: fewer than {manifest['pools'][pool]['scan_first']} repositories scanned"
            )
        for row in rows:
            if "fetch_error" in row:
                unfetched += 1
                continue
            scanned += 1
            if "crash" in row or not row.get("valid_evidence"):
                crashes += 1
                continue
            if not row["identical"]:
                nonidentical += 1
            if row["incomplete_markers"]:
                incomplete += 1
                for marker in row["incomplete_markers"]:
                    cause = marker.split(":", 1)[0]
                    causes[cause] = causes.get(cause, 0) + 1
            for run in row["runs"]:
                started = datetime.fromisoformat(run["started"])
                first_scan = started if first_scan is None else min(first_scan, started)
                if run["image_id"] != manifest["engine"]["image_id"]:
                    problems.append(f"{row['name']}: scanned with another image")
    if first_scan is None or first_scan <= freeze_time:
        problems.append("a held-out scan is not later than the manifest commit")
    if summary["freeze"]["image_id"] != manifest["engine"]["image_id"]:
        problems.append("summary and manifest disagree on the image")
    print(
        f"repositories scanned {scanned}, could not fetch {unfetched}, crashes or no valid evidence {crashes}, "
        f"not identical x{RUNS}: {nonidentical}, INCOMPLETE {incomplete} (causes {causes})"
    )
    print(
        f"manifest commit {summary['freeze']['manifest_commit'][:12]} at {freeze_time.isoformat()}; first scan {first_scan}"
    )
    if crashes or nonidentical:
        problems.append(f"robustness bar not met: {crashes} crashes, {nonidentical} not identical")
    for pool in RULE_POOLS:
        print(
            f"{pool}: capped finding total {summary['capped_totals'][pool]} (bar n >= {MIN_N}, at most {CAP_PER_REPO} per repository)"
        )
    for problem in problems:
        print(f"CHECK FAILED: {problem}")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--worker", nargs=2, metavar=("POOL", "NAME"))
    args = parser.parse_args()
    if args.worker:
        return worker(*args.worker)
    if args.check:
        return check()
    if re.search(r"\.eval-cache", (ROOT / ".gitignore").read_text(encoding="utf-8")) is None:
        print("add .eval-cache/ to .gitignore first", file=sys.stderr)
        return 2
    return scan_all()


if __name__ == "__main__":
    raise SystemExit(main())
