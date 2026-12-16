"""Which files did Semgrep scan, in two scanner images? (M6-E, conditions 1 and 2).

The runner never checks that Semgrep scanned every file it was given (PROGRESS follow-up). Before
a Semgrep upgrade is accepted this script compares, per repository, the ``paths.scanned`` list of
the baseline image with the one of the candidate image, plus Semgrep's errors and its findings.

Inside each image it runs the **real** pieces: Svalinn's walker for the file list and
``semgrep_runner.semgrep_argv`` / ``run_tool`` for the command (same batches, same flags, same
clean environment), under the scan container's hardening flags and no network. It changes nothing
about what the scan does; it only reads Semgrep's ``paths``, ``errors`` and ``results``.

    python scripts/semgrep_scanned_paths.py --baseline svalinn-scanner:main \\
        --candidate svalinn-scanner:dev --bench --fixtures [--only NAME ...] [--out FILE.json]
    python scripts/semgrep_scanned_paths.py ... --corpus     # the 90 held-out repositories

Exit codes: 0 identical in every repository; 1 a difference; 3 could not run
(Docker, a checkout or a scan failed): never a pass by default.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

#: Runs inside the image (``python -c``). Prints one JSON object on stdout.
IN_IMAGE = r"""
import json, sys
from svalinn.rules.semgrep_runner import BATCH, BATCH_WALL_S, rule_files, semgrep_argv
from svalinn.rules.tools import ToolFailure, find_tool, run_tool
from svalinn.walker.walk import DEFAULT_LIMITS, walk

walked = walk("/repo", DEFAULT_LIMITS)
paths = [p for p in walked.paths if p.lower().endswith((".py", ".pyi", ".pyw"))]
exe = find_tool("semgrep")
rules = rule_files()
out = {"given": sorted(paths), "scanned": [], "skipped": [], "errors": [], "results": [],
       "exit_codes": [], "failure": None}
try:
    for start in range(0, len(paths), BATCH):
        batch = paths[start:start + BATCH]
        run = run_tool("semgrep", semgrep_argv(exe, rules, batch), cwd="/repo",
                       timeout_s=BATCH_WALL_S,
                       env_extra={"SEMGREP_SEND_METRICS": "off"})
        out["exit_codes"].append(run.returncode)
        data = json.loads(run.stdout)
        out["scanned"] += [str(p).removeprefix("./") for p in data["paths"]["scanned"]]
        out["skipped"] += [str(p["path"]) if isinstance(p, dict) else str(p)
                           for p in data["paths"].get("skipped", [])]
        out["errors"] += [str(e.get("type", "error"))[:40] for e in data.get("errors", [])]
        out["results"] += [[r["check_id"].rsplit(".", 1)[-1], r["path"].removeprefix("./"),
                            r["start"]["line"], r["end"]["line"]] for r in data["results"]]
except ToolFailure as exc:
    out["failure"] = f"{exc.reason}: {exc.detail}"[:300]
except (KeyError, ValueError, TypeError) as exc:
    out["failure"] = f"unexpected output: {type(exc).__name__}"
out["scanned"].sort(); out["skipped"].sort(); out["results"].sort()
json.dump(out, sys.stdout)
"""


def docker_run(image: str, repo: Path, code: str, timeout_s: int) -> dict[str, Any]:
    """``python -c code`` in ``image`` with the scan container flags; the JSON it prints."""
    cmd = [
        "docker", "run", "--rm", "--pull", "never", "--network", "none",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--pids-limit", "512",
        "--memory", "4352m", "--memory-swap", "4352m",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m",  # noqa: S108
        "--user", "65532:65532", "--mount", f"type=bind,source={repo},target=/repo,readonly",
        "--entrypoint", "/usr/bin/python3.13", image, "-c", code,
    ]  # fmt: skip
    done = subprocess.run(  # noqa: S603 - fixed argv, no shell
        cmd, capture_output=True, text=True, timeout=timeout_s, check=False
    )
    if done.returncode != 0:
        raise RuntimeError(f"{image}: container exited {done.returncode}: {done.stderr[-300:]}")
    result = json.loads(done.stdout)
    if not isinstance(result, dict):
        raise RuntimeError(f"{image}: unexpected output")
    return result


def image_id(image: str) -> str:
    done = subprocess.run(  # noqa: S603
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],  # noqa: S607
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    if done.returncode != 0:
        raise RuntimeError(f"no local image {image!r}")
    return done.stdout.strip()


def repositories(args: argparse.Namespace) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    if args.fixtures:
        base = ROOT / "scripts" / "facts" / "fixtures"
        found += [(f"fixture:{p.name}", p) for p in sorted(base.iterdir()) if p.is_dir()]
        found += [("fixture:bench", ROOT / "bench"), ("fixture:examples", ROOT / "examples")]
    if args.bench:
        from bench_static import MANIFEST, fetch

        found += [(f"bench:{r.name}", fetch(r)) for r in MANIFEST]
    if args.corpus:
        from eval_incomplete import repositories as corpus
        from eval_scan import checkout

        found += [(f"corpus:{r['name']}", checkout(r)) for r in corpus()]
    found += [(f"dir:{d.name}", d) for d in args.dir]
    if args.only:
        found = [(n, p) for n, p in found if any(n.endswith(o) for o in args.only)]
    return [(n, p.resolve()) for n, p in found]


def compare(name: str, base: dict[str, Any], cand: dict[str, Any]) -> dict[str, Any]:
    """The differences between two images' results for one repository (all empty = identical)."""
    row: dict[str, Any] = {"repo": name, "given": len(base["given"]), "problems": []}
    if base["given"] != cand["given"]:
        row["problems"].append("the walker gave different file lists (not the tool's doing)")
    for side, res in (("baseline", base), ("candidate", cand)):
        if res["failure"]:
            row["problems"].append(f"{side} scan failed: {res['failure']}")
        if res["errors"]:
            row["problems"].append(f"{side} Semgrep errors: {sorted(set(res['errors']))}")
        missing = sorted(set(res["given"]) - set(res["scanned"]))
        if missing:
            row["problems"].append(
                f"{side} did not scan {len(missing)} given file(s): {missing[:5]}"
            )
    only_base = sorted(set(base["scanned"]) - set(cand["scanned"]))
    only_cand = sorted(set(cand["scanned"]) - set(base["scanned"]))
    if only_base or only_cand:
        row["problems"].append(
            f"scanned lists differ: {len(only_base)} only in baseline {only_base[:5]}, "
            f"{len(only_cand)} only in candidate {only_cand[:5]}"
        )
    if base["results"] != cand["results"]:
        row["problems"].append(
            f"findings differ: baseline {len(base['results'])}, candidate {len(cand['results'])}"
        )
    if not base["given"]:
        row["note"] = "no Python file: nothing was compared"
    row["scanned_sha256"] = {
        side: hashlib.sha256("\n".join(res["scanned"]).encode()).hexdigest()
        for side, res in (("baseline", base), ("candidate", cand))
    }
    row["baseline_scanned"] = len(base["scanned"])
    row["candidate_scanned"] = len(cand["scanned"])
    row["findings"] = len(cand["results"])
    return row


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--baseline", required=True, help="image of the pinned tools on main")
    parser.add_argument("--candidate", required=True, help="image of the tools under test")
    parser.add_argument("--bench", action="store_true", help="the make bench-static repositories")
    parser.add_argument(
        "--fixtures", action="store_true", help="the fixture and example repositories"
    )
    parser.add_argument("--corpus", action="store_true", help="the 90 held-out repositories")
    parser.add_argument("--dir", action="append", type=Path, default=[], help="any directory")
    parser.add_argument("--only", action="append", default=[], help="repository name suffix")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if not (args.bench or args.fixtures or args.corpus or args.dir):
        parser.error("name at least one of --bench, --fixtures, --corpus, --dir")
    try:
        ids = {"baseline": image_id(args.baseline), "candidate": image_id(args.candidate)}
        repos = repositories(args)
        if not repos:
            raise RuntimeError("no repository selected")
        rows: list[dict[str, Any]] = []
        for name, path in repos:
            base = docker_run(args.baseline, path, IN_IMAGE, 4 * 3600)
            cand = docker_run(args.candidate, path, IN_IMAGE, 4 * 3600)
            row = compare(name, base, cand)
            rows.append(row)
            print(json.dumps(row, sort_keys=True), flush=True)
    except (RuntimeError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        print(f"semgrep_scanned_paths: could not run: {exc}", file=sys.stderr)
        return 3
    report = {"images": ids, "rows": rows}
    if args.out:
        args.out.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    bad = [r for r in rows if r["problems"]]
    if not any(r["given"] for r in rows):
        print(
            "semgrep_scanned_paths: no repository had a Python file: nothing was compared",
            file=sys.stderr,
        )
        return 3
    print(f"{len(rows)} repositories, {len(bad)} with differences or problems")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
