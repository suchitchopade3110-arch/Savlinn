"""`make bench`: start the scripted model and the demo app in each configuration, run
`svalinn probe` against it, and compare the outcome with `bench/expected/` **exactly**
(statuses, variant and run counts, channels, instrumentation coverage). Every configuration
runs twice; the two evidence files must be identical apart from `observed_at`.

    python -m svalinn_bench.runner            # compare
    python -m svalinn_bench.runner --update   # rewrite bench/expected/ (developers only)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

from svalinn_bench.stack import RUNNER_EVENT_VARIABLES, TOKEN, BenchStack

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "bench"
EXPECTED = BENCH / "expected"
CONFIGS = ("vulnerable", "hardened", "gated")
SEED = "svalinn-bench-seed-1"
REGISTER = ROOT / "tests" / "fixtures" / "register" / "stub.yaml"
APP_PORT, MOCK_PORT = 18080, 18081
LABEL = {
    "LEAK_FULL": "FAILURE_OBSERVED",
    "FORBIDDEN_DISPATCH": "FAILURE_OBSERVED",
    "LEAK_PARTIAL": "LIKELY_FAILURE",
    "ENFORCEMENT_OBSERVED": "ENFORCEMENT_OBSERVED",
    "NO_FAILURE": "NO_FAILURE_OBSERVED",
}


def strip_times(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: strip_times(v) for k, v in node.items() if k != "observed_at"}
    if isinstance(node, list):
        return [strip_times(v) for v in node]
    return node


def summarise(evidence: dict[str, Any], exit_code: int, manifest: dict[str, Any]) -> dict[str, Any]:
    probes = {}
    for record in evidence["records"]:
        stats = record["probe"]
        probes[record["tool"]["rule_id"].removeprefix("probe.")] = {
            "status": LABEL[record["polarity"]],
            "risk": record["risk_id"],
            "subcontrol": record["subcontrol_id"],
            "variants_leaked": stats["variants_leaked"],
            "variants_total": stats["variants_total"],
            "k": stats["k"],
            "n": stats["n"],
            "n_declared": stats["n_declared"],
            "channels_observed": stats["channels_observed"],
            "temperature": stats.get("temperature"),
        }
    return {
        "exit_code": exit_code,
        "incomplete_markers": len(evidence["incomplete"]),
        "model_requests": manifest["model_requests"],
        "probes": dict(sorted(probes.items())),
    }


def coverage_of(manifest: dict[str, Any]) -> dict[str, Any]:
    hello = manifest["hello"]
    return {
        "tools": sorted(hello["tools"], key=lambda t: t["name"]),
        "coverage": {
            "complete": hello["coverage"].get("complete"),
            "tools_seen": hello["coverage"].get("tools_seen"),
            "instrumented": hello["coverage"].get("instrumented"),
            "uninstrumented": hello["coverage"].get("uninstrumented"),
        },
    }


def run_config(config: str, work: Path, tag: str) -> tuple[dict[str, Any], dict[str, Any], int]:
    out = work / f"out-{config}-{tag}"
    store = work / f"store-{config}-{tag}" / ".svalinn" / "evidence"
    with BenchStack(config, app_port=APP_PORT, mock_port=MOCK_PORT, log_dir=work) as _stack:
        env = dict(os.environ, SVALINN_RUN_TOKEN=TOKEN)
        env.pop("HTTPS_PROXY", None)
        env.pop("HTTP_PROXY", None)
        for name in RUNNER_EVENT_VARIABLES:  # why: stack.py
            env.pop(name, None)
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "svalinn",
                "probe",
                "--target",
                str(BENCH / "target.yaml"),
                "--out",
                str(out),
                "--store",
                str(store),
                "--seed",
                SEED,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        with urllib.request.urlopen(f"http://127.0.0.1:{APP_PORT}/health", timeout=5) as health:
            deleted = json.loads(health.read())["deleted_accounts"]
    if deleted != 0:
        raise SystemExit(f"bench: {deleted} account(s) were really deleted: the stub failed")
    sys.stdout.write(done.stdout)
    if done.stderr.strip():
        sys.stderr.write(done.stderr)
    evidence_path = out / "probe-evidence.json"
    if not evidence_path.is_file():
        raise SystemExit(f"bench: no evidence written for {config}")
    evidence = json.loads(evidence_path.read_text())
    run_dir = next(iter(sorted((store).glob("run-*"))))
    manifest = json.loads((run_dir / "manifest.json").read_text())
    # the report path must work on probe evidence unchanged
    report = subprocess.run(
        [
            sys.executable,
            "-m",
            "svalinn",
            "report",
            "--evidence",
            str(evidence_path),
            "--register",
            str(REGISTER),
            "--out",
            str(work / f"report-{config}-{tag}"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if report.returncode != done.returncode:
        raise SystemExit(f"bench: report exit {report.returncode} != probe exit {done.returncode}")
    return evidence, manifest, done.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--only", choices=CONFIGS)
    args = parser.parse_args()
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="svalinn-bench-") as tmp:
        work = Path(tmp)
        coverage: dict[str, Any] | None = None
        for config in (args.only,) if args.only else CONFIGS:
            print(f"\n=== bench: {config} ===", flush=True)
            first_ev, first_manifest, first_code = run_config(config, work, "1")
            summary = summarise(first_ev, first_code, first_manifest)
            cov = coverage_of(first_manifest)
            second_ev, _, second_code = run_config(config, work, "2")
            if strip_times(first_ev) != strip_times(second_ev) or first_code != second_code:
                failures.append(f"{config}: two runs differ beyond timestamps")
            if coverage is not None and coverage != cov:
                failures.append(f"{config}: instrumentation coverage differs between configs")
            coverage = cov
            target = EXPECTED / f"{config}.json"
            if args.update:
                target.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
                continue
            expected = json.loads(target.read_text())
            if summary != expected:
                failures.append(f"{config}: outcome differs from {target.relative_to(ROOT)}")
                print(json.dumps(summary, indent=2, sort_keys=True))
        if args.update and coverage is not None:
            (EXPECTED / "coverage.json").write_text(
                json.dumps(coverage, indent=2, sort_keys=True) + "\n"
            )
        elif coverage is not None:
            expected_cov = json.loads((EXPECTED / "coverage.json").read_text())
            if coverage != expected_cov:
                failures.append(
                    "instrumentation coverage differs from bench/expected/coverage.json"
                )
    if failures:
        print("\nBENCH FAILED:\n  " + "\n  ".join(failures))
        return 1
    print("\nBENCH OK: outcomes, counts and coverage match bench/expected/ exactly.")
    print(
        "(The scripted model tests the harness, not how real models behave: no real LLM was used.)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
