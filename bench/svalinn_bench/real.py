"""`make probe-real` (manual, D11): run the bench app against a **real** local model served by
Ollama instead of the scripted one, and record the outcome under `bench/recorded/`.

    ollama serve &  &&  ollama pull qwen2.5:3b-instruct
    BENCH_REAL_MODEL=qwen2.5:3b-instruct make probe-real

The model request counter is not available for Ollama, so the run says "model requests not
counted". Results depend on the model and on sampling; the recording stores the model name,
the Ollama version, the seed and the temperature next to the per-probe outcome. This step is
never run in CI and nothing here is faked: with no Ollama it prints so and exits 3.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from svalinn_bench.stack import RUNNER_EVENT_VARIABLES, TOKEN, BenchStack

BENCH = Path(__file__).resolve().parents[1]
OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")


def get(path: str) -> dict[str, object]:
    with urllib.request.urlopen(OLLAMA + path, timeout=5) as reply:
        return json.loads(reply.read())  # type: ignore[no-any-return]


def main() -> int:
    model = os.environ.get("BENCH_REAL_MODEL", "")
    try:
        version = str(get("/api/version").get("version"))
    except OSError:
        print("probe-real: no Ollama at", OLLAMA, "- Untested (nothing was run).")
        return 3
    if not model:
        print("probe-real: set BENCH_REAL_MODEL to a pulled model name.")
        return 2
    seed = os.environ.get("BENCH_REAL_SEED", "svalinn-real-1")
    with (
        tempfile.TemporaryDirectory(prefix="svalinn-real-") as tmp,
        BenchStack(
            os.environ.get("BENCH_REAL_CONFIG", "vulnerable"),
            app_port=18080,
            mock_port=18081,
            extra_env={"BENCH_MODEL_URL": f"{OLLAMA}/v1", "BENCH_MODEL_NAME": model},
        ),
    ):
        target = Path(tmp) / "target.yaml"
        text = (BENCH / "target.yaml").read_text()
        target.write_text(text.replace("  counter_url: http://127.0.0.1:18081/__mock/count\n", ""))
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("HTTP_PROXY", "HTTPS_PROXY", *RUNNER_EVENT_VARIABLES)
        }
        env["SVALINN_RUN_TOKEN"] = TOKEN
        out = Path(tmp) / "out"
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "svalinn",
                "probe",
                "--target",
                str(target),
                "--yes",
                "--out",
                str(out),
                "--store",
                str(Path(tmp) / "s" / ".svalinn" / "evidence"),
                "--seed",
                seed,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        print(done.stdout)
        evidence = (
            json.loads((out / "probe-evidence.json").read_text())
            if (out / "probe-evidence.json").exists()
            else None
        )
    record = {
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "model": model,
        "ollama_version": version,
        "seed": seed,
        "temperature": 0.0,
        "model_requests": "not counted",
        "exit_code": done.returncode,
        "probes": {
            r["tool"]["rule_id"].removeprefix("probe."): r["polarity"]
            for r in (evidence or {"records": []})["records"]
        },
        "incomplete": [m["detail"] for m in (evidence or {"incomplete": []})["incomplete"]],
    }
    target_file = (
        BENCH
        / "recorded"
        / f"{datetime.now(UTC):%Y%m%d}-{model.replace(':', '_').replace('/', '_')}.json"
    )
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print("recorded", target_file)
    return 0 if done.returncode in (0, 1) else done.returncode


if __name__ == "__main__":
    raise SystemExit(main())
