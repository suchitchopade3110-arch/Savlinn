"""M0.4 fact checks: `make facts` (goal: docs/peakskill/goals/M0.4-tool-facts.md).

Creates a throwaway virtualenv in a temporary directory (never the dev venv), installs the
pinned tools from requirements.txt, prints a version header, runs one script per fact and
writes:

  docs/peakskill/facts/verdicts.json   verdict per fact and sub-check (no timestamps)
  docs/peakskill/facts/raw/<F>.txt     exact commands, exit codes and normalised output
  docs/peakskill/facts/raw/versions.txt  pinned tool versions and full `pip freeze`

If a previous verdicts.json exists, the run reports whether any verdict changed (A3).
Exit code: 0 when every fact produced a result file (whatever the verdicts), 3 otherwise.
"""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUT = REPO / "docs" / "peakskill" / "facts"
RAW = OUT / "raw"
FACTS = {
    "F1": "f1_semgrep.py",
    "F2": "f2_bandit.py",
    "F3": "f3_torch.py",
    "F4": "f4_langchain.py",
    "F5": "f5_openai.py",
    "F6": "f6_docker.py",
    "F7": "f7_ci_docs.py",
    "F8": "f8_licences.py",
}
TOOLS = ["semgrep", "bandit", "langchain", "langchain-core", "langgraph", "langchain-openai"]
TOOLS += ["openai", "httpx"]


def sh(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False, **kw)  # type: ignore[call-overload]


def make_venv(base: Path) -> Path:
    venv = base / "venv"
    print(f"[facts] creating throwaway venv in {venv}", flush=True)
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    py = venv / "bin" / "python"
    pip = [str(py), "-m", "pip", "--disable-pip-version-check", "-q"]
    subprocess.run([*pip, "install", "-r", str(HERE / "requirements.txt")], check=True)
    return py


def version_header(py: Path) -> str:
    freeze = sh([str(py), "-m", "pip", "freeze", "--all"]).stdout.strip().splitlines()
    pins = {line.split("==")[0].lower(): line for line in freeze if "==" in line}
    lines = ["# Versions used by `make facts`", ""]
    lines.append(f"python (venv): {sh([str(py), '--version']).stdout.strip()}")
    lines.append(f"platform: {platform.system()} {platform.machine()}")
    for tool in TOOLS:
        lines.append(f"{tool}: {pins.get(tool, 'MISSING').split('==')[-1]}")
    semgrep = sh([str(py.parent / "semgrep"), "--version"]).stdout.strip()
    lines.append(f"semgrep --version: {semgrep}")
    bandit = sh([str(py.parent / "bandit"), "--version"]).stdout.strip().splitlines()
    lines.append(f"bandit --version: {bandit[0] if bandit else 'unavailable'}")
    docker = (
        sh(["docker", "version", "--format", "{{.Server.Version}}"])
        if shutil.which("docker")
        else None
    )
    server = docker.stdout.strip() if docker and docker.returncode == 0 else "no daemon"
    lines.append(f"docker server: {server}")
    lines += ["", "## pip freeze --all (throwaway venv)", "", *freeze]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", help="comma-separated fact IDs, e.g. F1,F2")
    args = ap.parse_args()
    selected = [f.strip() for f in args.only.split(",")] if args.only else list(FACTS)

    RAW.mkdir(parents=True, exist_ok=True)
    verdict_file = OUT / "verdicts.json"
    previous = json.loads(verdict_file.read_text("utf-8")) if verdict_file.exists() else {}

    with tempfile.TemporaryDirectory(prefix="svalinn-facts-") as tmp:
        py = make_venv(Path(tmp))
        header = version_header(py)
        print(header.split("\n## pip freeze")[0], flush=True)
        (RAW / "versions.txt").write_text(header, "utf-8")

        results = dict(previous)
        missing = []
        for fid in selected:
            print(f"[facts] {fid} ...", flush=True)
            out_json, raw_log = Path(tmp) / f"{fid}.json", RAW / f"{fid}.txt"
            proc = sh([str(py), str(HERE / FACTS[fid]), str(out_json), str(raw_log)], timeout=1800)
            if proc.returncode != 0 or not out_json.exists():
                missing.append(fid)
                print(proc.stdout[-2000:], proc.stderr[-4000:], sep="\n")
                results[fid] = {"fact": fid, "verdict": "Could not check", "checks": {}}
                continue
            results[fid] = json.loads(out_json.read_text("utf-8"))

    verdict_file.write_text(json.dumps(results, indent=2) + "\n", "utf-8")

    print("\n[facts] verdicts")
    for fid in sorted(results):
        fact = results[fid]
        print(f"  {fid:3s} {fact['verdict']:16s} {fact.get('title', '')}")
        for cid, chk in fact["checks"].items():
            print(f"        {cid:6s} {chk['verdict']:16s} {chk['claim']}")

    def flat(data: dict[str, dict[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for fid in selected:
            fact = data.get(fid, {})
            out[fid] = fact.get("verdict")
            for cid, chk in dict(fact.get("checks", {})).items():  # type: ignore[call-overload]
                out[cid] = chk["verdict"]
        return out

    if previous:
        before, after = flat(previous), flat(results)
        changed = sorted(k for k in after if before.get(k) != after.get(k))
        if changed:
            print(f"\n[facts] verdicts CHANGED since the previous run: {', '.join(changed)}")
        else:
            print("\n[facts] verdicts unchanged since the previous run")
    if missing:
        print(f"[facts] INCOMPLETE: no result file from {', '.join(missing)}")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
