"""Is the code behind an advisory reachable in a Semgrep scan? (M6-E, ADVISORY-EXCEPTIONS rows).

Semgrep 1.189.0 pins ``mcp==1.29.0`` and ``wcmatch~=8.3``, both with advisories. Inside the scanner
image this runs a **real** ``semgrep scan`` (the runner's own argv, in Semgrep's Python front end,
in this process) and counts:

* calls of ``wcmatch.glob.globmatch`` (CVE-2026-132276: backtracking on attacker-chosen file names;
  Semgrep calls it only to apply a rule's ``paths: include/exclude``), and
* calls of ``socket`` ``connect``, ``bind`` and ``listen`` (every ``mcp`` advisory needs a server
  that clients reach, or a client that connects out),
* which ``mcp`` modules were imported (the import itself is not an exposure).

Each count has a **positive control**: a second scan with a rule that has ``paths: include`` must
call ``globmatch``, and a deliberate socket connect must be counted. A control that stays at zero
means the probe is blind and the run fails.

    python scripts/semgrep_reachability.py --image svalinn-scanner:dev --repo DIR

Exit codes: 0 both counts are zero and both controls fired; 1 an advisory path was reached or a
control did not fire; 3 could not run.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

#: Runs inside the image (``python -c``): one scan per rule set, counters installed first.
IN_IMAGE = r"""
import atexit, json, os, socket, sys, tempfile
from pathlib import Path
from svalinn.rules.semgrep_runner import rule_files, semgrep_argv
from svalinn.rules.tools import clean_env, find_tool
from svalinn.walker.walk import DEFAULT_LIMITS, walk

mode = sys.argv[1]
paths = [p for p in walk("/repo", DEFAULT_LIMITS).paths if p.lower().endswith(".py")][:50]
rules = rule_files()
if mode == "control":
    extra = Path(tempfile.mkdtemp()) / "paths-control.yaml"
    extra.write_text(
        "rules:\n- id: paths-control\n  languages: [python]\n  severity: INFO\n"
        "  message: control\n  pattern: $X = 1\n  paths:\n    include:\n      - '*.py'\n")
    rules = [extra]
argv = semgrep_argv(find_tool("semgrep"), rules, paths)
os.environ.update(clean_env("/tmp"))
sys.path.insert(0, "/opt/tools")
import wcmatch.glob as wglob
counts = {"globmatch": 0, "socket": 0}
real_glob = wglob.globmatch
def counted_glob(*a, **k):
    counts["globmatch"] += 1
    return real_glob(*a, **k)
wglob.globmatch = counted_glob
for name in ("connect", "connect_ex", "bind", "listen"):
    real = getattr(socket.socket, name)
    def make(real):
        def counted(self, *a, **k):
            counts["socket"] += 1
            return real(self, *a, **k)
        return counted
    setattr(socket.socket, name, make(real))
if mode == "socket-control":
    try:
        socket.socket(socket.AF_INET).connect(("127.0.0.1", 9))
    except OSError:
        pass
def report():
    mods = sorted(m for m in sys.modules if m == "mcp" or m.startswith("mcp."))
    sys.stderr.write("PROBE " + json.dumps({"mode": mode, "files": len(paths), **counts,
                     "mcp_modules_imported": len(mods)}) + "\n")
atexit.register(report)
if mode == "socket-control":
    sys.exit(0)
sys.argv = argv[:1] + argv[1:]
from semgrep.main import main
sys.exit(main())
"""


def probe(image: str, repo: Path, mode: str) -> dict[str, int]:
    cmd = [
        "docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "512",
        "--memory", "4352m", "--memory-swap", "4352m",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m",  # noqa: S108
        "--user", "65532:65532", "--mount", f"type=bind,source={repo},target=/repo,readonly",
        "--workdir", "/repo", "--entrypoint", "/usr/bin/python3.13",
        image, "-c", IN_IMAGE, mode,
    ]  # fmt: skip
    done = subprocess.run(  # noqa: S603 - fixed argv, no shell
        cmd, capture_output=True, text=True, timeout=1800, check=False
    )
    for line in done.stderr.splitlines():
        if line.startswith("PROBE "):
            result: dict[str, int] = json.loads(line[6:])
            result["exit"] = done.returncode
            return result
    raise RuntimeError(
        f"{mode}: the probe printed nothing (exit {done.returncode}): {done.stderr[-300:]}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--image", required=True)
    parser.add_argument("--repo", type=Path, required=True, help="a directory with Python files")
    args = parser.parse_args()
    try:
        runs = {
            m: probe(args.image, args.repo.resolve(), m)
            for m in ("scan", "control", "socket-control")
        }
    except (RuntimeError, OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        print(f"semgrep_reachability: could not run: {exc}", file=sys.stderr)
        return 3
    for mode, result in runs.items():
        print(mode, json.dumps(result, sort_keys=True))
    problems = []
    if runs["scan"]["files"] == 0 or runs["scan"]["exit"] != 0:
        problems.append("the scan did not run cleanly on at least one file")
    if runs["scan"]["globmatch"] or runs["scan"]["socket"]:
        problems.append("a scan reached globmatch or a socket call")
    if not runs["control"]["globmatch"]:
        problems.append("blind: the paths control never reached globmatch")
    if not runs["socket-control"]["socket"]:
        problems.append("blind: the socket control was not counted")
    print("problems:", problems or "none")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
