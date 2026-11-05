"""``make bench-static``: speed and budgets of the static scan (M3.9, N5; goal item 8).

Fetches public repositories at **pinned commits** (never vendored; the cache is ``.bench-cache/``),
scans each through the real hardened container path (``svalinn.container``), and records wall
time, the engine's budget use and peak memory, and every cap-hit marker. Results go to
``docs/peakskill/facts/M3-bench-static.md`` with the machine's details.

* speed: a ~100 kLOC Python repository must scan in under 5 minutes (exit 1 if not);
* budgets: a large real AI repository must stay under the 16 MiB Python budget and the 10 GiB
  ``RLIMIT_AS``. If a real repository hits a budget it is **recorded** (a question for Suchit:
  whether to raise it), not hidden and not silently raised;
* every cap-hit INCOMPLETE marker must name its cap and its value (checked here on real data too).

The repositories listed here are the benchmark corpus; M4's held-out corpus must be disjoint from
them (``docs/peakskill/facts/M3-bench-static.md`` records them; the manifest is this file).

Exit codes: 0 targets met, 1 a speed target missed or a marker doesn't name its cap, 3 could not
run (no Docker, fetch failed): never a pass by default.

Usage: ``python scripts/bench_static.py [--light] [--only NAME ...] [--no-write]``
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".bench-cache"
RESULTS = ROOT / "docs" / "peakskill" / "facts" / "M3-bench-static.md"
MIB = 1024 * 1024
SPEED_LIMIT_S = 300  # N5: under 5 minutes
PYTHON_BUDGET = 16 * MIB
RLIMIT_AS = 10 * 1024 * MIB


@dataclass(frozen=True)
class Repo:
    name: str
    url: str
    sha: str
    role: str  # speed | budget | budget-probe | light
    why: str


#: The benchmark corpus. Pinned by commit; changing a SHA is a deliberate edit to this file.
MANIFEST = (
    Repo(
        "scrapy", "https://github.com/scrapy/scrapy",
        "596523da9120f115042ecbfbccfc895a1d052b13", "speed",
        "~110 kLOC of Python (the N5 speed target)",
    ),
    Repo(
        "langchain", "https://github.com/langchain-ai/langchain",
        "aa2528fb980a290d2b06c83a1be43e60bc2348f9", "budget",
        "a large real AI repository (~425 kLOC, ~14 MiB of Python): the 16 MiB budget and 10 GiB RLIMIT_AS",
    ),
    Repo(
        "llama_index", "https://github.com/run-llama/llama_index",
        "444fdf0684707de62ebb447d658dba137dd9cb99", "budget",
        "a second large real AI repository (~355 kLOC, ~12 MiB of Python; walker markers expected)",
    ),
    Repo(
        "transformers", "https://github.com/huggingface/transformers",
        "4abc4e580a2252b2e7a1a86810ed337784f8942b", "budget-probe",
        "~1.8 MLOC / ~76 MiB of Python: expected to exceed the 16 MiB budget; shows what a real "
        "over-budget repository reports (the cap and its value) and how long it takes",
    ),
    Repo(
        "flask", "https://github.com/pallets/flask",
        "49943b5a94413a530761350f04e896f76e8d620e", "light",
        "small repository for the CI-light run (pipeline works end to end)",
    ),
)  # fmt: skip


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 900) -> str:
    done = subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False
    )
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:3])} failed: {done.stderr.strip()[-300:]}")
    return done.stdout.strip()


def fetch(repo: Repo) -> Path:
    """The repository at exactly ``repo.sha`` under the cache (shallow fetch by commit)."""
    dest = CACHE / repo.name
    if (dest / ".git").is_dir():
        try:
            if run(["git", "rev-parse", "HEAD"], dest) == repo.sha:
                return dest
        except RuntimeError:
            pass
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    run(["git", "init", "-q"], dest)
    run(["git", "remote", "add", "origin", repo.url], dest)
    run(["git", "fetch", "-q", "--depth", "1", "origin", repo.sha], dest, timeout=1800)
    run(
        ["git", "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD"], dest
    )
    got = run(["git", "rev-parse", "HEAD"], dest)
    if got != repo.sha:
        raise RuntimeError(f"{repo.name}: fetched {got}, pinned {repo.sha}")
    return dest


def loc(path: Path) -> tuple[int, int]:
    """(lines, bytes) of Python the engine would read: the walker's own file list."""
    from svalinn.walker.walk import DEFAULT_LIMITS, read_file, walk

    walked = walk(str(path), DEFAULT_LIMITS)
    lines = size = 0
    for entry in walked.files:
        if entry.suffix in (".py", ".pyi", ".pyw"):
            data = read_file(str(path), entry, DEFAULT_LIMITS.max_file_bytes)
            lines += data.count(b"\n")
            size += len(data)
    return lines, size


class MemorySampler(threading.Thread):
    """Polls ``docker stats`` for the scan container's memory (tmpfs included, as ``--memory``
    counts it): the peak of the samples. A coarse cross-check of the engine's own numbers."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.peak_mib = 0.0
        #: scan containers already running when we start (another scan on this machine) are
        #: not ours: their memory must not count
        self._ignore = self._names()
        self._stop = threading.Event()

    @staticmethod
    def _names() -> set[str]:
        try:
            out = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}", "--filter", "name=svalinn-scan-"],
                capture_output=True, text=True, timeout=30, check=False,
            ).stdout  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return set()
        return set(out.split())

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                out = subprocess.run(
                    ["docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}"],
                    capture_output=True, text=True, timeout=30, check=False,
                ).stdout  # fmt: skip
            except (OSError, subprocess.TimeoutExpired):
                continue
            for line in out.splitlines():
                m = re.match(r"(svalinn-scan-\S+) ([\d.]+)(KiB|MiB|GiB)", line)
                if m and m.group(1) not in self._ignore:
                    scale = {"KiB": 1 / 1024, "MiB": 1.0, "GiB": 1024.0}[m.group(3)]
                    self.peak_mib = max(self.peak_mib, float(m.group(2)) * scale)
            self._stop.wait(2)

    def stop(self) -> None:
        self._stop.set()


@dataclass
class Result:
    repo: Repo
    lines: int
    py_bytes: int
    seconds: float
    exit_ok: bool
    failure: str | None
    summary: str
    markers: list[tuple[str, str, str]]  # (tool, reason, detail)
    findings: int
    sampled_peak_mib: float


def bench(repo: Repo) -> Result:
    from svalinn import container

    path = fetch(repo)
    lines, size = loc(path)
    sampler = MemorySampler()
    sampler.start()
    started = time.monotonic()
    try:
        outcome = container.scan_in_container(path)
    finally:
        seconds = time.monotonic() - started
        sampler.stop()
    evidence = outcome.evidence
    markers = [
        (m.tool, m.reason.value, m.detail) for m in (evidence.incomplete if evidence else ())
    ]
    return Result(
        repo, lines, size, seconds, outcome.evidence_bytes is not None, outcome.failure, outcome.summary,
        markers, len(evidence.records) if evidence else 0, sampler.peak_mib,
    )  # fmt: skip


def names_its_cap(marker: tuple[str, str, str]) -> bool:
    """A CAP_EXCEEDED / TIMEOUT marker must contain a number (the cap's value)."""
    _tool, reason, detail = marker
    return reason not in ("CAP_EXCEEDED", "TIMEOUT") or bool(re.search(r"\d", detail))


def machine() -> dict[str, str]:
    cpu = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    mem = "unknown"
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                mem = f"{int(line.split()[1]) // 1024} MiB"
                break
    except OSError:
        pass
    docker = run(
        ["docker", "version", "--format", "{{.Server.Version}} ({{.Server.Os}}/{{.Server.Arch}})"]
    )
    image = run(["docker", "image", "inspect", "--format", "{{.Id}}", "svalinn-scanner:dev"])
    return {
        "date": datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "cpu": cpu,
        "cores": str(os.cpu_count()),
        "memory": mem,
        "kernel": platform.release(),
        "docker": docker,
        "image": image,
        "python (host)": platform.python_version(),
    }


def render(results: list[Result], mach: dict[str, str]) -> str:
    from svalinn.container import Limits

    limits = Limits()
    out = [
        "# M3 static-scan benchmark (N5, M3.9)",
        "",
        "Written by `make bench-static` (`scripts/bench_static.py`). Repositories are fetched at "
        "pinned commits into `.bench-cache/` and are never vendored. **They are the benchmark "
        "corpus: M4's held-out corpus must be disjoint from them.**",
        "",
        "## Machine",
        "",
        *(f"- {k}: {v}" for k, v in mach.items()),
        f"- container limits: memory = memory-swap = {limits.memory_mib} MiB "
        f"(tmpfs {limits.tmpfs_mib} MiB + working set {limits.working_set_mib} MiB), "
        f"pids {limits.pids}, timeout {int(limits.timeout_s)} s; engine budgets: Python "
        f"{PYTHON_BUDGET // MIB} MiB, `RLIMIT_AS` {RLIMIT_AS // MIB // 1024} GiB",
        "",
        "## Results",
        "",
        "| Repo | Commit | Role | Python LOC | Python MiB | Wall time | Gate | Findings | Peak memory (engine / sampled) | Budget verdict |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        used = re.search(r"python source (\d+) of (\d+) bytes", r.summary)
        budget = (
            f"{int(used.group(1)) / MIB:.1f} of {int(used.group(2)) / MIB:.0f} MiB Python budget"
            if used
            else "n/a"
        )
        peak = re.search(r"peak memory (.+)$", r.summary)
        hit = [m for m in r.markers if m[1] in ("CAP_EXCEEDED", "TIMEOUT")]
        verdict = (
            "HIT: " + "; ".join(f"{m[0]}: {m[2][:110]}" for m in hit)
            if hit
            else f"within ({budget})"
        )
        out.append(
            f"| [{r.repo.name}]({r.repo.url}) | `{r.repo.sha[:12]}` | {r.repo.role} | {r.lines:,} | "
            f"{r.py_bytes / MIB:.1f} | {r.seconds:.0f} s | "
            f"{'complete' if r.exit_ok and not r.markers else 'INCOMPLETE'} | {r.findings} | "
            f"{(peak.group(1) if peak else 'n/a')} / {r.sampled_peak_mib:.0f} MiB | {verdict} |"
        )
    out += ["", "## Targets", ""]
    for r in results:
        if r.repo.role == "speed":
            if not r.exit_ok:
                out.append(
                    f"- N5 speed: {r.repo.name}: **NOT MEASURED** (the scan failed: {r.failure})"
                )
                continue
            ok = r.seconds < SPEED_LIMIT_S
            out.append(
                f"- N5 speed: {r.repo.name} ({r.lines:,} LOC) in {r.seconds:.0f} s on "
                f"{mach['cores']} cores: **{'MET' if ok else 'MISSED'}** (limit {SPEED_LIMIT_S} s)"
            )
        if r.repo.role in ("budget", "budget-probe"):
            hit = [m for m in r.markers if m[1] == "CAP_EXCEEDED"]
            other = [m for m in r.markers if m[1] != "CAP_EXCEEDED"]
            if not r.exit_ok or (other and not hit and r.repo.role == "budget"):
                out.append(
                    f"- M3.9 budgets: {r.repo.name}: **NOT MEASURED** (the scan did not complete: "
                    f"{r.failure or other[0][2][:100]})"
                )
                continue
            python_hit = [m for m in hit if "bytes of Python source" in m[2]]
            other_caps = [m for m in hit if m not in python_hit]
            if python_hit:
                verdict = (
                    f"**the {PYTHON_BUDGET // MIB} MiB Python budget was hit; recorded as a question "
                    "for Suchit** (see Markers)"
                )
            else:
                verdict = (
                    f"under the {PYTHON_BUDGET // MIB} MiB Python budget and the "
                    f"{RLIMIT_AS // MIB // 1024} GiB `RLIMIT_AS` (no memory failure)"
                )
            if other_caps:
                verdict += (
                    f"; {len(other_caps)} per-file cap marker(s) (files over the walker's size cap) "
                    "are listed under Markers"
                )
            out.append(f"- M3.9 budgets: {r.repo.name}: {verdict}")
    out += ["", "## Markers (every cap-hit INCOMPLETE marker names its cap and value)", ""]
    any_marker = False
    for r in results:
        for tool, reason, detail in r.markers:
            any_marker = True
            flag = "" if names_its_cap((tool, reason, detail)) else " **(does not name its cap)**"
            out.append(f"- {r.repo.name}: `{tool}` {reason}: {detail[:300]}{flag}")
    if not any_marker:
        out.append("- none")
    out += ["", "## Engine summary lines", ""]
    out += [f"- {r.repo.name}: `{r.summary}`" for r in results]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="static-scan speed and budget benchmark (M3-B)")
    parser.add_argument("--light", action="store_true", help="only the small CI repository")
    parser.add_argument("--only", nargs="*", help="repository names")
    parser.add_argument("--no-write", action="store_true", help="do not write the results file")
    args = parser.parse_args(argv)
    repos = [
        r for r in MANIFEST
        if (r.role == "light") == args.light and (not args.only or r.name in args.only)
    ]  # fmt: skip
    if not repos:
        print("bench-static: nothing selected", file=sys.stderr)
        return 3
    if shutil.which("docker") is None:
        print(
            "bench-static: Docker is required (exit 3: nothing is measured without it)",
            file=sys.stderr,
        )
        return 3
    results: list[Result] = []
    try:
        for repo in repos:
            print(f"bench-static: {repo.name} @ {repo.sha[:12]} ...", flush=True)
            result = bench(repo)
            print(f"  {result.seconds:.0f} s, {result.lines:,} LOC, {result.summary}", flush=True)
            results.append(result)
    except Exception as exc:
        print(f"bench-static: could not run ({exc}); exit 3", file=sys.stderr)
        return 3
    text = render(results, machine())
    if not args.no_write and not args.light:
        RESULTS.write_text(text, encoding="utf-8")
        print(f"bench-static: wrote {RESULTS.relative_to(ROOT)}")
    else:
        print(text)
    bad = [
        r for r in results
        if r.repo.role == "speed" and (r.seconds >= SPEED_LIMIT_S or not r.exit_ok)
    ] + [r for r in results if r.repo.role == "budget" and not r.exit_ok]  # fmt: skip
    unnamed = [m for r in results for m in r.markers if not names_its_cap(m)]
    if bad or unnamed:
        print("bench-static: FAILED (speed target missed or a marker does not name its cap)")
        return 1
    print("bench-static: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
