"""M6-D step 4: peak memory and wall time for the worst lock files just under the 8 MiB cap.

    python docs/peakskill/spikes/m6d_lockcap_bench.py all MiB         # every case, one process each
    python docs/peakskill/spikes/m6d_lockcap_bench.py CASE MiB        # one case
    python docs/peakskill/spikes/m6d_lockcap_bench.py CASE MiB nokeylimit
        # with tomllib's key-part limit lifted, as in a CPython 3.13 that predates it

Each case is a repository holding one lock file and one small Python file, scanned by
``svalinn.engine.scan`` with production limits (no Semgrep or Bandit: they read no lock file).
Peak RSS is ``ru_maxrss`` of that process.
"""

from __future__ import annotations

import os
import resource
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from itertools import count
from pathlib import Path


def fill(size: int, parts: Iterator[str], head: str = "", tail: str = "", sep: str = "") -> str:
    out = [head]
    used = len(head) + len(tail)
    for part in parts:
        used += len(part.encode()) + len(sep)
        if used > size:
            break
        out.append(part)
    return head + sep.join(out[1:]) + tail


def repeat(text: str) -> Iterator[str]:
    while True:
        yield text


def numbered(template: str) -> Iterator[str]:
    return (template.format(i) for i in count())


def js(size: int, item: Iterator[str], open_: str = "[", close: str = "]") -> str:
    return fill(size, item, '{"default": {}, "x": ' + open_, close + "}", ",")


DOTTED = ".".join(["a"] * 999)

CASES = {
    # TOML
    "toml-real-packages": (
        "uv.lock",
        lambda n: fill(n, numbered('[[package]]\nname = "p{}"\nversion = "1.0.0"\n\n')),
    ),
    "toml-array-tables": ("uv.lock", lambda n: fill(n, repeat("[[a]]\n"))),
    "toml-distinct-tables": ("uv.lock", lambda n: fill(n, numbered("[t{}]\n"))),
    "toml-many-keys": ("uv.lock", lambda n: fill(n, numbered("k{}=1\n"))),
    "toml-empty-arrays": ("uv.lock", lambda n: fill(n, repeat("[],"), "a=[", "]\n")),
    "toml-inline-tables": ("poetry.lock", lambda n: fill(n, repeat("{a={}},"), "a=[", "]\n")),
    "toml-deep-in-limit": (
        "poetry.lock",
        lambda n: fill(n, repeat("[" * 60 + "]" * 60 + ","), "a=[", "]\n"),
    ),
    "toml-long-string": ("uv.lock", lambda n: fill(n, repeat("x" * 1024), 'a="', '"\n')),
    "toml-wide-unicode": (
        "uv.lock",
        lambda n: fill(n, repeat("x" * 1024), 'a="\U0001f600', '"\n'),
    ),
    "toml-short-lines": ("uv.lock", lambda n: fill(n, numbered("#{}\n"))),
    "toml-two-part-tables": ("uv.lock", lambda n: fill(n, numbered("[k{}.a]\n"))),
    "toml-two-part-keys": ("uv.lock", lambda n: fill(n, numbered("k{}.a=1\n"))),
    "toml-8-part-headers": ("uv.lock", lambda n: fill(n, numbered("[k{}" + ".a" * 7 + "]\n"))),
    "toml-64-part-headers": ("uv.lock", lambda n: fill(n, numbered("[k{}" + ".a" * 63 + "]\n"))),
    "toml-dotted-keys": ("uv.lock", lambda n: fill(n, numbered("k{}." + DOTTED + "=1\n"))),
    "toml-dotted-headers": ("uv.lock", lambda n: fill(n, numbered("[k{}." + DOTTED + "]\n"))),
    "toml-one-huge-key": ("uv.lock", lambda n: fill(n, repeat("a."), "", "a=1\n")),
    # JSON
    "json-many-objects": ("Pipfile.lock", lambda n: js(n, repeat('{"a":{}}'))),
    "json-empty-arrays": ("Pipfile.lock", lambda n: js(n, repeat("[]"))),
    "json-many-keys": ("Pipfile.lock", lambda n: js(n, numbered('"{}":{{}}'), "{", "}")),
    "json-deep-in-limit": ("Pipfile.lock", lambda n: js(n, repeat("[" * 60 + "]" * 60))),
    "json-long-string": (
        "Pipfile.lock",
        lambda n: js(n, repeat('"' + "x" * 1000 + '"')),
    ),
    "json-short-lines": ("Pipfile.lock", lambda n: js(n, repeat("\n1.5"))),
}


def one(case: str, mib: float, no_key_limit: bool) -> None:
    from svalinn import filecaps
    from svalinn.engine import scan

    # measure candidate caps above the shipped one too
    filecaps.LOCK_FILE_BYTES = max(filecaps.LOCK_FILE_BYTES, int(mib * 1024 * 1024))

    if no_key_limit:
        import tomllib

        tomllib._parser.MAX_KEY_PARTS = sys.maxsize  # type: ignore[attr-defined]
    name, make = CASES[case]
    size = int(mib * 1024 * 1024)
    with tempfile.TemporaryDirectory() as root:
        data = make(size - 1).encode()
        assert size * 0.98 - 4096 <= len(data) < size, (case, len(data))
        Path(root, name).write_bytes(data)
        Path(root, "app.py").write_text("x = 1\n")
        del data
        base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        start = time.monotonic()
        result = scan(root, commit="0" * 40, run_tools=False)
        wall = time.monotonic() - start
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    markers = [m.detail[:90] for m in result.evidence.incomplete if m.tool.startswith("svalinn")]
    print(
        f"{case} | {name} | {mib} MiB | peak {peak // 1024} MiB (before scan {base // 1024}) | "
        f"{wall:.1f} s | {markers[0] if markers else 'complete'}",
        flush=True,
    )


if __name__ == "__main__":
    if sys.argv[1] != "all":
        one(sys.argv[1], float(sys.argv[2]), "nokeylimit" in sys.argv)
    else:
        print(sys.version.split()[0], os.uname().machine, f"{sys.argv[2]} MiB", flush=True)
        for key in CASES:
            done = subprocess.run(
                [sys.executable, __file__, key, sys.argv[2]],
                capture_output=True,
                text=True,
                timeout=900,
            )
            print(
                done.stdout.strip() or f"{key} | FAILED rc={done.returncode} {done.stderr[-120:]}",
                flush=True,
            )
