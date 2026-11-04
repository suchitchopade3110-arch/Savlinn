"""Fetch the M3.2 dev corpus at pinned commit SHAs (never vendored).

    python scripts/fetch_dev_corpus.py <dest-dir>

Each repository is fetched with `git fetch --depth 1 origin <sha>` into <dest>/<name>; hooks
and templates are disabled. The checkouts are untrusted data: scan them only with the engine.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

LIST = Path(__file__).with_name("dev_corpus.txt")


def entries() -> list[tuple[str, str, str]]:
    out = []
    for line in LIST.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            name, url, sha = line.split()
            if len(sha) != 40 or not url.startswith("https://github.com/"):
                raise SystemExit(f"bad corpus entry for {name}")
            out.append((name, url, sha))
    return out


def git(*args: str, cwd: Path) -> None:
    subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", *args],
        cwd=cwd, check=True, capture_output=True,
    )  # fmt: skip


def main() -> int:
    dest = Path(sys.argv[1])
    dest.mkdir(parents=True, exist_ok=True)
    for name, url, sha in entries():
        target = dest / name
        if (target / ".git").exists():
            continue
        target.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=target)
        git("remote", "add", "origin", url, cwd=target)
        git("fetch", "-q", "--depth", "1", "origin", sha, cwd=target)
        git("checkout", "-q", "--detach", "FETCH_HEAD", cwd=target)
        print(f"{name} {sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
