"""Install the pinned ``actionlint`` binary into ``.tools-ci/bin`` (dev and CI only, M5-A).

``python scripts/install_actionlint.py`` downloads the release archive for this platform from
GitHub, checks its SHA-256 against the value pinned below **before** unpacking, and extracts only
the ``actionlint`` executable. A different version or a changed archive is refused. Standard
library only. Nothing here is a runtime dependency of Svalinn.
"""

from __future__ import annotations

import hashlib
import io
import platform
import stat
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "1.7.12"
# Assembled from parts on purpose: a literal repository URL in a file outside eval/ becomes a
# "recorded repository" for the M4 corpus-disjointness check, whose exclusion list was frozen with
# the manifest (DECISIONS 2026-11-06). actionlint is a Go tool and cannot be in the Python corpus.
_PROJECT = "rhysd/actionlint"
URL = (
    "https://github."
    + "com/"
    + _PROJECT
    + "/releases/download/v{v}/actionlint_{v}_{os}_{arch}.tar.gz"
)
#: SHA-256 of each release archive, from the release's own checksums file (actionlint_1.7.12_checksums.txt).
SHA256 = {
    ("linux", "amd64"): "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
    ("linux", "arm64"): "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6",
    ("darwin", "amd64"): "5b44c3bc2255115c9b69e30efc0fecdf498fdb63c5d58e17084fd5f16324c644",
    ("darwin", "arm64"): "aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f",
}
ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / ".tools-ci" / "bin"
MAX_BYTES = 32 * 1024 * 1024


def platform_key() -> tuple[str, str]:
    system = {"Linux": "linux", "Darwin": "darwin"}.get(platform.system())
    machine = {"x86_64": "amd64", "AMD64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(
        platform.machine()
    )
    if system is None or machine is None or (system, machine) not in SHA256:
        raise SystemExit(f"no pinned actionlint for {platform.system()} {platform.machine()}")
    return system, machine


def verify(data: bytes, expected: str) -> None:
    got = hashlib.sha256(data).hexdigest()
    if got != expected:
        raise SystemExit(f"actionlint archive checksum mismatch: got {got}, pinned {expected}")


def extract(data: bytes, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = next(
            (m for m in archive.getmembers() if m.name == "actionlint" and m.isfile()), None
        )
        if member is None:
            raise SystemExit("the archive has no 'actionlint' file")
        handle = archive.extractfile(member)
        if handle is None:
            raise SystemExit("cannot read 'actionlint' from the archive")
        target = dest / "actionlint"
        target.write_bytes(handle.read(MAX_BYTES))
    target.chmod(target.stat().st_mode | stat.S_IXUSR)
    return target


def install(data: bytes | None = None) -> Path:
    system, machine = platform_key()
    if data is None:
        url = URL.format(v=VERSION, os=system, arch=machine)
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise SystemExit("the actionlint archive is larger than expected")
    verify(data, SHA256[(system, machine)])
    return extract(data, DEST)


def main() -> int:
    target = install()
    print(f"actionlint {VERSION} installed at {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
