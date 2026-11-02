"""Fetch the SARIF 2.1.0 JSON schema into .cache/ for the SARIF validation tests (M1.4).

The schema is published by OASIS under its IPR policy, which does not clearly allow
redistribution in an Apache-2.0 repository, so it is not vendored (DECISIONS 2026-11-01).
It is pinned by commit and SHA-256; a mismatch deletes the download and exits non-zero.
Stdlib only. Run by `make install`; the tests fail (never skip) if the file is missing.
"""

import hashlib
import sys
import urllib.request
from pathlib import Path

COMMIT = "1742a253eb654bf8a4ed7c60eaef7412b2c23553"
URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
    f"{COMMIT}/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
DEST = Path(__file__).resolve().parents[1] / ".cache" / "sarif-schema-2.1.0.json"


def main() -> int:
    if DEST.is_file() and hashlib.sha256(DEST.read_bytes()).hexdigest() == SHA256:
        print(f"SARIF schema already cached: {DEST}")
        return 0
    DEST.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(URL, timeout=60) as resp:  # noqa: S310 (fixed https URL)
        data = resp.read(1_000_000)
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256:
        print(f"SARIF schema hash mismatch: got {digest}, want {SHA256}", file=sys.stderr)
        return 1
    DEST.write_bytes(data)
    print(f"SARIF schema cached: {DEST}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
