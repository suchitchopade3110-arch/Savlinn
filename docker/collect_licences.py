"""Copy every installed package's licence files into one directory (build stage), so the image
carries the licence text of everything it redistributes (N10; Semgrep is LGPL-2.1).
Usage: collect_licences.py <out dir> <site dir>..."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path


def main(argv: list[str]) -> None:
    out = Path(argv[0])
    out.mkdir(parents=True, exist_ok=True)
    count = 0
    for site in map(Path, argv[1:]):
        for dist in sorted(site.glob("*.dist-info")):
            name = dist.name.removesuffix(".dist-info")
            for path in sorted(dist.rglob("*")):
                lowered = path.name.lower()
                if path.is_file() and (
                    lowered.startswith(("licen", "copying", "notice", "copyright", "authors"))
                ):
                    target = out / name / path.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, target)
                    count += 1
    print(f"collected {count} licence files into {out}")


if __name__ == "__main__":
    main(sys.argv[1:])
