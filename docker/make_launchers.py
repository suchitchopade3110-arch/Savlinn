"""Write launcher scripts for console entry points installed with ``pip --target`` (build stage).

The runtime image has no shell and no pip, so a launcher is a tiny Python file with a shebang
for the distroless interpreter that puts the tool's directory on ``sys.path`` (only for that
tool: Svalinn itself never imports the tools' packages) and calls the entry point.
Usage: make_launchers.py <target dir> <console script name>...
"""

from __future__ import annotations

import configparser
import sys
from pathlib import Path

INTERPRETER = "/usr/bin/python3.11"


def entry_point(target: Path, name: str) -> str:
    for dist in sorted(target.glob("*.dist-info")):
        eps = dist / "entry_points.txt"
        if not eps.is_file():
            continue
        parser = configparser.ConfigParser(delimiters=("=",))
        parser.optionxform = str  # type: ignore[assignment,method-assign]
        parser.read(eps, encoding="utf-8")
        if parser.has_section("console_scripts") and parser.has_option("console_scripts", name):
            return parser.get("console_scripts", name).strip()
    raise SystemExit(f"no console script named {name} in {target}")


def main(argv: list[str]) -> None:
    target = Path(argv[0]).resolve()
    bin_dir = target / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name in argv[1:]:
        module, _, func = entry_point(target, name).partition(":")
        launcher = bin_dir / name
        launcher.write_text(
            f"#!{INTERPRETER}\n"
            "import sys\n"
            f"sys.path.insert(0, {str(target)!r})\n"
            f"from {module} import {func}\n"
            f"sys.exit({func}())\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)
        print(f"launcher {launcher} -> {module}:{func}")


if __name__ == "__main__":
    main(sys.argv[1:])
