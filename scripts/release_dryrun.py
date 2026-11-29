"""Release dry run (M5.3, H9): build, check and install-test both distributions. Uploads nothing.

``python scripts/release_dryrun.py [--out DIR] [--require-tag-on-main]``

1. build an sdist and a wheel for ``svalinn`` and for ``svalinn-probe`` (``python -m build``);
2. ``twine check --strict`` on all four files;
3. install each wheel into a fresh virtual environment (``svalinn`` with its hash-locked
   dependencies, ``svalinn-probe`` alone) and run ``svalinn --version`` / ``import svalinn_probe``;
4. check that the version strings agree (both ``pyproject.toml`` files, the installed metadata,
   ``svalinn_probe.__version__``, and the tag when there is one);
5. check what is in each artefact: licence files, NOTICE, and the register licence wherever register
   data ships; no stray files.

``twine upload``, ``docker push`` and every other way of publishing are absent from this file on
purpose (tests/release checks that). Needs ``build`` and ``twine`` (``release/requirements.lock``).
Standard library only.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = {"svalinn": ROOT, "svalinn-probe": ROOT / "probe"}
MAX_MEMBER_BYTES = 8 * 1024 * 1024
FORBIDDEN_PARTS = (".git", ".venv", ".tools", ".svalinn", ".env", "__pycache__", ".eval-cache")
CC_BY_SA = "Attribution-ShareAlike 4.0"
STUB_REGISTER = "svalinn/data/stub-register.yaml"  # retired in M5-B: no artefact may ship it


def versions(root: Path = ROOT) -> dict[str, str]:
    paths = {"svalinn": root / "pyproject.toml", "svalinn-probe": root / "probe" / "pyproject.toml"}
    return {
        name: str(tomllib.loads(path.read_text(encoding="utf-8"))["project"]["version"])
        for name, path in paths.items()
    }


def version_problems(
    found: dict[str, str], *, probe_module: str, installed: str, tag: str | None
) -> list[str]:
    problems = []
    if len(set(found.values())) != 1:
        problems.append(f"the two pyproject.toml versions differ: {found}")
    want = found.get("svalinn", "?")
    if probe_module != want:
        problems.append(f"svalinn_probe.__version__ is {probe_module}, pyproject says {want}")
    if installed != want:
        problems.append(f"`svalinn --version` reports {installed}, pyproject says {want}")
    if tag is not None and tag != f"v{want}":
        problems.append(f"the tag is {tag}, the packages are version {want}")
    return problems


Reader = Callable[[str], bytes]


def members(path: Path) -> tuple[list[str], Reader]:
    """File names inside a wheel/sdist and a reader for them."""
    if path.suffix == ".whl":
        archive = zipfile.ZipFile(path)
        return [i.filename for i in archive.infolist() if not i.is_dir()], archive.read
    tar = tarfile.open(path, "r:gz")
    names = [m.name for m in tar.getmembers() if m.isfile()]

    def read(name: str) -> bytes:
        handle = tar.extractfile(name)
        return handle.read() if handle else b""

    return names, read


def artifact_problems(path: Path, names: list[str], read: Reader, *, package: str) -> list[str]:
    """What must (and must not) be inside one artefact. ``names`` are archive member names."""
    problems = []
    label = path.name
    is_wheel = path.suffix == ".whl"
    for name in names:
        parts = name.split("/")
        if name.startswith("/") or ".." in parts:
            problems.append(f"{label}: unsafe member path {name}")
        if any(p in FORBIDDEN_PARTS or p.startswith(".env") for p in parts):
            problems.append(f"{label}: stray file {name}")
    big = [n for n in names if len(read(n)) > MAX_MEMBER_BYTES]
    problems += [f"{label}: {n} is larger than {MAX_MEMBER_BYTES} bytes" for n in big]

    def has(suffix: str) -> bool:
        return any(n == suffix or n.endswith("/" + suffix) for n in names)

    if is_wheel:
        licences = [n for n in names if ".dist-info/licenses/" in n]
        needed = ["LICENSE", "NOTICE"] if package == "svalinn" else ["LICENSE"]
        for need in needed:
            if not any(n.endswith("/licenses/" + need) for n in licences):
                problems.append(f"{label}: {need} is missing from dist-info/licenses")
    else:
        for need in ["LICENSE", "NOTICE"] if package == "svalinn" else ["LICENSE"]:
            if not has(need):
                problems.append(f"{label}: {need} is missing")
    top = {n.split("/")[0] for n in names}
    if package == "svalinn-probe" and (
        "svalinn" in top or any(n.startswith("svalinn/") for n in names)
    ):
        problems.append(f"{label}: svalinn-probe must not ship the svalinn package")
    if package == "svalinn" and is_wheel and any(n.startswith("svalinn_probe/") for n in names):
        problems.append(f"{label}: svalinn must not ship svalinn_probe")

    # Register data is CC BY-SA 4.0: wherever it ships, its licence text sits in the same artefact.
    def is_register_data(name: str) -> bool:
        if not name.endswith((".yaml", ".yml")):
            return False
        in_data = "/data/" in "/" + name
        in_register_dir = name.split("/", 1)[-1].startswith("register/") or name.startswith(
            "register/"
        )
        return in_data or in_register_dir

    if any(n.endswith(STUB_REGISTER) for n in names):
        problems.append(f"{label}: ships the retired stub register ({STUB_REGISTER})")
    register_files = [n for n in names if is_register_data(n)]
    if register_files:
        carried = [n for n in names if n.endswith("LICENSE") and "register" in n.lower()]
        ok = any(CC_BY_SA in read(n).decode("utf-8", "replace") for n in carried)
        if not ok:
            problems.append(
                f"{label}: ships register data ({register_files[0]}) without its CC BY-SA 4.0 licence"
            )
    if not is_wheel:
        problems += sdist_layout_problems(label, names, package)
    if not is_wheel and package == "svalinn":
        lic = [n for n in names if n.endswith("register/LICENSE")]
        if lic and CC_BY_SA not in read(lic[0]).decode("utf-8", "replace"):
            problems.append(f"{label}: register/LICENSE is not the CC BY-SA 4.0 text")
    return problems


#: What a source distribution of each package may contain at its top level (anything else, such as
#: eval/, docs/peakskill or scripts/, is a leak of repository content into a public artefact).
SDIST_TOP = {
    "svalinn": {
        "src",
        "LICENSE",
        "NOTICE",
        "README.md",
        "pyproject.toml",
        "PKG-INFO",
        "CHANGELOG.md",
        ".gitignore",
    },
    "svalinn-probe": {"src", "LICENSE", "README.md", "pyproject.toml", "PKG-INFO", ".gitignore"},
}


def sdist_layout_problems(label: str, names: list[str], package: str) -> list[str]:
    tops = {n.split("/")[1] for n in names if n.count("/") >= 1}
    extra = sorted(tops - SDIST_TOP[package])
    return (
        [f"{label}: unexpected top-level entries in the sdist: {', '.join(extra)}"] if extra else []
    )


def run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
    print("+ " + " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=True, text=True, **kw)  # type: ignore[call-overload]


def build(out: Path) -> dict[str, list[Path]]:
    built: dict[str, list[Path]] = {}
    for name, where in PACKAGES.items():
        target = out / name
        target.mkdir(parents=True, exist_ok=True)
        run(
            [
                sys.executable,
                "-m",
                "build",
                # hatchling comes from release/requirements.lock, hashed; with no --sdist/--wheel
                # the wheel is built from the sdist, so what ships is what was tested
                "--no-isolation",
                "--outdir",
                str(target),
                str(where),
            ]
        )
        built[name] = sorted(target.iterdir())
    return built


def venv_python(venv: Path) -> Path:
    return venv / ("Scripts" if os.name == "nt" else "bin") / "python"


def install_test(name: str, wheel: Path, work: Path) -> tuple[str, str]:
    """Install ``wheel`` in a fresh venv and return (installed version, probe module version)."""
    venv = work / f"venv-{name}"
    run([sys.executable, "-m", "venv", str(venv)])
    py = str(venv_python(venv))
    run(
        [
            py,
            "-m",
            "pip",
            "install",
            "--quiet",
            "--disable-pip-version-check",
            "--upgrade",
            "pip>=25.1",
        ]
    )
    if name == "svalinn":
        run(
            [
                py,
                "-m",
                "pip",
                "install",
                "--quiet",
                "--require-hashes",
                "--no-deps",
                "-r",
                str(ROOT / "docker" / "requirements-runtime.lock"),
            ]
        )
    run([py, "-m", "pip", "install", "--quiet", "--no-deps", str(wheel)])
    # the wheel's own Requires-Dist must resolve from the index too (what `pipx install` will do)
    run([py, "-m", "pip", "install", "--quiet", "--dry-run", str(wheel)])
    # run from a neutral directory with -I so nothing from this checkout is importable
    neutral = work / "neutral"
    neutral.mkdir(exist_ok=True)
    if name == "svalinn":
        out = run(
            [py, "-I", "-m", "svalinn", "--version"], capture_output=True, cwd=neutral
        ).stdout.strip()
        run([py, "-I", "-c", "import svalinn, svalinn.cli"], cwd=neutral)
        return out.removeprefix("svalinn ").strip(), ""
    code = (
        "import sys, svalinn_probe;"
        "assert not [m for m in sys.modules if m.split('.')[0] in ('svalinn','langchain','openai','httpx')];"
        "print(svalinn_probe.__version__)"
    )
    out = run([py, "-I", "-c", code], capture_output=True, cwd=neutral).stdout.strip()
    return "", out


def build_backend_problems() -> list[str]:
    """The wheels are built with the hatchling pinned (with hashes) in release/requirements.lock,
    not whatever the index offers on the day: the installed one must be that version."""
    import importlib.metadata
    import re

    lock = (ROOT / "release" / "requirements.lock").read_text(encoding="utf-8")
    wanted = re.search(r"^hatchling==([\w.]+)", lock, re.MULTILINE)
    if wanted is None:
        return ["release/requirements.lock does not pin hatchling"]
    try:
        have = importlib.metadata.version("hatchling")
    except importlib.metadata.PackageNotFoundError:
        return ["hatchling is not installed (install release/requirements.lock)"]
    if have != wanted.group(1):
        return [f"hatchling {have} is installed, the lock pins {wanted.group(1)}"]
    return []


def tag_on_main(sha: str) -> bool:
    done = subprocess.run(
        ["git", "-C", str(ROOT), "merge-base", "--is-ancestor", sha, "origin/main"],
        check=False,
    )
    return done.returncode == 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", default="dist-dryrun")
    parser.add_argument("--require-tag-on-main", action="store_true")
    args = parser.parse_args(argv)
    out = (ROOT / args.out).resolve()
    if out.exists():
        import shutil

        shutil.rmtree(out)
    problems: list[str] = []

    tag = os.environ.get("RELEASE_TAG") if os.environ.get("RELEASE_REF_TYPE") == "tag" else None
    if args.require_tag_on_main and tag is not None:
        sha = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if not tag_on_main(sha):
            problems.append(f"the tag {tag} is not on main")

    built = build(out)
    files = [f for fs in built.values() for f in fs]
    run([sys.executable, "-m", "twine", "check", "--strict", *map(str, files)])

    for name, fs in built.items():
        for f in fs:
            names, read = members(f)
            problems += artifact_problems(f, names, read, package=name)

    problems += build_backend_problems()
    found = versions()
    installed = probe_version = ""
    with tempfile.TemporaryDirectory(prefix="svalinn-dryrun-") as tmp:
        for name, fs in built.items():
            wheel = next(f for f in fs if f.suffix == ".whl")
            got = install_test(name, wheel, Path(tmp))
            installed = got[0] or installed
            probe_version = got[1] or probe_version
    problems += version_problems(found, probe_module=probe_version, installed=installed, tag=tag)

    if problems:
        print("\nrelease dry run: FAILED", file=sys.stderr)
        print("\n".join(f"  - {p}" for p in problems), file=sys.stderr)
        return 1
    print(
        f"\nrelease dry run: OK ({len(files)} files built and checked, version {found['svalinn']}); nothing was uploaded"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
