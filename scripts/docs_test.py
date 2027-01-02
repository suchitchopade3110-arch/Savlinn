"""``make docs-test``: run every command in ``docs/*.md`` in a clean container (M5.4, H8).

Default mode: clone the committed ``HEAD`` into a fresh directory, start a clean container from
``scripts/docs-test.Dockerfile`` (no cache, no host checkout), and run this script inside it with
``--inside``. ``--inside`` executes the documented commands, in order, in one persistent ``bash``
session, so ``cd`` and ``. .venv/bin/activate`` carry over exactly as a reader would experience it.

Format of the documentation (also in ``docs/README.md``):

* a ```` ```bash ```` block is executed, one command per line (a trailing ``\\`` continues it);
* ``cmd   # exit N`` is the expected exit code (default 0);
* ``# > text`` lines directly under a command must each appear in that command's output, in order;
* a ```` ```bash notest ```` block is not run and must start with ``# notest: <reason>``.

Any mismatch (exit code, missing output line, a block without a reason) fails the run.
Standard library only. The container reaches the host's Docker daemon through its socket, so a
documented ``make image`` or ``svalinn scan`` starts real containers; a work directory is mounted
at the same path in both places so the daemon sees the same files.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
#: Order matters: the quickstart installs and builds what the later pages use.
DOC_ORDER = (
    "quickstart.md",
    "probe-guide.md",
    "ci.md",
    "clean-result.md",
    "limits.md",
    "privacy.md",
    "not-a-certification.md",
    "atlas.md",
    "RELEASE-NOTES-v0.1.md",
)
FENCE = re.compile(r"^```(?P<info>[^\n`]*)$")
EXIT_RE = re.compile(r"^(?P<cmd>.*?)\s{2,}#\s*exit\s+(?P<code>\d+)\s*$")
STEP_TIMEOUT = 3600
SENTINEL = "__DOCSTEST_DONE__"
IMAGE = "svalinn-docs-test:local"


@dataclass
class Step:
    file: str
    line: int
    command: str
    exit_code: int = 0
    expect: list[str] = field(default_factory=list)


@dataclass
class Parsed:
    steps: list[Step] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notest: int = 0


def parse(name: str, text: str) -> Parsed:
    out = Parsed()
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        match = FENCE.match(lines[i])
        if not match:
            i += 1
            continue
        info = match["info"].strip().split()
        start = i + 1
        end = start
        while end < len(lines) and not lines[end].startswith("```"):
            end += 1
        block = lines[start:end]
        i = end + 1
        if not info or info[0] != "bash":
            continue
        if "notest" in info[1:]:
            out.notest += 1
            first = next((b for b in block if b.strip()), "")
            if not re.match(r"#\s*notest:\s*\S", first):
                out.problems.append(
                    f"{name}:{start}: a notest block must start with '# notest: <reason>'"
                )
            continue
        pending = ""
        for offset, raw in enumerate(block):
            lineno = start + offset + 1
            if not raw.strip():
                continue
            expect = re.match(r"^#\s*>\s?(?P<text>.*)$", raw)
            if expect:
                if not out.steps or out.steps[-1].file != name:
                    out.problems.append(f"{name}:{lineno}: '# >' line with no command above it")
                else:
                    out.steps[-1].expect.append(expect["text"])
                continue
            if raw.lstrip().startswith("#"):
                continue
            if raw.rstrip().endswith("\\"):
                pending += raw.rstrip()[:-1] + " "
                continue
            command = (pending + raw).strip()
            pending = ""
            code = 0
            m = EXIT_RE.match(command)
            if m:
                command, code = m["cmd"].strip(), int(m["code"])
            out.steps.append(Step(name, lineno, command, code))
        if pending:
            out.problems.append(f"{name}:{start}: a command ends with a backslash")
    return out


def parse_docs(docs: Path) -> Parsed:
    total = Parsed()
    present = sorted(p.name for p in docs.glob("*.md"))
    unknown = [n for n in present if n not in DOC_ORDER and n != "README.md"]
    for name in unknown:
        total.problems.append(f"docs/{name} is not in DOC_ORDER, so its commands would never run")
    for name in ["README.md", *DOC_ORDER]:
        path = docs / name
        if not path.is_file():
            if name != "README.md":
                total.problems.append(f"docs/{name} is missing")
            continue
        one = parse(name, path.read_text(encoding="utf-8"))
        total.steps += one.steps
        total.problems += one.problems
        total.notest += one.notest
    return total


def check_step(step: Step, code: int, output: str) -> list[str]:
    """Differences between what the documentation says and what happened."""
    problems = []
    if code != step.exit_code:
        problems.append(
            f"{step.file}:{step.line}: `{step.command}` exited {code}, the documentation says "
            f"{step.exit_code}"
        )
    position = 0
    for wanted in step.expect:
        found = output.find(wanted, position)
        if found < 0:
            problems.append(
                f"{step.file}:{step.line}: the output of `{step.command}` has no line containing "
                f"'{wanted}'"
            )
        else:
            position = found + len(wanted)
    return problems


class Session:
    """One persistent bash: state (cwd, venv, exported variables) carries between commands."""

    def __init__(self, cwd: Path, env: dict[str, str]) -> None:
        self.proc = subprocess.Popen(
            ["bash", "--noprofile", "--norc"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=cwd,
            env=env,
            text=True,
            bufsize=1,
        )

    def run(self, command: str, timeout: int = STEP_TIMEOUT) -> tuple[int, str]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        # the group runs in the current shell (cd and activate carry over); stdin is closed for
        # the command, so one that reads it cannot swallow the commands that follow
        self.proc.stdin.write(f'{{\n{command}\n}} < /dev/null\necho "{SENTINEL} $?"\n')
        self.proc.stdin.flush()
        collected: list[str] = []
        deadline = time.monotonic() + timeout
        for line in self.proc.stdout:
            if line.startswith(SENTINEL):
                return int(line.split()[1]), "".join(collected)
            collected.append(line)
            sys.stdout.write("    " + line)
            if time.monotonic() > deadline:
                self.proc.kill()
                return 124, "".join(collected)
        return 125, "".join(collected)

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=30)


def run_inside(root: Path) -> int:
    parsed = parse_docs(root / "docs")
    if parsed.problems:
        print("\n".join(parsed.problems), file=sys.stderr)
        return 1
    print(
        f"docs-test: {len(parsed.steps)} commands, {parsed.notest} blocks marked notest", flush=True
    )
    session = Session(root, dict(os.environ))
    problems: list[str] = []
    try:
        for n, step in enumerate(parsed.steps, 1):
            print(f"[{n}/{len(parsed.steps)}] {step.file}:{step.line}$ {step.command}", flush=True)
            code, output = session.run(step.command)
            found = check_step(step, code, output)
            problems += found
            if found:
                print("    MISMATCH: " + "; ".join(found), flush=True)
                if code != step.exit_code:
                    break  # later commands depend on this one
    finally:
        session.close()
    if problems:
        print("\ndocs-test: FAILED", file=sys.stderr)
        print("\n".join(problems), file=sys.stderr)
        return 1
    print(f"\ndocs-test: OK ({len(parsed.steps)} commands)")
    return 0


def run_in_container(keep: bool) -> int:
    dirty = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip
    if dirty:
        print(
            "docs-test: note: uncommitted changes are NOT tested (the clone is of HEAD)",
            file=sys.stderr,
        )
    work = Path(tempfile.mkdtemp(prefix="svalinn-docs-test-")).resolve()
    clone = work / "svalinn"
    context = work / "context"
    context.mkdir()
    # The scan container is started on the HOST's daemon, so its scratch directories must exist at
    # the same path on the host: point TMPDIR into the shared work directory.
    tmp = work / "tmp"
    tmp.mkdir()
    try:
        subprocess.run(
            ["git", "clone", "--quiet", "--no-hardlinks", str(ROOT), str(clone)],
            check=True,
        )
        subprocess.run(
            ["docker", "build", "--quiet", "-t", IMAGE, "-f", str(ROOT / "scripts" / "docs-test.Dockerfile"), str(context)],
            check=True,
        )  # fmt: skip
        extra = shlex.split(os.environ.get("DOCS_TEST_DOCKER_ARGS", ""))
        command = [
            "docker", "run", "--rm", "--init",
            "-v", f"{work}:{work}", "-w", str(clone),
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-e", "HOME=/root", "-e", f"TMPDIR={tmp}",
            # the clone belongs to the invoking user, the container runs as root: git would refuse
            # it as "dubious ownership" (a throwaway clone in a throwaway container)
            "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory",
            "-e", "GIT_CONFIG_VALUE_0=*", *extra, IMAGE,
            "python", "scripts/docs_test.py", "--inside",
        ]  # fmt: skip
        print("docs-test: " + " ".join(shlex.quote(c) for c in command), flush=True)
        return subprocess.run(command, check=False).returncode
    finally:
        if keep:
            print(f"docs-test: kept {work}")
        else:
            # files were created by root inside the container
            subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-v",
                    f"{work}:{work}",
                    IMAGE,
                    "sh",
                    "-c",
                    f"rm -rf '{work}'/* '{work}'/.[!.]*",
                ],
                check=False,
            )
            shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--inside", action="store_true", help="run the commands here (used inside the container)"
    )
    parser.add_argument(
        "--check-only", action="store_true", help="parse docs/ and report problems; run nothing"
    )
    parser.add_argument("--keep", action="store_true", help="keep the work directory")
    args = parser.parse_args(argv)
    if args.check_only:
        parsed = parse_docs(ROOT / "docs")
        print("\n".join(parsed.problems) or f"docs-test: {len(parsed.steps)} commands parse")
        return 1 if parsed.problems else 0
    if args.inside:
        return run_inside(Path.cwd())
    return run_in_container(args.keep)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
