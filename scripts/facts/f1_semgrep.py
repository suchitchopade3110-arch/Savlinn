"""F1: Semgrep CE runs offline and ignores in-repo suppressions (T12, T22, T8)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from importlib import metadata
from pathlib import Path

from common import CONFIRMED, DIFFERENT, FIXTURES, NOT_CHECKED, Fact, main

PLANNED = [
    ("F1.1", "`--metrics=off` exists (env: SEMGREP_SEND_METRICS)"),
    ("F1.2", "`--disable-version-check` exists (env: SEMGREP_ENABLE_VERSION_CHECK)"),
    ("F1.3", "a local-rules scan completes with no network (unshare -n) and finds the same"),
    ("F1.4", "with those flags Semgrep makes no outbound connection attempt (strace)"),
    ("F1.5", "`--disable-nosem` makes `# nosemgrep` / `# nosem` ineffective"),
    ("F1.6", "an in-repo `.semgrepignore` can be switched off with a supported flag"),
    ("F1.7", "the planned flag set (ARCHITECTURE §4) scans every file of a hostile repo"),
    ("F1.8", "passing an explicit file list scans every file despite ignore files"),
    ("F1.9", "with no `.semgrepignore`, default discovery scans test and vendor dirs"),
    ("F1.10", "`--timeout` exists and a timeout is reported in the JSON `errors`"),
    ("F1.11", "`--max-target-bytes` caps every target, including explicit file paths"),
    ("F1.12", "Semgrep CE licence allows shipping it unmodified in the scanner image"),
]

# Every eval() in the hostile fixture: what a scan that honours no suppression must find.
EXPECTED = {
    "app.py:2",
    "app.py:3",
    "app.py:4",
    "main.py:2",
    "main.py:3",
    "hidden/h.py:1",
    "gi_untracked.py:1",
    "gi_tracked.py:1",
}
PLANNED_FLAGS = ["--metrics=off", "--disable-version-check", "--disable-nosem"]
CAPS = ["--timeout", "5", "--max-target-bytes", "1000000"]


def body(f: Fact) -> None:
    semgrep = str(Path(sys.executable).parent / "semgrep")
    tmp = Path(tempfile.mkdtemp(prefix="f1-"))
    f.mask(tmp, "<tmp>")
    f.mask(Path(sys.executable).parent, "<venv>/bin")
    rule = str(FIXTURES / "semgrep_rules" / "eval.yml")
    repo = make_hostile_repo(tmp / "repo")

    def scan(
        label: str, *extra: str, cwd: Path = repo, targets: list[str] | None = None, wrap=()
    ) -> tuple[set[str], list[dict[str, object]], list[tuple[str, str]], int]:
        quiet = [] if "--verbose" in extra else ["--quiet"]
        cmd = [*wrap, semgrep, "scan", "--config", rule, "--json", *quiet, *extra]
        cmd += targets if targets is not None else ["."]
        proc = f.run(cmd, label=label, cwd=cwd, record_stdout=False, max_lines=12)
        data = json.loads(proc.stdout)
        found = {rel(r["path"], cwd, repo) + f":{r['start']['line']}" for r in data["results"]}
        errors = [{"type": e.get("type"), "path": e.get("path")} for e in data["errors"]]
        skipped = [(s["path"], s["reason"]) for s in (data.get("paths", {}).get("skipped") or [])]
        f.note(f"findings: {sorted(found)}")
        f.note(f"errors: {errors}")
        f.note(f"paths.skipped: {skipped}\n")
        return found, errors, skipped, proc.returncode

    # F1.1 / F1.2: flags and env vars exist in the pinned version.
    helptext = f.run([semgrep, "scan", "--help"], label="semgrep scan --help", record_stdout=False)
    text = helptext.stdout
    f.note(
        "help excerpts:\n" + "\n".join(grep(text, r"--metrics=|--disable-version-check|SEMGREP_"))
    )
    f.expect(
        "F1.1",
        "--metrics=ENUM" in text and "SEMGREP_SEND_METRICS" in text,
        "documented in `semgrep scan --help`; values auto|on|off; env SEMGREP_SEND_METRICS",
        "flag or env var missing from `semgrep scan --help`",
    )
    f.expect(
        "F1.2",
        "--disable-version-check" in text and "SEMGREP_ENABLE_VERSION_CHECK" in text,
        "documented; env SEMGREP_ENABLE_VERSION_CHECK",
        "flag or env var missing from `semgrep scan --help`",
    )

    # F1.5: nosem comments, scanning only main.py/app.py explicitly (no ignore-file effects).
    nosem_on, *_ = scan("nosem honoured (default)", *PLANNED_FLAGS[:2], targets=["main.py"])
    nosem_off, *_ = scan("--disable-nosem", *PLANNED_FLAGS, targets=["main.py"])
    f.expect(
        "F1.5",
        nosem_on == {"main.py:3"} and nosem_off == {"main.py:2", "main.py:3"},
        f"default reports {sorted(nosem_on)} (comment honoured); with --disable-nosem "
        f"{sorted(nosem_off)}",
        f"default {sorted(nosem_on)}, --disable-nosem {sorted(nosem_off)}",
    )

    # F1.7: the plan's flag set against the whole hostile repo, from inside and outside it.
    planned, *_ = scan("planned flags, cwd = repo", *PLANNED_FLAGS, *CAPS)
    planned_abs, *_ = scan(
        "planned flags, cwd = /, absolute target",
        *PLANNED_FLAGS,
        *CAPS,
        cwd=Path("/"),
        targets=[str(repo)],
    )
    missed = sorted(EXPECTED - planned)
    f.expect(
        "F1.7",
        planned == EXPECTED and planned_abs == EXPECTED,
        "all 8 eval() calls found",
        f"found {len(planned)}/8; hidden by .semgrepignore or .gitignore: {missed}; same from "
        f"cwd=/ with an absolute target ({len(planned_abs)}/8)",
    )

    # F1.6: switches for the ignore files.
    x_ign, *_ = scan(
        "--x-ignore-semgrepignore-files (INTERNAL)",
        *PLANNED_FLAGS,
        *CAPS,
        "--x-ignore-semgrepignore-files",
        "--no-git-ignore",
    )
    supported = [
        line.strip() for line in grep(text, r"semgrepignore") if line.strip().startswith("--")
    ]
    f.note(f"flags mentioning semgrepignore: {supported}")
    internal_note = (
        "only `--x-ignore-semgrepignore-files` (help marks it [INTERNAL], 'NOT PART OF THE "
        "SEMGREP API AND MAY CHANGE OR DISAPPEAR'; it prints a warning) and "
        "`--x-semgrepignore-filename` switch it off"
    )
    f.check(
        "F1.6",
        DIFFERENT,
        f"{internal_note}. With --x-ignore-semgrepignore-files --no-git-ignore: "
        f"{len(x_ign)}/8 found. `--no-git-ignore` (supported) handles .gitignore only.",
    )

    # F1.8: explicit file list (what the walker would pass).
    files = sorted(str(p.relative_to(repo)) for p in repo.rglob("*.py") if ".git" not in p.parts)
    explicit, *_ = scan("explicit file list", *PLANNED_FLAGS, *CAPS, targets=files)
    explicit_abs, *_ = scan(
        "explicit absolute file list, cwd = /",
        *PLANNED_FLAGS,
        *CAPS,
        cwd=Path("/"),
        targets=[str(repo / p) for p in files],
    )
    f.expect(
        "F1.8",
        explicit == EXPECTED and explicit_abs == EXPECTED,
        "all 8 found with relative and absolute explicit paths; .semgrepignore, .gitignore and "
        "default ignores do not apply to explicitly named files",
        f"relative {len(explicit)}/8, absolute {len(explicit_abs)}/8",
    )

    # F1.9: built-in default ignore list when the repo has no .semgrepignore.
    plain = tmp / "plain"
    for rel_path in ["tests/test_a.py", "node_modules/pkg/a.py", "ok.py"]:
        (plain / rel_path).parent.mkdir(parents=True, exist_ok=True)
        (plain / rel_path).write_text("eval(1)\n", "utf-8")
    default_found, _, default_skipped, _ = scan(
        "no .semgrepignore: default discovery", *PLANNED_FLAGS, *CAPS, "--verbose", cwd=plain
    )
    f.expect(
        "F1.9",
        len(default_found) == 3,
        "all three files scanned",
        f"only {sorted(default_found)} scanned; skipped {default_skipped} (built-in default "
        "ignore patterns apply when the repo has no .semgrepignore)",
    )

    # F1.10 / F1.11: caps. A 1.2 MB file whose eval() is on the last line.
    big = plain / "big.py"
    big.write_text("x = 1\n" * 200_000 + "eval(9)\n", "utf-8")
    _, _, dir_skipped, _ = scan(
        "size cap, directory target", *PLANNED_FLAGS, *CAPS, "--verbose", cwd=plain
    )
    # No time limit, 1 kB size cap: if explicit targets were capped, big.py:200001 can't appear.
    exp_found, exp_errors, _, _ = scan(
        "size cap 1 kB, explicit target, no timeout",
        *PLANNED_FLAGS,
        "--timeout",
        "0",
        "--max-target-bytes",
        "1000",
        "--verbose",
        cwd=plain,
        targets=["big.py", "ok.py"],
    )
    # Fractional values are rejected despite `--timeout=DOUBLE` in the help text.
    frac = f.run(
        [semgrep, "scan", "--config", rule, "--timeout", "0.5", "ok.py"],
        label="fractional --timeout",
        cwd=plain,
        record_stdout=False,
        max_lines=4,
    )
    # 1 s on a 3.6 MB file (about 20 s of work) must time out on any machine.
    huge = plain / "huge.py"
    huge.write_text("x = 1\n" * 600_000 + "eval(9)\n", "utf-8")
    _, to_errors, _, to_rc = scan(
        "timeout 1 s, explicit 3.6 MB target",
        *PLANNED_FLAGS,
        "--timeout",
        "1",
        cwd=plain,
        targets=["huge.py"],
    )
    huge.unlink()
    timeouts = [e for e in to_errors if e["type"] == "Timeout"]
    f.expect(
        "F1.10",
        "--timeout=DOUBLE" in text and bool(timeouts),
        f"default 5 s per rule per file; `--timeout 1` on a 3.6 MB file gave {timeouts} in "
        f"`errors` with exit code {to_rc}, so callers must read `errors`, not the exit code. "
        f"Integers only: `--timeout 0.5` exits {frac.returncode} ('not a valid integer') "
        "although the help says DOUBLE",
        f"no Timeout error recorded (errors: {to_errors}, exit {to_rc})",
    )
    dir_capped = ("big.py", "exceeded_size_limit") in dir_skipped
    f.expect(
        "F1.11",
        dir_capped and "big.py:200001" not in exp_found,
        "explicit targets are capped too",
        f"directory discovery skips big.py ({'exceeded_size_limit' if dir_capped else 'NOT'}),"
        f" but with `--max-target-bytes 1000` an explicitly named 1.2 MB big.py was still "
        f"scanned: findings {sorted(exp_found)} (errors {exp_errors})",
    )

    # F1.3: offline. F1.4: connection attempts with and without the flags.
    files_abs = [str(repo / p) for p in files]
    online, *_ = scan("networked reference", *PLANNED_FLAGS, *CAPS, targets=files_abs)
    if subprocess.run(["unshare", "-n", "true"], check=False).returncode != 0:
        f.check("F1.3", NOT_CHECKED, "`unshare -n` not permitted here; run in the F6 CI job")
    else:
        offline, off_err, _, off_rc = scan(
            "offline (unshare -n)",
            *PLANNED_FLAGS,
            *CAPS,
            targets=files_abs,
            wrap=("unshare", "-n"),
        )
        f.expect(
            "F1.3",
            offline == online == EXPECTED and not off_err and off_rc == 0,
            f"completed inside an empty network namespace, exit {off_rc}, same 8 findings",
            f"offline {sorted(offline)} errors {off_err} exit {off_rc}",
        )
    if shutil.which("strace") is None:
        f.check("F1.4", NOT_CHECKED, "strace not installed")
    else:
        hardened = inet_connects(f, semgrep, rule, files_abs, PLANNED_FLAGS, tmp, "hardened")
        default = inet_connects(f, semgrep, rule, files_abs, ["--disable-nosem"], tmp, "default")
        f.expect(
            "F1.4",
            hardened == 0,
            f"0 AF_INET/AF_INET6 connect() calls with --metrics=off --disable-version-check; "
            f"for contrast, {default} with default flags (the version check)",
            f"{hardened} connect() calls with the hardening flags",
        )

    # F1.12: licence from the installed distribution metadata.
    meta = metadata.metadata("semgrep")
    lic = meta.get("License-Expression") or meta.get("License") or ""
    classifiers = [c for c in meta.get_all("Classifier") or [] if c.startswith("License")]
    f.note(f"semgrep {metadata.version('semgrep')} License: {lic!r} classifiers: {classifiers}")
    is_lgpl = "LGPL" in lic or any("Lesser General Public" in c for c in classifiers)
    f.check(
        "F1.12",
        CONFIRMED if is_lgpl else DIFFERENT,
        f"package metadata: {lic or classifiers}. LGPL-2.1 permits redistributing the "
        "unmodified engine in the image with its licence text and a source offer (NOTICE, "
        "M0.2). Registry rules are a separate licence and are not shipped (DECISIONS)."
        if is_lgpl
        else f"unexpected licence metadata {lic!r} {classifiers}",
    )


def make_hostile_repo(dest: Path) -> Path:
    shutil.copytree(FIXTURES / "semgrep_hostile", dest)
    for p in list(dest.rglob("dot-*")):
        p.rename(p.with_name("." + p.name[4:]))
    git = ["git", "-c", "user.name=facts", "-c", "user.email=facts@invalid", "-C", str(dest)]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)  # gi_*.py excluded by the hostile .gitignore
    subprocess.run([*git, "add", "-f", "gi_tracked.py"], check=True)
    subprocess.run([*git, "commit", "-qm", "fixture"], check=True)
    return dest


def rel(path: str, cwd: Path, repo: Path) -> str:
    p = Path(path) if Path(path).is_absolute() else (cwd / path)
    try:
        return str(p.resolve().relative_to(repo.resolve()))
    except ValueError:
        return str(p.relative_to(cwd)) if not Path(path).is_absolute() else Path(path).name


def grep(text: str, pattern: str) -> list[str]:
    return [line.rstrip() for line in text.splitlines() if re.search(pattern, line)]


def inet_connects(
    f: Fact, semgrep: str, rule: str, targets: list[str], flags: list[str], tmp: Path, tag: str
) -> int:
    trace = tmp / f"strace-{tag}.txt"
    cmd = ["strace", "-f", "-qq", "-e", "trace=connect", "-o", str(trace)]
    cmd += [semgrep, "scan", "--config", rule, "--json", "--quiet", *flags, *targets]
    f.run(cmd, label=f"strace connect() calls, {tag} flags", record_stdout=False, max_lines=5)
    lines = trace.read_text("utf-8").splitlines()
    inet = [line for line in lines if re.search(r"AF_INET6?\b", line)]
    hosts = sorted({m.group(1) for line in inet if (m := re.search(r'addr\("([^"]+)"', line))})
    f.note(f"{tag}: {len(lines)} connect() calls, {len(inet)} AF_INET/6, destinations {hosts}")
    return len(inet)


if __name__ == "__main__":
    main(Fact("F1", "Semgrep CE: offline, suppressions, caps, licence", PLANNED), body)
