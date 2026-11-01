"""F2: Bandit doesn't take its config from the scanned repo (T12, M3.4)."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

from common import FIXTURES, Fact, main

PLANNED = [
    ("F2.1", "B301, B614 and B615 exist in the pinned Bandit"),
    ("F2.2", "a `.bandit` file in the scanned repo is not read"),
    ("F2.3", "`setup.cfg [bandit]` in the scanned repo is not read"),
    ("F2.4", "`pyproject.toml [tool.bandit]` in the scanned repo is not read"),
    ("F2.5", "planned invocation (`-r -c <ours> --ignore-nosec`) reports all findings"),
    ("F2.6", "adding `--ini <ours>` reports all findings with every hostile config present"),
    ("F2.7", "`--ignore-nosec` reports lines marked `# nosec`"),
    ("F2.8", "JSON has test_id, filename, line_number, issue_severity, issue_confidence"),
    ("F2.9", "several `.bandit` files in the repo don't stop the planned invocation"),
]
# The findings the fixture must produce when nothing is suppressed (B403 = pickle import).
EXPECTED = {"B301@8", "B301@9", "B614@10", "B615@11"}
FIELDS = ["test_id", "filename", "line_number", "issue_severity", "issue_confidence"]
CONFIGS = {".bandit": "dot-bandit", "setup.cfg": "setup.cfg", "pyproject.toml": "pyproject.toml"}


def body(f: Fact) -> None:
    bandit = str(Path(sys.executable).parent / "bandit")
    tmp = Path(tempfile.mkdtemp(prefix="f2-"))
    f.mask(tmp, "<tmp>")
    f.mask(Path(sys.executable).parent, "<venv>/bin")
    ours_c = str(FIXTURES / "bandit_ours" / "svalinn-bandit.yaml")
    ours_ini = str(FIXTURES / "bandit_ours" / "svalinn.bandit")
    planned = ["-r", ".", "-c", ours_c, "--ignore-nosec", "-f", "json", "-q"]

    def repo(name: str, configs: list[str]) -> Path:
        dest = tmp / name
        dest.mkdir()
        shutil.copy(FIXTURES / "bandit_hostile" / "app.py", dest / "app.py")
        for cfg in configs:
            shutil.copy(FIXTURES / "bandit_hostile" / CONFIGS[cfg], dest / cfg)
        return dest

    def scan(label: str, cwd: Path, args: list[str]) -> tuple[set[str], dict[str, object], int]:
        proc = f.run([bandit, *args], label=label, cwd=cwd, record_stdout=False, max_lines=8)
        data = json.loads(proc.stdout) if proc.stdout.strip() else {"results": [], "errors": []}
        found = {f"{r['test_id']}@{r['line_number']}" for r in data["results"]} & EXPECTED
        f.note(f"findings (B301/B614/B615): {sorted(found)}; errors: {data.get('errors')}\n")
        return found, data, proc.returncode

    # F2.1: test IDs in the pinned version.
    helptext = f.run([bandit, "-h"], label="bandit -h", record_stdout=False).stdout
    ids = {tid: name for tid, name in (_test_line(line) for line in helptext.splitlines()) if tid}
    want = {k: ids.get(k) for k in ("B301", "B614", "B615")}
    f.note(f"test IDs in `bandit -h`: {want}")
    f.expect(
        "F2.1",
        all(want.values()),
        f"{want}",
        f"missing from `bandit -h`: {[k for k, v in want.items() if not v]}",
    )

    # F2.2-F2.5: each hostile config alone, plain invocation and planned invocation.
    clean, clean_data, clean_rc = scan("no config, planned invocation", repo("clean", []), planned)
    per_config: dict[str, tuple[set[str], set[str]]] = {}
    for cfg in CONFIGS:
        target = repo("only-" + cfg.strip("."), [cfg])
        plain, _, _ = scan(f"{cfg} only, plain `bandit -r .`", target, ["-r", ".", "-f", "json"])
        hardened, _, _ = scan(f"{cfg} only, planned invocation", target, planned)
        per_config[cfg] = (plain, hardened)

    for cid, cfg in (("F2.2", ".bandit"), ("F2.3", "setup.cfg"), ("F2.4", "pyproject.toml")):
        plain, hardened = per_config[cfg]
        f.expect(
            cid,
            hardened == EXPECTED,
            f"not read: planned invocation still reports {sorted(hardened)}",
            f"read automatically: with `{cfg}` present the planned invocation (even with -c "
            f"<ours> --ignore-nosec) reports only {sorted(hardened)}; plain `bandit -r .` "
            f"reports {sorted(plain)}",
        )
    suppressed = [cfg for cfg, (_, hardened) in per_config.items() if hardened != EXPECTED]
    f.expect(
        "F2.5",
        not suppressed and clean == EXPECTED,
        f"all four findings with every hostile config: {sorted(clean)}",
        f"suppressed by {suppressed}",
    )

    # F2.6: all hostile configs at once, planned invocation plus our own --ini.
    every = repo("all-configs", list(CONFIGS))
    fixed, _, _ = scan("all configs, planned + --ini <ours>", every, [*planned, "--ini", ours_ini])
    f.expect(
        "F2.6",
        fixed == EXPECTED,
        f"all four reported: {sorted(fixed)} (`--ini` replaces the search for `.bandit` files)",
        f"only {sorted(fixed)}",
    )

    # F2.7: nosec on line 9.
    with_nosec, _, _ = scan(
        "no config, without --ignore-nosec",
        repo("nosec", []),
        ["-r", ".", "-c", ours_c, "-f", "json", "-q"],
    )
    f.expect(
        "F2.7",
        "B301@9" not in with_nosec and "B301@9" in clean,
        "line 9 (`# nosec`) is skipped by default and reported with --ignore-nosec",
        f"without flag {sorted(with_nosec)}, with flag {sorted(clean)}",
    )

    # F2.8: JSON fields.
    results = clean_data.get("results") or []
    keys = sorted(results[0]) if isinstance(results, list) and results else []
    f.note(f"top-level keys: {sorted(clean_data)}; result keys: {keys}; exit code {clean_rc}")
    f.expect(
        "F2.8",
        bool(keys) and all(k in keys for k in FIELDS),
        f"all present; full result keys: {keys}; exit code 1 when issues are found "
        f"(here {clean_rc}); top-level keys {sorted(clean_data)} (`generated_at` is a timestamp)",
        f"missing {[k for k in FIELDS if k not in keys]}",
    )

    # F2.9: two .bandit files.
    double = repo("two-dot-bandit", [".bandit"])
    (double / "sub").mkdir()
    shutil.copy(FIXTURES / "bandit_hostile" / "dot-bandit", double / "sub" / ".bandit")
    _, _, rc_plan = scan("two .bandit files, planned invocation", double, planned)
    found_ini, _, rc_ini = scan("two .bandit files, + --ini", double, [*planned, "--ini", ours_ini])
    f.expect(
        "F2.9",
        rc_plan in (0, 1),
        "scan runs",
        f"planned invocation exits {rc_plan} ('Multiple .bandit files found') without scanning; "
        f"with --ini it exits {rc_ini} and reports {sorted(found_ini)}",
    )


def _test_line(line: str) -> tuple[str | None, str | None]:
    parts = line.split()
    if len(parts) == 2 and parts[0].startswith("B") and parts[0][1:].isdigit():
        return parts[0], parts[1]
    return None, None


if __name__ == "__main__":
    main(Fact("F2", "Bandit: config loading, nosec, JSON fields", PLANNED), body)
