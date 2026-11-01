"""F8: licences of everything Svalinn will run or ship (feeds NOTICE M0.2 and the SBOM).

Reads installed distribution metadata in the facts venv. Not legal advice: this records
what each package declares and flags anything that needs a human look.
"""

from __future__ import annotations

import re
import tomllib
from importlib import metadata

from common import CONFIRMED, DIFFERENT, NOT_CHECKED, REPO, Fact, main

PLANNED = [
    ("F8.1", "Semgrep CE and Bandit licences and exact versions recorded"),
    ("F8.2", "LangChain stack and OpenAI SDK licences recorded (test-time, svalinn-bench)"),
    ("F8.3", "none of these is a runtime dependency of svalinn-probe (or svalinn)"),
    ("F8.4", "nothing in the scanner-image closure conflicts with Apache-2.0 distribution"),
]
IMAGE_TOOLS = ["semgrep", "bandit"]
BENCH_TOOLS = ["langchain", "langchain-core", "langgraph", "langchain-openai", "openai", "httpx"]
STRONG_COPYLEFT = re.compile(r"\bA?GPL\b|General Public License|SSPL|Commons Clause", re.I)
WEAK_OK = re.compile(r"LGPL|Lesser General Public|Library General Public|MPL|Mozilla", re.I)


def licence(dist: str) -> str:
    meta = metadata.metadata(dist)
    expr = meta.get("License-Expression")
    if expr:
        return expr.strip()
    field = (meta.get("License") or "").strip()
    field = "" if field.upper() == "UNKNOWN" else field
    classifiers = [
        c.split(" :: ")[-1] for c in meta.get_all("Classifier") or [] if c.startswith("License ::")
    ]
    if field and len(field) < 80 and "\n" not in field:
        return field + (f" [{'; '.join(classifiers)}]" if classifiers else "")
    if field and field != "UNKNOWN" and len(field) >= 80:
        classifiers.append(field.split("\n")[0][:60])
    if classifiers and classifiers != ["BSD License"]:
        return "; ".join(classifiers)
    from_file = licence_file(dist)
    if from_file:
        return f"{from_file} (from bundled licence text)"
    if classifiers:
        return "; ".join(classifiers)
    return f"UNKNOWN (License field: {field[:40]!r})" if field else "UNKNOWN"


LICENCE_TEXTS = [
    ("GNU LESSER GENERAL PUBLIC", "LGPL"),
    ("GNU AFFERO GENERAL PUBLIC", "AGPL"),
    ("GNU GENERAL PUBLIC", "GPL"),
    ("Apache License", "Apache-2.0"),
    ("Permission is hereby granted, free of charge", "MIT"),
    ("Redistribution and use in source and binary forms", "BSD-style"),
]


def licence_file(dist: str) -> str | None:
    """Classify the licence text shipped in the dist-info, when metadata says nothing."""
    for path in metadata.distribution(dist).files or []:
        name = path.name.upper()
        if "dist-info" in str(path) and (name.startswith(("LICEN", "COPYING"))):
            text = " ".join(path.locate().read_text(encoding="utf-8", errors="replace").split())
            for needle, label in LICENCE_TEXTS:
                if needle.lower() in text.lower():
                    return f"{label} ({path.name})"
    return None


def closure(roots: list[str]) -> list[str]:
    from packaging.requirements import Requirement

    seen: dict[str, str] = {}
    todo = list(roots)
    while todo:
        name = todo.pop()
        key = re.sub(r"[-_.]+", "-", name).lower()
        if key in seen:
            continue
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            continue
        seen[key] = dist.metadata["Name"]
        for spec in dist.requires or []:
            req = Requirement(spec)
            if req.marker is None or req.marker.evaluate({"extra": ""}):
                todo.append(req.name)
    return sorted(seen.values(), key=str.lower)


def table(f: Fact, names: list[str], title: str) -> dict[str, str]:
    rows = {n: licence(n) for n in names}
    f.note(f"## {title}\n| package | version | licence |\n|---|---|---|")
    for n, lic in rows.items():
        f.note(f"| {n} | {metadata.version(n)} | {lic} |")
    f.note("")
    return rows


def body(f: Fact) -> None:
    tools = table(f, IMAGE_TOOLS, "scanner-image tools")
    unknown = [n for n, lic in tools.items() if lic.startswith("UNKNOWN")]
    f.check(
        "F8.1",
        NOT_CHECKED if unknown else CONFIRMED,
        "; ".join(f"{n} {metadata.version(n)}: {lic}" for n, lic in tools.items()),
    )
    bench = table(f, BENCH_TOOLS, "svalinn-bench test-time tools")
    unknown = [n for n, lic in bench.items() if lic.startswith("UNKNOWN")]
    f.check(
        "F8.2",
        NOT_CHECKED if unknown else CONFIRMED,
        "; ".join(f"{n} {metadata.version(n)}: {lic}" for n, lic in bench.items()),
    )

    def deps(path: str) -> list[str]:
        data = tomllib.loads((REPO / path).read_text("utf-8"))
        return [
            re.split(r"[ <>=!~;\[]", d, maxsplit=1)[0].lower()
            for d in data["project"].get("dependencies", [])
        ]

    probe, scanner = deps("probe/pyproject.toml"), deps("pyproject.toml")
    f.note(f"svalinn-probe runtime dependencies: {probe}; svalinn runtime dependencies: {scanner}")
    hits = sorted(set(IMAGE_TOOLS + BENCH_TOOLS) & set(probe + scanner))
    f.expect(
        "F8.3",
        not hits,
        f"svalinn-probe declares {probe or 'no'} dependencies; svalinn declares {scanner}; "
        "the tools run as separate programs inside the image (semgrep, bandit) or only in "
        "svalinn-bench tests",
        f"runtime dependency on {hits}",
    )

    rows = table(f, closure(IMAGE_TOOLS), "scanner-image closure (semgrep + bandit + deps)")
    flagged = {
        n: lic for n, lic in rows.items() if STRONG_COPYLEFT.search(lic) and not WEAK_OK.search(lic)
    }
    unknown_rows = {n: lic for n, lic in rows.items() if lic.startswith("UNKNOWN")}
    lgpl = {n: lic for n, lic in rows.items() if WEAK_OK.search(lic)}
    f.note(f"strong copyleft: {flagged}; unknown: {unknown_rows}; weak copyleft (LGPL/MPL): {lgpl}")
    if flagged:
        verdict, detail = DIFFERENT, f"strong-copyleft licences in the image closure: {flagged}"
    elif unknown_rows:
        verdict, detail = NOT_CHECKED, f"licence not declared in metadata: {unknown_rows}"
    else:
        verdict, detail = (
            CONFIRMED,
            (
                f"{len(rows)} packages, no GPL/AGPL/SSPL; weak copyleft only: {lgpl} (shipped "
                "unmodified: include licence texts + source pointers in NOTICE, M0.2)."
                " Package-declared licences only; not legal advice"
            ),
        )
    f.check("F8.4", verdict, detail)


if __name__ == "__main__":
    main(Fact("F8", "Licences of tools Svalinn runs or ships", PLANNED), body)
