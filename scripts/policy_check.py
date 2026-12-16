"""``make policy-check``: the N2 and N10 gates (M3-B step 7).

N2 (no generative AI in the decision path): the **full installed dependency closure** of the
scanner image, of ``svalinn`` and of ``svalinn-probe`` contains no generative-model or LLM-client
package. N10 (licences): no GPL, AGPL or SSPL licence in that closure; Semgrep's LGPL-2.1 licence
text and a source pointer ship in the image and in NOTICE; no Semgrep-registry rule or CodeQL
query is in ``src/svalinn/rules/`` (registry id, licence header, ``.ql`` grep).

Exit 0 when every check passes, 1 with a list of violations. It fails closed: a closure it can't
read, an unknown licence without a recorded override, or a missing image is a failure, not a pass
(``--no-image`` skips the image explicitly and says so).

Test-only dependency groups (``dev``, ``probe-tests``, ``bench``) are exempt: they are never part
of a closure that ships or runs the product. The exempt groups and the denylist are the constants
below; the denylist test (tests/test_policy_check.py) proves a denylisted package, a GPL package and
a registry-rule header each make the check fail.
"""

from __future__ import annotations

import argparse
import email
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# ---- N2 -------------------------------------------------------------------------------------

#: Dependency groups that exist only for tests and benchmarks: not part of any shipped closure.
EXEMPT_GROUPS = ("dev", "probe-tests", "bench")
#: Generative-model and LLM-client packages (normalised names, PEP 503). Exact names and prefixes.
DENY_EXACT = frozenset(
    {
        "openai", "anthropic", "transformers", "torch", "tensorflow", "google-generativeai",
        "google-genai", "cohere", "mistralai", "vllm", "ollama", "llama-cpp-python",
        "huggingface-hub", "litellm", "groq", "together", "replicate", "sentence-transformers",
        "ctransformers", "gpt4all", "instructor", "guidance", "tiktoken-ext", "diffusers",
        "keras", "jax", "jaxlib", "flax", "onnxruntime-genai", "google-ai-generativelanguage",
        "boto3-bedrock", "aleph-alpha-client", "ai21", "fireworks-ai", "openai-agents",
    }
)  # fmt: skip
DENY_PREFIX = (
    "langchain",
    "langgraph",
    "llama-index",
    "llama_index",
    "pydantic-ai",
    "autogen",
    "crewai",
)

# ---- N10 ------------------------------------------------------------------------------------

#: Licence fields that are fine to ignore as "unknown" for a package, with the reason (checked by
#: hand against the package). Empty by design; add one only with a reason.
LICENCE_OVERRIDES: dict[str, str] = {}
#: Reviewed Debian base packages under N10. Each acknowledgement must name an installed package.
BASE_IMAGE_GPL_ACKNOWLEDGED = frozenset(
    {
        "base-files", "ca-certificates", "libbz2-1.0", "libc-bin", "libc6", "libcom-err2",
        "libcrypt1", "libdb5.3t64", "libexpat1", "libffi8", "libgcc-s1", "libgomp1",
        "libgssapi-krb5-2", "libk5crypto3", "libkeyutils1", "libkrb5-3", "libkrb5support0",
        "liblzma5", "libncursesw6", "libnsl2", "libreadline8t64", "libsqlite3-0", "libssl3t64",
        "libstdc++6", "libtinfo6", "libtirpc3t64", "libuuid1", "libzstd1", "media-types",
        "netbase", "tzdata", "zlib1g",
    }
)  # fmt: skip
#: Exact bytes of /usr/share/doc/<package>/copyright reviewed for AGPL references in licence text.
BASE_IMAGE_COPYRIGHT_ACKNOWLEDGED = {
    "base-files": (
        "c84c664bce3a83eaa327bb9e354c0df588bc535b5e95474aab7ca3cce74937cd",
        "The copyright file lists a verbatim copy of the AGPL licence text.",
    ),
    "ca-certificates": (
        "e85e1bcad3a915dc7e6f41412bc5bdeba275cadd817896ea0451f2140a93967c",
        "The MPL-2.0 text names AGPLv3 in its definition of a secondary licence.",
    ),
}
#: Documented exceptions inside the Python closure: Semgrep is LGPL-2.1 (shipped unmodified, run
#: as a separate program, licence text + source pointer in the image and NOTICE).
LGPL_OK = {"semgrep"}

REGISTRY_ID = re.compile(
    r"^\s*-?\s*id:\s*(?:python|javascript|typescript|java|go|ruby|php|generic|yaml|json|"
    r"terraform|dockerfile|bash|c|csharp|kotlin|rust|scala|swift|solidity|html)"
    r"(?:\.[a-z0-9_-]+){2,}\s*$",
    re.MULTILINE,
)
REGISTRY_MARKERS = re.compile(
    r"semgrep\.dev/(?:r|p|registry|playground/r)|Semgrep Rules License|semgrep-rules|"
    r"returntocorp|r2c-internal|Commons Clause|license:\s*https?://semgrep",
    re.IGNORECASE,
)
CODEQL_MARKERS = re.compile(
    r"codeql|@kind\s|@id\s|^\s*import\s+(python|javascript)\s*$", re.MULTILINE | re.IGNORECASE
)
CODEQL_NAMES = ("qlpack.yml", "codeql-pack.yml")
CODEQL_SUFFIXES = (".ql", ".qll")


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


@dataclass(frozen=True)
class Dist:
    name: str
    version: str
    licence: str  # every licence-bearing metadata field joined
    where: str = ""


def denied_name(name: str) -> str | None:
    n = normalise(name)
    if n in DENY_EXACT:
        return f"{name} is a generative-model / LLM-client package"
    for prefix in DENY_PREFIX:
        if n.startswith(normalise(prefix)):
            return f"{name} matches the denied prefix {prefix}*"
    return None


_LGPL = re.compile(r"\bL\.?GPL\b|lesser general public|library general public", re.IGNORECASE)
_GPL = re.compile(r"\bGPL|general public licen[sc]e", re.IGNORECASE)
_BAD = re.compile(r"\bAGPL|affero|\bSSPL|server side public", re.IGNORECASE)


def licence_problem(licence: str) -> str | None:
    """``None`` if fine, else why not. LGPL is not GPL (but a dual ``MIT OR GPL`` still is)."""
    if _BAD.search(licence):
        return "AGPL/SSPL licence"
    stripped = _LGPL.sub(" ", licence)
    if _GPL.search(stripped):
        return "GPL-family licence"
    return None


PERMISSIVE = re.compile(
    r"\bMIT License|Permission is hereby granted, free of charge|Redistribution and use in source|"
    r"Apache License|ISC License|Mozilla Public License|Python Software Foundation|"
    r"This is free and unencumbered software|zlib License|BSD",
    re.IGNORECASE,
)


def licence_from_files(info: Path) -> str:
    """When the metadata names no licence, the licence file's opening text stands in (marked
    ``file:``), so a recognised permissive licence passes and an unrecognised one does not."""
    for pattern in ("licenses/*", "LICENSE*", "LICENCE*", "COPYING*"):
        for path in sorted(info.glob(pattern)):
            if path.is_file():
                return "file: " + path.read_text(encoding="utf-8", errors="replace")[:1500]
    return ""


def licence_text(msg: email.message.Message) -> str:
    parts = [msg.get("License-Expression") or "", msg.get("License") or ""]
    parts += [c for c in (msg.get_all("Classifier") or []) if c.startswith("License ::")]
    return " | ".join(
        p.strip() for p in parts if p and p.strip() and p.strip().upper() != "UNKNOWN"
    )


def inventory_from_dirs(dirs: Iterable[Path]) -> list[Dist]:
    """Every ``*.dist-info`` under the given site directories."""
    found: list[Dist] = []
    for base in dirs:
        for info in sorted(Path(base).glob("*.dist-info")):
            meta = info / "METADATA"
            if not meta.is_file():
                raise SystemExit(f"policy-check: {info} has no METADATA")
            msg = email.message_from_string(meta.read_text(encoding="utf-8", errors="replace"))
            found.append(
                Dist(
                    msg["Name"] or info.name,
                    msg["Version"] or "?",
                    licence_text(msg) or licence_from_files(info),
                    str(base),
                )
            )
    return found


def check_dists(dists: Iterable[Dist], source: str, names_only: bool = False) -> list[str]:
    """N2 by name, N10 by licence metadata (``names_only``: a lock file has no licences)."""
    problems = []
    for dist in dists:
        why = denied_name(dist.name)
        if why:
            problems.append(f"N2 [{source}] {why}")
        name = normalise(dist.name)
        if names_only or name in LICENCE_OVERRIDES:
            continue
        if not dist.licence:
            problems.append(
                f"N10 [{source}] {dist.name} {dist.version}: no licence in its metadata"
            )
            continue
        bad = licence_problem(dist.licence)
        if not bad and dist.licence.startswith("file: ") and not PERMISSIVE.search(dist.licence):
            problems.append(f"N10 [{source}] {dist.name} {dist.version}: unrecognised licence file")
            continue
        if bad:
            problems.append(
                f"N10 [{source}] {dist.name} {dist.version}: {bad} ({dist.licence[:80]})"
            )
        elif name in LGPL_OK and not _LGPL.search(dist.licence):
            problems.append(f"N10 [{source}] {dist.name}: expected the documented LGPL licence")
    return problems


# ---- closures -------------------------------------------------------------------------------


def installed_closure(roots: Iterable[str]) -> tuple[list[Dist], list[str]]:
    """The full runtime closure of ``roots`` in this environment, by walking ``Requires-Dist``
    (extras and test groups are not followed: they are not runtime dependencies)."""
    from importlib import metadata

    from packaging.requirements import Requirement

    seen: dict[str, Dist] = {}
    problems: list[str] = []
    queue = [normalise(r) for r in roots]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        try:
            dist = metadata.distribution(name)
        except metadata.PackageNotFoundError:
            problems.append(f"closure: {name} is required but not installed (cannot be checked)")
            continue
        seen[name] = Dist(
            dist.metadata["Name"],
            dist.version,
            licence_text(dist.metadata),
            "environment",  # type: ignore[arg-type]
        )
        for line in dist.requires or []:
            req = Requirement(line)
            if req.marker is not None and not req.marker.evaluate({"extra": ""}):
                continue
            queue.append(normalise(req.name))
    return sorted(seen.values(), key=lambda d: normalise(d.name)), problems


def locks_closure() -> list[Dist]:
    """Package names from the hash-locked requirement files (what the image installs), without
    licences: used for the N2 name check when no image is available."""
    out: list[Dist] = []
    for lock in sorted((ROOT / "docker").glob("requirements-*.lock")):
        if lock.name == "requirements-build.lock":
            continue  # the build stage's tools never reach the image
        for line in lock.read_text().splitlines():
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)", line)
            if m:
                out.append(Dist(m.group(1), m.group(2), "n/a (lock file)", lock.name))
    return out


IMAGE_SNIPPET = r"""
import email, glob, hashlib, json, os, re
out = {"python": [], "os": [], "doc": {}}
def lic(msg):
    parts = [msg.get("License-Expression") or "", msg.get("License") or ""]
    parts += [c for c in (msg.get_all("Classifier") or []) if c.startswith("License ::")]
    return " | ".join(p.strip() for p in parts if p and p.strip() and p.strip().upper() != "UNKNOWN")
def from_files(d):
    for pat in ("licenses/*", "LICENSE*", "LICENCE*", "COPYING*"):
        for p in sorted(glob.glob(d + "/" + pat)):
            if os.path.isfile(p):
                return "file: " + open(p, encoding="utf-8", errors="replace").read()[:1500]
    return ""
for base in ("/opt/tools", "/opt/svalinn"):
    for d in sorted(glob.glob(base + "/*.dist-info")):
        msg = email.message_from_string(open(d + "/METADATA", encoding="utf-8", errors="replace").read())
        out["python"].append({"name": msg["Name"] or d, "version": msg["Version"] or "?", "licence": lic(msg) or from_files(d), "where": base})
for f in sorted(glob.glob("/var/lib/dpkg/status.d/*")):
    if f.endswith(".md5sums"):
        continue
    text = open(f, errors="replace").read()
    pkg = re.search(r"^Package: (.+)$", text, re.M).group(1)
    ver = re.search(r"^Version: (.+)$", text, re.M)
    cp = "/usr/share/doc/%s/copyright" % pkg
    copyright_bytes = open(cp, "rb").read() if os.path.exists(cp) else None
    raw = copyright_bytes.decode("utf-8", errors="replace") if copyright_bytes is not None else ""
    out["os"].append({"name": pkg, "version": ver.group(1) if ver else "?",
                      "licences": sorted(set(re.findall(r"^License:\s*(.+)$", raw, re.M))),
                      "copyright_sha256": hashlib.sha256(copyright_bytes).hexdigest() if copyright_bytes is not None else None,
                      "affero_or_sspl": bool(re.search(r"AGPL|Affero|SSPL|Server Side Public", raw, re.I))})
d = "/usr/share/doc/svalinn/licences"
out["doc"] = {"files": sorted(os.listdir(d)) if os.path.isdir(d) else []}
for name in ("SEMGREP-SOURCE.txt", "LGPL-2.1.txt", "NOTICE"):
    p = os.path.join(d, name)
    out["doc"][name] = open(p, errors="replace").read()[:4000] if os.path.exists(p) else None
print(json.dumps(out))
"""


def image_inventory(ref: str) -> dict:  # type: ignore[type-arg]
    docker = shutil.which("docker")
    if docker is None:
        raise SystemExit("policy-check: docker is not available (use --no-image to skip the image)")
    inspect = subprocess.run([docker, "image", "inspect", ref], capture_output=True, check=False)
    if inspect.returncode != 0:
        raise SystemExit(
            f"policy-check: image {ref!r} is not available (make image, or --no-image)"
        )
    run = subprocess.run(
        [docker, "run", "--rm", "--pull", "never", "--network", "none", "--entrypoint",
         "/usr/bin/python3.13", ref, "-c", IMAGE_SNIPPET],
        capture_output=True, text=True, check=False, timeout=300,
    )  # fmt: skip
    if run.returncode != 0:
        raise SystemExit(f"policy-check: could not list the image's packages: {run.stderr[-300:]}")
    return json.loads(run.stdout)  # type: ignore[no-any-return]


def copyright_problem(name: str, sha256: str | None, affero_or_sspl: bool) -> str | None:
    acknowledgement = BASE_IMAGE_COPYRIGHT_ACKNOWLEDGED.get(name)
    if acknowledgement is not None:
        reviewed_sha256, _ = acknowledgement
        if sha256 != reviewed_sha256:
            return f"N10 [image/os] {name}: the reviewed copyright file is missing or changed"
    elif affero_or_sspl:
        return f"N10 [image/os] {name}: an AGPL/SSPL licence is named in its copyright file"
    return None


def check_image(data: dict, notice: Path) -> list[str]:  # type: ignore[type-arg]
    dists = [Dist(d["name"], d["version"], d["licence"], d["where"]) for d in data["python"]]
    problems = check_dists(dists, "image")
    if not dists:
        problems.append("closure: the image lists no Python packages (cannot be checked)")
    names = {normalise(d.name) for d in dists}
    for required in ("semgrep", "bandit", "svalinn-scan"):
        if required not in names:
            problems.append(f"closure: {required} is not installed in the image")
    os_names = {pkg["name"] for pkg in data["os"]}
    reviewed_names = BASE_IMAGE_GPL_ACKNOWLEDGED | BASE_IMAGE_COPYRIGHT_ACKNOWLEDGED.keys()
    for name in sorted(reviewed_names - os_names):
        problems.append(f"N10 [image/os] {name}: acknowledged package is missing from the image")
    for pkg in data["os"]:
        why = denied_name(pkg["name"])
        if why:
            problems.append(f"N2 [image/os] {why}")
        if problem := copyright_problem(
            pkg["name"], pkg["copyright_sha256"], pkg["affero_or_sspl"]
        ):
            problems.append(problem)
        if (
            any(licence_problem(lic) for lic in pkg["licences"])
            and pkg["name"] not in BASE_IMAGE_GPL_ACKNOWLEDGED
        ):
            problems.append(
                f"N10 [image/os] {pkg['name']} {pkg['version']}: GPL-family licence, not on the acknowledged base-image list"
            )
    doc = data["doc"]
    source = doc.get("SEMGREP-SOURCE.txt") or ""
    if "LGPL" not in source or "github.com/semgrep/semgrep" not in source:
        problems.append(
            "N10 [image] the Semgrep source pointer (LGPL-2.1) is missing from /usr/share/doc/svalinn/licences"
        )
    if "GNU LESSER GENERAL PUBLIC LICENSE" not in (doc.get("LGPL-2.1.txt") or ""):
        problems.append(
            "N10 [image] the LGPL-2.1 licence text is missing from /usr/share/doc/svalinn/licences"
        )
    problems += check_notice(notice)
    return problems


def check_notice(notice: Path) -> list[str]:
    text = notice.read_text(encoding="utf-8") if notice.is_file() else ""
    problems = []
    if "Semgrep" not in text or "LGPL-2.1" not in text or "github.com/semgrep/semgrep" not in text:
        problems.append(f"N10 {notice.name} must name Semgrep, LGPL-2.1 and point to its source")
    return problems


# ---- the rules directory --------------------------------------------------------------------


def check_rules_dir(rules: Path) -> list[str]:
    """No Semgrep-registry rule and no CodeQL query under ``rules`` (N10)."""
    problems = []
    for path in sorted(p for p in rules.rglob("*") if p.is_file() and "__pycache__" not in p.parts):
        rel = path.relative_to(rules)
        suffix = path.suffix.lower()
        if path.name.lower() in CODEQL_NAMES or suffix in CODEQL_SUFFIXES:
            problems.append(f"N10 [rules] {rel}: a CodeQL pack or query")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if suffix in (".yaml", ".yml") and REGISTRY_ID.search(text):
            problems.append(f"N10 [rules] {rel}: a registry-style rule id")
        if REGISTRY_MARKERS.search(text):
            problems.append(f"N10 [rules] {rel}: a Semgrep-registry URL or licence header")
        if suffix in (".yaml", ".yml", ".json", ".semgrep") and CODEQL_MARKERS.search(text):
            problems.append(f"N10 [rules] {rel}: CodeQL query markers")
    return problems


# ---- driver ---------------------------------------------------------------------------------


@dataclass
class Result:
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def run(
    image: str | None,
    rules: Path,
    notice: Path,
    roots: tuple[str, ...] = ("svalinn-scan", "svalinn-probe"),
    extra_sites: tuple[Path, ...] = (),
) -> Result:
    result = Result()
    closure, problems = installed_closure(roots)
    result.problems += problems
    # the installed packages' licences come from the environment; the environment also holds the
    # exempt test groups, which are not in any closure walked from the roots
    result.problems += check_dists(closure, "svalinn + svalinn-probe closure")
    result.notes.append(
        f"closure of {', '.join(roots)}: {len(closure)} packages "
        f"(exempt test-only groups: {', '.join(EXEMPT_GROUPS)})"
    )
    if extra_sites:
        result.problems += check_dists(inventory_from_dirs(extra_sites), "extra site directories")
    if image is None:
        result.problems += check_dists(
            locks_closure(), "image lock files (names only)", names_only=True
        )
        result.problems += [p for p in check_notice(notice)]
        result.notes.append("image: SKIPPED (--no-image): only the lock files' names were checked")
    else:
        data = image_inventory(image)
        result.problems += check_image(data, notice)
        result.notes.append(
            f"image {image}: {len(data['python'])} Python packages, {len(data['os'])} base-image packages"
        )
    result.problems += check_rules_dir(rules)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="N2 / N10 policy checks (M3-B)")
    parser.add_argument("--image", default="svalinn-scanner:dev")
    parser.add_argument("--no-image", action="store_true", help="skip the image; check lock files")
    parser.add_argument("--rules-dir", type=Path, default=ROOT / "src" / "svalinn" / "rules")
    parser.add_argument("--notice", type=Path, default=ROOT / "NOTICE")
    parser.add_argument(
        "--site",
        type=Path,
        action="append",
        default=[],
        help="also check the *.dist-info under this directory (fixtures)",
    )
    args = parser.parse_args(argv)
    result = run(None if args.no_image else args.image, args.rules_dir, args.notice,
                 extra_sites=tuple(args.site))  # fmt: skip
    for note in result.notes:
        print(f"policy-check: {note}")
    if result.problems:
        print(f"policy-check: FAILED ({len(result.problems)} problems)")
        for problem in result.problems:
            print(f"  - {problem}")
        return 1
    print("policy-check: OK (N2 denylist, N10 licences, rules directory)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
