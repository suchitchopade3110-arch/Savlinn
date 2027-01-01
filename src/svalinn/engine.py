"""The static engine (M3-A, goal item 10): walk -> parse -> detect -> rules -> tools -> evidence.

Internal entry point for tests and for the M3-B hardened image:

    python -m svalinn.engine scan <root> --out evidence.json [--commit <sha>]

``svalinn scan`` keeps exiting 3 until M3-B runs this inside the hardened container: scanning a
hostile repository in the user's own process is the rejected design (T6).

Everything file-related goes through the walker (the only source of file lists), the capped
parsers and ``read_file``. Any cap hit, read error, parse limit or tool failure becomes an
INCOMPLETE marker with the path; nothing is skipped silently.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter

from svalinn import __version__
from svalinn.core.errors import IncompleteError, UsageError
from svalinn.core.evidence import EvidenceFile, RepoPath
from svalinn.detectors.capabilities import CapabilityResult, detect
from svalinn.parsers import (
    ParseLimit,
    load_json,
    load_notebook,
    load_toml,
    load_yaml_all,
    notebook_python,
)
from svalinn.rules import (
    bandit_runner,
    config_rules,
    python_rules,
    r1_coverage,
    semgrep_runner,
    suppress,
)
from svalinn.rules.common import Finding, line_of, parse_python, record_dict
from svalinn.rules.corpus import (
    CONFIG_SUFFIXES,
    MAX_LINE_CHARS,
    Config,
    Corpus,
    PySource,
    TextFile,
)
from svalinn.rules.lockfiles import find_torch_versions, torch_at_least_2_6
from svalinn.rules.maturity import load_maturity, maturity_of
from svalinn.rules.pack import rule_pack_digest
from svalinn.rules.relevance import (
    SkipCategory,
    config_text_matters,
    is_config_data,
    stream_matters,
)
from svalinn.rules.tools import PINNED, ToolFailure
from svalinn.walker.gitinfo import head_commit
from svalinn.walker.walk import (
    DEFAULT_LIMITS,
    FileEntry,
    ReadError,
    WalkError,
    WalkLimits,
    WalkResult,
    escape,
    is_scannable,
    read_file,
    stream_file,
    walk,
)

TS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
LOCK_NAMES = ("uv.lock", "poetry.lock", "pipfile.lock")
TOOL_NAME = "svalinn-static"
TOOL_DETAIL_CAP = 1500  # a tool's failure line plus its excerpt (M6-F)
SKIPPED_PATHS = 1000  # paths listed per skip category in the evidence (the count is exact)


@dataclass
class ScanResult:
    evidence: EvidenceFile
    data: bytes
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def incomplete(self) -> bool:
        return bool(self.evidence.incomplete)


@dataclass
class _Marker:
    tool: str
    reason: str  # TOOL_ERROR | TIMEOUT | CAP_EXCEEDED | OTHER
    detail: str


def serialise(evidence: EvidenceFile) -> bytes:
    data = evidence.model_dump(mode="json", by_alias=True)
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def _observed_at() -> datetime:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch is not None:
        try:
            return datetime.fromtimestamp(int(epoch), tz=UTC)
        except (ValueError, OverflowError, OSError):
            raise UsageError("SOURCE_DATE_EPOCH must be an integer Unix time") from None
    return datetime.now(tz=UTC).replace(microsecond=0)


def _decode(data: bytes) -> str:
    return data.decode("utf-8-sig", errors="replace")


_PATH = TypeAdapter(RepoPath)


def _listable(paths: list[str]) -> list[str]:
    """The first ``SKIPPED_PATHS`` skipped paths the evidence model can carry. A name it cannot
    represent (not UTF-8, a backslash) is still counted but not listed: it must not fail the scan."""
    out: list[str] = []
    for path in sorted(paths):
        try:
            out.append(_PATH.validate_python(path))
        except ValueError:
            continue
        if len(out) >= SKIPPED_PATHS:
            break
    return out


def _skip(corpus: Corpus, category: SkipCategory, path: str) -> None:
    """Record a file skipped because no rule can read it as it is (listed in the evidence)."""
    corpus.skipped.setdefault(category.value, []).append(path)


@dataclass(frozen=True)
class Budgets:
    """Total budgets that bound memory and time however many files a repository has."""

    max_python_bytes: int = 16 * 1024 * 1024  # an AST is ~250x the source: bound the total
    max_structured_bytes: int = 32 * 1024 * 1024  # YAML / JSON / TOML parsed in total
    #: Raw notebook JSON held in memory in total (only the code cells count against the Python
    #: budget; this bounds the rest so many large notebooks can't exhaust memory)
    max_notebook_bytes: int = 48 * 1024 * 1024
    #: A data file over the per-file cap is searched for rule key words in pieces (never held
    #: whole): at most this much per file and in total. Past either, the file stays INCOMPLETE.
    max_peek_file_bytes: int = 256 * 1024 * 1024
    max_peek_total_bytes: int = 1024 * 1024 * 1024
    deadline_s: float = 1800.0


def _run_rule(
    name: str, rule: Any, corpus: Corpus, markers: list[_Marker], started: float, budgets: Budgets
) -> list[Finding]:
    """One rule never takes the scan down: a hostile file that overflows the interpreter's
    recursion limit (or exhausts memory) in a rule costs that rule's findings, is reported as an
    INCOMPLETE marker naming the limit, and the other rules' findings survive. The scan
    deadline is checked between rules."""
    if time.monotonic() - started > budgets.deadline_s:
        markers.append(
            _Marker("svalinn-rules", "CAP_EXCEEDED",
                    f"the scan deadline of {budgets.deadline_s:.0f}s passed before rule {name} ran")
        )  # fmt: skip
        return []
    try:
        result: list[Finding] = rule(corpus)
        return result
    except (RecursionError, MemoryError) as exc:
        limit = (
            f"the interpreter recursion limit of {sys.getrecursionlimit()}"
            if isinstance(exc, RecursionError)
            else f"the memory limit of {MEMORY_LIMIT} bytes"
        )
        markers.append(
            _Marker("svalinn-rules", "CAP_EXCEEDED",
                    f"rule {name} hit {limit} on a deeply nested or huge file; its findings are missing")
        )  # fmt: skip
    except Exception as exc:
        markers.append(
            _Marker("svalinn-rules", "OTHER", f"rule {name} failed ({type(exc).__name__}); its findings are missing")
        )  # fmt: skip
    return []


def _is_python_script(data: bytes) -> bool:
    first = data.split(b"\n", 1)[0]
    return first.startswith(b"#!") and b"python" in first.lower()


def _build_corpus(
    root: str,
    walked: WalkResult,
    markers: list[_Marker],
    budgets: Budgets | None = None,
    started: float = 0.0,
) -> Corpus:
    budgets = budgets or Budgets()
    corpus = Corpus(files=list(walked.files))
    by_path = {f.path: f for f in walked.files}

    def read(rel: str) -> bytes:
        entry = by_path.get(rel)
        if entry is None:
            raise ReadError("not a listed file")
        return read_file(root, entry, DEFAULT_LIMITS.max_file_bytes)

    python_bytes = structured_bytes = notebook_bytes = 0
    budget_marked: set[str] = set()

    def over(kind: str, detail: str) -> None:
        if kind not in budget_marked:
            budget_marked.add(kind)
            markers.append(_Marker("svalinn-parsers", "CAP_EXCEEDED", detail))

    for entry in walked.files:
        if time.monotonic() - started > budgets.deadline_s:
            over(
                "deadline",
                f"the scan deadline of {budgets.deadline_s:.0f}s passed; remaining files were not parsed",
            )
            corpus.unparsed_python.append(entry.path)
            continue
        suffix = entry.suffix
        try:
            data = read(entry.path)
        except ReadError as exc:
            markers.append(_Marker("svalinn-walker", "OTHER", str(exc)[:300]))
            continue
        if suffix in TS_SUFFIXES:
            corpus.unsupported.append(entry.path)
            continue
        is_script = not suffix and _is_python_script(data)
        is_python = suffix in (".py", ".pyi", ".pyw") or is_script
        if is_python:
            python_bytes += len(data)
            if python_bytes > budgets.max_python_bytes:
                over(
                    "python",
                    f"more than {budgets.max_python_bytes} bytes of Python source: the rest was not parsed",
                )
                corpus.unparsed_python.append(entry.path)
                continue
        elif suffix in CONFIG_SUFFIXES:
            structured_bytes += len(data)
            if structured_bytes > budgets.max_structured_bytes:
                if is_config_data(entry.name) and not config_text_matters(data, suffix):
                    _skip(corpus, SkipCategory.CONFIG_NOT_PARSED, entry.path)
                else:
                    over(
                        "structured",
                        f"more than {budgets.max_structured_bytes} bytes of configuration files: the rest was not parsed",
                    )
                continue
        try:
            if is_python:
                text = _decode(data)
                tree = parse_python(text, escape(entry.path))
                corpus.py[entry.path] = PySource(entry.path, text, text.split("\n"), tree)
                corpus.texts[entry.path] = TextFile(entry.path, text, text.split("\n"))
            elif suffix == ".ipynb":
                notebook_bytes += len(data)
                if notebook_bytes > budgets.max_notebook_bytes:
                    over(
                        "notebook",
                        f"more than {budgets.max_notebook_bytes} bytes of notebook files: "
                        "the rest was not parsed",
                    )
                    corpus.unparsed_python.append(entry.path)
                    continue
                raw = _decode(data)
                corpus.texts[entry.path] = TextFile(entry.path, raw, raw.split("\n"))
                text, bad_cells = notebook_python(load_notebook(data, what=escape(entry.path)))
                # only the extracted code-cell text counts against the Python budget, not the
                # notebook's JSON (outputs and images can be megabytes of non-code)
                python_bytes += len(text.encode("utf-8", "replace"))
                if python_bytes > budgets.max_python_bytes:
                    over(
                        "python",
                        f"more than {budgets.max_python_bytes} bytes of Python source: "
                        "the rest was not parsed",
                    )
                    corpus.unparsed_python.append(entry.path)
                    continue
                for index in bad_cells:
                    corpus.unparsed_python.append(f"{entry.path}#cell{index}")
                if bad_cells:
                    markers.append(
                        _Marker("svalinn-parsers", "OTHER",
                                f"{escape(entry.path)}: code cell(s) {bad_cells[:8]} are not Python and were not scanned")
                    )  # fmt: skip
                tree = parse_python(text, escape(entry.path))
                corpus.py[entry.path] = PySource(
                    entry.path, text, text.split("\n"), tree, notebook=True
                )
            elif not suffix and not is_scannable(entry.name):
                continue  # an extensionless file that is not a Python script
            else:
                text = _decode(data)
                corpus.texts[entry.path] = TextFile(entry.path, text, text.split("\n"))
                if "SVALINN_TEST_MODE" in text and any(
                    len(ln) > MAX_LINE_CHARS for ln in corpus.texts[entry.path].lines
                ):
                    corpus.long_lines.append(
                        entry.path
                    )  # only these files can hide a line rule's match
                if suffix in CONFIG_SUFFIXES and entry.name.lower() not in LOCK_NAMES:
                    _parse_config(corpus, entry, data, markers)
        except ParseLimit as exc:
            if is_python or suffix == ".ipynb":
                corpus.unparsed_python.append(entry.path)
            markers.append(
                _Marker("svalinn-parsers", "CAP_EXCEEDED" if exc.reason.startswith("cap_") else "OTHER",
                        f"{escape(entry.path)}: {exc.detail}"[:300])
            )  # fmt: skip
    # skipped input is evidence too: it vetoes "not detected" where it could matter
    for item in walked.skipped:
        if item.reason in (
            "symlink",
            "hardlink",
            "too_large",
            "unsupported_language",
            "other_filesystem",
        ):
            if item.reason in ("unsupported_language",):
                corpus.unsupported.append(item.path)
            else:
                corpus.unparsed_python.append(item.path)
    corpus.budget_use = {"python_bytes": python_bytes, "structured_bytes": structured_bytes}
    # torch pins (lock files, requirements, pyproject) for the B614 downgrade
    versions, problems = find_torch_versions(walked.files, read)
    corpus.lock_versions["torch"] = versions
    for path, limit in problems:
        markers.append(_Marker("svalinn-parsers", "OTHER", f"{escape(path)}: {limit.detail}"[:300]))
    return corpus


def _peek_config_data(root: str, entry: FileEntry, budgets: Budgets, used: int) -> tuple[str, int]:
    """Search a data file that is over the per-file cap, in pieces, for anything a rule that reads
    configuration could act on. Returns ``("clean" | "keyword" | "unsearched", bytes read)``."""
    left = min(budgets.max_peek_file_bytes, budgets.max_peek_total_bytes - used)
    read = 0

    def pieces() -> Iterator[bytes]:
        nonlocal read
        for chunk in stream_file(root, entry, max_bytes=max(left, 0)):
            read += len(chunk)
            yield chunk

    try:
        found = stream_matters(pieces(), entry.suffix)
    except ReadError:
        return "unsearched", read
    return ("keyword" if found else "clean"), read


def _walker_markers(
    root: str, walked: WalkResult, corpus: Corpus, markers: list[_Marker], budgets: Budgets
) -> None:
    """Turn the walker's INCOMPLETE entries into markers. The one exception: a JSON/YAML/TOML
    data file over the per-file size cap that no rule can act on (it holds no key word any rule
    that reads configuration needs) is skipped and listed instead. Source, notebooks, lock files,
    requirements and ``pyproject.toml`` over the cap stay INCOMPLETE."""
    entries = {e.path: e for e in walked.unread}
    peeked = 0
    for item in walked.incomplete:
        reason = "CAP_EXCEEDED" if item.reason.startswith("cap_") else "OTHER"
        detail = f"{escape(item.path)}: {item.detail}"
        entry = entries.get(item.path) if item.reason == "cap_file_bytes" else None
        if entry is not None and is_config_data(entry.name):
            verdict, read = _peek_config_data(root, entry, budgets, peeked)
            peeked += read
            if verdict == "clean":
                _skip(corpus, SkipCategory.OVERSIZE_DATA, item.path)
                continue
            detail += (
                "; it holds a keyword a rule reads"
                if verdict == "keyword"
                else "; it could not be searched in full"
            )
        markers.append(_Marker("svalinn-walker", reason, detail[:300]))


def _parse_config(corpus: Corpus, entry: FileEntry, data: bytes, markers: list[_Marker]) -> None:
    what = escape(entry.path)
    try:
        if entry.suffix == ".toml":
            parsed: Any = load_toml(data, what=what)
        elif entry.suffix in (".yaml", ".yml"):
            docs = load_yaml_all(data, what=what)
            parsed = docs if len(docs) != 1 else docs[0]
        else:
            try:
                parsed = load_json(data, what=what)
            except ParseLimit as exc:
                if exc.reason != "bad_syntax":
                    raise
                parsed = load_json(data, what=what, jsonc=True)  # editor-style comments
    except ParseLimit as exc:
        # Only S1 reads a parsed document, and only below an MCP key; SX reads the text, which
        # is already in the corpus. A file that holds no such keyword has nothing to lose: it is
        # skipped and listed (rules/relevance.py). One that might hold one stays INCOMPLETE.
        if config_text_matters(data, entry.suffix):
            markers.append(
                _Marker("svalinn-parsers", "CAP_EXCEEDED" if exc.reason.startswith("cap_") else "OTHER",
                        f"{escape(entry.path)}: {exc.detail}"[:300])
            )  # fmt: skip
        elif is_config_data(entry.name):
            _skip(corpus, SkipCategory.CONFIG_NOT_PARSED, entry.path)
        # else a lock file or pyproject.toml: the torch filter reads those itself and reports
        # its own failure (find_torch_versions), so nothing is skipped or hidden here
        return
    corpus.configs[entry.path] = Config(entry.path, parsed, corpus.texts[entry.path].lines)


IMAGE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def _subject(commit: str, image_digest: str | None) -> dict[str, Any]:
    subject: dict[str, Any] = {"commit_sha": commit, "sha_source": "scanned"}
    if image_digest is not None:
        subject["image_digest"] = image_digest
    return subject


def _records(
    findings: list[Finding],
    capabilities: list[CapabilityResult],
    commit: str,
    pack: str,
    observed: datetime,
    maturity_path: Path | None = None,
    image_digest: str | None = None,
) -> list[dict[str, Any]]:
    table = load_maturity(maturity_path) if maturity_path else load_maturity()
    out: list[dict[str, Any]] = []
    for f in findings:
        mat = maturity_of(f.maturity_section, f.maturity_key or f.rule, table)
        out.append(
            record_dict(
                f,
                commit=commit,
                tool_version=PINNED.get(f.tool, __version__) if f.tool in PINNED else __version__,
                ruleset_sha=pack,
                maturity=mat,
                observed_at=observed,
                image_digest=image_digest,
            )
        )
    for cap in capabilities:
        mat = maturity_of("detectors", cap.capability, table)
        dynamic = bool(cap.dynamic_loaders)
        record: dict[str, Any] = {
            "schema": "svalinn.evidence/v1",
            "risk_id": cap.risk,
            "kind": "DETECTOR",
            "polarity": "CAPABILITY_PRESENT" if cap.present else "CAPABILITY_NOT_DETECTED",
            "maturity": mat,
            "severity": "note",
            "subject": _subject(commit, image_digest),
            "tool": {
                "name": TOOL_NAME,
                "version": __version__,
                "ruleset_sha": pack,
                "rule_id": f"detector.{cap.capability}",
            },
            "message": (
                f"Capability {cap.capability} detected in {len(cap.locations)} place(s)."
                if cap.present
                else f"Capability {cap.capability} not detected in the parsed paths."
            ),
            "coverage": {
                "capability": cap.capability,
                "paths_total": cap.paths_total,
                "paths_parsed": cap.paths_parsed,
                "unparsed_relevant_paths": cap.unparsed_relevant[:1000],
                "dynamic_loading_seen": dynamic,
                "dynamic_loaders": cap.dynamic_loaders,
            },
            "observed_at": observed.isoformat(),
        }
        if cap.present:
            path, line = cap.locations[0]
            record["location"] = {"path": path, "line": line}
        out.append(record)
    return out


def _aux_python(corpus: Corpus, tmp: str) -> dict[str, str]:
    """Notebook code and shebang scripts as temporary ``.py`` files, so Semgrep and Bandit read
    them too. Returns ``{temp name: original path}``. Findings in a notebook refer to lines of the
    joined code text (the same convention as the rules)."""
    mapping: dict[str, str] = {}
    for index, path in enumerate(sorted(corpus.py)):
        src = corpus.py[path]
        if src.notebook or not path.lower().endswith((".py", ".pyi", ".pyw")):
            name = f"aux{index}.py"
            Path(tmp, name).write_text(
                src.text, encoding="utf-8"
            )  # parse-ok: writes our own temp copy
            mapping[name] = path
    return mapping


def _semgrep_findings(hits: list[Any], corpus: Corpus, names: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for hit in hits:
        path = names.get(hit.path, hit.path)
        src = corpus.py.get(path)
        out.append(
            Finding("S3", "S3", "R05", "R05.sc1", "STATIC_H", "VULN_PRESENT", "error", path,
                    hit.line, hit.end_line, line_of(src.lines, hit.line) if src else "",
                    "Model output reaches a code, command or SQL sink in the same function. "
                    "Only flows inside one function are tracked; cross-function flows are not.",
                    tool="semgrep", maturity_key="S3")
        )  # fmt: skip
    return out


def _unread_has_override(root: str, walked: WalkResult) -> bool | None:
    """Does any file the engine did not parse mention the torch override variable? ``None``: some
    file could not be searched (so absence cannot be claimed)."""
    for entry in walked.unread:
        try:
            if b"NO_WEIGHTS_ONLY_LOAD" in read_file(root, entry, DEFAULT_LIMITS.max_file_bytes):
                return True
        except ReadError:
            return None
    return False


def scan(
    root: str | os.PathLike[str],
    *,
    commit: str | None = None,
    limits: WalkLimits = DEFAULT_LIMITS,
    run_tools: bool = True,
    tools: frozenset[str] = frozenset({"semgrep", "bandit"}),
    maturity_path: Path | None = None,
    semgrep_bin: str | None = None,
    bandit_bin: str | None = None,
    budgets: Budgets | None = None,
    image_digest: str | None = None,
    limit_memory: bool = True,
) -> ScanResult:
    """Scan a checkout. ``image_digest`` is recorded in every record's subject (a container can't
    know its own digest: the host passes the one it resolved). The address-space limit is set
    here, not only in ``main()``, so every caller gets it (M3-A open item)."""
    if limit_memory:
        _limit_memory()
    if image_digest is not None and not IMAGE_DIGEST.fullmatch(image_digest):
        raise UsageError("--image-digest must look like sha256:<64 lowercase hex>")
    root_s = os.fspath(root)
    budgets = budgets or Budgets()
    started = time.monotonic()
    try:
        walked = walk(root_s, limits)
    except WalkError as exc:
        raise UsageError(str(exc)) from None
    sha = commit or head_commit(root_s)
    if sha is None:
        raise UsageError("cannot tell which commit this is; pass --commit <40-hex>")
    markers: list[_Marker] = []
    if not walked.files:
        markers.append(
            _Marker("svalinn-walker", "OTHER", "nothing to scan: no scannable file was found")
        )
    corpus = _build_corpus(root_s, walked, markers, budgets, started)
    _walker_markers(root_s, walked, corpus, markers, budgets)
    for path in corpus.long_lines:
        markers.append(
            _Marker("svalinn-parsers", "CAP_EXCEEDED",
                    f"{escape(path)}: has lines longer than {MAX_LINE_CHARS} characters; line rules skipped them")
        )  # fmt: skip

    findings: list[Finding] = []
    for rule_name, rule in (
        ("S1", config_rules.rule_s1),
        ("S2", python_rules.rule_s2),
        ("S4", python_rules.rule_s4),
        ("R1", r1_coverage.rule_r1),
        ("SX", config_rules.rule_sx),
    ):
        findings += _run_rule(rule_name, rule, corpus, markers, started, budgets)

    def remaining() -> int:
        return max(30, int(budgets.deadline_s - (time.monotonic() - started)))

    wanted = tools if run_tools else frozenset()
    for tool in sorted({"semgrep", "bandit"} - wanted):
        markers.append(
            _Marker(
                tool,
                "TOOL_ERROR",
                f"{tool} was not run: its rules (S3, B301/B614/B615) did not look at this repository",
            )
        )
    if wanted:
        paths = [p for p in walked.paths if p.lower().endswith((".py", ".pyi", ".pyw"))]
        with tempfile.TemporaryDirectory(prefix="svalinn-aux-") as tmp:
            aux = _aux_python(corpus, tmp)
            if "semgrep" in wanted:
                try:
                    findings += _semgrep_findings(
                        semgrep_runner.run_semgrep(
                            root_s, paths, binary=semgrep_bin, wall_s=remaining()
                        ),
                        corpus,
                        {},
                    )
                    if aux:
                        findings += _semgrep_findings(
                            semgrep_runner.run_semgrep(
                                tmp, list(aux), binary=semgrep_bin, wall_s=remaining()
                            ),
                            corpus,
                            aux,
                        )
                except ToolFailure as exc:
                    findings += _semgrep_findings(
                        [h for h in exc.partial if hasattr(h, "line")], corpus, aux
                    )
                    markers.append(_Marker("semgrep", exc.reason, exc.detail[:TOOL_DETAIL_CAP]))
            if "bandit" in wanted:
                try:
                    hits, file_errors = bandit_runner.run_bandit(
                        root_s, paths, binary=bandit_bin, wall_s=remaining()
                    )
                    if aux:
                        more, errs = bandit_runner.run_bandit(
                            tmp, list(aux), binary=bandit_bin, wall_s=remaining()
                        )
                        hits += [replace(h, path=aux.get(h.path, h.path)) for h in more]
                        file_errors += [(aux.get(p, p), why) for p, why in errs]
                    torch_ok = torch_at_least_2_6(corpus.lock_versions.get("torch", []))
                    unread = (
                        _unread_has_override(root_s, walked)
                        if torch_ok and any(h.test_id == "B614" for h in hits)
                        else None
                    )
                    findings += bandit_runner.ingest(hits, corpus, torch_ok, unread)
                    for path, why in file_errors:
                        markers.append(
                            _Marker("bandit", "TOOL_ERROR", f"{escape(path)}: {why}"[:300])
                        )
                except ToolFailure as exc:
                    markers.append(_Marker("bandit", exc.reason, exc.detail[:300]))

    findings = suppress.annotate(findings, corpus)
    pack = rule_pack_digest()
    observed = _observed_at()
    capabilities = detect(corpus)
    records = _records(findings, capabilities, sha, pack, observed, maturity_path, image_digest)
    unique = {json.dumps(r, sort_keys=True): r for r in records}
    ordered = [unique[k] for k in sorted(unique)]
    file_dict: dict[str, Any] = {
        "schema": "svalinn.evidence-file/v1",
        "producer": {"tool": TOOL_NAME, "version": __version__},
        "records": ordered,
        "incomplete": [
            {"reason": m.reason, "tool": m.tool, "detail": m.detail}
            for m in sorted(markers, key=lambda m: (m.tool, m.detail))
        ],
        "skipped": [
            {"category": category, "count": len(paths), "paths": _listable(paths)}
            for category, paths in sorted(corpus.skipped.items())
        ],
    }
    try:
        evidence = EvidenceFile.model_validate(file_dict)
    except Exception as exc:
        raise IncompleteError(
            f"the engine produced invalid evidence ({type(exc).__name__})"
        ) from None
    counts = {
        "files": len(walked.files),
        "skipped": len(walked.skipped),
        "findings": len(findings),
        "markers": len(markers),
        "skipped_irrelevant": sum(len(p) for p in corpus.skipped.values()),
        "symlinks": walked.skipped_count("symlink"),
        "archives": walked.skipped_count("archive"),
        "python_bytes": corpus.budget_use.get("python_bytes", 0),
        "structured_bytes": corpus.budget_use.get("structured_bytes", 0),
    }
    return ScanResult(evidence, serialise(evidence), counts)


def _write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


MEMORY_LIMIT = 10 * 1024**3


def _limit_memory() -> None:
    """Bound the address space of this process (and the tools it starts): a hostile repository
    gets MemoryError, which ends the run as INCOMPLETE, instead of exhausting the machine."""
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        wanted = MEMORY_LIMIT if hard == resource.RLIM_INFINITY else min(MEMORY_LIMIT, hard)
        if soft == resource.RLIM_INFINITY or soft > wanted:
            resource.setrlimit(resource.RLIMIT_AS, (wanted, hard))
    except (ImportError, ValueError, OSError):
        pass


def _peak_mib() -> str:
    """Peak resident memory of this process and of its largest child (Semgrep), for the
    benchmark (M3.9) and for choosing the container's memory limit."""
    try:
        import resource

        own = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        child = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
    except (ImportError, OSError):
        return "unknown"
    return f"engine {own} MiB, largest tool {child} MiB"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m svalinn.engine")
    sub = parser.add_subparsers(dest="command", required=True)
    scan_p = sub.add_parser("scan", help="scan a repository checkout and write an evidence file")
    scan_p.add_argument("root")
    scan_p.add_argument("--out", required=True)
    scan_p.add_argument("--commit", default=None)
    scan_p.add_argument("--no-tools", action="store_true", help="skip Semgrep and Bandit")
    scan_p.add_argument("--image-digest", default=None, help="recorded in the evidence subject")
    args = parser.parse_args(argv)
    out = Path(args.out)
    try:
        if out.is_dir() and not out.is_symlink():
            raise UsageError("--out is a directory")
        out.unlink(missing_ok=True)  # never leave an earlier file looking current
        if args.commit is not None and not (
            len(args.commit) == 40 and all(c in "0123456789abcdef" for c in args.commit)
        ):
            raise UsageError("--commit must be 40 lowercase hex characters")
        result = scan(
            args.root,
            commit=args.commit,
            run_tools=not args.no_tools,
            image_digest=args.image_digest,
        )
        if not out.parent.is_dir():
            raise UsageError("the directory for --out does not exist")
        _write(out, result.data)
    except UsageError as exc:
        print(f"svalinn.engine: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"svalinn.engine: INCOMPLETE ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(
        f"scanned {result.counts['files']} files; {result.counts['findings']} findings; "
        f"{result.counts['markers']} incomplete markers; pinned tools {PINNED}; "
        f"python source {result.counts['python_bytes']} of {Budgets().max_python_bytes} bytes; "
        f"peak memory {_peak_mib()}"
    )
    return 3 if result.incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
