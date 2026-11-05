"""Build the labelling items and the detector evidence lists from the committed scans.

    python scripts/eval_items.py          # writes eval/items/*, eval/detectors/evidence-lists.json
    python scripts/eval_items.py --check  # data hygiene of the committed files

What it does (PREREGISTRATION §4):
* per rule S1a, S2, S4: eligible findings of that rule's own pool, at most 5 per repository (seeded),
  at most 30 per rule (seeded); a rule with fewer than 20 stays experimental;
* items carry only what the labeller may see (`label.RULE_ITEM_FIELDS`): never Svalinn's severity,
  status or message. What Svalinn said goes to `eval/items/linkage.jsonl`, which the tool never reads;
* the detector round: one cell per (pool G repository, capability), with `file:line` evidence for and
  independent search hits; the detector's verdict goes to `eval/detectors/evidence-lists.json`.

Held-out files are read as text. For a notebook the context is rebuilt with the engine's own capped
notebook parser so that line numbers match the finding.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

import eval_corpus
import eval_scan
from eval_common import ROOT, seeded_key
from eval_evidence import CAP_PER_REPO, CAP_PER_RULE, MIN_N, capped
from label import DETECTOR_ITEM_FIELDS, RULE_ITEM_FIELDS

ITEMS = ROOT / "eval" / "items"
DETECTORS = ROOT / "eval" / "detectors"
RULES = ("S2", "S4", "S1a")
CONTEXT_BEFORE, CONTEXT_AFTER = 8, 8
CAPABILITIES = ("rag", "agents_tools", "memory", "multi_agent", "code_execution", "frontier_model")
# Independent search patterns: written for this check, not taken from the detector's lists.
SEARCH = {
    "rag": r"(?i)(chroma|faiss|pinecone|qdrant|weaviate|milvus|pgvector|lancedb|vector_?store|retriever|similarity_search|VectorStoreIndex|RetrievalQA)",
    "agents_tools": r"(?i)(AgentExecutor|create_react_agent|create_agent|@tool\b|tool_calls?|function_calling|tools\s*=|FastMCP|mcp_server|MCPServer|StateGraph)",
    "memory": r"(?i)(checkpointer|MemorySaver|chat_history|message_history|ConversationBuffer|mem0|\bzep\b|memory_store|long_term_memory)",
    "multi_agent": r"(?i)(multi.?agent|supervisor|swarm|GroupChat|\bCrew\(|crewai|autogen|handoff)",
    "code_execution": r"(?i)(subprocess\.|os\.system|os\.popen|\bexec\(|\beval\(|PythonREPL|code_interpreter|\be2b\b|sandbox)",
    "frontier_model": r"(?i)(openai|anthropic|gemini|claude|\bgpt-|cohere|mistral|\bgroq\b|litellm|ChatOpenAI|google\.generativeai|bedrock)",
}
SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    "venv",
    ".venv",
    "site-packages",
    ".tox",
}
TEST_DIRS = {"test", "tests", "__tests__", "testing", "e2e"}
SEARCH_SUFFIXES = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs")
MAX_FILE = 1_000_000
MAX_HITS = 8


def load_evidence(name: str) -> dict[str, Any]:
    raw = (eval_scan.EVIDENCE / f"{eval_scan.safe(name)}.json.gz").read_bytes()
    return json.loads(gzip.decompress(raw))  # type: ignore[no-any-return]


def read_context(root: Path, rel: str, line: int, end_line: int) -> tuple[int, list[str]] | None:
    """``(first line number, lines)`` around the finding, or None when the file cannot be read."""
    path = (root / rel).resolve()
    if root.resolve() not in path.parents or path.is_symlink() or not path.is_file():
        return None
    data = path.read_bytes()[: 20 * 1024 * 1024]
    if rel.lower().endswith(".ipynb"):
        from svalinn.parsers.notebook import load_notebook, notebook_python

        try:
            text = notebook_python(load_notebook(data))[0]
        except Exception:
            return None
    else:
        text = data.decode("utf-8", errors="replace")
    lines = text.split("\n")
    first = max(1, line - CONTEXT_BEFORE)
    last = min(len(lines), max(line, end_line) + CONTEXT_AFTER)
    return first, [ln[:300] for ln in lines[first - 1 : last]]


def permalink(repo: str, sha: str, path: str, line: int) -> str:
    return f"https://github.com/{repo}/blob/{sha}/{quote(path)}#L{line}"


def build_rule_items(
    summary: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    items: list[dict[str, Any]] = []
    linkage: list[dict[str, Any]] = []
    stats: dict[str, Any] = {}
    for rule in RULES:
        pool: list[tuple[dict[str, Any], dict[str, Any]]] = []
        scanned = 0
        for result in summary["results"][rule]:
            if not result.get("valid_evidence"):
                continue
            scanned += 1
            doc = load_evidence(result["name"])
            pool.extend((result, record) for record in capped(doc, rule, eval_corpus.SEED))
        pool.sort(key=lambda pair: seeded_key(eval_corpus.SEED, "rule", rule, str(pair[1]["id"])))
        chosen = pool[:CAP_PER_RULE]
        built = 0
        skipped_unreadable = 0
        for result, record in sorted(chosen, key=lambda pair: str(pair[1]["id"])):
            loc = record["location"]
            context = read_context(
                eval_scan.CACHE / eval_scan.safe(result["name"]),
                str(loc["path"]),
                int(loc["line"]),
                int(loc.get("end_line", loc["line"])),
            )
            if context is None:
                skipped_unreadable += 1
                context = (int(loc["line"]), [str(loc.get("snippet", ""))[:300]])
            item = {
                "id": f"{rule}-{str(record['id'])[:10]}",
                "rule": rule,
                "repo": result["name"],
                "sha": result["sha"],
                "url": permalink(result["name"], result["sha"], str(loc["path"]), int(loc["line"])),
                "path": loc["path"],
                "line": int(loc["line"]),
                "end_line": int(loc.get("end_line", loc["line"])),
                "context_first": context[0],
                "context": context[1],
            }
            items.append(item)
            built += 1
            linkage.append(
                {
                    "item_id": item["id"],
                    "rule": rule,
                    "repo": result["name"],
                    "record_id": record["id"],
                    "severity": record["severity"],
                    "polarity": record["polarity"],
                    "maturity": record["maturity"],
                    "subcontrol_id": record.get("subcontrol_id"),
                    "message": record["message"],
                }
            )
        per_repo: dict[str, int] = {}
        for item in items:
            if item["rule"] == rule:
                per_repo[item["repo"]] = per_repo.get(item["repo"], 0) + 1
        stats[rule] = {
            "repositories_scanned": scanned,
            "eligible_after_repo_cap": len(pool),
            "items": built,
            "n_ge_20": built >= MIN_N,
            "context_fallback_to_snippet": skipped_unreadable,
            "items_per_repository": dict(sorted(per_repo.items())),
        }
    return items, linkage, stats


def iter_files(root: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(base, d))
        )
        rel_base = Path(base).relative_to(root)
        in_tests = bool(TEST_DIRS & set(rel_base.parts))
        for name in sorted(files):
            full = Path(base, name)
            if full.is_symlink() or not name.endswith(SEARCH_SUFFIXES) or in_tests:
                continue
            found.append((str(rel_base / name), full))
    return found


def search_hits(root: Path, files: list[tuple[str, Path]]) -> dict[str, list[str]]:
    patterns = {cap: re.compile(rx) for cap, rx in SEARCH.items()}
    hits: dict[str, list[str]] = {cap: [] for cap in CAPABILITIES}
    for rel, full in files:
        try:
            if full.stat().st_size > MAX_FILE:
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for number, line in enumerate(text.split("\n"), 1):
            if len(line) > 400:
                continue
            for cap, rx in patterns.items():
                if len(hits[cap]) < MAX_HITS and rx.search(line):
                    hits[cap].append(f"{rel}:{number}  {line.strip()[:160]}")
    return hits


def build_detector_lists(summary: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cells: list[dict[str, Any]] = []
    lists: dict[str, Any] = {}
    for pool, rows in summary["results"].items():
        for result in rows:
            if not result.get("valid_evidence"):
                continue
            name, sha = result["name"], result["sha"]
            doc = load_evidence(name)
            root = eval_scan.CACHE / eval_scan.safe(name)
            hits = search_hits(root, iter_files(root))
            for record in doc["records"]:
                rule_id = record["tool"].get("rule_id", "")
                if not rule_id.startswith("detector."):
                    continue
                cap = rule_id.split(".", 1)[1]
                cov = record.get("coverage") or {}
                present = record["polarity"] == "CAPABILITY_PRESENT"
                loc = record.get("location")
                signals = [f"{loc['path']}:{loc['line']}"] if loc else []
                unparsed = len(cov.get("unparsed_relevant_paths", []))
                loaders = list(cov.get("dynamic_loaders", []))
                cell_id = "det-" + hashlib.sha256(f"{name}:{cap}".encode()).hexdigest()[:10]
                lists[cell_id] = {
                    "pool": pool,
                    "repo": name,
                    "capability": cap,
                    "detector_verdict": "present" if present else "not_detected",
                    "eligible_for_not_detected": (not present) and unparsed == 0 and not loaders,
                    "signals": signals,
                    "search_hits": hits[cap],
                    "unparsed": unparsed,
                    "loaders": loaders,
                    "paths_total": cov.get("paths_total"),
                    "paths_parsed": cov.get("paths_parsed"),
                }
                if pool == "G":
                    cells.append(
                        {
                            "id": cell_id,
                            "repo": name,
                            "sha": sha,
                            "url": f"https://github.com/{name}/tree/{sha}",
                            "capability": cap,
                            "evidence_for": [
                                f"{s}  (a static search found a signal here)" for s in signals
                            ],
                            "search_hits": hits[cap],
                            "unparsed": unparsed,
                            "loaders": loaders,
                        }
                    )
    cells.sort(key=lambda c: c["id"])
    return cells, lists


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")


def build() -> int:
    summary = json.loads(eval_scan.SUMMARY.read_text(encoding="utf-8"))
    items, linkage, stats = build_rule_items(summary)
    cells, lists = build_detector_lists(summary)
    write_jsonl(ITEMS / "items.jsonl", items)
    write_jsonl(ITEMS / "linkage.jsonl", sorted(linkage, key=lambda r: r["item_id"]))
    write_jsonl(ITEMS / "detector-items.jsonl", cells)
    (ITEMS / "selection.json").write_text(
        json.dumps(
            {
                "seed": eval_corpus.SEED,
                "caps": {"per_repository": CAP_PER_REPO, "per_rule": CAP_PER_RULE, "min_n": MIN_N},
                "rules": stats,
            },
            indent=1,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    DETECTORS.mkdir(parents=True, exist_ok=True)
    (DETECTORS / "evidence-lists.json").write_text(
        json.dumps(lists, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    for rule, st in stats.items():
        print(
            f"{rule}: {st['items']} items from {st['repositories_scanned']} repositories (n >= 20: {st['n_ge_20']})"
        )
    print(
        f"detector round: {len(cells)} cells ({len(cells) // len(CAPABILITIES)} repositories x {len(CAPABILITIES)}); lists for {len(lists)} cells"
    )
    return 0


def check() -> int:
    problems: list[str] = []
    for name, allowed in (
        ("items.jsonl", RULE_ITEM_FIELDS),
        ("detector-items.jsonl", DETECTOR_ITEM_FIELDS),
    ):
        seen: set[str] = set()
        for number, line in enumerate((ITEMS / name).read_text(encoding="utf-8").splitlines(), 1):
            row = json.loads(line)
            extra = set(row) - allowed
            if extra:
                problems.append(
                    f"{name}:{number}: fields the labeller must not see: {sorted(extra)}"
                )
            if row["id"] in seen:
                problems.append(f"{name}:{number}: duplicate id")
            seen.add(row["id"])
    for problem in problems:
        print(f"CHECK FAILED: {problem}")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    return check() if args.check else build()


if __name__ == "__main__":
    sys.exit(main())
