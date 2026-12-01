"""M4.1: the held-out corpus procedure (eval/PREREGISTRATION.md is the written form).

    python scripts/eval_corpus.py collect   # network: GitHub search + metadata -> eval/corpus/snapshot.json
    python scripts/eval_corpus.py pick      # offline: snapshot + seed -> eval/manifest.json
    python scripts/eval_corpus.py --check   # offline: re-derive the pick, check disjointness and the frozen engine

Why a snapshot: GitHub search results change over time, so "procedure + seed" alone cannot be
re-run later. `collect` therefore records every raw search hit and every repository it looked
at; `pick` is a pure function of that snapshot and the seed, and `--check` re-derives it.

The procedure never looks at a Svalinn result. The seed, the queries and the filters are fixed
in this file and in eval/PREREGISTRATION.md before the first query is run (git history shows it).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from eval_common import require_pushed, seeded_key

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "eval"
SNAPSHOT = EVAL / "corpus" / "snapshot.json"
MANIFEST = EVAL / "manifest.json"

# ---- the pre-registered procedure (change = a new pre-registration) -----------------------------

SEED = "svalinn-m4-2026-11-05"
ENGINE_COMMIT = "8403e877dd096086c5463093c5552e568283577c"
ENGINE_DIGEST = "48c1d7740d4997be70be476b80bc1a7644de32ce17d983123d8e9df621389873"
RESOLVER_HASH = "eb7855adb7d7ced5af900524b6043b4f09c8d1ed812ca826ca10361bac079ced"
#: The only engine file the evaluation may change after the freeze (Phase 3: a data change).
ENGINE_MAY_CHANGE = {"src/svalinn/rules/maturity.yaml"}
ENGINE_PATHS = ("src", "probe/src", "docker")
#: The M4 evaluation is finished and merged (PR #12). This is the merge commit that lifted the
#: engine freeze; from it on, engine changes are allowed (M5-B) and ``--check`` no longer fails on
#: them. The held-out data (snapshot, manifest, pre-registration, scans) stays frozen; the frozen
#: engine commit stays an ancestor of HEAD so the recorded scans remain reproducible.
FREEZE_LIFTED_AT = "c4afeafa9ec1f57cac83d2281b6cd2ad823a6d20"
PREREG = EVAL / "PREREGISTRATION.md"
#: Pools are processed in this order; a repository joins only the first pool that accepts it.
POOL_ORDER = ("S2", "S4", "S1a", "G")
DRAW_LENGTH = {"S2": 30, "S4": 30, "S1a": 30, "G": 20}  # accepted repositories in the draw list
SCAN_FIRST = {"S2": 20, "S4": 20, "S1a": 20, "G": 20}  # repositories scanned before any extension
EXTEND_BY = 5  # a rule pool whose capped finding count is below 20 is extended in batches of 5
WALK_CAP = 250  # candidates examined per pool at most
PAGES = 3  # result pages (100 hits each) per query
# Filters on a candidate repository (GitHub metadata at collection time).
FILTERS = {
    "language": "Python",
    "min_stars": 5,
    "max_size_kb": 100_000,
    "not_fork": True,
    "not_archived": True,
    "not_disabled": True,
    "not_private": True,
    "not_template": True,
}
# (kind, query) pairs, verbatim. They come from the rule definitions in ARCHITECTURE §4, not from
# the rule code. `code` = GitHub code search, `repo` = GitHub repository search.
QUERIES: dict[str, list[tuple[str, str]]] = {
    "S2": [
        ("code", "trust_remote_code=True language:Python"),
        ("code", "allow_dangerous_deserialization=True language:Python"),
        ("code", '"trust_remote_code=True" extension:ipynb'),
    ],
    "S4": [
        ("code", "ShellTool language:Python"),
        ("code", "PythonREPLTool language:Python"),
        ("code", "FileManagementToolkit language:Python"),
        ("code", "allow_code_execution=True language:Python"),
        ("code", "use_docker=False language:Python"),
        ("code", '"@tool" "subprocess.run" language:Python'),
    ],
    "S1a": [
        ("code", "filename:mcp.json npx"),
        ("code", "filename:.mcp.json"),
        ("code", "filename:claude_desktop_config.json mcpServers"),
        ("code", '"mcpServers" "uvx" extension:json'),
        ("code", '"mcpServers" "docker" extension:json'),
        ("code", "StdioServerParameters language:Python"),
    ],
    "G": [
        ("repo", "topic:ai-agents language:python"),
        ("repo", "topic:llm-agent language:python"),
        ("repo", "topic:rag language:python"),
        ("repo", "topic:langchain language:python"),
        ("repo", "topic:mcp-server language:python"),
    ],
}
#: Repositories that are not in a file of this repository but must still be excluded.
EXTRA_EXCLUSIONS = {
    "PyCQA/bandit": "pinned tool (engine-tools)",
    "semgrep/semgrep": "pinned tool (engine-tools)",
}
URL = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
SCAN_DIRS = ("docs", "scripts", "bench", "src", "tests", "probe", "docker", "examples", "register")
SCAN_TOP = ("README.md", "CLAUDE.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md", "NOTICE",
            "Makefile", "pyproject.toml")  # fmt: skip
SKIP_PARTS = {".git", ".venv", ".tools", ".bench-cache", "node_modules", "__pycache__", ".cache"}


# ---- exclusion list -------------------------------------------------------------------------------


def _clean(name: str) -> str:
    return name.removesuffix(".git").rstrip(".").lower()


def recorded_repositories() -> dict[str, str]:
    """Every ``owner/name`` that appears in a file of this repository (outside eval/), mapped to
    the first file that records it, plus EXTRA_EXCLUSIONS."""
    found: dict[str, str] = {}
    files: list[Path] = [ROOT / name for name in SCAN_TOP if (ROOT / name).is_file()]
    for directory in SCAN_DIRS:
        base = ROOT / directory
        if base.is_dir():
            files.extend(p for p in sorted(base.rglob("*")) if p.is_file())
    for path in files:
        if SKIP_PARTS & set(path.relative_to(ROOT).parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")  # parse-ok: our own files
        except OSError:
            continue
        for owner, name in URL.findall(text):
            found.setdefault(f"{owner}/{_clean(name)}".lower(), str(path.relative_to(ROOT)))
    for name, why in EXTRA_EXCLUSIONS.items():
        found.setdefault(name.lower(), why)
    return dict(sorted(found.items()))


# ---- GitHub access --------------------------------------------------------------------------------


def gh_api(args: list[str], *, retries: int = 6) -> Any:
    last = ""
    for attempt in range(retries):
        done = subprocess.run(
            ["gh", "api", *args], capture_output=True, text=True, timeout=120, check=False
        )  # fmt: skip
        if done.returncode == 0:
            return json.loads(done.stdout)
        last = (done.stderr or done.stdout)[:300]
        if "404" in last or "Not Found" in last or "HTTP 422" in last:
            raise LookupError(last)
        if "not enabled for this session" in last:
            raise RuntimeError(f"gh api {' '.join(args)}: {last}")
        time.sleep(15 * (attempt + 1))  # rate limit or a transient failure: back off
    raise RuntimeError(f"gh api {' '.join(args)} failed: {last}")


def search(kind: str, query: str, page: int) -> list[dict[str, Any]]:
    endpoint = "search/code" if kind == "code" else "search/repositories"
    data = gh_api(
        ["-X", "GET", endpoint, "-f", f"q={query}", "-f", "per_page=100", "-f", f"page={page}"]
    )
    hits = []
    for item in data.get("items", []):
        if kind == "code":
            repo = item["repository"]
            hits.append({"repo": repo["full_name"], "repo_id": repo["id"], "path": item["path"]})
        else:
            hits.append({"repo": item["full_name"], "repo_id": item["id"], "path": ""})
    time.sleep(7 if kind == "code" else 2.5)  # code search: 10 requests per minute
    return hits


def metadata(full_name: str) -> dict[str, Any]:
    """GitHub metadata of one repository. The ``repos/<owner>/<name>`` API is scoped to the
    repositories attached to this session, so the same fields come from repository search
    (``repo:<owner>/<name>``), which is not scoped."""
    data = gh_api(
        ["-X", "GET", "search/repositories", "-f", f"q=repo:{full_name}", "-f", "per_page=1"]
    )
    time.sleep(2.5)  # repository search: 30 requests per minute
    items = data.get("items", [])
    if not items:
        raise LookupError(f"{full_name}: no repository found")
    d = items[0]
    return {
        "full_name": d["full_name"],
        "id": d["id"],
        "language": d.get("language"),
        "stars": d["stargazers_count"],
        "size_kb": d["size"],
        "fork": bool(d["fork"]),
        "archived": bool(d["archived"]),
        "disabled": bool(d.get("disabled")),
        "private": bool(d["private"]),
        "is_template": bool(d.get("is_template")),
        "default_branch": d["default_branch"],
        "pushed_at": d.get("pushed_at"),
    }


def head_sha(full_name: str, branch: str) -> str:
    """The commit the default branch points at, by ``git ls-remote`` (no API scope involved)."""
    for attempt in range(4):
        done = subprocess.run(
            ["git", "ls-remote", f"https://github.com/{full_name}.git", f"refs/heads/{branch}"],
            capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip
        sha = done.stdout.split()[:1]
        if done.returncode == 0 and sha and re.fullmatch(r"[0-9a-f]{40}", sha[0]):
            return sha[0]
        time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"cannot read the HEAD of {full_name}")


# ---- the pure pick --------------------------------------------------------------------------------


def order_key(pool: str, full_name: str) -> str:
    return seeded_key(SEED, pool, full_name.lower())


def candidates(snapshot: dict[str, Any], pool: str) -> dict[str, dict[str, Any]]:
    """``lower-case full name -> {name, id}`` over every hit of the pool's queries."""
    out: dict[str, dict[str, Any]] = {}
    for entry in snapshot["queries"][pool]:
        for hit in entry["hits"]:
            out.setdefault(hit["repo"].lower(), {"name": hit["repo"], "id": hit["repo_id"]})
    return out


def reject_reason(meta: dict[str, Any]) -> str | None:
    f = FILTERS
    if meta["language"] != f["language"]:
        return f"language {meta['language']}"
    if meta["stars"] < f["min_stars"]:
        return f"stars {meta['stars']}"
    if meta["size_kb"] > f["max_size_kb"]:
        return f"size {meta['size_kb']} KB"
    if f["not_fork"] and meta["fork"]:
        return "fork"
    if f["not_archived"] and meta["archived"]:
        return "archived"
    if f["not_disabled"] and meta["disabled"]:
        return "disabled"
    if f["not_private"] and meta["private"]:
        return "private"
    if f["not_template"] and meta["is_template"]:
        return "template"
    return None


def walk(
    snapshot: dict[str, Any],
    pool: str,
    taken: set[str],
    meta_for: Any,
) -> list[dict[str, Any]]:
    """Walk the pool's candidates in seeded order; return one record per examined repository."""
    excluded_names = {e["name"].lower() for e in snapshot["exclusions"]}
    excluded_ids = {e["id"] for e in snapshot["exclusions"] if e.get("id") is not None}
    pool_candidates = candidates(snapshot, pool)
    ordered = sorted(pool_candidates, key=lambda n: order_key(pool, n))
    examined: list[dict[str, Any]] = []
    accepted = 0
    for lower in ordered:
        if accepted >= DRAW_LENGTH[pool] or len(examined) >= WALK_CAP:
            break
        cand = pool_candidates[lower]
        record: dict[str, Any] = {
            "name": cand["name"],
            "id": cand["id"],
            "order": order_key(pool, lower),
        }
        if lower in excluded_names or cand["id"] in excluded_ids:
            record["result"] = "excluded: recorded repository"
        elif lower in taken or cand["id"] in taken:
            record["result"] = "skipped: already in an earlier pool"
        else:
            meta = meta_for(cand["name"])
            if meta["id"] in excluded_ids or meta["full_name"].lower() in excluded_names:
                record["result"] = "excluded: recorded repository (renamed)"
            elif meta["full_name"].lower() in taken or meta["id"] in taken:
                record["result"] = "skipped: already in an earlier pool"
            elif meta.get("unavailable"):
                record["result"] = "rejected: metadata unavailable"
                record["meta"] = meta
            else:
                reason = reject_reason(meta)
                record["result"] = f"rejected: {reason}" if reason else "accepted"
                record["meta"] = meta
                if not reason:
                    accepted += 1
                    taken.add(meta["full_name"].lower())
                    taken.add(meta["id"])
        examined.append(record)
    return examined


def build_manifest(snapshot: dict[str, Any], image_id: str = "") -> dict[str, Any]:
    taken: set[Any] = set()
    pools: dict[str, Any] = {}
    meta_cache = snapshot["meta"]

    def meta_for(name: str) -> dict[str, Any]:
        key = name.lower()
        if key not in meta_cache:
            raise SystemExit(f"snapshot has no metadata for {name}: the walk cannot be replayed")
        return dict(meta_cache[key])

    for pool in POOL_ORDER:
        examined = walk(snapshot, pool, taken, meta_for)
        draw = []
        for record in examined:
            if record["result"] != "accepted":
                continue
            meta = record["meta"]
            sha = snapshot["shas"].get(meta["full_name"].lower())
            if not sha or not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise SystemExit(f"snapshot has no commit SHA for {meta['full_name']}")
            draw.append(
                {
                    "name": meta["full_name"],
                    "id": meta["id"],
                    "url": f"https://github.com/{meta['full_name']}.git",
                    "sha": sha,
                    "stars": meta["stars"],
                    "size_kb": meta["size_kb"],
                    "position": len(draw) + 1,
                }
            )
        pools[pool] = {
            "queries": [{"kind": k, "q": q} for k, q in QUERIES[pool]],
            "candidates": len(candidates(snapshot, pool)),
            "examined": len(examined),
            "rejected": sum(1 for r in examined if r["result"] != "accepted"),
            "draw": draw,
            "scan_first": SCAN_FIRST[pool],
            "extend_by": EXTEND_BY if pool != "G" else 0,
        }
    return {
        "schema": "svalinn.eval-manifest/v1",
        "engine": {
            "commit": ENGINE_COMMIT,
            "rule_pack_digest": ENGINE_DIGEST,
            "resolver_hash": RESOLVER_HASH,
            "image_id": image_id,
        },
        "seed": SEED,
        "filters": FILTERS,
        "pool_order": list(POOL_ORDER),
        "snapshot_sha256": hashlib.sha256(SNAPSHOT.read_bytes()).hexdigest(),  # parse-ok: ours
        "collected_utc": snapshot["collected_utc"],
        "pools": pools,
    }


# ---- commands -------------------------------------------------------------------------------------


def dump(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def cmd_collect() -> int:
    # The procedure (queries, seed, filters, rubric) must be on the remote before the first query.
    remote = require_pushed(
        [
            "eval/PREREGISTRATION.md",
            "eval/rubric.yaml",
            "scripts/eval_corpus.py",
            "scripts/eval_common.py",
        ]
    )
    print(f"procedure frozen on the remote at {remote}", flush=True)
    if SNAPSHOT.exists():
        print(f"{SNAPSHOT} exists: the pre-registered collection is run once", file=sys.stderr)
        return 2
    snapshot: dict[str, Any] = {
        "schema": "svalinn.eval-snapshot/v1",
        "collected_utc": datetime.now(UTC).isoformat(timespec="seconds"),
        "seed": SEED,
        "queries": {},
        "exclusions": [],
        "meta": {},
        "shas": {},
    }
    recorded = recorded_repositories()
    for name, source in recorded.items():
        entry: dict[str, Any] = {"name": name, "source": source, "id": None}
        try:
            meta = metadata(name)
            entry["id"] = meta["id"]
            entry["current_name"] = meta["full_name"]
        except LookupError:
            entry["note"] = "no metadata from repository search (404 or 422): excluded by name only"
        snapshot["exclusions"].append(entry)
    print(f"exclusions: {len(recorded)} recorded repositories", flush=True)
    for pool in POOL_ORDER:
        snapshot["queries"][pool] = []
        for kind, query in QUERIES[pool]:
            hits: list[dict[str, Any]] = []
            for page in range(1, PAGES + 1):
                got = search(kind, query, page)
                hits.extend(got)
                if len(got) < 100:
                    break
            snapshot["queries"][pool].append({"kind": kind, "q": query, "hits": hits})
            print(f"{pool}: {len(hits):4d} hits  {query}", flush=True)
    # The walk is online only to fetch metadata; it is replayed offline by `pick` and `--check`.
    cache = snapshot["meta"]

    def meta_for(name: str) -> dict[str, Any]:
        key = name.lower()
        if key not in cache:
            try:
                cache[key] = metadata(name)
            except LookupError:  # repository search refused it (404 or 422): rejected, recorded
                cache[key] = {"unavailable": True, "full_name": name, "id": -1}
        return dict(cache[key])

    taken: set[Any] = set()
    for pool in POOL_ORDER:
        examined = walk(snapshot, pool, taken, meta_for)
        accepted = [r for r in examined if r["result"] == "accepted"]
        print(f"{pool}: examined {len(examined)}, accepted {len(accepted)}", flush=True)
        for record in accepted:
            full = record["meta"]["full_name"]
            snapshot["shas"][full.lower()] = head_sha(full, record["meta"]["default_branch"])
    dump(SNAPSHOT, snapshot)
    return 0


def engine_diff() -> list[str]:
    """Engine files that differ from the frozen engine commit (working tree included)."""
    done = subprocess.run(
        ["git", "diff", "--name-only", ENGINE_COMMIT, "--", *ENGINE_PATHS],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    if done.returncode != 0:
        raise SystemExit(f"git diff against the engine commit failed: {done.stderr.strip()}")
    return sorted(set(done.stdout.split()) - ENGINE_MAY_CHANGE)


#: What M5-B promised not to change: rule and detector logic and data (goal item 1, "Rules. Rule
#: logic is unchanged"). The digest of the whole pack cannot say so any more (it also covers the
#: walker, parsers and engine, which M5-B changes on purpose).
RULE_LOGIC_PATHS = (
    "src/svalinn/rules/python_rules.py", "src/svalinn/rules/config_rules.py",
    "src/svalinn/rules/r1_coverage.py", "src/svalinn/rules/bandit_runner.py",
    "src/svalinn/rules/lockfiles.py", "src/svalinn/rules/suppress.py",
    "src/svalinn/rules/common.py", "src/svalinn/rules/maturity.py",
    "src/svalinn/rules/maturity.yaml", "src/svalinn/rules/semgrep",
    "src/svalinn/rules/bandit", "src/svalinn/detectors",
)  # fmt: skip


def rule_logic_diff() -> list[str]:
    """Rule and detector files that differ from the frozen M4 engine commit (working tree
    included). ``maturity.yaml`` is the one file Phase 3 could change; it did not."""
    done = subprocess.run(
        ["git", "diff", "--name-only", ENGINE_COMMIT, "--", *RULE_LOGIC_PATHS],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    if done.returncode != 0:
        raise SystemExit(f"git diff against the engine commit failed: {done.stderr.strip()}")
    return sorted(done.stdout.split())


def git_is_ancestor(commit: str) -> bool:
    done = subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit, "HEAD"],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    return done.returncode == 0


def current_digest() -> str:
    sys.path.insert(0, str(ROOT / "src"))
    from svalinn.rules.pack import rule_pack_digest

    return rule_pack_digest()


def cmd_pick(image_id: str) -> int:
    changed = engine_diff()
    if changed:
        print(f"the engine differs from the frozen commit: {changed}", file=sys.stderr)
        return 2
    if current_digest() != ENGINE_DIGEST:
        print("the rule-pack digest of this tree is not the frozen one", file=sys.stderr)
        return 2
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        print(
            "pick needs --image-id sha256:<64 hex> (the locally built scanner image)",
            file=sys.stderr,
        )
        return 2
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))  # parse-ok: our own snapshot
    manifest = build_manifest(snapshot, image_id)
    dump(MANIFEST, manifest)
    for pool, body in manifest["pools"].items():
        print(f"{pool}: {len(body['draw'])} repositories (scan first {body['scan_first']})")
    return 0


def cmd_check(online: bool) -> int:
    problems: list[str] = []
    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))  # parse-ok: our own snapshot
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))  # parse-ok: our own manifest
    if snapshot["seed"] != SEED or manifest["seed"] != SEED:
        problems.append("seed differs from the pre-registered seed")
    if manifest["snapshot_sha256"] != hashlib.sha256(SNAPSHOT.read_bytes()).hexdigest():  # parse-ok
        problems.append("manifest was built from a different snapshot")
    image_id = manifest.get("engine", {}).get("image_id", "")
    if manifest != build_manifest(snapshot, image_id):
        problems.append("manifest is not what procedure + seed + snapshot give")
    # The engine freeze was lifted by the M4 merge (FREEZE_LIFTED_AT): engine drift is expected
    # now, but the frozen commit the scans were made with must stay reachable.
    if not git_is_ancestor(ENGINE_COMMIT):
        problems.append("the frozen engine commit is not an ancestor of HEAD")
    if not git_is_ancestor(FREEZE_LIFTED_AT):
        problems.append("the commit that lifted the engine freeze is not an ancestor of HEAD")
    text = PREREG.read_text(encoding="utf-8")  # parse-ok: our own document
    for needle in (SEED, ENGINE_COMMIT, ENGINE_DIGEST, RESOLVER_HASH):
        if needle not in text:
            problems.append(f"PREREGISTRATION.md does not state {needle[:16]}...")
    for pool, entries in QUERIES.items():
        for _kind, query in entries:
            if query not in text:
                problems.append(f"PREREGISTRATION.md does not list the {pool} query: {query}")
    # Repositories recorded anywhere in this repository must be on the exclusion list, except the
    # held-out ones themselves (later documents will name them).
    held_out = {r["name"].lower() for b in manifest["pools"].values() for r in b["draw"]}
    recorded = set(recorded_repositories()) - held_out
    snap_excl = {e["name"] for e in snapshot["exclusions"]}
    if recorded - snap_excl:
        problems.append(
            f"recorded repositories missing from the exclusion list: {sorted(recorded - snap_excl)}"
        )
    excluded_ids = {e["id"] for e in snapshot["exclusions"] if e.get("id") is not None}
    seen: set[Any] = set()
    for body in manifest["pools"].values():
        for repo in body["draw"]:
            if repo["name"].lower() in snap_excl or repo["id"] in excluded_ids:
                problems.append(f"{repo['name']} is an excluded repository")
            if repo["id"] in seen:
                problems.append(f"{repo['name']} appears in two pools")
            seen.add(repo["id"])
            if not re.fullmatch(r"[0-9a-f]{40}", repo["sha"]):
                problems.append(f"{repo['name']}: bad SHA")
            if online:
                done = subprocess.run(
                    ["git", "ls-remote", repo["url"], "HEAD"], capture_output=True, text=True, timeout=60, check=False
                )  # fmt: skip
                if done.returncode != 0:
                    problems.append(f"{repo['name']}: ls-remote failed")
    total = sum(len(b["draw"]) for b in manifest["pools"].values())
    for problem in problems:
        print(f"CHECK FAILED: {problem}")
    if problems:
        return 1
    print(
        f"eval_corpus --check: OK ({total} repositories, disjoint from {len(snap_excl)} recorded ones)"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("command", nargs="?", choices=["collect", "pick"])
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--image-id", default="", help="with pick: the scanner image ID to freeze")
    parser.add_argument(
        "--online", action="store_true", help="with --check: git ls-remote every repository"
    )
    args = parser.parse_args()
    if args.check:
        return cmd_check(args.online)
    if args.command == "collect":
        return cmd_collect()
    if args.command == "pick":
        return cmd_pick(args.image_id)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
