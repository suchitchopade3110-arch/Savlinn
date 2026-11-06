"""G1: the pick is a pure function of procedure + seed + snapshot; the corpus is disjoint from the
recorded repositories; the check catches a tampered manifest."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import eval_corpus as ec
import pytest


def meta(name: str, rid: int, **over: Any) -> dict[str, Any]:
    base = {
        "full_name": name, "id": rid, "language": "Python", "stars": 50, "size_kb": 500,
        "fork": False, "archived": False, "disabled": False, "private": False,
        "is_template": False, "default_branch": "main", "pushed_at": "2026-01-01T00:00:00Z",
    }  # fmt: skip
    return {**base, **over}


def snapshot(n: int = 45) -> dict[str, Any]:
    names = [f"org{i}/repo{i}" for i in range(n)]
    hits = lambda sel: [{"repo": names[i], "repo_id": 1000 + i, "path": "x"} for i in sel]  # noqa: E731
    return {
        "schema": "svalinn.eval-snapshot/v1",
        "collected_utc": "2026-11-05T00:00:00+00:00",
        "seed": ec.SEED,
        "queries": {
            "S2": [{"kind": "code", "q": "q", "hits": hits(range(0, 40))}],
            "S4": [{"kind": "code", "q": "q", "hits": hits(range(10, 45))}],  # overlaps S2
            "S1a": [{"kind": "code", "q": "q", "hits": hits(range(20, 45))}],
            "G": [{"kind": "repo", "q": "q", "hits": hits(range(0, 45))}],
        },
        "exclusions": [
            {"name": "org3/repo3", "id": 1003, "source": "x"},
            {
                "name": "Renamed/Old",
                "id": 1007,
                "source": "x",
            },  # excluded by id: the repo was renamed
        ],
        "meta": {
            names[i].lower(): meta(
                names[i],
                1000 + i,
                **({"language": "Go"} if i == 5 else {}),
                **({"stars": 1} if i == 6 else {}),
                **({"fork": True} if i == 8 else {}),
            )
            for i in range(n)
        },
        "shas": {names[i].lower(): f"{i:040x}" for i in range(n)},
    }


@pytest.fixture
def snap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    data = snapshot()
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(ec, "SNAPSHOT", path)
    return data


def test_the_pick_does_not_depend_on_the_order_of_the_hits(snap: dict[str, Any]) -> None:
    a = ec.build_manifest(snap)
    shuffled = copy.deepcopy(snap)
    for entries in shuffled["queries"].values():
        entries[0]["hits"].reverse()
    assert ec.build_manifest(shuffled)["pools"] == a["pools"]


def test_excluded_filtered_and_duplicate_repositories_never_enter(snap: dict[str, Any]) -> None:
    pools = ec.build_manifest(snap)["pools"]
    names = [r["name"] for p in pools.values() for r in p["draw"]]
    assert "org3/repo3" not in names  # excluded by name and id
    assert "org7/repo7" not in names  # excluded by id only (renamed)
    assert "org5/repo5" not in names  # language
    assert "org6/repo6" not in names  # stars
    assert "org8/repo8" not in names  # fork
    assert len(names) == len(set(names))  # a repository is in one pool only


def test_the_draw_follows_the_documented_seeded_order(snap: dict[str, Any]) -> None:
    import hashlib

    draw = [r["name"] for r in ec.build_manifest(snap)["pools"]["S2"]["draw"]]
    keys = [hashlib.sha256(f"{ec.SEED}:S2:{n.lower()}".encode()).hexdigest() for n in draw]
    assert keys == sorted(keys)


def test_a_different_seed_picks_differently(
    snap: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    base = [r["name"] for r in ec.build_manifest(snap)["pools"]["S2"]["draw"]]
    monkeypatch.setattr(ec, "SEED", "another-seed")
    assert [r["name"] for r in ec.build_manifest(snap)["pools"]["S2"]["draw"]] != base


def test_the_replay_needs_metadata_for_every_examined_repository(snap: dict[str, Any]) -> None:
    snap["meta"].clear()
    with pytest.raises(SystemExit, match="no metadata"):
        ec.build_manifest(snap)


def test_the_recorded_repositories_include_every_repository_the_project_names() -> None:
    recorded = ec.recorded_repositories()
    for name in (
        "scrapy/scrapy",
        "langchain-ai/langchain",
        "run-llama/llama_index",
        "huggingface/transformers",
        "pallets/flask",
        "mem0ai/mem0",
        "vercel/ai-chatbot",
        "anthropics/anthropic-quickstarts",
        "assafelovic/gpt-researcher",
    ):
        assert name in recorded


def test_the_committed_manifest_is_what_the_procedure_gives() -> None:
    root = Path(__file__).resolve().parents[2] / "eval"
    if not (root / "manifest.json").exists():
        pytest.skip("manifest is frozen later in Phase 1")
    assert ec.cmd_check(False) == 0
