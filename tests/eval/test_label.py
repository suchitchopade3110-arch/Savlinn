"""G3: the labelling kit. Status and severity are hidden, earlier labels are hidden on a relabel,
the 30% draw is seeded, a relabel before day 14 is refused, held-out code cannot drive the terminal,
and every label comes from an interactive answer. Each control is guarded by a test that fails when
the control is removed (``pytest tests/eval --meta``)."""

from __future__ import annotations

import csv
import hashlib
import json
import math
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import label
import pytest

ROOT = Path(__file__).resolve().parents[2]
SEV, STATUS, MSG = "SEV-TOKEN-ERROR", "STATUS-TOKEN-LIKELY", "MSG-TOKEN-FIXTEXT"
T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def item(n: int, rule: str = "S2", **extra: Any) -> dict[str, Any]:
    return {
        "id": f"{rule.lower()}{n:03d}",
        "rule": rule,
        "repo": f"owner{n}/repo{n}",
        "sha": "a" * 40,
        "url": f"https://git.example.invalid/owner{n}/repo{n}/blob/{'a' * 40}/app.py#L3",
        "path": "app.py",
        "line": 3,
        "end_line": 3,
        "context_first": 1,
        "context": ["import x", "", f"m = load(trust_remote_code=True)  # {n}", "print(m)"],
        **extra,
    }


def write_items(path: Path, items: Iterable[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(i) + "\n" for i in items), encoding="utf-8")


@pytest.fixture
def paths(tmp_path: Path) -> label.Paths:
    (tmp_path / "labels").mkdir()
    rubric = (ROOT / "eval" / "rubric.yaml").read_text(encoding="utf-8")
    (tmp_path / "rubric.yaml").write_text(rubric, encoding="utf-8")
    return label.Paths(
        tmp_path / "items.jsonl",
        tmp_path / "detector-items.jsonl",
        tmp_path / "rubric.yaml",
        tmp_path / "labels",
    )


class Script:
    """Scripted terminal: answers are consumed in order; everything printed is kept."""

    def __init__(self, answers: list[str]) -> None:
        self.answers = list(answers)
        self.out: list[str] = []

    def input_fn(self, prompt: str) -> str:
        self.out.append(prompt)
        if not self.answers:
            raise AssertionError(f"the tool asked for more input than scripted: {prompt!r}")
        return self.answers.pop(0)

    @property
    def text(self) -> str:
        return "\n".join(self.out)


def session(
    paths: label.Paths, script: Script, now: Callable[[], datetime] = lambda: T0, tty: bool = True
) -> label.Session:
    return label.Session(paths, script.input_fn, script.out.append, now, lambda: tty)


# S2 has two strict questions: y y, lenient y, no note, Enter to save
SAVE_YES = ["y", "y", "y", "", ""]


def read(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def label_all(paths: label.Paths, n: int, at: datetime = T0) -> None:
    script = Script(SAVE_YES * n)
    label.run(session(paths, script, now=lambda: at), label.ROUND1)


# ---- blindness ------------------------------------------------------------------------------------


@pytest.mark.control("label.visible_fields", disabled=lambda raw, allowed: raw)
def test_severity_status_and_message_never_reach_the_screen(paths: label.Paths) -> None:
    write_items(
        paths.items, [item(1, severity=SEV, status=STATUS, message=MSG, confidence="HIGH-CONF")]
    )
    script = Script(SAVE_YES)
    label.run(session(paths, script), label.ROUND1)
    for token in (SEV, STATUS, MSG, "HIGH-CONF"):
        assert token not in script.text
    assert "load(trust_remote_code=True)" in script.text  # the code itself is shown
    assert "git.example.invalid/owner1/repo1/blob/" in script.text  # and the link at the pinned SHA


@pytest.mark.control("label.visible_fields", disabled=lambda raw, allowed: raw)
def test_the_detector_verdict_is_hidden(paths: label.Paths) -> None:
    cell = {
        "id": "c1", "repo": "o/r", "sha": "b" * 40, "url": "https://git.example.invalid/o/r/tree/" + "b" * 40,
        "capability": "rag", "search_hits": ["a.py:3  import chromadb"],
        "evidence_for": ["DETECTOR-SIGNAL-TOKEN a.py:3"], "unparsed": 7, "loaders": ["LOADER-TOKEN"],
        "verdict": "VERDICT-TOKEN-NOT-DETECTED", "status": STATUS,
    }  # fmt: skip
    write_items(paths.detector_items, [cell])
    script = Script(["p", "", ""])
    label.run(session(paths, script), label.DETECTORS)
    for token in (
        "VERDICT-TOKEN",
        STATUS,
        "DETECTOR-SIGNAL-TOKEN",
        "LOADER-TOKEN",
        "parser could not read",
    ):
        assert token not in script.text
    assert "a.py:3  import chromadb" in script.text  # the independent search hits are what is shown
    assert read(paths.labels / "detectors.csv")[0]["answer"] == "present"


@pytest.mark.control("label.earlier_visible", disabled=lambda round_name, earlier: earlier)
def test_a_relabel_hides_every_earlier_label(paths: label.Paths) -> None:
    items = [item(n) for n in range(1, 11)]
    write_items(paths.items, items)
    # round 1 with a distinctive note on every item
    first = Script(["y", "y", "y", "FIRST-ROUND-NOTE", ""] * 10)
    label.run(session(paths, first), label.ROUND1)
    assert all("FIRST-ROUND-NOTE" in r["note"] for r in read(paths.labels / "round1.csv"))
    sample = label.relabel_sample(items)
    later = T0 + timedelta(days=14)
    second = Script(
        ["n", "n", "", ""] * len(sample)
    )  # Q1 no -> lenient n -> no note -> Enter to save
    label.run(session(paths, second, now=lambda: later), label.ROUND2)
    assert "FIRST-ROUND-NOTE" not in second.text
    assert "earlier label" not in second.text
    assert len(read(paths.labels / "round2.csv")) == len(sample)


# ---- seeding --------------------------------------------------------------------------------------


@pytest.mark.control(
    "label.seeded_key", disabled=lambda *parts: __import__("random").random().hex()
)
def test_the_30_percent_draw_and_the_order_are_seeded() -> None:
    items = (
        [item(n, "S2") for n in range(1, 24)]
        + [item(n, "S4") for n in range(1, 21)]
        + [item(n, "S1a") for n in range(1, 22)]
    )
    first, second = label.relabel_sample(items), label.relabel_sample(list(reversed(items)))
    assert sorted(i["id"] for i in first) == sorted(i["id"] for i in second)
    assert [i["id"] for i in label.order_items(items, "round1")] == [
        i["id"] for i in label.order_items(reversed(items), "round1")
    ]
    # an independent re-implementation of the documented draw: ceil(0.30 n) per rule, smallest key first
    expected: set[str] = set()
    for rule in ("S1a", "S2", "S4"):
        group = [i for i in items if i["rule"] == rule]
        keys = sorted(
            group,
            key=lambda i: hashlib.sha256(
                f"{label.SEED}:relabel:{rule}:{i['id']}".encode()
            ).hexdigest(),
        )
        expected |= {i["id"] for i in keys[: math.ceil(0.30 * len(group))]}
    assert {i["id"] for i in first} == expected


def test_the_draw_is_stratified_and_about_30_percent() -> None:
    items = [item(n, "S2") for n in range(1, 24)] + [item(n, "S4") for n in range(1, 21)]
    sample = label.relabel_sample(items)
    assert sum(1 for i in sample if i["rule"] == "S2") == math.ceil(0.30 * 23)
    assert sum(1 for i in sample if i["rule"] == "S4") == math.ceil(0.30 * 20)


def test_a_different_seed_would_draw_differently(monkeypatch: pytest.MonkeyPatch) -> None:
    items = [item(n) for n in range(1, 41)]
    base = {i["id"] for i in label.relabel_sample(items)}
    monkeypatch.setattr(label, "SEED", "another-seed")
    assert {i["id"] for i in label.relabel_sample(items)} != base


# ---- the 14-day rule ------------------------------------------------------------------------------


@pytest.mark.control("label.check_relabel_allowed", disabled=lambda rows, now: now)
def test_a_relabel_before_day_14_is_refused(paths: label.Paths) -> None:
    write_items(paths.items, [item(n) for n in range(1, 6)])
    label_all(paths, 5, at=T0)
    last = max(label.parse_ts(r["timestamp_utc"]) for r in read(paths.labels / "round1.csv"))
    script = Script([])
    with pytest.raises(label.RelabelTooEarly) as err:
        label.run(
            session(paths, script, now=lambda: last + timedelta(days=14) - timedelta(seconds=1)),
            label.ROUND2,
        )
    assert (last + timedelta(days=14)).isoformat(timespec="seconds") in str(err.value)
    assert not (paths.labels / "round2.csv").exists()
    assert script.out == []  # refused before anything was shown


def test_a_relabel_at_day_14_is_allowed(paths: label.Paths) -> None:
    write_items(paths.items, [item(n) for n in range(1, 6)])
    label_all(paths, 5, at=T0)
    last = max(label.parse_ts(r["timestamp_utc"]) for r in read(paths.labels / "round1.csv"))
    assert label.check_relabel_allowed(
        read(paths.labels / "round1.csv"), last + timedelta(days=14)
    ) == last + timedelta(days=14)


def test_a_relabel_needs_a_complete_round_1(paths: label.Paths) -> None:
    write_items(paths.items, [item(n) for n in range(1, 6)])
    with pytest.raises(label.Quit):  # two items saved, then the labeller quits
        label.run(session(paths, Script(SAVE_YES * 2 + ["q"])), label.ROUND1)
    with pytest.raises(label.LabelError, match="round 1 is not complete"):
        label.run(session(paths, Script([]), now=lambda: T0 + timedelta(days=30)), label.ROUND2)


# ---- untrusted text and provenance ----------------------------------------------------------------


@pytest.mark.control("label.sanitize", disabled=lambda text: text)
def test_held_out_code_cannot_drive_the_terminal(paths: label.Paths) -> None:
    hostile = item(1)
    hostile["context"] = ["\x1b[2J\x1b]0;pwned\x07evil", "‮evil-reversed", "a\rb", "\x9b31m"]
    write_items(paths.items, [hostile])
    script = Script(SAVE_YES)
    label.run(session(paths, script), label.ROUND1)
    shown = script.text
    for bad in ("\x1b", "\x07", "\r", "\x9b", "‮"):
        assert bad not in shown
    assert "\\x1b" in shown and "\\u202e" in shown


@pytest.mark.control("label.require_interactive", disabled=lambda s: None)
def test_piped_or_scripted_input_is_refused(paths: label.Paths) -> None:
    write_items(paths.items, [item(1)])
    with pytest.raises(label.LabelError, match="typed by a person"):
        label.run(session(paths, Script(SAVE_YES), tty=False), label.ROUND1)
    assert not (paths.labels / "round1.csv").exists()


def test_a_label_row_carries_the_answers_the_person_typed(paths: label.Paths) -> None:
    write_items(paths.items, [item(1), item(2)])
    first = label.order_items([item(1), item(2)], label.ROUND1)[0]["id"]
    script = Script(
        ["y", "n", "n", "a note", "", "n", "y", "", ""]
    )  # item A: y,n -> lenient n; item B: n -> lenient y
    label.run(session(paths, script), label.ROUND1)
    rows = {r["item_id"]: r for r in read(paths.labels / "round1.csv")}
    a, b = rows[first], rows[next(i for i in rows if i != first)]
    assert (a["a1"], a["a2"], a["lenient"], a["strict_tp"], a["acceptable"], a["note"]) == (
        "yes",
        "no",
        "no",
        "no",
        "no",
        "a note",
    )
    assert (b["a1"], b["a2"], b["lenient"], b["strict_tp"], b["acceptable"]) == (
        "no",
        "-",
        "yes",
        "no",
        "yes",
    )
    assert a["round"] == "round1" and a["timestamp_utc"] == T0.isoformat(timespec="seconds")
    # The row records whatever version the rubric file carries (draft-1 before Suchit's approval).
    rubric_text = (ROOT / "eval" / "rubric.yaml").read_text(encoding="utf-8")
    version = next(
        line.split(":", 1)[1].split("#", 1)[0].strip()
        for line in rubric_text.splitlines()
        if line.startswith("rubric_version:")
    )
    assert a["rubric_version"] == version and len(a["tool_sha"]) == 12


def test_a_strict_true_positive_needs_every_question_yes(paths: label.Paths) -> None:
    write_items(paths.items, [item(1)])
    label.run(session(paths, Script(["y", "y", "n", "", ""])), label.ROUND1)
    row = read(paths.labels / "round1.csv")[0]
    assert (row["strict_tp"], row["lenient"], row["acceptable"]) == (
        "yes",
        "no",
        "yes",
    )  # strict TP is acceptable


def test_quitting_saves_only_confirmed_items_and_the_next_run_resumes(paths: label.Paths) -> None:
    write_items(paths.items, [item(n) for n in range(1, 5)])
    with pytest.raises(label.Quit):
        label.run(session(paths, Script(SAVE_YES * 2 + ["y", "q"])), label.ROUND1)
    assert len(read(paths.labels / "round1.csv")) == 2  # the half-answered third item was not saved
    label.run(session(paths, Script(SAVE_YES * 2)), label.ROUND1)
    rows = read(paths.labels / "round1.csv")
    assert len(rows) == 4 and len({r["item_id"] for r in rows}) == 4


def test_redo_discards_the_first_answers(paths: label.Paths) -> None:
    write_items(paths.items, [item(1)])
    label.run(session(paths, Script(["y", "y", "y", "", "r", "n", "n", "", ""])), label.ROUND1)
    rows = read(paths.labels / "round1.csv")
    assert len(rows) == 1 and rows[0]["a1"] == "no"


def test_unknown_answers_are_asked_again(paths: label.Paths) -> None:
    write_items(paths.items, [item(1)])
    script = Script(["maybe", "y", "y", "y", "", ""])
    label.run(session(paths, script), label.ROUND1)
    assert "please answer one of" in script.text
    assert read(paths.labels / "round1.csv")[0]["a1"] == "yes"


def test_the_order_is_seeded_not_file_order(paths: label.Paths) -> None:
    items = [item(n) for n in range(1, 30)]
    write_items(paths.items, items)
    shown = label.order_items(items, label.ROUND1)
    assert [i["id"] for i in shown] != [i["id"] for i in items]
    assert [i["id"] for i in shown] == [
        i["id"] for i in label.order_items(reversed(items), label.ROUND1)
    ]
    assert [i["id"] for i in shown] != [i["id"] for i in label.order_items(items, "detectors")]


def test_the_tool_has_no_import_mode() -> None:
    source = (ROOT / "scripts" / "label.py").read_text(encoding="utf-8")
    assert "--import" not in source and "--answers" not in source and "--from-csv" not in source
    assert source.count("append_row(") == 3  # the definition and the two interactive call sites
