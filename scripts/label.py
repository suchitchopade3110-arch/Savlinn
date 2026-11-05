"""The M4 labelling tool. Suchit runs it locally; the builder never does.

    python scripts/label.py                     # round 1: every rule finding, one at a time
    python scripts/label.py --round detectors   # the detector round (separate rubric)
    python scripts/label.py --relabel           # round 2: blind relabel of a seeded 30%
    python scripts/label.py --status            # progress only; asks nothing

What it guarantees (each is a named function so a test can remove it and watch the test fail):

* `visible_fields`: Svalinn's severity, status and message never reach the screen. An item shows
  only the rule's question, the file, the code around the flagged lines and a link at the pinned SHA.
* `earlier_visible`: during a relabel no earlier label is shown.
* `seeded_key`: the order of items and the 30% relabel draw are a function of a fixed seed.
* `check_relabel_allowed`: a relabel before (last round-1 timestamp + 14 days) is refused.
* `sanitize`: code from a held-out repository is untrusted text; control characters, ANSI escapes
  and bidirectional overrides are shown as visible escapes, never interpreted by the terminal.
* Every label row is written by this tool from an interactive answer: it refuses piped input.
  There is no import mode.

Answers are `y` / `n` for rule rubrics and `p` / `a` / `u` (present / absent / unsure) for the
detector round. `q` quits (nothing half-answered is saved); progress is saved after every item and
the next run continues where this one stopped. After each item, Enter saves and `r` redoes it.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from eval_common import seeded_key

ROOT = Path(__file__).resolve().parents[1]
SEED = "svalinn-m4-2026-11-05"
ROUND1, DETECTORS, ROUND2 = "round1", "detectors", "round2"
RELABEL_DAYS = 14
RELABEL_FRACTION = 0.30
#: What an item may carry into the labelling view. Anything else (severity, status, message,
#: confidence, polarity, ...) is dropped by `visible_fields`.
RULE_ITEM_FIELDS = frozenset(
    {"id", "rule", "repo", "sha", "url", "path", "line", "end_line", "context_first", "context"}
)
DETECTOR_ITEM_FIELDS = frozenset(
    {"id", "repo", "sha", "url", "capability", "evidence_for", "search_hits", "unparsed", "loaders"}
)
RULE_COLUMNS = [
    "item_id", "round", "timestamp_utc", "rubric_version", "rule",
    "a1", "a2", "a3", "lenient", "strict_tp", "acceptable", "note", "tool_sha",
]  # fmt: skip
DETECTOR_COLUMNS = [
    "item_id", "round", "timestamp_utc", "rubric_version", "repo", "capability", "answer", "note", "tool_sha",
]  # fmt: skip


class LabelError(Exception):
    """A refusal the labeller should read (bad input file, too early, not a terminal)."""


class RelabelTooEarly(LabelError):
    pass


# ---- controls (each one is guarded by a test that fails when it is removed) -----------------------


def visible_fields(raw: dict[str, Any], allowed: frozenset[str]) -> dict[str, Any]:
    """Only the whitelisted fields of an item. Svalinn's severity and status are never among them."""
    return {key: value for key, value in raw.items() if key in allowed}


def earlier_visible(round_name: str, earlier: dict[str, str] | None) -> dict[str, str] | None:
    """The earlier label shown next to an item: never one, in any round (blind relabel)."""
    return None


_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f؜​-‏‪-‮⁦-⁩﻿]")


def sanitize(text: str) -> str:
    """Show control characters, ANSI escapes and bidi overrides as visible escapes."""

    def visible(match: re.Match[str]) -> str:
        code = ord(match.group())
        return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"

    return _UNSAFE.sub(visible, text)


def require_interactive(session: Session) -> None:
    """Labels are typed by a person: refuse piped or scripted input (there is no import mode)."""
    if not session.is_tty():
        raise LabelError("labels are typed by a person: this tool refuses piped or scripted input")


def check_relabel_allowed(round1_rows: list[dict[str, str]], now: datetime) -> datetime:
    """Refuse a relabel before the last round-1 timestamp + 14 days. Returns that earliest date."""
    if not round1_rows:
        raise LabelError("there is no round-1 file: label first")
    last = max(parse_ts(row["timestamp_utc"]) for row in round1_rows)
    earliest = last + timedelta(days=RELABEL_DAYS)
    if now < earliest:
        raise RelabelTooEarly(
            f"the relabel must be at least {RELABEL_DAYS} days after round 1 ended "
            f"({last.isoformat(timespec='seconds')}); the earliest date is "
            f"{earliest.isoformat(timespec='seconds')}"
        )
    return earliest


# ---- pure helpers ---------------------------------------------------------------------------------


def parse_ts(text: str) -> datetime:
    value = datetime.fromisoformat(text)
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def order_items(items: Iterable[dict[str, Any]], round_name: str) -> list[dict[str, Any]]:
    """Seeded random order: a fixed function of (seed, round, item id)."""
    return sorted(items, key=lambda it: seeded_key(SEED, "order", round_name, str(it["id"])))


def relabel_sample(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The seeded 30% to relabel, stratified by rule: ceil(0.30 x n) per rule."""
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        by_rule.setdefault(str(item["rule"]), []).append(item)
    chosen: list[dict[str, Any]] = []
    for rule, group in sorted(by_rule.items()):
        group = sorted(group, key=lambda it: seeded_key(SEED, "relabel", rule, str(it["id"])))
        chosen.extend(group[: math.ceil(RELABEL_FRACTION * len(group))])
    return chosen


def strict_outcome(answers: list[str]) -> bool:
    return bool(answers) and all(a == "yes" for a in answers)


def tool_sha() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()[:12]  # parse-ok: this script


# ---- files ----------------------------------------------------------------------------------------


@dataclass
class Paths:
    items: Path
    detector_items: Path
    rubric: Path
    labels: Path

    @classmethod
    def default(cls) -> Paths:
        return cls(
            ROOT / "eval" / "items" / "items.jsonl",
            ROOT / "eval" / "items" / "detector-items.jsonl",
            ROOT / "eval" / "rubric.yaml",
            ROOT / "eval" / "labels",
        )


def load_jsonl(path: Path, allowed: frozenset[str]) -> list[dict[str, Any]]:
    if not path.is_file():
        raise LabelError(f"missing items file: {path}")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):  # parse-ok
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LabelError(f"{path}:{number}: not JSON ({exc})") from None
        item = visible_fields(raw, allowed)
        if "id" not in item or item["id"] in seen:
            raise LabelError(f"{path}:{number}: missing or duplicate item id")
        seen.add(str(item["id"]))
        out.append(item)
    return out


def load_rubric(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))  # parse-ok: our own rubric
    if not isinstance(data, dict) or data.get("schema") != "svalinn.eval-rubric/v1":
        raise LabelError(f"{path}: not a svalinn.eval-rubric/v1 file")
    return data  # type: ignore[no-any-return]


def read_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def append_row(path: Path, columns: list[str], row: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    new = not path.is_file() or path.stat().st_size == 0
    with path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n")
        if new:
            writer.writeheader()
        writer.writerow(row)
        handle.flush()
        os.fsync(handle.fileno())


# ---- display --------------------------------------------------------------------------------------


def render_rule_item(item: dict[str, Any], position: str, title: str = "") -> str:
    lines = [
        f"\n=== {position}  rule {item.get('rule', '?')}{': ' + title if title else ''}  ===",
        f"repo : {sanitize(str(item.get('repo', '')))}",
    ]
    for key in sorted(item):
        if key in {"id", "rule", "repo", "context", "context_first", "end_line"}:
            continue
        lines.append(f"{key:5s}: {sanitize(str(item[key]))}")
    first = int(item.get("context_first", 1))
    start, end = int(item.get("line", 0)), int(item.get("end_line", item.get("line", 0)))
    lines.append("code :")
    for offset, text in enumerate(item.get("context", [])):
        number = first + offset
        mark = ">>" if start <= number <= max(start, end) else "  "
        lines.append(f"  {mark} {number:5d}  {sanitize(str(text))[:200]}")
    return "\n".join(lines)


def render_detector_item(item: dict[str, Any], rubric: dict[str, Any], position: str) -> str:
    detectors = rubric["detectors"]
    capability = str(item["capability"])
    lines = [
        f"\n=== {position}  capability: {capability}  ===",
        f"repo : {sanitize(str(item.get('repo', '')))}",
        f"link : {sanitize(str(item.get('url', '')))}",
        f"scope: {' '.join(str(detectors['scope']).split())}",
        f"means: {' '.join(str(detectors['capabilities'][capability]).split())}",
        "signals found by a static search (file:line  text):",
    ]
    for hit in item.get("evidence_for", []):
        lines.append(f"  {sanitize(str(hit))[:200]}")
    if not item.get("evidence_for"):
        lines.append("  (none)")
    lines.append("other search hits for related terms (file:line  text):")
    for hit in item.get("search_hits", []):
        lines.append(f"  {sanitize(str(hit))[:200]}")
    if not item.get("search_hits"):
        lines.append("  (none)")
    shown = {
        "id",
        "repo",
        "url",
        "capability",
        "evidence_for",
        "search_hits",
        "unparsed",
        "loaders",
        "sha",
    }
    for key in sorted(set(item) - shown):  # nothing else is whitelisted: this prints nothing
        lines.append(f"{key}: {sanitize(str(item[key]))}")
    lines.append(
        f"paths a parser could not read: {item.get('unparsed', 0)}; dynamic loaders: {item.get('loaders') or 'none'}"
    )
    return "\n".join(lines)


# ---- the interactive loop -------------------------------------------------------------------------


@dataclass
class Session:
    paths: Paths
    input_fn: Callable[[str], str] = input
    output_fn: Callable[[str], None] = print
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    is_tty: Callable[[], bool] = lambda: sys.stdin.isatty()


class Quit(Exception):
    pass


def ask(session: Session, prompt: str, choices: dict[str, str]) -> str:
    while True:
        answer = session.input_fn(prompt).strip().lower()
        if answer == "q":
            raise Quit
        if answer in choices:
            return choices[answer]
        session.output_fn(f"  please answer one of: {', '.join(sorted(choices))} (q to quit)")


YES_NO = {"y": "yes", "yes": "yes", "n": "no", "no": "no"}
PRESENT = {"p": "present", "a": "absent", "u": "unsure"}


def ask_item_questions(session: Session, rule: str, rubric: dict[str, Any]) -> dict[str, str]:
    spec = rubric["rules"][rule]
    answers: dict[str, str] = {}
    skipped = False
    for number, question in enumerate(spec["strict"], 1):
        if skipped:
            answers[f"a{number}"] = "-"
            continue
        session.output_fn(f"\nQ{number}. {' '.join(str(question['text']).split())}")
        answers[f"a{number}"] = ask(session, "   y/n > ", YES_NO)
        skipped = answers[f"a{number}"] == "no"
    session.output_fn(
        f"\nQ{len(spec['strict']) + 1}. {' '.join(str(spec['lenient']['text']).split())}"
    )
    answers["lenient"] = ask(session, "   y/n > ", YES_NO)
    return answers


def confirm(session: Session) -> bool:
    return session.input_fn("Enter = save, r = redo this item > ").strip().lower() != "r"


def run_rule_round(
    session: Session,
    round_name: str,
    items: list[dict[str, Any]],
    rubric: dict[str, Any],
    done: set[str],
    earlier: dict[str, dict[str, str]] | None = None,
) -> int:
    columns = RULE_COLUMNS
    path = session.paths.labels / f"{round_name}.csv"
    todo = [it for it in order_items(items, round_name) if str(it["id"]) not in done]
    total = len(items)
    saved = 0
    session.output_fn(
        f"{len(done)} of {total} items already labelled in {round_name}; {len(todo)} to go."
    )
    for index, item in enumerate(todo, len(done) + 1):
        while True:
            session.output_fn(
                render_rule_item(
                    item, f"{index} of {total}", str(rubric["rules"][str(item["rule"])]["title"])
                )
            )
            shown = earlier_visible(round_name, (earlier or {}).get(str(item["id"])))
            if shown is not None:  # never, by design: a relabel is blind
                session.output_fn(f"earlier label: {shown}")
            answers = ask_item_questions(session, str(item["rule"]), rubric)
            strict = [v for k, v in answers.items() if k.startswith("a") and v != "-"]
            session.output_fn(
                f"  strict: {'yes' if strict_outcome(strict) else 'no'}   lenient: {answers['lenient']}"
            )
            note = session.input_fn("Optional note (Enter for none) > ").strip()
            if confirm(session):
                break
        is_strict = strict_outcome(strict)
        row = {
            "item_id": str(item["id"]),
            "round": round_name,
            "timestamp_utc": session.now().isoformat(timespec="seconds"),
            "rubric_version": str(rubric["rubric_version"]),
            "rule": str(item["rule"]),
            "a1": answers.get("a1", ""),
            "a2": answers.get("a2", ""),
            "a3": answers.get("a3", ""),
            "lenient": answers["lenient"],
            "strict_tp": "yes" if is_strict else "no",
            "acceptable": "yes" if (is_strict or answers["lenient"] == "yes") else "no",
            "note": note,
            "tool_sha": tool_sha(),
        }
        append_row(path, columns, row)
        saved += 1
    return saved


def run_detector_round(
    session: Session, items: list[dict[str, Any]], rubric: dict[str, Any], done: set[str]
) -> int:
    path = session.paths.labels / f"{DETECTORS}.csv"
    todo = [it for it in order_items(items, DETECTORS) if str(it["id"]) not in done]
    total = len(items)
    saved = 0
    session.output_fn(f"{len(done)} of {total} cells already labelled; {len(todo)} to go.")
    for index, item in enumerate(todo, len(done) + 1):
        while True:
            session.output_fn(render_detector_item(item, rubric, f"{index} of {total}"))
            answer = ask(session, "present / absent / unsure  (p/a/u) > ", PRESENT)
            note = session.input_fn("Optional note (Enter for none) > ").strip()
            if confirm(session):
                break
        append_row(
            path,
            DETECTOR_COLUMNS,
            {
                "item_id": str(item["id"]),
                "round": DETECTORS,
                "timestamp_utc": session.now().isoformat(timespec="seconds"),
                "rubric_version": str(rubric["rubric_version"]),
                "repo": str(item["repo"]),
                "capability": str(item["capability"]),
                "answer": answer,
                "note": note,
                "tool_sha": tool_sha(),
            },
        )
        saved += 1
    return saved


def status_text(paths: Paths) -> str:
    out = []
    rule_items = load_jsonl(paths.items, RULE_ITEM_FIELDS) if paths.items.is_file() else []
    cells = (
        load_jsonl(paths.detector_items, DETECTOR_ITEM_FIELDS)
        if paths.detector_items.is_file()
        else []
    )
    r1 = read_rows(paths.labels / f"{ROUND1}.csv")
    out.append(f"round1   : {len(r1)} of {len(rule_items)} items labelled")
    out.append(
        f"detectors: {len(read_rows(paths.labels / f'{DETECTORS}.csv'))} of {len(cells)} cells labelled"
    )
    r2 = read_rows(paths.labels / f"{ROUND2}.csv")
    if r1 and len(r1) == len(rule_items):
        earliest = max(parse_ts(r["timestamp_utc"]) for r in r1) + timedelta(days=RELABEL_DAYS)
        out.append(
            f"relabel  : {len(r2)} of {len(relabel_sample(rule_items))} items; earliest date {earliest.isoformat(timespec='seconds')}"
        )
    return "\n".join(out)


def run(session: Session, round_name: str) -> int:
    paths = session.paths
    rubric = load_rubric(paths.rubric)
    require_interactive(session)
    labels = paths.labels
    if round_name == DETECTORS:
        cells = load_jsonl(paths.detector_items, DETECTOR_ITEM_FIELDS)
        done = {r["item_id"] for r in read_rows(labels / f"{DETECTORS}.csv")}
        saved = run_detector_round(session, cells, rubric, done)
        session.output_fn(f"\nSaved {saved} labels to {labels / (DETECTORS + '.csv')}.")
        return saved
    items = load_jsonl(paths.items, RULE_ITEM_FIELDS)
    if round_name == ROUND2:
        r1_rows = read_rows(labels / f"{ROUND1}.csv")
        r1_ids = {r["item_id"] for r in r1_rows}
        if r1_ids != {str(i["id"]) for i in items}:
            raise LabelError(
                "round 1 is not complete: every item needs its first label before a relabel"
            )
        earliest = check_relabel_allowed(r1_rows, session.now())
        session.output_fn(
            f"Relabel allowed (earliest date was {earliest.isoformat(timespec='seconds')}). Earlier labels are hidden."
        )
        items = relabel_sample(items)
    done = {r["item_id"] for r in read_rows(labels / f"{round_name}.csv")}
    earlier = (
        {r["item_id"]: r for r in read_rows(labels / f"{ROUND1}.csv")}
        if round_name == ROUND2
        else {}
    )
    saved = run_rule_round(session, round_name, items, rubric, done, earlier)
    session.output_fn(f"\nSaved {saved} labels to {labels / (round_name + '.csv')}.")
    return saved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--round", choices=[ROUND1, DETECTORS], default=ROUND1)
    parser.add_argument(
        "--relabel", action="store_true", help="round 2: blind relabel of the seeded 30%%"
    )
    parser.add_argument("--status", action="store_true")
    args = parser.parse_args(argv)
    paths = Paths.default()
    try:
        if args.status:
            print(status_text(paths))
            return 0
        run(Session(paths), ROUND2 if args.relabel else args.round)
        return 0
    except Quit:
        print("\nStopped. Everything you confirmed is saved; run the same command to continue.")
        return 0
    except KeyboardInterrupt:
        print("\nInterrupted. Everything you confirmed is saved.")
        return 130
    except LabelError as exc:
        print(f"label.py: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
