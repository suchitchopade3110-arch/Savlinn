#!/usr/bin/env python3
"""Model-labelled M4 evaluation (Suchit, 2026-11-28): packets, import, report.

Suchit chose to have Claude label the M4 items instead of labelling them himself, with no human
check. This script keeps that path **separate from the human one**:

* `packets` renders every item exactly as `scripts/label.py` shows it to a human (same visible-field
  allow-list, same renderers, same rubric questions): Svalinn's status and severity are never shown.
* `import` validates a model labeller's JSONL answers and writes `eval/model-labels/<round>.csv`
  with a `labeller` column. `eval/labels/` (human labels) is never written by this script.
* `report` computes the pre-registered metrics from those CSVs and writes
  `eval/model-labels/REPORT.md`, headed as a model-labelled, not human-verified evaluation.

Nothing here changes `src/svalinn/rules/maturity.yaml`: per Suchit, rules stay experimental.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import label
from eval_common import seeded_key

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "eval" / "items" / "items.jsonl"
DETECTOR_ITEMS = ROOT / "eval" / "items" / "detector-items.jsonl"
RUBRIC = ROOT / "eval" / "rubric.yaml"
OUT_DIR = ROOT / "eval" / "model-labels"
EVIDENCE_LISTS = ROOT / "eval" / "detectors" / "evidence-lists.json"
SCAN_SUMMARY = ROOT / "eval" / "scans" / "summary.json"
SEED = label.SEED

RULE_ROUNDS = {"model-round1", "model-check"}
DETECTOR_ROUNDS = {"model-detectors", "model-check-detectors"}
RULE_COLUMNS = [*label.RULE_COLUMNS, "labeller", "sources"]
DETECTOR_COLUMNS = [*label.DETECTOR_COLUMNS, "labeller", "sources"]


class ModelLabelError(Exception):
    pass


# ---- packets ---------------------------------------------------------------------------------------


def rule_questions(rule: str, rubric: dict[str, Any]) -> list[tuple[str, str]]:
    spec = rubric["rules"][rule]
    out = [(f"a{n}", " ".join(str(q["text"]).split())) for n, q in enumerate(spec["strict"], 1)]
    out.append(("lenient", " ".join(str(spec["lenient"]["text"]).split())))
    return out


def detector_sample(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Seeded 30% of detector cells, stratified by capability (same rule as the rule relabel)."""
    by_cap: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        by_cap.setdefault(str(item["capability"]), []).append(item)
    chosen: list[dict[str, Any]] = []
    for cap, group in sorted(by_cap.items()):
        group = sorted(group, key=lambda it: seeded_key(SEED, "model-check", cap, str(it["id"])))
        chosen.extend(group[: math.ceil(label.RELABEL_FRACTION * len(group))])
    return chosen


def cmd_packets(out: Path) -> int:
    rubric = label.load_rubric(RUBRIC)
    items = label.load_jsonl(ITEMS, label.RULE_ITEM_FIELDS)
    cells = label.load_jsonl(DETECTOR_ITEMS, label.DETECTOR_ITEM_FIELDS)
    out.mkdir(parents=True, exist_ok=True)
    for name, group in {
        "rules-S2-S1a": [i for i in items if i["rule"] in {"S2", "S1a"}],
        "rules-S4": [i for i in items if i["rule"] == "S4"],
        "check-rules": label.relabel_sample(items),
    }.items():
        chunks = []
        for n, item in enumerate(label.order_items(group, name), 1):
            title = str(rubric["rules"][item["rule"]].get("title", ""))
            text = label.render_rule_item(item, f"{n} of {len(group)}", title)
            qs = "\n".join(f"  {key}: {q}" for key, q in rule_questions(str(item["rule"]), rubric))
            chunks.append(f"{text}\nitem_id: {item['id']}\nquestions (answer yes/no):\n{qs}")
        (out / f"{name}.txt").write_text("\n".join(chunks) + "\n", encoding="utf-8")
    for name, group in {"detectors": cells, "check-detectors": detector_sample(cells)}.items():
        chunks = [
            label.render_detector_item(c, rubric, f"{n} of {len(group)}") + f"\nitem_id: {c['id']}"
            for n, c in enumerate(group, 1)
        ]
        (out / f"{name}.txt").write_text("\n".join(chunks) + "\n", encoding="utf-8")
    print(f"packets written to {out}")
    return 0


# ---- import ----------------------------------------------------------------------------------------


def _yes_no(value: object, where: str) -> str:
    text = str(value).strip().lower()
    if text not in {"yes", "no"}:
        raise ModelLabelError(f"{where}: expected yes/no, got {value!r}")
    return text


def rule_row(raw: dict[str, Any], item: dict[str, Any], rubric: dict[str, Any]) -> dict[str, str]:
    rule = str(item["rule"])
    n_strict = len(rubric["rules"][rule]["strict"])
    answers: dict[str, str] = {}
    skipped = False
    for n in range(1, n_strict + 1):
        key = f"a{n}"
        if skipped:
            answers[key] = "-"  # same skip rule as label.ask_item_questions
            continue
        answers[key] = _yes_no(raw.get(key), f"{item['id']}.{key}")
        skipped = answers[key] == "no"
    for n in range(n_strict + 1, 4):
        answers[f"a{n}"] = ""
    lenient = _yes_no(raw.get("lenient"), f"{item['id']}.lenient")
    strict = label.strict_outcome([answers[f"a{n}"] for n in range(1, n_strict + 1)])
    return {
        **answers,
        "lenient": lenient,
        "strict_tp": "yes" if strict else "no",
        "acceptable": "yes" if (strict or lenient == "yes") else "no",
    }


def cmd_import(round_name: str, labeller: str, answers_path: Path) -> int:
    rubric = label.load_rubric(RUBRIC)
    is_rule = round_name in RULE_ROUNDS
    items = label.load_jsonl(
        ITEMS if is_rule else DETECTOR_ITEMS,
        label.RULE_ITEM_FIELDS if is_rule else label.DETECTOR_ITEM_FIELDS,
    )
    by_id = {str(i["id"]): i for i in items}
    out_path = OUT_DIR / f"{round_name}.csv"
    done = {r["item_id"] for r in label.read_rows(out_path)} if out_path.is_file() else set()
    rows = []
    for number, line in enumerate(answers_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        raw = json.loads(line)
        item_id = str(raw.get("item_id", ""))
        if item_id not in by_id:
            raise ModelLabelError(f"{answers_path}:{number}: unknown item_id {item_id!r}")
        if item_id in done:
            raise ModelLabelError(f"{answers_path}:{number}: {item_id} already labelled")
        done.add(item_id)
        base = {
            "item_id": item_id,
            "round": round_name,
            "timestamp_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            "rubric_version": str(rubric.get("rubric_version", "")),
            "note": " ".join(str(raw.get("note", "")).split())[:500],
            "tool_sha": label.tool_sha(),
            "labeller": labeller,
            "sources": " ".join(str(s) for s in raw.get("sources", []))[:1000],
        }
        if is_rule:
            row = {**base, "rule": str(by_id[item_id]["rule"])}
            row.update(rule_row(raw, by_id[item_id], rubric))
        else:
            answer = str(raw.get("answer", "")).strip().lower()
            if answer not in {"present", "absent", "unsure"}:
                raise ModelLabelError(f"{item_id}: answer must be present/absent/unsure")
            cell = by_id[item_id]
            row = {**base, "repo": cell["repo"], "capability": cell["capability"], "answer": answer}
        rows.append(row)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    columns = RULE_COLUMNS if is_rule else DETECTOR_COLUMNS
    for row in rows:
        label.append_row(out_path, columns, row)
    print(f"{round_name}: imported {len(rows)} rows from {labeller}")
    return 0


# ---- report ----------------------------------------------------------------------------------------


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return (max(0.0, centre - half), min(1.0, centre + half))


def kappa_pabak(a: list[bool], b: list[bool]) -> tuple[float, float, float]:
    n = len(a)
    if n == 0:
        return (math.nan, math.nan, math.nan)
    po = sum(x == y for x, y in zip(a, b, strict=True)) / n
    pa, pb = sum(a) / n, sum(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    kappa = math.nan if pe == 1 else (po - pe) / (1 - pe)
    return (kappa, 2 * po - 1, po)


def _read(name: str) -> list[dict[str, str]]:
    path = OUT_DIR / f"{name}.csv"
    return label.read_rows(path) if path.is_file() else []


def build_report() -> tuple[str, dict[str, Any]]:
    r1 = _read("model-round1")
    check = _read("model-check")
    det = _read("model-detectors")
    det_check = _read("model-check-detectors")
    metrics: dict[str, Any] = {"rules": {}}
    lines = [
        "# M4 evaluation — MODEL-LABELLED, NOT HUMAN-VERIFIED",
        "",
        "> **Every label in this report was written by Claude models, not by a human.** Suchit chose",
        "> this on 2026-11-28 instead of labelling the items himself, with no human check. Claude",
        "> models also helped build the rules being measured, so these numbers are a model's",
        "> judgement of a model-built tool. They are published as **preliminary**. Per Suchit's",
        "> decision **no rule graduates on them**: every rule stays `experimental`. Human labels",
        "> (`eval/labels/`, `scripts/label.py`) remain the path to graduation.",
        "",
        f"Labellers: {', '.join(sorted({r['labeller'] for r in r1 + det}))}. "
        f"Agreement check: {', '.join(sorted({r['labeller'] for r in check + det_check})) or '—'}.",
        "",
        "## Precision per rule (pre-registered bars shown for reference only)",
        "",
        "| Rule | n | strict TP | strict precision | Wilson 95% | lenient acceptable | "
        "lenient precision | would meet bar? |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for rule in ("S1a", "S2", "S4"):
        rows = [r for r in r1 if r["rule"] == rule]
        n = len(rows)
        tp = sum(r["strict_tp"] == "yes" for r in rows)
        acc = sum(r["acceptable"] == "yes" for r in rows)
        lo, hi = wilson(tp, n)
        sp = tp / n if n else math.nan
        lp = acc / n if n else math.nan
        bar = n >= 20 and sp >= 0.80 and lo >= 0.65 and lp >= 0.95
        metrics["rules"][rule] = {
            "n": n,
            "strict_tp": tp,
            "strict_precision": sp,
            "wilson": [lo, hi],
            "acceptable": acc,
            "lenient_precision": lp,
        }
        lines.append(
            f"| {rule} | {n} | {tp} | {sp:.3f} | {lo:.3f} to {hi:.3f} | {acc} | {lp:.3f} | "
            f"{'yes' if bar else 'no'}{' (n < 20)' if n < 20 else ''} |"
        )
    by_id = {r["item_id"]: r for r in r1}
    pairs = [
        (by_id[c["item_id"]]["strict_tp"] == "yes", c["strict_tp"] == "yes")
        for c in check
        if c["item_id"] in by_id
    ]
    kappa, pabak, po = kappa_pabak([a for a, _ in pairs], [b for _, b in pairs])
    metrics["agreement"] = {"n": len(pairs), "kappa": kappa, "pabak": pabak, "observed": po}
    lines += [
        "",
        "## Agreement between the two models (strict outcome, seeded 30% sample)",
        "",
        f"n = {len(pairs)} · observed agreement {po:.3f} · Cohen's κ {kappa:.3f} · "
        f"PABAK {pabak:.3f}. This is model-vs-model agreement, not the pre-registered human "
        "intra-rater check.",
    ]
    ev = json.loads(EVIDENCE_LISTS.read_text(encoding="utf-8"))
    eligible = [
        r
        for r in det
        if ev.get(r["item_id"], {}).get("detector_verdict") == "not_detected"
        and ev.get(r["item_id"], {}).get("eligible_for_not_detected")
    ]
    decided = [r for r in eligible if r["answer"] != "unsure"]
    present = sum(r["answer"] == "present" for r in decided)
    lo, hi = wilson(present, len(decided))
    rate = present / len(decided) if decided else math.nan
    metrics["detector_error"] = {
        "eligible": len(eligible),
        "decided": len(decided),
        "present": present,
        "rate": rate,
        "wilson_upper": hi,
    }
    det_by = {r["item_id"]: r["answer"] for r in det}
    dpairs = [(det_by[c["item_id"]], c["answer"]) for c in det_check if c["item_id"] in det_by]
    dagree = sum(a == b for a, b in dpairs) / len(dpairs) if dpairs else math.nan
    lines += [
        "",
        "## Detector error (N12)",
        "",
        f"{len(det)} cells labelled ({sum(r['answer'] == 'unsure' for r in det)} unsure). "
        f"Eligible 'not detected' cells: {len(eligible)}, decided {len(decided)}, labelled present "
        f"{present} → rate {rate:.3f} (Wilson upper {hi:.3f}; bar ≤ 0.05). Model-vs-model "
        f"agreement on the 30% detector sample: {dagree:.3f} over {len(dpairs)} cells.",
    ]
    lines += [
        "",
        "### Detector verdict vs label, per capability (all labelled cells)",
        "",
        "| Capability | detector present & label present | not detected & absent | "
        "not detected but labelled present (miss) | present but labelled absent |",
        "|---|---|---|---|---|",
    ]
    cross: dict[str, dict[str, int]] = {}
    for r in det:
        verdict = str(ev.get(r["item_id"], {}).get("detector_verdict", ""))
        key = {
            ("present", "present"): "tp",
            ("not_detected", "absent"): "tn",
            ("not_detected", "present"): "miss",
            ("present", "absent"): "fp",
        }.get((verdict, r["answer"]), "other")
        cross.setdefault(r["capability"], {}).setdefault(key, 0)
        cross[r["capability"]][key] += 1
    for cap, c in sorted(cross.items()):
        lines.append(
            f"| {cap} | {c.get('tp', 0)} | {c.get('tn', 0)} | {c.get('miss', 0)} | {c.get('fp', 0)} |"
        )
    metrics["detector_cross"] = cross
    summary = json.loads(SCAN_SUMMARY.read_text(encoding="utf-8")) if SCAN_SUMMARY.is_file() else {}
    noise = summary.get("noise") or summary.get("noise_median")
    lines += [
        "",
        "## Label-free results (unchanged, from Phase 1)",
        "",
        "Mutation recall, robustness, determinism and the side-by-side comparison do not depend on "
        "labels; see `eval/PHASE1-RESULTS.md` and `eval/SIDE-BY-SIDE.md`."
        + (f" Noise (from the scan summary): {noise}." if noise is not None else ""),
        "",
        "## Decision",
        "",
        "No rule changes maturity. `src/svalinn/rules/maturity.yaml` is untouched. The numbers above "
        "are preliminary and model-labelled; graduation needs human labels.",
        "",
    ]
    return "\n".join(lines), metrics


def cmd_report() -> int:
    text, metrics = build_report()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "REPORT.md").write_text(text, encoding="utf-8")
    (OUT_DIR / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
    print(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("packets")
    p.add_argument("--out", type=Path, required=True)
    i = sub.add_parser("import")
    i.add_argument("--round", required=True, choices=sorted(RULE_ROUNDS | DETECTOR_ROUNDS))
    i.add_argument("--labeller", required=True)
    i.add_argument("--answers", type=Path, required=True)
    sub.add_parser("report")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "packets":
            return cmd_packets(args.out)
        if args.cmd == "import":
            return cmd_import(args.round, args.labeller, args.answers)
        return cmd_report()
    except (ModelLabelError, label.LabelError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
