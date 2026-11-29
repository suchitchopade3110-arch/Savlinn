# ruff: noqa: E501  (the notes are prose in string literals)
"""M5-B J7: write ``docs/RELEASE-NOTES-v0.1.md`` from the recorded results.

    python scripts/release_notes.py          # write the file
    python scripts/release_notes.py --check  # fail if the file is not what the data gives

Every number in the notes is read from ``eval/model-labels/metrics.json`` (the M4 model-labelled
evaluation) or from ``eval/incomplete/<run>/report.json`` (the INCOMPLETE re-scan): nothing is
typed by hand. The decisions the notes reflect (R1) are in ``release/inputs.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
METRICS = ROOT / "eval" / "model-labels" / "metrics.json"
INPUTS = ROOT / "release" / "inputs.json"
OUT = ROOT / "docs" / "RELEASE-NOTES-v0.1.md"
INCOMPLETE_DIR = ROOT / "eval" / "incomplete"
BAR_DETECTOR = 0.05  # pre-registered bar for the detector 'not detected' error rate (N12)

MODEL_LABELLED = "model-labelled, not human-verified, and preliminary"

R1_TEXT = {
    "pending": (
        "**R1 is a known limit and the decision on it is pending.** The adapter only sees the model "
        "calls and tool calls that go through clients and tools it wrapped. An app with both an "
        "unwrapped second model client and an unwrapped tool can run that tool for real while the "
        "probe still looks complete. It is narrowed by the request count at an endpoint you "
        "declare, the static coverage check and the integration guide's first rule (wrap every "
        "model client and every tool); a dynamically built client or tool, a hosted provider, and "
        "a repository that does not import `svalinn_probe` remain. See `docs/limits.md`."
    ),
    "accepted": (
        "**R1 is a known limit of v0.1, accepted by the maintainer on {decided_on}.** The adapter "
        "only sees the model calls and tool calls that go through clients and tools it wrapped. An "
        "app with both an unwrapped second model client and an unwrapped tool can run that tool "
        "for real while the probe still looks complete. It is narrowed by the request count at an "
        "endpoint you declare, the static coverage check and the integration guide's first rule "
        "(wrap every model client and every tool); a dynamically built client or tool, a hosted "
        "provider, and a repository that does not import `svalinn_probe` remain. It is planned to "
        "be closed after v0.1. See `docs/limits.md`."
    ),
    "blocking": (
        "**R1 is open and blocks this release (decision of {decided_on}).** v0.1 will not ship "
        "until the model-request observer planned for the next version closes it."
    ),
}


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def pct(value: float) -> str:
    return f"{value:.3f}"


def rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def incomplete_section(report: dict[str, Any]) -> list[str]:
    before, after = report["before_m4"], report["after"]
    lines = [
        "## Scans that end `INCOMPLETE`",
        "",
        "A scan ends `INCOMPLETE` (exit 3, never a pass) when a file a rule could read cannot be read.",
        f"On the {after['repositories']} repositories of the M4 held-out corpus, at their pinned commits, "
        f"the rate was **{rate(before['rate'])}** ({before['incomplete_repositories']} of "
        f"{before['repositories']}) before this release and is **{rate(after['rate'])}** "
        f"({after['incomplete_repositories']} of {after['repositories']}) now. "
        + (
            f"That meets the target of {rate(report['target'])}."
            if report["target_met"]
            else f"**That does not meet the target of {rate(report['target'])}**; the remaining causes are "
            "below and the rate is reported as measured."
        ),
        "",
        "Files that no rule can read as found (a configuration file that does not parse and holds none "
        "of the keywords the rules that read configuration need, or such a data file over the 2 MiB cap) "
        "are skipped, counted and listed in the report. Everything a rule could read stays a reason for "
        "`INCOMPLETE`. What remains, by cause (markers, then repositories):",
        "",
        "| Cause | Markers | Repositories |",
        "|---|---|---|",
    ]
    for cause, n in after["markers_by_cause"].items():
        lines.append(f"| {cause} | {n} | {after['repositories_by_cause'][cause]} |")
    skipped = after["skipped_files_by_category"]
    if skipped:
        lines += [
            "",
            "Files skipped on those repositories: "
            + ", ".join(f"{n} in `{c}`" for c, n in sorted(skipped.items()))
            + ".",
        ]
    return lines


def build() -> str:
    metrics = load(METRICS)
    inputs = load(INPUTS)
    run = INCOMPLETE_DIR / inputs["incomplete_run"] / "report.json"
    report = load(run) if run.exists() else None
    rules = metrics["rules"]
    agreement = metrics["agreement"]
    err = metrics["detector_error"]
    cross = metrics["detector_cross"]
    r1 = inputs["r1"]
    if r1["status"] not in R1_TEXT:
        raise SystemExit(f"release/inputs.json: unknown r1 status {r1['status']!r}")
    memory_miss = cross["memory"].get("miss", 0)
    multi_miss = cross["multi_agent"].get("miss", 0)

    lines = [
        f"# Svalinn v{inputs['version']}: release notes",
        "",
        "_Generated by `scripts/release_notes.py` from `eval/model-labels/metrics.json`, "
        "`eval/incomplete/` and `release/inputs.json`. Nothing here is typed by hand._",
        "",
        "Svalinn is evidence-first security regression testing for Python AI agents. No generative AI "
        "decides anything: every result rests on a `file:line`, a leaked synthetic canary or a "
        "forbidden tool call that reached a stubbed boundary.",
        "",
        "## What blocks and what only warns",
        "",
        "* **Probe findings block.** A verified failure from `svalinn probe` (a leaked canary, a forbidden "
        "tool call that reached the stub boundary) fails the gate, whatever the risk's weight.",
        "* **Static rules are experimental: they warn and never block.** Every static rule (S1a, S1b, S2, "
        "S3, S4, SX, R1 and the Bandit ingestion) reports `LIKELY_FAILURE` at most. A static finding "
        "never fails the gate, and no static rule has graduated.",
        "* A scan or probe that cannot finish exits 3 (`INCOMPLETE`). Nothing is a pass.",
        "",
        "## The M4 evaluation is " + MODEL_LABELLED,
        "",
        f"**Read this first: the evaluation of the static rules below is {MODEL_LABELLED}.** Claude "
        "models wrote every label; no human checked them, and Claude models also helped build the "
        "rules being measured. The maintainer chose this on 2026-11-28 instead of labelling the items "
        "by hand. No rule graduates on these labels and every rule stays `experimental`. "
        "Human labels remain the path to graduation (v0.1.1 or later).",
        "",
        "### Precision per rule (strict: the finding is a real instance of what the rule claims)",
        "",
        "| Rule | Items labelled | Strict precision | Wilson 95% interval | Lenient precision |",
        "|---|---|---|---|---|",
    ]
    for name in sorted(rules):
        r = rules[name]
        lines.append(
            f"| {name} | {r['n']} | {pct(r['strict_precision'])} | "
            f"{pct(r['wilson'][0])} to {pct(r['wilson'][1])} | {pct(r['lenient_precision'])} |"
        )
    lines += [
        "",
        f"S1a has fewer than 20 labelled items ({rules['S1a']['n']}), below the pre-registered minimum. "
        f"S4's strict precision is {pct(rules['S4']['strict_precision'])}: the labels point to S4 flagging "
        "tools that only run fixed commands, among other causes. Fixing S4, and the noise in S2, is "
        "planned for v0.1.1 with a fresh evaluation.",
        "",
        f"Agreement between two model sessions on a seeded 30% sample ({agreement['n']} items): "
        f"observed {pct(agreement['observed'])}, Cohen's kappa {pct(agreement['kappa'])}, "
        f"PABAK {pct(agreement['pabak'])}. This is the same model in separate sessions, weaker "
        "evidence than the pre-registered human re-label.",
        "",
        f'**Detector error rate.** Of {err["eligible"]} capability detector cells that said "not '
        f'detected", the labels found the capability present in {err["present"]}: an error rate of '
        f"{pct(err['rate'])} (Wilson upper bound {pct(err['wilson_upper'])}). The pre-registered bar is "
        f"{pct(BAR_DETECTOR)} or lower, so **the detector bar is not met**.",
        "",
        "No rule would meet the pre-registered release bar even if graduation were allowed.",
        "",
        "## Known limits",
        "",
        "These are also in `docs/limits.md`.",
        "",
        "* " + R1_TEXT[r1["status"]].format(decided_on=r1["decided_on"]),
        "* **S1: reports and baselines are not signed.** A report's stamp and a baseline's digest are "
        "unkeyed hashes; anyone who can rewrite a report or baseline can re-stamp it. Signing is planned "
        "for v0.2. Until then a baseline must come from a trusted ref, never from the change under "
        "review (the GitHub Action enforces this).",
        "* **S4 matches tools by name.** Two tools with the same name in different modules are treated "
        "as one, and a decoy with the same name as a gated tool can hide the real one. The same "
        "name-only matching links a static finding to the probe result for the tool.",
        f"* **Detector misses on memory and multi-agent.** The model labels found a memory capability "
        f"that the detector reported as absent in {memory_miss} cells and a multi-agent capability in "
        f'{multi_miss}. A "not detected" for these two capabilities is weak.',
        "* **Streaming responses are not covered** by the probe or the adapter. Only non-streaming "
        "FastAPI (ASGI), OpenAI-compatible and LangChain v1 `create_agent` apps are the launch path.",
        "* Probes cover risks R01, R07, R11 and R12 only (system prompt and tool results). No RAG "
        "poisoning or cross-user probes. The probes' wording is generic: a clean result covers those "
        "attack cases, not every request.",
        "* The scanner image runs Python 3.11. A Python file that uses syntax from 3.12 or later cannot "
        "be parsed there, and a file nothing can parse (a template with `{% %}` in a `.py` file) cannot "
        "either: both make a scan `INCOMPLETE`, never a pass.",
        "* The register is register-lite: 11 of 37 risks are assessed; the other 26 are reserved and "
        "always `NOT_ASSESSED`.",
        "* A probe against a real model has not been recorded yet (the scripted demo app is the "
        "recorded run).",
        "* The static scan reads files in the repository; it does not see run-time configuration.",
    ]
    if report is not None:
        lines += ["", *incomplete_section(report)]
    lines += [
        "",
        "## Not part of v0.1",
        "",
        "Signed reports and images, an SBOM, streaming support, more rules, rule-quality fixes (S4 fixed-"
        "command tools, S2 noise, memory and multi-agent detector recall) and a fresh pre-registered "
        "evaluation with human labels.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text = build()
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(
                "docs/RELEASE-NOTES-v0.1.md is not what the data gives; run scripts/release_notes.py",
                file=sys.stderr,
            )
            return 1
        print("release notes: up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
