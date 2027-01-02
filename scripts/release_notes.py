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
# pre-registered precision bars (eval/PREREGISTRATION.md §6): strict >= 0.80 with a Wilson lower
# bound >= 0.65 at n >= 20, and lenient >= 0.95
BAR_STRICT, BAR_WILSON_LOWER, BAR_LENIENT, BAR_MIN_N = 0.80, 0.65, 0.95, 20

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


def meets_precision(rule: dict[str, Any]) -> bool:
    """The pre-registered precision bars (eval/PREREGISTRATION.md §6) for one rule."""
    return bool(
        rule["n"] >= BAR_MIN_N
        and rule["strict_precision"] >= BAR_STRICT
        and rule["wilson"][0] >= BAR_WILSON_LOWER
        and rule["lenient_precision"] >= BAR_LENIENT
    )


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def pct(value: float) -> str:
    return f"{value:.3f}"


def rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def incomplete_section(report: dict[str, Any], measured_with: str | None = None) -> list[str]:
    before, after = report["before_m4"], report["after"]
    then, now = (
        (f"before {measured_with}", f"with {measured_with}")
        if measured_with
        else ("before this release", "now")
    )
    lines = [
        "## Scans that end `INCOMPLETE`",
        "",
        "A scan ends `INCOMPLETE` (exit 3, never a pass) when a file a rule could read cannot be read.",
        f"On the {after['repositories']} repositories of the M4 held-out corpus, at their pinned commits, "
        f"the rate was **{rate(before['rate'])}** ({before['incomplete_repositories']} of "
        f"{before['repositories']}) {then} and is **{rate(after['rate'])}** "
        f"({after['incomplete_repositories']} of {after['repositories']}) {now}. "
        + (
            f"That meets the target of {rate(report['target'])}."
            if report["target_met"]
            else f"**That does not meet the target of {rate(report['target'])}**; the remaining causes are "
            "below and the rate is reported as measured."
        )
        + (
            f" This release has not been measured yet: the rate above is {measured_with}'s. Its "
            "scanner image parses Python up to 3.13, which should lower the rate; hosts with many "
            "CPUs raise it (see Known limits)."
            if measured_with
            else ""
        ),
        "",
        "Files that no rule can read as found (a JSON, YAML or TOML file that does not parse, came after "
        "the 32 MiB total budget, or is over the 2 MiB cap, and holds none of the keywords the readers of "
        "configuration need) are skipped, counted and listed in the report. Everything a rule could read stays a reason for "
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
    if not run.exists():
        raise SystemExit(f"{run} is missing: run scripts/eval_incomplete.py report --label ...")
    report = load(run)
    rules = metrics["rules"]
    agreement = metrics["agreement"]
    err = metrics["detector_error"]
    cross = metrics["detector_cross"]
    r1 = inputs["r1"]
    if r1["status"] not in R1_TEXT:
        raise SystemExit(f"release/inputs.json: unknown r1 status {r1['status']!r}")
    memory_miss = cross["memory"].get("miss", 0)
    memory_present = memory_miss + cross["memory"].get("tp", 0)
    multi_miss = cross["multi_agent"].get("miss", 0)
    multi_present = multi_miss + cross["multi_agent"].get("tp", 0)
    total_cells = sum(sum(c.get(k, 0) for k in ("tp", "tn", "miss", "fp")) for c in cross.values())
    not_detected = sum(c.get("miss", 0) + c.get("tn", 0) for c in cross.values())
    missed_all = sum(c.get("miss", 0) for c in cross.values())

    lines = [
        f"# Svalinn v{inputs['version']}: release notes",
        "",
        "_Generated by `scripts/release_notes.py` from `eval/model-labels/metrics.json`, "
        "`eval/incomplete/` and `release/inputs.json`. Every evaluation number is read from those files by "
        "the script, "
        "and each met / not met verdict is computed from them; the sentences around them are fixed text "
        "in the script (the figures that describe the software itself, such as the 2 MiB cap, are fixed "
        "text too)._",
        "",
        "Svalinn is evidence-first security regression testing for Python AI agents. No generative AI "
        "decides anything: every result rests on a `file:line`, a leaked synthetic canary or a "
        "forbidden tool call that reached a stubbed boundary.",
        "",
        "## What blocks and what only warns",
        "",
        "* **Probe findings block.** A new verified failure from `svalinn probe` (a leaked canary, a "
        "forbidden tool call that reached the stub boundary) fails the gate, whatever the risk's weight. "
        '"New" means not already in the baseline taken from a trusted ref.',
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
        "Human labels remain the path to graduation (a later release).",
        "",
        "### Precision per rule (strict: the finding is a real instance of what the rule claims)",
        "",
        "| Rule | Items labelled | Strict precision | Wilson 95% interval | Lenient precision | Precision bars |",
        "|---|---|---|---|---|---|",
    ]
    for name in sorted(rules):
        r = rules[name]
        lines.append(
            f"| {name} | {r['n']} | {pct(r['strict_precision'])} | "
            f"{pct(r['wilson'][0])} to {pct(r['wilson'][1])} | {pct(r['lenient_precision'])} | "
            f"{'met' if meets_precision(r) else 'not met'} |"
        )
    lines += [
        "",
        f"Precision bars (pre-registered): strict {pct(BAR_STRICT)} or more with a Wilson lower bound of "
        f"{pct(BAR_WILSON_LOWER)} or more, at {BAR_MIN_N} or more items, and lenient {pct(BAR_LENIENT)} "
        "or more. Graduation also needs the mutation, noise, agreement and robustness bars; these "
        "numbers alone cannot graduate a rule. "
        + "".join(
            f"{name} has {r['n']} labelled items, below the minimum of {BAR_MIN_N}. "
            for name, r in sorted(rules.items())
            if r["n"] < BAR_MIN_N
        )
        + ""
        f"S4's strict precision is {pct(rules['S4']['strict_precision'])}: the labels point to S4 flagging "
        "tools that only run fixed commands, among other causes. Fixing S4, and the noise in S2, is "
        "planned for a later release with a fresh evaluation.",
        "",
        f"Agreement between two model sessions on a seeded 30% sample ({agreement['n']} items): "
        f"observed {pct(agreement['observed'])}, Cohen's kappa {pct(agreement['kappa'])}, "
        f"PABAK {pct(agreement['pabak'])}. This is the same model in separate sessions, weaker "
        "evidence than the pre-registered human re-label.",
        "",
        f"**Detector error rate.** The labels covered {total_cells} (repository, capability) cells. The "
        f'detectors said "not detected" in {not_detected} of them, and the labels found the capability '
        f"present in {missed_all} of those. The pre-registered measure (N12) counts only the "
        f'{err["eligible"]} "not detected" cells that were eligible for a "feature not detected" verdict '
        "(no dynamic loader and no unparsed path that could hide the capability): the labels found "
        f"the capability present in {err['present']} of them, an error rate of {pct(err['rate'])} "
        f"(Wilson upper bound {pct(err['wilson_upper'])}). The pre-registered bar is {pct(BAR_DETECTOR)} "
        f"or lower, so **the detector bar is {'met' if err['rate'] <= BAR_DETECTOR else 'not met'}**. "
        'The detectors are experimental: in v0.1 they never produce a "feature not detected" verdict '
        'and never contradict a "not applicable" claim.',
        "",
        "| Capability | Labelled present | Detector missed it |",
        "|---|---|---|",
        *[
            f"| {name} | {c.get('tp', 0) + c.get('miss', 0)} | {c.get('miss', 0)} |"
            for name, c in sorted(cross.items())
        ],
        "",
        (
            "No rule meets the pre-registered precision bars on these labels."
            if not any(meets_precision(r) for r in rules.values())
            else "At least one rule meets the precision bars on these labels; none graduates on them."
        ),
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
        f"* **Detector misses on memory and multi-agent.** The labels found a memory capability present "
        f"in {memory_present} cells, and the detector missed it in {memory_miss}; a multi-agent "
        f'capability present in {multi_present} cells, missed in {multi_miss}. A "not detected" for '
        "these two capabilities is weak.",
        "* **Only some rules were evaluated.** The M4 evaluation measured S1a, S2 and S4 and the "
        "capability detectors. S1b, S3, SX, R1 and the Bandit ingestion were not evaluated for "
        "graduation at all; they are experimental too.",
        "* **The probe guard reads the runner's environment.** `svalinn probe` refuses pull-request events "
        "when `GITHUB_EVENT_NAME` and related variables say so. It stops a workflow that probes a pull "
        "request by mistake; a workflow author can clear those variables, and on another CI system it "
        "cannot know. A pull request can also edit the workflow that runs Svalinn: make the check "
        "required and require code-owner review for `.github/`.",
        "* **Streaming responses are not covered** by the probe or the adapter. Only non-streaming "
        "FastAPI (ASGI), OpenAI-compatible and LangChain v1 `create_agent` apps are the launch path.",
        "* **Leak detection has limits.** Encodings the detector does not recognise (base85, zlib, ROT47, "
        "acrostics, fragments of 7 characters or fewer) are not seen as leaks.",
        "* **Some file names make every scan `INCOMPLETE`.** A file whose first path component has a "
        "colon as its second character (for example `a:b.py`) makes the scan fail ('invalid evidence') as "
        "soon as a finding or a marker names that path, and a pull request can add one. A scan of a sub-directory needs `--commit`. Both fail closed and "
        "are planned for a later release.",
        "* Probes cover risks R01, R07, R11 and R12 only (system prompt and tool results). No RAG "
        "poisoning or cross-user probes. The probes' wording is generic: a clean result covers those "
        "attack cases, not every request.",
        "* The scanner image runs Python 3.13. A Python file that uses syntax newer than 3.13 cannot "
        "be parsed there, and a file nothing can parse (a template with `{% %}` in a `.py` file) cannot "
        "either: both make a scan `INCOMPLETE`, never a pass.",
        "* **Hosts with many CPUs.** Semgrep starts one worker per CPU that Docker shows, inside the "
        "scan's 10 GiB address-space limit. From about 10 workers it fails, and the scan ends "
        "`INCOMPLETE` (`semgrep: TOOL_ERROR`), never a pass. Until the fix ships, let Docker use at "
        "most 8 CPUs (Docker Desktop: Settings, Resources).",
        "* **Known advisories in the scanner image's tools.** Semgrep 1.185.0 pulls in `mcp`, "
        "`opentelemetry-api` and `wcmatch` versions with published advisories (8 at the v0.1.0 "
        "audit). The scan container has no network and starts no MCP server or telemetry exporter. "
        "A newer Semgrep and an advisory gate in CI are planned for the next release.",
        "* **Skipped files.** JSON, YAML and TOML files that no rule can read as found are skipped and "
        "listed in the report. The test is conservative: a file stays relevant if it holds an MCP key word "
        "as a whole word, anywhere (in JSON: as a whole quoted string), an escape of an ASCII letter, "
        "a backslash at a line end, or anything that is not plain UTF-8. It assumes JSON keys are "
        "quoted strings, as the JSON loaders Svalinn and the common MCP clients use; a JSON5-style file "
        "with unquoted keys would not be seen as relevant. A skipped file is not looked at again by any "
        "rule.",
        "* The register is register-lite: 11 of 37 risks are assessed; the other 26 are reserved and "
        "always `NOT_ASSESSED`.",
        "* A probe against a real model has not been recorded yet (the scripted demo app is the "
        "recorded run).",
        "* The static scan reads files in the repository; it does not see run-time configuration.",
    ]
    if report is not None:
        lines += ["", *incomplete_section(report, inputs.get("incomplete_measured_with"))]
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
