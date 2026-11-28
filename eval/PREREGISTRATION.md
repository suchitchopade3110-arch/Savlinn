# M4 pre-registration — single-labeller evaluation of S1a, S2 and S4

Status: **procedure frozen** by the commit that adds this file (see `git log -- eval/PREREGISTRATION.md`).
The repository list (`eval/manifest.json`) is frozen by a **later** commit, and every held-out scan
happens after both are pushed. Nothing above the "Amendments" heading may be edited after the
freeze; a change is a dated entry under "Amendments", and a change to anything that affects the
result restarts M4 for the affected rule with a new pre-registration.

This is a **single-labeller evaluation** (DECISIONS 2026-10-31): Suchit labels every item, then
blind-relabels a random 30% at least 14 days later. The builder never writes, guesses, infers or
pre-fills a label.

## 1. What is evaluated

| Thing | Treatment |
|---|---|
| Rules **S1a, S2, S4** | evaluated for precision, mutation recall, noise and agreement; may graduate from `experimental` to `evaluated` |
| S1b, S3, SX, R1, Bandit ingestion | stay `experimental` whatever happens (reported, never graduated) |
| Capability detectors | measured only for the false "not detected" rate (N12); their maturity is not changed by this milestone |
| S4 gate-absence findings (`R12.sc2`) | not evaluated; they are "uncertain" by design and cannot become FAILURE_OBSERVED. Only S4 tool findings (`R12.sc1`, STATIC_H) are the unit of S4 |

## 2. Frozen engine

| Item | Value |
|---|---|
| Engine commit | `8403e877dd096086c5463093c5552e568283577c` (`main` after M3-B, PR #7) |
| Rule-pack digest | `48c1d7740d4997be70be476b80bc1a7644de32ce17d983123d8e9df621389873` (`svalinn.rules.pack.rule_pack_digest()`, 27 files, Semgrep 1.183.0, Bandit 1.9.4) |
| Resolver | `svalinn.resolver/v5`, `eb7855adb7d7ced5af900524b6043b4f09c8d1ed812ca826ca10361bac079ced` |
| Scanner image | built locally from the engine commit; its image ID is recorded in `eval/manifest.json` (`engine.image_id`) and every scan checks it |
| Maturity | every rule, detector and Bandit entry `experimental` at the freeze |

Rules may not change during the evaluation. `scripts/eval_scan.py` refuses to scan unless the
digest above is the digest of the tree it runs, and `scripts/eval_corpus.py --check` fails if any
file under `src/`, `probe/src/` or `docker/` differs from the engine commit, except
`src/svalinn/rules/maturity.yaml` (the only file Phase 3 may change). A rule fix found during M4
is recorded as a v0.2 item, or restarts M4 for that rule.

## 3. Held-out corpus

### 3.1 Exclusions

The held-out corpus is disjoint from every repository Svalinn has seen. Mechanically
(`recorded_repositories()` in `scripts/eval_corpus.py`): **every `github.com/<owner>/<name>` that
appears in any file of this repository outside `eval/`** (docs, scripts, tests, bench, source),
plus the pinned tools. That covers `docs/peakskill/facts/M3-dev-corpus.md` and
`facts/M3-bench-static.md` (the ten dev-corpus and five benchmark repositories),
`scripts/dev_corpus.txt`, `scripts/bench_static.py`, `scripts/facts/fixtures/` and `bench/`
(neither of the last two names an upstream repository), and the Svalinn repository itself.
Exclusion is by name **and** by GitHub numeric repository ID (so a renamed repository is still
excluded).

**The plan's "37 prevalence repos" list was never recorded anywhere** (checked 2026-11-05: no file,
commit or decision names it). It cannot be excluded. This is a known gap: the held-out corpus is
disjoint from every repository that **is** recorded, and a repository in that unrecorded list could
in principle be drawn. Logged in DECISIONS 2026-11-05.

### 3.2 Pools and the seeded procedure

Four pools, processed in the order **S2, S4, S1a, G**. A repository belongs to the first pool that
accepts it. Candidates come only from GitHub search; nothing is hand-picked.

1. Run each query of the pool **verbatim**, taking pages 1–3 (100 hits per page, GitHub's default
   "best match" order) of `search/code` (kind `code`) or `search/repositories` (kind `repo`). Every
   raw hit is stored in `eval/corpus/snapshot.json`; GitHub search cannot be replayed later, so the
   snapshot is the record.
2. The candidate set is the union of hit repositories. Order it by
   `sha256("<seed>:<pool>:<owner/name lower-cased>")`, ascending. **Seed: `svalinn-m4-2026-11-05`.**
3. Walk down that order. Skip excluded repositories and repositories already taken by an earlier
   pool. Fetch the GitHub metadata of each remaining one and **accept** it only if all filters
   hold. Stop after the draw length or 250 examined candidates.
4. The accepted repositories, in order, are the pool's **draw list**. Their default-branch HEAD SHA
   is recorded at collection time and is the pinned commit.

Filters (GitHub metadata, applied at collection time): primary language **Python**; **≥ 5 stars**;
size **≤ 100,000 KB**; not a fork, not archived, not disabled, not private, not a template.
Limits this puts on the claim: the evaluated population is *Python repositories on GitHub that GitHub
search returns for these queries and that are small enough to scan*; very large repositories
(for example `transformers`-sized) are outside it.

| Pool | Draw length | Queries (verbatim, kind in brackets) |
|---|---|---|
| S2 | 30 | `[code] trust_remote_code=True language:Python` · `[code] allow_dangerous_deserialization=True language:Python` · `[code] "trust_remote_code=True" extension:ipynb` |
| S4 | 30 | `[code] ShellTool language:Python` · `[code] PythonREPLTool language:Python` · `[code] FileManagementToolkit language:Python` · `[code] allow_code_execution=True language:Python` · `[code] use_docker=False language:Python` · `[code] "@tool" "subprocess.run" language:Python` |
| S1a | 30 | `[code] filename:mcp.json npx` · `[code] filename:.mcp.json` · `[code] filename:claude_desktop_config.json mcpServers` · `[code] "mcpServers" "uvx" extension:json` · `[code] "mcpServers" "docker" extension:json` · `[code] StdioServerParameters language:Python` |
| G (general) | 20 | `[repo] topic:ai-agents language:python` · `[repo] topic:llm-agent language:python` · `[repo] topic:rag language:python` · `[repo] topic:langchain language:python` · `[repo] topic:mcp-server language:python` |

The queries come from the rule definitions in ARCHITECTURE §4 (the S4 query list follows the tool
classes named there; custom `@tool` bodies are searched with one imperfect query, which is a
stated limit). Pool G is not tied to a rule: it exists so noise and the detector check are also
measured on repositories that were not chosen because they contain a risky pattern.

### 3.3 Which repositories are scanned

* Scan the **first 20** repositories of each draw list (S2, S4, S1a, G: 80 repositories).
* A rule pool whose **capped finding count** is below 20 after that is extended in batches of 5
  repositories, in draw order, until the count reaches 20 or the draw list (30) is used up. The
  capped finding count is the sum over scanned repositories of `min(eligible findings, 5)`, where
  "eligible" is defined in §4.1. Pool G is never extended.
* Pools are never padded by hand, re-drawn, or widened. If a pool cannot reach **n ≥ 20** eligible
  capped findings, that rule stays `experimental` and the reason is recorded in the report.

## 4. Items

### 4.1 Eligible findings and the sample

For rule `R` in {S1a, S2, S4}, an **eligible finding** is an evidence record from a scanned
repository **of R's own pool** with `tool.rule_id == R` (for S4 additionally
`subcontrol_id == R12.sc1`, the tool finding). Findings of any rule in other pools' repositories are
counted for noise but never labelled. Duplicate (path, line) findings are one.

1. **≤ 5 per repository:** a repository with more than 5 eligible findings contributes 5, taken in
   ascending `sha256("<seed>:cap:<rule>:<record id>")` order.
2. **≤ 30 per rule:** if the capped total exceeds 30, keep the 30 smallest by
   `sha256("<seed>:rule:<rule>:<record id>")`.
3. **n ≥ 20:** a rule with fewer than 20 items after step 2 stays `experimental`.

The labelling view of an item contains only: item ID, rule, repository, pinned SHA and permalink,
file, line, surrounding code, and the rule's rubric. It **never contains Svalinn's severity, status,
confidence or message**. Items appear in seeded random order.

### 4.2 Detector round

One cell = repository × capability (6 capabilities). The round covers **pool G (20 repositories,
120 cells)**. The builder produces, for **every** scanned repository, the lists of evidence for and
against each capability with `file:line` (§8); the labelled round covers the 20 G repositories to keep
Suchit's time bounded. Detector verdicts are hidden in the labelling view; the evidence lists are shown.

## 5. Rubric

`eval/rubric.yaml` holds the questions (draft `draft-1`; Suchit approves or edits before round 1, and
the approved version number is written into every label row). Yes/no questions per rule:

* **Strict true positive:** every strict question is "yes".
* **Lenient acceptable:** the lenient question is "yes", or the item is a strict true positive.
* Detector cells: `present` / `absent` / `unsure`; `unsure` cells are excluded from the denominator
  and counted; more than 10% unsure cells is reported as a limitation.

## 6. Metrics, thresholds and who graduates

All computed from the published CSVs and the committed scan evidence by `scripts/eval_report.py`
(Phase 3). Wilson intervals use z = 1.96.

| Metric | Definition | Bar |
|---|---|---|
| Strict precision | strict true positives / n, per rule | **≥ 0.80 and Wilson lower bound ≥ 0.65, at n ≥ 20** |
| Lenient precision | lenient acceptable / n, per rule | **≥ 0.95** |
| Noise | median over **all scanned held-out repositories** of the number of evidence records with severity error or warning and polarity VULN_PRESENT or CONTROL_ABSENT, from every rule and tool (what a user would see). Also reported: pool G alone, each pool, and the S1a+S2+S4 share | **median ≤ 10** |
| Agreement | on the relabelled 30%, Cohen's κ and PABAK of the derived strict-true-positive outcome, pooled over rules (per-rule percent agreement also reported). κ is undefined when one category is empty; PABAK = 2·p_o − 1 | **κ or PABAK ≥ 0.70** |
| Mutation recall | per evaluated rule, mutants caught / mutants inserted (§7) | **≥ 0.90**; S3 cross-function recall reported separately, no bar |
| Detector error (N12) | among (repository, capability) cells where the detector says "not detected" **and** would be eligible for FEATURE_NOT_DETECTED (no dynamic loader, no unparsed path of a vetoing type), the share Suchit labels `present` | **≤ 5%** (Wilson upper bound also reported) |
| Robustness | share of scanned held-out repositories that produce valid evidence without a crash, and whether the evidence JSON is byte-identical across 3 runs | **100%** and **identical ×3** |

**Graduation:** a rule graduates only if it meets **every applicable bar**: n ≥ 20, strict and Wilson,
lenient, its own mutation recall, the corpus-level noise, agreement and robustness bars. The N12 bar
belongs to the detectors, which are not graduated here, so it is published but does not decide a rule.
A rule that misses any bar stays `experimental`, with all numbers published either way. Graduation is
a data change only: `src/svalinn/rules/maturity.yaml` entries flip to `evaluated`, nothing else.

**Crash:** a scan that produces no valid evidence file, or an engine exit other than 0 or 3. An
INCOMPLETE scan with valid evidence naming its cap is a handled, fail-closed outcome; the INCOMPLETE
rate and causes are reported, not hidden.

## 7. Mutation recall

Operators insert **true instances** of each rule's pattern, in several syntactic forms, into
held-out files (seeded choice of host file; the host file is a held-out file with no existing finding
of that rule), then the engine scans the mutated tree in the scanner image. Operators are written from
the **definitions** in ARCHITECTURE §4 and REQUIREMENTS F6, not from the rules' code; the forms
fixed in M3-B (`getattr(...)()`, `__import__(...)`, `importlib.import_module(...)` calls in S4; `**{...}`
and truthy constants in S2) are included. A mutant is *caught* when the engine reports an eligible
finding for the rule at the inserted location. Misses are listed by class and **never patched during
M4**. S3 is mutated the same way (same-function and cross-function forms) and reported separately; it
is not evaluated for graduation.

## 8. Detector evidence lists

For each scanned repository and capability: the detector's `file:line` signals, the independent
search hits (patterns written separately from the detector's lists), the count of unparsed paths and
the dynamic loaders found. Built by `scripts/eval_items.py`; the builder does not decide
present/absent.

## 9. Labelling protocol and timing

* Tool: `scripts/label.py`, run by Suchit locally. One finding at a time, seeded random order, with
  rule question, file, surrounding code and repository link at the pinned SHA. Severity and status are
  hidden; during relabelling, earlier labels are hidden too.
* Output: `eval/labels/<round>.csv` (item id, round, timestamp, rubric version, answers, optional
  note). **Every label is written by the tool from Suchit's input.**
* Rounds: `round1` (all items), `detectors` (the detector round), `round2` (relabel).
* Relabel sample: a seeded random 30% of the round-1 items, **stratified by rule**
  (`ceil(0.30 × n)` per rule), drawn by the tool. The tool refuses to start the relabel before
  **the last round-1 timestamp + 14 days**.
* Held-out code is read as text only; nothing from a held-out repository is ever executed.

## 10. Reproducibility

`python scripts/eval_corpus.py --check` re-derives the pick from procedure + seed + snapshot and checks
disjointness and the frozen engine. `make eval-determinism` re-scans and compares evidence across three
runs. The scan environment (image ID, pinned tool versions, host) is recorded with every run.

## 11. Known limits (stated before any result)

* Single labeller; intra-rater agreement does not measure inter-rater disagreement.
* Pools are drawn from search hits for the rules' own patterns, so precision is measured on repositories
  that contain the pattern. Mutation recall, not this sample, measures misses; noise is conservative
  (inflated) for the same reason, and pool G is the less biased check.
* The "37 prevalence repos" were never recorded, so disjointness from them cannot be shown.
* GitHub search ordering is not replayable; the committed snapshot is.
* Findings are code-pattern findings in public repositories, not demonstrated vulnerabilities; naming a
  repository in the CSV is not a disclosure to its maintainers.

## Amendments

* **2026-11-05, before any query result was seen (implementation only; selection semantics, filters,
  seed and queries unchanged).** The first run of `scripts/eval_corpus.py collect` stopped at its first
  metadata request: `gh api repos/<owner>/<name>` is refused for repositories that are not attached to
  the build session, and nothing had been collected. Repository metadata is therefore read with
  `search/repositories q=repo:<owner>/<name>` (same fields: id, language, stars, size, fork, archived,
  disabled, private, template, default branch) and the pinned SHA with
  `git ls-remote https://github.com/<owner>/<name>.git refs/heads/<default branch>`. Procedure freeze
  re-committed with the fixed script before `collect` was re-run.
* **2026-11-05, before any query result was seen (implementation only).** A second dry start of
  `collect` stopped on two recorded repositories (`anthropics/anthropic-quickstarts`,
  `vercel/ai-chatbot`) for which repository search answers HTTP 422. Such a lookup is now a
  non-retried "no metadata": an excluded repository is excluded by name only (its ID cannot be read),
  and a candidate without metadata is rejected with the reason "metadata unavailable" and recorded in
  the snapshot. Before re-running, all 19 queries were checked for syntax errors with a one-hit request
  that read only the status code and `total_count`; no hit was read.
* **2026-11-05, before any held-out mutation run (interpretation of §6/§7; no result seen on held-out
  files).** Mutants of forms that the written definition does not name (marked `outside_definition` in
  `scripts/eval_mutation.py`: a Python-embedded MCP launch, `**kwargs` filled by subscript assignment, a
  CrewAI agent built from a dict, a `@tool` that calls a helper) are inserted and reported, but the 0.90
  bar is computed over forms the definition names, because §7 says operators come from the definition.
  Recall over all inserted mutants is shown next to it. A harness dry run (hosts = this repository's own
  files, not held-out data) was used only to find harness bugs; operators are corrected only when a
  mutant is not a true instance of the definition, never to avoid a miss.
* **2026-11-05, with the manifest commit (implementation only).** `scripts/eval_corpus.py pick` gained the
  `--image-id` option that records the locally built scanner image in the manifest (the option had been
  described but not wired into the argument parser). No selection logic changed: the pick is the same
  function of the committed snapshot and the seed, and `--check` re-derives it.
* **2026-11-05, after the independent order check, before any label exists (a fix to §4.2).** The independent
  reviewer pointed out that the detector round's "evidence for" list was built from the detector's own signal
  location, so an empty list revealed "not detected" and loader and unparsed-path counts were Svalinn output as
  well. The labelling view of a detector cell now shows **only the independently written search hits** (and the
  capability definition); the detector's verdict, signal, loaders and unparsed counts stay in
  `eval/detectors/evidence-lists.json`, which the tool never reads. The rule items were rebuilt and are
  byte-identical; only `eval/items/detector-items.jsonl` changed.
* **2026-11-05, disclosure (process gap found by the independent reviewer).** The mutation amendment above names
  `scripts/eval_mutation.py`, but that file was first committed after the held-out scans. The mutation
  operators, host choice and the `outside_definition` flags were therefore **not frozen in git before held-out
  data was seen**, and the statement that the harness dry run only found harness bugs cannot be verified from
  history. The bar outcome does not depend on it: recall over all inserted mutants is at or above 0.90 for S1a,
  S2 and S4 (1.000, 0.947, 0.955); only the stricter "definition forms" figure (1.000) depends on which forms
  are flagged outside the definition. Treat the mutation numbers as the builder's, not as frozen.
* **2026-11-05, limits of the labelling controls (stated by the independent reviewer, accepted).** The controls
  that keep labels honest are procedural: the tool refuses piped input and has no import mode, but a builder
  with a shell could still write a CSV, or run the tool under a pseudo-terminal. That no label was written by the
  builder rests on the git history (no label file exists on any branch), on the tool, and on Suchit. Timestamps
  for the 14-day rule come from the CSV and the system clock. The 30% relabel set is a function of the public
  seed by design (seeded draw), so it is predictable, not secret.


### Amendment 2026-11-28 — model labelling (Suchit's decision; written before any label exists)

* **Who labels:** Suchit chose not to label the items himself and asked Claude to label them, with
  **no human check**. No label of any kind existed when this amendment was committed
  (`eval/labels/` holds only its README).
* **Labellers:** three fresh-context subagents on **Claude Fable 5.1** (a different model from the
  ones that wrote the rules, per Suchit's crew-routing rule): S2 + S1a items, S4 items, and the
  detector cells. They see exactly the human view from `scripts/label.py` (same field allow-list,
  renderers and rubric `approved-1`), may read the held-out repositories at the pinned SHAs as text,
  and may use web search for framework, security and governance documentation; every source used
  is recorded per label. They never see Svalinn's statuses, severities, the rule code or other
  labellers' answers.
* **Agreement check (replaces the human 14-day relabel):** a fresh-context **Claude Opus 5.5**
  subagent labels the same seeded 30% rule sample (`label.relabel_sample`) and a seeded 30% of
  detector cells, independently. κ/PABAK are reported as model-vs-model agreement, not the
  pre-registered human intra-rater check.
* **Files:** `eval/model-labels/{model-round1,model-detectors,model-check,model-check-detectors}.csv`
  written by `scripts/eval_model_labels.py import`, with `labeller` and `sources` columns. The
  human path (`eval/labels/`, `scripts/label.py`) is unchanged and unused.
* **Consequence:** the report (`eval/model-labels/REPORT.md`) is headed "model-labelled, not
  human-verified" and is **preliminary**. Per Suchit, **no rule graduates on these labels**:
  `src/svalinn/rules/maturity.yaml` is not changed. Graduation still needs human labels.
* **Known limit:** `feder-cr/invisible_playwright_mcp` is no longer reachable on GitHub; its items
  are labelled from the code shown in the item view only.

### Amendment 2026-11-28 (2) — labeller model changed before any label

The three Fable 5.1 labellers stopped on their first request: the account had no Fable usage
credits left; none wrote a label (`/tmp/labels/` was never created). Per Suchit's crew-routing rule
("no Fable: Opus 5.5 at max effort in a fresh session"), the three labellers are re-run as
fresh-context **Claude Opus 5.5 at max effort**, with the same instructions. The agreement checker is
also Opus 5.5 (fresh context, high effort, launched independently), so the two labellers are now the
same model in separate sessions: **model-vs-model agreement is weaker evidence of independence** than
it would have been across models, and the report says so.
