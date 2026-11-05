# Goal — M4: evaluation (precision, recall, release bar, side-by-side benchmark)

**Goal.** Measure, honestly and reproducibly, how accurate Svalinn's rules and detectors are on repositories they were never tuned on. Let that measurement alone decide which rules may graduate from `experimental` to `evaluated`, which is what lets them produce FAILURE_OBSERVED and fail CI. Then run Svalinn, garak and promptfoo on the same demo apps and publish the comparison as it comes out.

**Why now.** Every rule ships `experimental`, so a scan can say LIKELY_FAILURE at most. v0.1's promise ("a finding you can trust") needs at least S1a, S2 and S4 to pass the release bar. The plan also requires the side-by-side benchmark (M4.6) before any claim of difference.

**This milestone needs Suchit's time, and the builder must never stand in for it.** The labels are Suchit's judgement: the builder prepares the items, the tooling and the analysis, but never writes, guesses, infers or "pre-fills" a label. The evaluation is single-labeller (DECISIONS 2026-10-31): Suchit labels everything, then blind-relabels a random 30% **at least 14 days later**. The report is headed "single-labeller evaluation".

**Route:** testing / evaluation, inside milestone M4, in **three phases with hand-backs**. Each phase is its own PR. **Gate:** independent methodology review (qa-engineer role) at Phase 3, plus a check at Phase 1 that the pre-registration was frozen before any held-out scan. **Budget:** 5 passes per phase; 3 attempts per failing check. **Branches:** `peakskill/m4-phase1-prereg`, `peakskill/m4-phase2-labels`, `peakskill/m4-phase3-release-bar`.

**Read first:**
- REQUIREMENTS N6, N7, N8, N11, N12 and "Evidence maturity"
- TASKS rows M4.1–M4.6
- DECISIONS 2026-10-31 (evaluation, single-labeller fallback)
- `facts/M3-dev-corpus.md` and `facts/M3-bench-static.md` (repos already seen, which must be excluded)
- `src/svalinn/rules/maturity.yaml`
- the rule definitions in ARCHITECTURE §4
- the accepted S4 and R1 limits in DECISIONS

## Already decided: build to these, don't redesign

Changing any of these is a **stop** (HANDOVER §7).

1. **Rules evaluated:** S1a, S2 and S4. Every other rule and every Bandit result stays `experimental` whatever happens. Detectors are evaluated only for the false-not-detected rate (N12).
2. **Held-out corpus** is disjoint from every repository Svalinn has seen. That means everything in `facts/M3-dev-corpus.md`, `facts/M3-bench-static.md`, `scripts/facts/fixtures/` and `bench/`. The plan's "37 prevalence repos" list was never recorded anywhere (checked 2026-11-05); log that in DECISIONS and exclude every repo that **is** recorded.
   - Repos are public, fetched by script at pinned commit SHAs, and never vendored.
   - Candidate pools are drawn by a written, seeded procedure: GitHub search queries listed verbatim, then a seed-based random pick. They are not hand-picked for results.
   - Each rule's pool aims at n ≥ 20 findings with ≤ 5 findings per repo. If a pool can't reach n ≥ 20 after the procedure, that rule stays `experimental` with the reason recorded. Never pad the pool.
3. **Pre-registration before any held-out scan.** The manifest is committed and pushed **before** the first held-out scan, and its commit is the M4.1 evidence. It holds:
   - the repo list with SHAs and the selection procedure and seed;
   - the frozen engine commit and rule-pack digest;
   - the rubric;
   - the metrics and thresholds.

   After that, rules may not change during the evaluation. A rule fix found during M4 is recorded as a v0.2 item, or it restarts M4 for that rule with a new pre-registration.
4. **Rubric:** yes/no questions per rule. Builder drafts them; **Suchit approves them before labelling** (Hand-back 1).
   - **Strict "true positive":** every question is "yes".
   - **Lenient "acceptable":** a maintainer would agree the finding is worth showing.
5. **Labelling tool:** `scripts/label.py`, run by Suchit locally.
   - It shows one finding at a time, in seeded random order: rule question, file, surrounding code, repo link at the pinned SHA.
   - It **hides Svalinn's severity and status** and, during relabelling, all earlier labels.
   - It writes `eval/labels/<round>.csv` with the item id, round, timestamp, the answers and an optional note.
   - The relabel sample is a seeded random 30% drawn by the tool, and the earliest allowed relabel date (round 1 + 14 days) is enforced by the tool.
6. **Metrics** (pre-registered, from REQUIREMENTS):
   - **Precision:** strict ≥ 0.80 with Wilson lower bound ≥ 0.65 at n ≥ 20, and lenient ≥ 0.95.
   - **Noise:** median ≤ 10 error+warning findings per held-out repo.
   - **Agreement:** intra-rater Cohen's κ or PABAK ≥ 0.70 on the 30% sample.
   - **Recall:** mutation recall ≥ 0.90 for evaluated rules, with S3's cross-function recall reported separately.
   - **Detectors:** FEATURE_NOT_DETECTED wrong ≤ 5% (N12).
   - **Robustness:** 100% of held-out repos scan without crash; JSON identical ×3.

   A rule graduates only if it meets **every** applicable bar. Otherwise it stays `experimental`, with the numbers published either way.
7. **Mutation recall:** mutation operators insert true instances of each rule's pattern (several syntactic forms per rule, including the forms fixed in M3-B) into held-out files. Where possible the operators are written from the rule's **definition in ARCHITECTURE §4**, not from the rule's code. Miss classes are documented, never patched during M4.
8. **Detector check (N12):** for each held-out repo, the builder lists the evidence for and against each capability with `file:line`. Suchit confirms present / absent per capability in the labelling tool (a quick round, separate rubric).
9. **Side-by-side benchmark (M4.6):** Svalinn, garak and promptfoo each run on the `svalinn-bench` apps (vulnerable, hardened, gated) through the same scripted mock model. For each tool record: setup steps, wall time, findings, and whether each planted issue was found. Note that garak and promptfoo may use LLM judges or detectors where Svalinn uses none. Publish as is, **including where the others do better**. garak and promptfoo are run from pinned versions in a throwaway environment; never as Svalinn dependencies.
10. **Graduation is a data change only:** `maturity.yaml` entries flip to `evaluated` in Phase 3 for rules that passed, and nothing else changes. The evaluation report and the CSVs are published in `eval/`.

## Phases and hand-backs

### Phase 1 — Pre-registration and kits (builder) → PR, then Hand-back 1
1. **Corpus procedure.** Write `eval/PREREGISTRATION.md` with the selection procedure (search queries, filters, seed), the exclusion list (decided item 2), the metrics and thresholds (item 6), the frozen engine commit and rule-pack digest, and the draft rubric (item 4). Write `scripts/eval_corpus.py` to produce the repo list with SHAs.
2. **Freeze.** Commit and push the manifest **before** any held-out scan. That commit is the evidence for criterion G1.
3. **Scan.** Run the engine in the scanner image on every held-out repo, three times. Record crashes, INCOMPLETE markers and byte-identity. Build the labelling items: S1a, S2 and S4 findings, at most 5 per repo, sampled by seed if over.
4. **Kits.** Build `scripts/label.py` (item 5) and its tests: it hides status and earlier labels, the relabel draw is seeded, and the 14-day rule is enforced. Build the detector-evidence lists (item 8).
5. **Mutation recall** (item 7): operators, a run over held-out files, recall per rule, miss classes. This doesn't need labels.
6. **Side-by-side benchmark** (item 9). This doesn't need labels.
7. **PR.** Open the Phase 1 PR, then **hand back**. Suchit approves or edits the rubric, then runs round 1 labelling and the detector round.

*Phase 1 is done when:* G1–G5 are recorded and the PR description tells Suchit exactly how to run `scripts/label.py` (one command) and roughly how long it takes.

### Phase 2 — Labels in (Suchit runs the tool; builder checks)
Suchit commits `eval/labels/round1.csv` and `eval/labels/detectors.csv`, by PR or by handing the files to the builder. The builder:
- validates the files (every item labelled once, ids match, timestamps present);
- computes **preliminary** precision and noise, clearly marked preliminary until agreement is in;
- records the earliest relabel date.

**Hand back.** On or after that date, Suchit runs `scripts/label.py --relabel`.

### Phase 3 — Agreement, release bar, graduation (builder) → PR with independent methodology review
Once `eval/labels/round2.csv` exists:
1. Compute agreement (item 6).
2. Compute the final metrics and write `eval/REPORT.md` (headed "single-labeller evaluation"), with per-rule tables, Wilson intervals, miss classes and the side-by-side results.
3. Flip `maturity.yaml` only for rules that passed every bar.
4. Re-run `make check`, `make meta`, `make bench`, `make image-test` and `make bench-static`.
5. Get an **independent methodology review**: a fresh-context agent checks pre-registration timing, sampling, blindness, metric arithmetic (re-computing them from the CSVs) and whether any claim goes beyond the data.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| G1 | Pre-registration: the manifest commit is pushed and earlier than every held-out scan artifact; the corpus is disjoint from every recorded repo; the selection is reproducible from procedure + seed | `git log`; `scripts/eval_corpus.py --check` |
| G2 | Robustness: 100% of held-out repos scan in the image without crash; evidence identical ×3; INCOMPLETE rate and causes reported | `make eval-determinism` |
| G3 | Labelling kit: tests prove status and severity are hidden, earlier labels are hidden on relabel, the 30% draw is seeded, and relabel before day 14 is refused | `pytest tests/eval` |
| G4 | Mutation recall per rule, with S3 cross-function reported separately; miss classes documented; no rule changed during M4 | `make eval-mutation` |
| G5 | Side-by-side: all three tools run on all three bench configurations; setup steps, time and findings recorded; published as is | `make bench-compare`; `eval/SIDE-BY-SIDE.md` |
| G6 | Labels: round 1 and the detector round are complete and valid; **every label was written by `scripts/label.py` from Suchit's input** (the builder wrote none) | `make eval-labels` |
| G7 | Agreement: κ or PABAK on the 30% sample, relabel ≥ 14 days after round 1 | `make eval-labels` |
| G8 | Release bar: per-rule precision (strict with Wilson lower bound, lenient), noise, recall and N12 detector error computed from the CSVs; rules that pass every bar flipped to `evaluated`, all others stay `experimental` with numbers shown | `make eval-report`; `eval/REPORT.md` |
| G9 | After graduation: a scan of a fixture with a graduated rule's pattern gives FAILURE_OBSERVED and fails the gate; `make check`, `meta`, `bench`, `image-test`, `bench-static` green | CI |
| G10 | Independent methodology review: re-computes the metrics from the CSVs, checks pre-registration order and blindness; no open blocker or major | PR description |

## Stop and hand back when
- Labels are needed (Hand-back 1, and the relabel date). **Never fabricate, estimate or "assist" a label.**
- A pool can't reach n ≥ 20: report it and keep the rule experimental. Don't widen the procedure silently; a procedure change needs Suchit and a new pre-registration.
- A rule needs fixing to pass: don't fix it inside M4 (decided item 3); report it.
- Anything in HANDOVER §7.

## Out of scope
- Rule changes (v0.2 or a new M4 round).
- Second-labeller recruitment.
- Evaluating S1b, S3, SX or Bandit for graduation.
- The register (M0.3).
- Release and publishing (M5).

## After this goal
**M5, release:**
- PyPI Trusted Publishing and the published scanner image; the image digest replaces the local image ID;
- the GitHub Action, with the S1 trusted-ref baseline and probes refused on PR events;
- docs tested in a clean container;
- a final independent review and security review;
- release blockers S1, R1 and T16/T17 closed or accepted by Suchit;
- before release: the real register (M0.3) or the clean-room fallback (M0.5), and the D11 Ollama run.

**Publishing is Suchit's call.**
