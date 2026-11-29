# Goal — M5-B: finish v0.1 for release

**Chosen by council (2026-11-29).** Three independent judges compared three options:
- (A) finish M5-B and release with static rules experimental;
- (B) fix rule quality and re-evaluate first;
- (C) minimal release, deferring register and reviews.

All three ranked A first. Each judge flagged the same four gaps in A, and they are built in below as Step 0, item 6, item 7 and item 1's target.

**Goal.** Make v0.1 releasable without claiming more than the evidence supports. Concretely:
- scans rarely end INCOMPLETE for reasons that can't affect any rule;
- the CLI refuses probes on pull requests;
- the engine tools are current and re-benchmarked;
- the register and NOTICE are licence-clean;
- the release notes disclose the preliminary, model-labelled M4 results and every known limit;
- a final independent review and a final security review have passed;
- `RELEASE.md` shows only Suchit's own steps (decisions and publishing) left.

**Why now.** M4 is finished, model-labelled and preliminary, with no graduation (PR #12). Every remaining item is release hygiene, and none of it depends on rule quality. The rule fixes the labels pointed to go to v0.1.1 with a fresh evaluation (see "After this goal").

**Route:** new feature + release preparation, milestone M5 (second half). **Security gate: applies.** **Gate:** independent design review + independent security review, each with a re-check of every fix commit. **Budget:** 5 passes; 3 attempts per failing check. **Branch:** `peakskill/m5b-release-finish`. **Estimate:** 2–3 builder days, plus Suchit's decisions.

**Read first:**
- `docs/peakskill/RELEASE.md`
- SECURITY-REVIEW release blockers 1–6 and R1
- `eval/model-labels/REPORT.md`
- `eval/PHASE1-RESULTS.md`, the INCOMPLETE causes
- DECISIONS 2026-11-05 to 2026-11-29
- TASKS rows M0.2, M0.3, M0.5, M5.2–M5.4

## Step 0 — preconditions (stop if not met)

1. **CI must run.** On 2026-11-29 every CI job failed to start because the private repo's GitHub Actions minutes or billing ran out. That has to be fixed by Suchit fixing billing or raising the spending limit, or by the monthly reset. **Do not make the repo public to get free minutes** until the register licence question (item 4) is settled. Going public is a release decision, and it is Suchit's.
2. **PR #12 (M4 model labels) is merged** with CI green. Merging it ends M4, which **lifts the M4 engine freeze**. Record the lift in DECISIONS with the merge commit.
3. `make install && SVALINN_REQUIRE_TOOLS=1 make check && make meta && make bench` are green on `main` before any change.

If 1 or 2 isn't true, stop and hand back (HANDOVER §7).

## Already decided: build to these, don't redesign

Changing any of these is a **stop**.

1. **INCOMPLETE-rate fix** (Suchit, 2026-11-05; council: give it a target).
   - **Measure first.** Classify every INCOMPLETE cause from the M4 held-out scans.
   - **The change.** A file that **cannot affect any rule or detector** is skipped and marked. Examples: a non-Python file of a type no rule reads, or a data or asset file over a size cap. "Skipped and marked" means the file is listed with its reason in the evidence `coverage` and in the report, under a named, counted category. It is never silently dropped.
   - **What stays INCOMPLETE.** A file a rule could read: an unparseable `.py` file, a notebook, an MCP or requirements config, a lockfile used by the B614 filter. Any cap hit on such a file. Any tool error.
   - **Rules.** Rule logic is unchanged.
   - **Target.** Re-scan the same 90 held-out repos at the pinned SHAs. The INCOMPLETE rate must drop from 25.6% to **≤ 10%**, with zero cases where a skipped file is in fact rule-relevant (a test checks every skip category against every rule's file-type list). If ≤ 10% isn't reachable without skipping rule-relevant files, record the reached rate and the remaining causes, and hand back. **Never** reach the target by weakening fail-closed.
2. **CLI probe guard** (Suchit, 2026-11-10, option B): `svalinn probe` refuses `pull_request*` events (same environment checks as the Action) with a clear message and a non-zero exit. The strict xfail from M5-A becomes a passing test, and a meta-test shows it fails with the guard removed.
3. **Dependabot PR #11**, including the Semgrep bump:
   - merge it after the freeze lifts;
   - update the pinned versions in `engine-tools`, the image and NOTICE;
   - re-run `make bench`, `make bench-static` and `make image-test`;
   - re-scan the held-out corpus and record any finding that changed between the old and new Semgrep. Only S3 uses Semgrep, so expect S3-only differences and explain any other.
4. **Register (M0.3 / M0.5).** This is a decision Suchit has to make; the builder asks it once, at Step 0, with a recommendation. What each risk ID R01–R37 means is defined only in Suchit's course workbook. The options:
   - **(a) Workbook export + course permission:** the full Svalinn Risk Register, the workbook-derived text under CC BY-SA 4.0 with attribution in NOTICE.
   - **(b) Workbook export, no permission:** a clean-room register. Svalinn writes its own titles and short descriptions, cites only public framework IDs (OWASP LLM 2025, OWASP Agentic 2026, NIST AI 600-1, EU AI Act articles) and reuses no workbook wording.
   - **(c) No workbook by the time Step 4 starts:** **register-lite.** Only the 11 assessable risks (R01, R03, R04, R05, R06, R07, R11, R12, R14, R15, R36) get Svalinn-written titles, derived from what Svalinn's own rules and probes test, plus public crosswalk IDs. The other 26 are listed as "reserved, not assessed in v0.1", and the README says so.

   In every case, `svalinn register validate` becomes real (it exits 0 or 1, and no longer 3), and the stub register is retired from production paths.
5. **NOTICE (M0.2):** every bundled or adapted source with URL, licence and the changes made: Semgrep (LGPL-2.1-or-later, source pointer), Bandit, the base-OS package list, and the register sources per item 4.
6. **Release notes disclose the evidence honestly** (council). `docs/RELEASE-NOTES-v0.1.md` states:
   - static rules are experimental: they warn and never block;
   - probe findings block;
   - the M4 evaluation was **model-labelled, not human-verified, and preliminary**, with the per-rule numbers and the detector error rate copied from `eval/model-labels/REPORT.md` by a script, never typed by hand;
   - every known limit: R1 as decided by Suchit, S1 until signing, S4 tool-name matching, detector misses on memory and multi-agent, the INCOMPLETE causes that remain, and that streaming responses are not covered.
7. **R1 decision (council).** The builder writes `docs/peakskill/R1-DECISION.md`, one page: what R1 is, what M2-B and M3-B narrowed (the request count on controlled endpoints, the static coverage check, the guide rule), what remains, and two options: accept as a documented v0.1 limit, or keep blocking until v0.1.1 work closes it. Include a recommendation. **Only Suchit decides.** The release notes reflect his answer.
8. **Final reviews:** fresh-context reviewers, using a different model from the one that wrote the code, as Suchit's crew rule says.
   - **Design / release-readiness review:** docs accuracy, release notes against evidence, packaging.
   - **Security review:** the whole v0.1 surface against release blockers 1–6, plus the new skip logic and probe guard.

   Every fix commit gets a re-check. A High can only be accepted by Suchit.
9. **Nothing is published.** No PyPI or GHCR upload, no tag, no repo visibility change. Those are Suchit's steps, listed in `RELEASE.md`.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| J1 | Step 0 met: CI runs, PR #12 merged, freeze lift recorded | DECISIONS; CI |
| J2 | INCOMPLETE: cause breakdown before/after on the 90 held-out repos; rate ≤ 10% (or the reached rate plus causes, handed back); every skip category proven rule-irrelevant by a test; skipped files listed in coverage and report; fail-closed meta-tests still go red when controls are removed | `make eval-incomplete` (new); `pytest tests/core tests/security` |
| J3 | CLI probe guard: refuses every `pull_request*` event; strict xfail now passes; meta-test red with the guard removed | `pytest tests/action/test_probe_gating.py` |
| J4 | Semgrep/Dependabot: #11 merged; pins updated in group, image and NOTICE; bench, bench-static and image-test green; held-out finding diff recorded and explained | `make bench bench-static image-test`; `docs/peakskill/facts/M5B-semgrep-diff.md` |
| J5 | Register: the option Suchit chose is implemented; `svalinn register validate` exits 0 on it and non-zero on broken fixtures; no workbook wording under option (b) or (c) | `pytest tests/core/test_register.py`; `svalinn register validate` |
| J6 | NOTICE complete per decided item 5; licence check passes | `make license-check policy-check` |
| J7 | Release notes: numbers generated from `eval/model-labels/metrics.json`; every limit in decided item 6 present; "model-labelled, not human-verified, preliminary" stated | `pytest tests/release/test_release_notes.py` |
| J8 | `R1-DECISION.md` written, Suchit's answer recorded in DECISIONS and reflected in the release notes and SECURITY-REVIEW | review |
| J9 | Final independent design review and final security review done with re-checks; no open blocker, major, Critical or unaccepted High | SECURITY-REVIEW gate log; PR description |
| J10 | `RELEASE.md`: every blocker closed or accepted by Suchit, with evidence; the only open rows are Suchit's (publishing setup, go-ahead, visibility) | review |
| J11 | Everything green: `make check`, `meta`, `bench`, `image-test`, `bench-static`, `docs-test`, `release-dryrun`, `policy-check`; CI green on the PR | CI |

## Steps
- **Step 0:** preconditions (above). Ask Suchit the register question (decided item 4) with a recommendation: option (b) if he can share the workbook export, otherwise (c).
- **Step 1:** CLI probe guard (J3). It is small, so it goes first.
- **Step 2:** Dependabot #11 and the re-benchmarks (J4).
- **Step 3:** INCOMPLETE: measure, design the skip categories with their tests, implement, re-scan (J2).
- **Step 4:** register per Suchit's answer, plus NOTICE (J5, J6).
- **Step 5:** R1 memo, then hand the decision to Suchit (J8). Continue with Step 6 while waiting.
- **Step 6:** release notes and their test (J7). Update README and docs where behaviour changed; keep `make docs-test` green.
- **Step 7:** final reviews and re-checks (J9).
- **Step 8:** `RELEASE.md`, state files, HANDOVER §9 report. Leave the PR as draft until the reviews are done (J10, J11).

## Out of scope
- **Rule-quality changes:** S4 fixed-command tools, S2 noise, the memory and multi-agent detectors. These are v0.1.1, with a fresh pre-registered evaluation.
- Human labelling and graduation.
- Publishing, tags, repo visibility, Trusted Publishing setup (Suchit).
- Signing and SBOM, streaming targets, more rules (v0.2).

## After this goal
1. **Suchit:** claim `svalinn` and `svalinn-probe` on PyPI; configure Trusted Publishing on PyPI and GHCR; decide on repo visibility; approve the release.
2. **v0.1.1 (council option B, deferred):**
   - S4 skips tools that only run fixed commands;
   - S2 noise reduction;
   - memory and multi-agent detector recall;
   - a fresh pre-registered evaluation, with human labels if Suchit wants any rule to graduate.
