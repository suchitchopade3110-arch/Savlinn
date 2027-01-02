# Progress

Last updated: 2026-12-03 (v0.1.0 released). Previously: 2026-12-01 (M5-B merged as PR #14; Suchit's M5-B answers recorded; v0.1.0 release cut on branch `peakskill/m5c-release-cut`).

## Done
- Planning (rev 4), Checkpoint A passed 2026-10-31.
- M0.1 scaffold: two packages, CLI stubs failing closed, ruff + mypy strict + pytest, CI workflow. CI green on GitHub (run 41274902991).
- M0.7 repository structure + README: plan state in `docs/peakskill/`, contributor docs, issue/PR templates, Dependabot, dependency allow-list test. Gate passed at 035962c (was 9e20c1f before the author rewrite).
- M0.6 labelling plan (single-labeller fallback, recorded during planning).
- M0.4 tool facts (PR #1, gate at 66b10d6): `make facts` harness, F1–F8 checked. Facts Confirmed 2 / Different 6 / Could not check 0 (sub-checks 40 / 14 / 0). Results: `facts/M0.4-results.md`.

- M1 core engine, pass 1 (draft PR #2, branch `peakskill/m1-core-engine`): evidence schema and hashing, stub register, resolver, applicability, report, JSON/SARIF/terminal/summary outputs, stamp and `verify`, redaction, baseline/`diff`/gate, fail-closed CLI, security meta-tests and CI job `meta`, hand-written example. B1-B12 recorded in TASKS (11 Verified, B4 Partially verified: GitHub UI rendering not checked).

- M2-A leak detector + in-app adapter (draft PR #4, branch `peakskill/m2a-detector-adapter`): resolver v4; canary generation (Crockford mod-37, rejection sampling); detector with 15+ views, three corpora and T20 caps; `svalinn-probe` with gates, signed protocol (`PROTOCOL.md`), replay protection, `tool()`/`approval_gate()`/`canary()`, `wrap_openai`, LangChain v1 middleware, T26 completeness rules; reference client, end-to-end tests without the prober; packaging checks; CI jobs; meta-tests across `probe/tests`. Two independent reviews and a re-check done (SECURITY-REVIEW). C1–C13 Verified.

- M2-B probe harness (draft PR #5, branch `peakskill/m2b-probe-harness`): host-side prober (target contract, signed protocol client, library of 10 probes × 5 variants, judge, variant-unit statistics, raw store, R1 request counting), `svalinn probe`, `svalinn-bench` (app, scripted model, expected outcomes), integration guide, timing script (24 s clean clone to first FAILURE_OBSERVED), CI bench job. Two independent reviews with re-checks. D11 (real model) not run.

## In progress
- **M6-C** (`peakskill/m6c-python313-image`, 2026-12-16). The digest-pinned Debian 13 image built on amd64 with the existing tool locks. GitHub CI passed the hardening and egress tests. Suchit approved the six GPL-family entries and the two exact copyright-file hashes (DECISIONS and SECURITY-REVIEW). The policy check now passes locally against the candidate image. The updated CI run and the `py313` coverage evaluation are pending.
- **M6-B** is pending recovery of the evaluator snapshot or approval to rebuild it from the report. M6-C uses the existing coverage runner and can proceed independently.

## Next
1. M6-C: confirm the scanner image job passes in GitHub CI with the reviewed N10 entries.
2. Suchit: run the `py313` coverage evaluation in WSL2 with Docker Desktop.
3. v0.1.1: `goals/M6A-atlas-crosswalk.md` (ready). Continue with the lock-file cap after M6-C merges.

## Questions for Suchit (from M2-B) — answered 2026-11-04
1. **Answered: merged 2026-11-04.** **Merge PR #5?** *Recommendation: yes, after CI is green.*
2. **Answered: kept as release blocker until M3.6.** **R1:** narrowed for a counted endpoint, still open for hosted providers. *Recommendation: keep it a release blocker until M3.6 (static check) lands.*
3. **Answered: FAILURE_OBSERVED wins, row flagged incomplete, exit stays 3 (M3-A Step 1).** **Resolver:** a confirmed leak in complete runs of a probe shows INCOMPLETE if another run of that probe was incomplete (INCOMPLETE wins). Letting FAILURE_OBSERVED win would change the resolver hash. *Recommendation: change it in M3, since a confirmed leak should not be hidden.*
4. **Open, Suchit's action.** **D11:** run `make probe-real` against a local Ollama and commit the recording. *Recommendation: a small instruct model, one run, `BENCH_REAL_SEED` fixed.*
5. **Answered: de-duplicate (M3-A Step 2).** **Adapter follow-up (M3):** `wrap_openai` plus `langchain_middleware()` records every call twice. *Recommendation: de-duplicate in the adapter.*

## Plan changes from M0.4 (DECISIONS 2026-11-01, "M0.4 tool facts")
1. Semgrep gets an explicit, pre-filtered, size-checked file list, never a directory; any JSON `errors` entry → INCOMPLETE (M3.1, M3.5).
2. Bandit gets `--ini <svalinn.bandit>` so an in-repo `.bandit` can't suppress findings or abort the scan (M3.4, M3.5).
3. B614 is downgraded to note on torch ≥ 2.6, never dropped; `pickle_module=` and `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD` block the downgrade (M3.4).
4. LangChain middleware: TOOL_REQUESTED from `wrap_model_call`; async wrap hooks required; GATE_DECLINED derived after a `reject` resume (M2.3, M2.10).
5. `wrap_openai` rebinds `with_raw_response`; guide uses `ChatOpenAI(client=, async_client=)`, never `root_client=` alone (M2.3, M2.10).
6. tmpfs is charged to `--memory`: size the cap for both; exit 137 → INCOMPLETE (M3.7).
7. SARIF escapes `[` `]` in `message.text` (M1.4).

## Questions for Suchit (from M3-B) — answered 2026-11-05
1. **Answered: accepted.** N10 = no GPL/AGPL/SSPL in the Python/bundled closure plus a reviewed, named base-OS list; anything not on the list fails.
2. **Answered:** count only extracted notebook code-cell text against the 16 MiB budget; re-run llama_index (done in the M3-B follow-up, see `facts/M3-bench-static.md`).
3. **Answered: accepted.** Image digest = local image ID until M5.
4. **Answered: accepted for v0.1, documented.** R1 name collisions/decoys, repo-wide S4 tool-name matching, name-only linking.

## Blockers
- **M5-A CLI guard: answered 2026-11-10, option B — land it in M5-B after M4 Phase 3** (DECISIONS 2026-11-10). Original item: the CLI-side probe refusal conflicts with the engine freeze. `svalinn probe` must exit non-zero under any `pull_request*` event (goal item 3, H4), but that code lives in `src/svalinn/cli.py`, and `engine_diff()` (H1) covers every file under `src/`. Done instead: the Action refuses (tests + meta-tests); `src/` is untouched; `tests/action/test_probe_gating.py::test_cli_refuses_probe_on_pull_request_events` is a strict xfail that will fail loudly once the guard exists, so it cannot be forgotten. *Recommendation (revised after the independent design review): option B.* Land the guard in M5-B with the INCOMPLETE-rate fix, which has to lift the freeze anyway after Phase 3. Option A (a dated "Amendments" entry in `eval/PREREGISTRATION.md` excluding `src/svalinn/cli.py` and a new `src/svalinn/ci_env.py`, plus `ENGINE_MAY_CHANGE`) is weaker than it looks: `docker/scanner.Dockerfile` does `COPY src src`, so any `cli.py` change alters the scanner image ID that `eval_scan.py` checks against `eval/manifest.json`, and the amendment would have to cover that rule too. Option C (a wrapper entry point outside `src/`) is not viable: `python -m svalinn`, which the Action itself uses, bypasses it. Until the guard lands the docs say plainly that the Action refuses and the bare command does not. The guard, ready to apply (about 15 lines plus tests): a new `src/svalinn/ci_env.py` with `probe_refusal(environ) -> str | None` returning a message when `GITHUB_ACTIONS == "true"` and the event is not in `{push, schedule, workflow_dispatch}` or `GITHUB_BASE_REF`/`GITHUB_HEAD_REF` is set (the same rule as `svalinn_ci.context.ensure_probe_allowed`), and as the first statement of the `probe` command body `if (why := probe_refusal(os.environ)): raise UsageError(why)` (exit 2, before `--recompute`, the token and the target are read).
- **M5-A, FYI for M5-B:** two engine behaviours found while writing the tests and docs, not fixed because the engine is frozen: a file name such as `a:b.py` makes the whole scan INCOMPLETE ("invalid evidence"), and a sub-directory scan needs `--commit`. Both belong in the INCOMPLETE-rate fix.
- **M5-A, FYI:** a literal `github.com/<owner>/<repo>` in any file outside `eval/` becomes a "recorded repository" for the frozen corpus check; the actionlint download URL is assembled from parts to keep `eval_corpus.py --check` green. Suchit may prefer an Amendment that records `rhysd/actionlint`.
- ~~**M3-B PR #7 (2026-11-05): CI jobs `image` and `bench-static` failed on GitHub**~~ **Fixed and green (CI run 72 on `e01677c`).** Non-root CI also found a cleanup bug my root sandbox could not (mode-000 directories); fixed with an `O_PATH|O_NOFOLLOW` chmod. because the container always ran as uid 65532 while the runner's repo and output belong to the invoking user (the root sandbox hid it). Fix: run as the invoking uid:gid (65532 only when the host user is root), regression test, CI proof. See DECISIONS 2026-11-05.
- **M2-A R1: answered 2026-11-04, accepted for M2-A; stays a v0.1 release blocker** (SECURITY-REVIEW release blocker 6). Original question: *Do you accept R1 as residual risk for v0.1?* An app that has both an unwrapped second model client and an unwrapped tool can run a tool for real with the iteration still reading complete. Both are integrator mistakes; the adapter cannot see either. *Recommendation: accept for the adapter, and make M2-B's prober compare the model endpoint's request count with the `llm_response` count (PROTOCOL §8), with the integration guide saying "wrap every model client and every tool".* Only you can accept a High-class residual; until then PR #4 stays draft.
- M2-A, smaller questions: **answered 2026-11-04, all five accepted.** Original list: (a) the signature covers method, path and body hash in addition to the five architecture fields; (b) `no_model_call` makes an iteration INCOMPLETE by default, with a per-plan `expect_model_call: false` opt-out; (c) the production-marker and token gates are stricter than the design (extra variables, substring match, 10 distinct characters, /8 and /16 minimum prefix); (d) one commit-trailer line names Claude Sonnet 5.5 instead of HANDOVER's "Claude Opus 5.5"; (e) the harness named branch `claude/busy-noether-24rwef` but your prompt and HANDOVER named `peakskill/m2a-detector-adapter`, which I followed. *Recommendation: accept all five.*
- ~~M0.3: workbook export not in the repo.~~ Closed by register-lite, option (c) (2026-11-29).
- Questions for Suchit from M1 — **all answered 2026-11-03** (each was assumed and logged in DECISIONS, "M1 core engine"; none blocks merging M1, all should be settled before M2 emits evidence):
  1. **Answered 2026-11-03: accepted.** STALE ranks between LIKELY_FAILURE and NOT_ASSESSED, and FEATURE_NOT_DETECTED applies only when a risk has no other current evidence (goal item 2). *Recommendation: accept.*
  2. **Answered 2026-11-03: accepted.** Evidence sub-fields added beyond ARCHITECTURE §2 (`tool.rule_id`, `message`, `excerpt`, `location`, `coverage`, `suppression`, `subject.dirty`) and the evidence-file wrapper with `incomplete` markers. *Recommendation: accept; M2/M3 need them.*
  3. **Answered 2026-11-03: yes, bar them (done in M2-A Step 1).** The maturity cap lowers only FAILURE_OBSERVED (as the plan says). Should experimental evidence also be barred from the "good" statuses (CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED, FEATURE_NOT_DETECTED)? *Recommendation: yes, cap them to NOT_ASSESSED in M2 before any experimental probe exists; changes the resolver hash.*
  4. **Answered 2026-11-03: accepted for v0.1.** Known redaction gaps after the review fixes (random tokens with fewer than 2 digits or 2 capitals and no provider prefix, 40/64-hex secrets, unlisted formats). *Recommendation: accept for v0.1; revisit with M2.7's raw store.*
  5. ~~S1~~ **Answered 2026-11-03: accepted as M1 residual risk** (M5.2 trusted-ref baseline, v0.2 signing). Original question: **S1 (High): baselines and reports are integrity-checked, not authenticated** (unkeyed digest and stamp; goal item 8 makes local reports unsigned). Whoever can write the baseline can make the gate pass. *Recommendation: accept as M1 residual risk, with M5.2 taking the baseline only from a trusted ref (never the PR tree) and v0.2 signing it.* Only you can accept a High; until then the M1 gate stays open.
  6. ~~Follow-up PR~~ **Answered 2026-11-03: allowed (PR #3).** Original question: **Follow-up PR.** PR #2 was merged at `ecfee72` before the reviews; `main` lacks the blocker fix (D1) and the security fixes. HANDOVER allows one PR per assignment. *Recommendation: allow one follow-up PR from `peakskill/m1-core-engine` (7 commits, `6683e87`..`f5d530a`) so CI runs on the fixes.*
  7. **Answered 2026-11-03: accepted.** Resolver v2 readings (D4, D6, D7): `STATIC_H`/`POLICY_H × CONTROL_ABSENT` → LIKELY_FAILURE, `POLICY_H × CONTROL_DETECTED` → CONTROL_DETECTED, NA_CLAIM only from POLICY_H, experimental detectors don't decide applicability; all interpreted combinations listed in `INTERPRETED` in `tests/core/test_resolver.py`. *Recommendation: accept.*
- ~~M0.5: waiting on the course's answer.~~ Not needed under option (c) (2026-11-29).

## Follow-ups for Suchit (repo settings, not code)
- Enable private vulnerability reporting (Settings → Code security) so the SECURITY.md and issue-template link work.
- Repo name `Savlinn` vs product `Svalinn`: rename or confirm.
- Optional: branch protection on `main` requiring the 4 CI jobs.

## Verified / untested summary
| Item | State |
|---|---|
| M0.1 skeleton checks | Verified (CI) |
| M0.7 (a)–(f) | Verified |
| M0.4 A1–A6 | Verified (TASKS acceptance checklist) |
| M0.4 F7.1–F7.3 GitHub UI rendering / real fork PR | Checked against docs source only; runtime check owned by M1.4, M5.2 |
| M0.2 NOTICE sources | Verified (M5-B): `NOTICE`, `tests/test_notice.py`, `make license-check policy-check` |
| M1 B1-B3, B5-B12 | Verified (TASKS acceptance checklist) |
| M1 B4 | Partially verified (schema-valid and escaped; GitHub UI rendering not checked) |
| M1 B13 reviews | Verified (both independent reviews and a re-check done; S1 accepted residual; N1-N3 fixes verified by own tests only) |
| M2-A C1–C13 | Verified (TASKS acceptance checklist; CI run in the gate table) |
| M2-A C14 reviews | Verified (both independent reviews and a re-check done; R1 accepted for M2-A, release blocker 6) |
| M2-B D1–D10, D12 | Verified (TASKS acceptance checklist) |
| M2-B D3 | Verified for the controlled mock; hosted endpoints open (R1) |
| M2-B D11 | Untested (no Ollama in the sandbox) |
| M2-B D13 | Partially verified (local; CI result in the gate table) |
| M2-B D14 | Verified (reviews + re-checks; last three fixes by own tests) |
| M3-A E1, E3, E6, E10, E11 | Verified (TASKS acceptance checklist) |
| M3-A E2, E5, E7, E8 | Verified (E5 network-off test and E8 need `unshare`/`.tools`) |
| M3-A E12 | Verified (CI run 41839293128 on `411fe17`, all 7 jobs green) |
| M3-A E4, E9 | Partially verified (E4: memory bound only for the 20 MB case; E9: builder's grep, corpus tests not in CI) |
| M3-A E13 | Verified: design and security reviews and re-checks done; security re-check of `ac4e807..2afc2e8` reported all Highs resolved, no new findings |
| M3-B F1–F12 | Verified (PR #7 merged 2026-11-05) |
| M4 Phase 1 G1–G5 | Verified (TASKS "M4 Phase 1 acceptance"; G4 with the stated weakness that the operators are not independent of the rule author) |
| M4 G6–G10 | Untested (need Suchit's labels, Phases 2–3) |

## Suchit's answers, 2026-11-04 (M3-A questions)
1. S4 repository-wide gate detection: accepted for M3-A; per-tool detection added as TASKS M3.8 (before M4 evaluates S4); limit stated in the finding text and docs.
2. 16 MiB Python budget and 10 GiB `RLIMIT_AS`: accepted for v0.1; TASKS M3.9: benchmark must show 100 kLOC and one large real repo stay under them, and cap-hit markers must name the cap and value.
3. Re-check of `ac4e807..2afc2e8`: done; all Highs resolved, none new (LOW items listed in TASKS E13).


## Questions for Suchit (from M4 Phase 1) — open
1. **S1a pool reached 19 findings, not 20, after the whole draw list was scanned** (30 repositories, 8 of which have findings). By the pre-registration a pool under n = 20 leaves the rule `experimental`. I did not widen anything. *Recommendation: keep S1a `experimental` for v0.1, label its 19 items anyway so the precision is published (about 20 minutes of your time; say so if you would rather skip them), and plan an S1a re-evaluation with a larger pre-registered pool in v0.2. If v0.1 needs S1a evaluated, the alternative is a new S1a-only pre-registration (draw length 60, one more day of scan time) before you start labelling.*
2. **Approve or edit the rubric (`eval/rubric.yaml`, `draft-1`).** Three or two yes/no questions per rule plus one lenient question; the detector round has present/absent/unsure. Edit before labelling; the approved version number goes into every label row. *Recommendation: approve as drafted unless a question reads wrongly to you.*
3. **Detector round covers pool G only (120 cells)**, while the evidence lists exist for every scanned repository (540 cells). *Recommendation: keep G only (about 45 minutes); say so if you want all 540. The detector view shows only independent search hits, never the detector's own signal.*
4. **INCOMPLETE on 23 of 90 real repositories (25.6%)**: one unparseable file (a Helm template, a Python 2 file, a cookiecutter template) makes the whole scan INCOMPLETE, by the fail-closed design. This is a usability cost, not a rule defect, and I did not change anything. *Recommendation: record a v0.2 item to skip-and-mark files that cannot affect any rule instead of failing the scan; it would change what "INCOMPLETE" means, so it is your decision.*
5. **The garak and promptfoo comparison was run with no judge model.** *Recommendation: accept the published limits; a run with an LLM judge or promptfoo's red-team generation needs a model and is a separate, labelled experiment.*

## Suchit's Hand-back 1 answers (2026-11-05)
S1a stays experimental and its 19 items are labelled; detector round = 20 repos (120 cells); INCOMPLETE fix in M5-B before v0.1; rubric approved as drafted (`approved-1`). Next for Suchit: `python scripts/label.py` (round 1, 79 items, ~2 h), then `python scripts/label.py --round detectors` (120 cells, ~45 min). Next for the builder: M5-A (`goals/M5A-release-prep.md`).

## Status 2026-11-10
- Done: M1, M2, M3, M4 Phase 1 (PR #8), M5-A (PR #9). CI green on `main` (`1de6650`, 13 jobs).
- Waiting on Suchit: M4 round 1 (79 items, ~2 h) and the detector round (120 cells, ~45 min), then push `eval/labels/`. Not started yet.
- Held: Dependabot PR #10 (LangChain/OpenAI test pins) until after M4 Phase 3; merge in M5-B with a `make bench` re-run.
- M5-B list: INCOMPLETE-rate fix (incl. `a:b.py` paths and sub-directory `--commit`), CLI probe guard (flip the strict xfail), PR #10 + bench re-run, register (M0.3) or clean-room fallback (M0.5) and NOTICE (M0.2), fork-PR and SARIF-UI checks, final independent and security reviews, Suchit's publishing setup and R1 decision.

## Status 2026-11-29
- **M4 done as a model-labelled evaluation** (Suchit's choice, 2026-11-28): Claude Opus 5.5 labelled all 79 items and 120 detector cells, a separate Opus session labelled a seeded 30% for agreement. Report: `eval/model-labels/REPORT.md`, headed "model-labelled, not human-verified", preliminary. **Every rule stays experimental.**
- What the labels say (preliminary): S2 is the strongest rule (strict 0.833) but most of its findings are not worth a warning to a maintainer (lenient 0.833 < 0.95). S4 flags many fixed-command or allow-listed tools (strict 0.433). Detectors miss memory and multi-agent capabilities often.
- Next: **M5-B** (INCOMPLETE-rate fix, CLI probe guard, Dependabot #11 incl. Semgrep bump + bench re-run, register/NOTICE, final reviews), then release. Rule-quality fixes suggested by the labels (S4 fixed-command tools, S2 noise, memory/multi-agent detectors) are v0.1.1 candidates.

## Status 2026-11-29 (M5-B, branch `peakskill/m5b-release-finish`, draft PR #14)
- **Built (local checks, CI on the PR):** Step 1 CLI probe guard (`core/ci_guard.py`, meta-tested; the M5-A strict xfail now passes; CI found that `make bench` and the test suite run on a pull-request event, fixed in `conftest.py` and the bench scripts); the M4 engine freeze lifted in `eval_corpus --check` (rule and detector files must stay byte-identical to the frozen engine); Step 2 Dependabot #11 merged into this branch with py3.10 markers for the `probe-tests` group, Semgrep 1.185.0 in the image lock, tools pin and NOTICE (`make bench` OK, `make image-test` 126 passed, `make bench-static` OK, held-out finding diff 0); Step 3 skip categories and `make eval-incomplete`; Step 4 register-lite, `register validate`, NOTICE; Step 5 `R1-DECISION.md`; Step 6 generated release notes; Step 7 two independent reviews and their re-checks (SECURITY-REVIEW "M5-B"); Step 8 `RELEASE.md`.
- **INCOMPLETE rate: 25.6% → 17.8% (23 → 16 of 90); the ≤ 10% target is NOT met** (`facts/M5B-incomplete.md`, generated). The first version of the skip check reached 14.4%, but the independent security review found it unsound (three confirmed Highs: a hostile pull request could hide an MCP config behind a comment, a YAML alias, a folded key or an encoding, and turn exit 3 into exit 0). It was replaced by a one-sided check that does not model syntax, and the rate went up. 0 findings changed against the M4 scans. Remaining causes: Python that does not parse in the scanner's Python 3.11 (6 repositories: by hand, four files use 3.12+ syntax and parse on 3.13; the others are one repository's cookiecutter `.py` templates with `{% %}` and one real syntax error), Python over the 16 MiB budget (3), notebook cells that are not Python (3: an indented `!wget` leaves an empty `if`, a `<placeholder>`, a `cd` automagic), configuration files that hold a key word or a backslash and do not parse (3), a lock file or `.py` over the 2 MiB cap (2), a requirements include that points at a path missing from the checkout (1), configuration files past the 32 MiB budget that hold a key word (1).
- 0 High accepted. Nothing published, tagged or uploaded; the repository was made public by Suchit (2026-11-29, for CI minutes).

## Questions for Suchit (M5-B), each with a recommendation — answered 2026-12-01
Suchit accepted every recommendation: (1) R1 accepted as a documented v0.1 limit; (2) 17.8% accepted for v0.1, (b) and (c) in v0.1.1; (3) R01-R37 numbering kept; (4) the `skipped` field and the 1,000-path list accepted; (5) CC BY-SA 4.0 kept; (7) D11 just after the release. Item 6 (fork pull request, SARIF in the UI) stays his, before the tag. See DECISIONS 2026-12-01.

1. **R1** (`R1-DECISION.md`): accept as a documented v0.1 limit, or keep blocking? *Recommendation: accept (A).* After you decide: set `release/inputs.json` `r1.status` to `accepted` (or `blocking`) with the date, run `python scripts/release_notes.py`, record your answer in DECISIONS.
2. **The INCOMPLETE rate is 17.8%, not ≤ 10%.** Every remaining case is a file a rule could read. Options, none done: (a) accept it for v0.1 (the release notes already say so); (b) a scanner image on Python 3.12 or later would parse four more repositories' files, giving 12 of 90 = 13.3%, still above 10% (it also replaces the digest-pinned distroless base image, the reviewed base-OS list and every image test); (c) a larger per-file cap for lock files (one repository); (d) accept the unsound first version's 14.4%: **not recommended** (it let a hostile file through). *Recommendation: (a) now; (b) and (c) in v0.1.1.*
3. **Register numbering:** the register keeps the workbook's numbers R01-R37 as Svalinn identifiers and nothing else from it (decided item 4c). Confirm that is fine. *Recommendation: yes.*
4. **Two deviations from the goal's wording, which are yours to accept** (decided item 1 says skipped files are listed "in the evidence `coverage`" and "each"): the list is a new top-level `skipped` field of the evidence file, and the report lists at most 1,000 paths per category (the count is exact; one repository skipped 9,206 files). *Recommendation: accept.*
5. **Licence of the register data:** the package now declares `Apache-2.0 AND CC-BY-SA-4.0` because register-lite is shipped under CC BY-SA 4.0 (as planned in M0). Since it is Svalinn's own text, you could instead license it Apache-2.0 and simplify. *Recommendation: keep CC BY-SA 4.0 as planned unless you want one licence.*
6. **Fork-PR run and SARIF in the GitHub UI** (`RELEASE.md` rows 11, 12) need a second GitHub account and a push to `main` with code scanning; the repository is public, so both are a few minutes of yours.
7. **D11** (a recorded `make probe-real` run with Ollama): optional for v0.1 (the release notes list "no recording against a real model" as a limit). *Recommendation: do it before or just after the release.*

## Status 2026-12-03 (M5-D, branch `peakskill/m5d-release-audit`, draft PR, independent review pending)
- **Audit of v0.1.0 done by the auditor (Claude Sonnet 5.5).** Report `docs/peakskill/AUDIT-v0.1.0.md`; evidence `audit/v0.1.0/` (42 small files; no archives committed). Nothing was published, tagged, uploaded, deleted or changed in settings; no real key or LLM.
- **What holds:** the four PyPI files are byte-identical to a rebuild of tag `a44a51d` (same sha256, same per-file lists); PyPI provenance names the repository, `release.yml`, environment `release`, the tag commit and run 46820061433 attempt 2 (identity read, signatures not verified); metadata, dependencies, licences OK; no secrets in the files or the history (12 fake fixtures); `SVALINN_REQUIRE_TOOLS=1 make check` 1841 passed / 32 skipped, `make meta` 600 passed, `make bench` OK, `make release-dryrun` OK on `a44a51d`; workflows pass zizmor (offline) and actionlint; the m1 walkthrough and the first probe work with the PyPI packages.
- **Findings:** 0 critical; high G1 (private vulnerability reporting disabled, SECURITY.md relies on it) and F1 (8 advisories in `mcp`, `opentelemetry-api`, `wcmatch` in the image's Semgrep closure; exposure judged low); medium A1/A2 (stale PyPI pages), G2 (alerts, secret scanning, push protection off), A5 and C2 (docs, fixed here); 7 low. Strict xfail tests in `tests/release/test_audit_v010.py`.
- **Not checked:** Sigstore signature verification (TUF host refused), the image's layers and config (blob host refused), anything that needs the scanner image or Docker Hub (429: bench-static, docs-test, the sub-directory `--commit` case), native Windows, the Action run and the fork pull request. Steps for each are in AUDIT "Not checked".
- **Blockers / questions for Suchit:** (1) enable private vulnerability reporting, Dependabot alerts and secret scanning (G1, G2), *recommend yes*; (2) F1: accept the high as low exposure and refresh Semgrep in v0.1.1, or treat as blocking, *recommend the former*; (3) arrange the independent review.
- Next: independent review; then the v0.1.1 goals (rule quality, PyPI page refresh, image refresh) and `goals/M6A-atlas-crosswalk.md`.


## 2027-01-02: M6-D lock-file size cap (branch `peakskill/m6d-lockfile-cap`, draft PR)

Built by Claude (Sonnet 5.6). Lock files are read up to **4 MiB** (the goal's 8 MiB did not fit the memory rule); every other file keeps 2 MiB. New `src/svalinn/filecaps.py`, used by the walker, the engine's reads and the parser limits. Independent review: pending.

| # | Done when | State | Evidence |
|---|---|---|---|
| 1 | `agentcore-rl-toolkit` is complete | Untested | A generated 2.5 MB `uv.lock` pinning torch scans complete (`tests/rules/test_lockfile_cap_torch.py`); the repository itself needs the `lockcap` run |
| 2 | No repository goes from complete to INCOMPLETE | Untested | `lockcap` run (Suchit) |
| 3 | Non-detector findings change only through the torch filter | Untested | `lockcap` run (Suchit) |
| 4 | Evidence byte-identical across three runs of that repository | Partially verified | Identical for the generated fixture only |
| 5 | `make check`, `make meta`, `make image-test`, CI green | Partially verified | `SVALINN_REQUIRE_TOOLS=1 make check` 1879 passed, 32 skipped, 8 xfailed; `make meta` 631 passed. `make image-test` not run here, green in CI on `e0e5de3`. **CI is red** in `svalinn (py3.11/3.12/3.13)` at `make eval-incomplete` only (below) |
| 6 | DECISIONS, PROGRESS, TASKS, CHANGELOG, measured rate | Partially verified | Entries written; the rate needs the `lockcap` run |
| step 4 | Worst case under 1 GiB | **Partially verified** | Host Python 3.13, not in the image (`facts/M6D-lockfile-cap.md`): goal's listed shapes peak at 763 MiB at 4 MiB; dotted TOML names exceed 1 GiB |

### Blockers (M6-D): dotted TOML names exceed 1 GiB, at today's cap too

`tomllib` uses much more memory for dotted keys and headers, and the parser's depth limit counts brackets only. A 2 MiB `.toml` file (lock, `pyproject.toml` or any other) with 1,000-part dotted keys peaks at 4,367 MiB on the host; a 4 MiB lock file with 8- or 64-part headers at 1.5 to 2 GiB. Expected outcome in the container is a kill and INCOMPLETE, not a pass (not tested). A Python without `tomllib`'s key-part limit runs out of memory on an 80 KB file; whether the image's has it is unverified.

Options: **(a)** accept it for v0.1.1 as a known, fail-closed limit; **(b)** a follow-up goal: a TOML pre-parse limit on dotted-name parts and tables, counted as `cap_depth` (needs a correct TOML scan, its own measurement and review); **(c)** parse TOML in a memory-bounded subprocess. *Recommendation: (a) for this PR, then (b) as its own goal.* Lowering the cap further does not fix it.

### Blockers (M6-D): `make eval-incomplete` is red until the `lockcap` run is recorded

Any engine change alters the rule-pack digest, so the recorded `final` evidence no longer matches this tree (tests pass; only that step fails). It needs the 90-repo run in the scanner image. The check was not changed. PR #29 adds `eval/incomplete/CURRENT`, which names the run that must match: after it is on `main` and this branch merges `main`, Suchit records `lockcap` and sets `CURRENT` to `lockcap` in the same commit.
