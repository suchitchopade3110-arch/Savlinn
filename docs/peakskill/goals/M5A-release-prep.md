# Goal — M5-A: release preparation (GitHub Action, docs, release dry run) while M4 labels are pending

**Goal.** Use the M4 labelling wait to build everything v0.1 needs for release, without changing what M4 is measuring and without publishing anything:

- the **GitHub Action**, with the safe CI pattern: `pull_request`, read-only, baseline only from a trusted ref (closes the S1 control), probes refused on PR events;
- the **user docs**, every command executed in a clean container;
- a **release dry run**: built and checked packages, a release workflow using PyPI Trusted Publishing and a scanner-image publish workflow, both gated behind a manual approval and **not run**;
- `docs/peakskill/RELEASE.md`, a release checklist that names every remaining blocker and who clears it.

**Why now.** M4 Phase 2 is Suchit's labelling, then a ≥ 14-day wait before relabelling. M5's tasks don't depend on the labels. Doing them now keeps release around 25 Nov instead of starting M5 after Phase 3.

**Route:** new feature inside milestone M5 (first half). **Security gate: applies** (CI is a trust boundary: T12, T15, T16, T17, S1, T23). **Gate:** independent design review and independent security review, each with a re-check of every fix commit. **Budget:** 5 passes; 3 attempts per failing check. **Branch:** `peakskill/m5a-release-prep`. **Estimate:** about 1 part-time week.

**Read first:**
- SECURITY-REVIEW rows T12, T15, T16, T17 and T23, plus S1 (M1) and release blockers 1–6
- TASKS rows M5.2–M5.4
- REQUIREMENTS journeys 2–5, F13, F15, N3 and N13
- ARCHITECTURE §6
- the README and `examples/INTEGRATION.md` as they stand
- `eval/PREREGISTRATION.md` (the engine freeze)

## Already decided: build to these, don't redesign

Changing any of these is a **stop** (HANDOVER §7).

1. **The engine is frozen until M4 Phase 3 finishes.** Do not change `src/svalinn/engine.py`, `rules/`, `detectors/`, `walker/`, `parsers/`, `rules/maturity.yaml`, `docker/scanner.Dockerfile` or anything else `eval_corpus.py --check` / `engine_diff()` covers. A test must prove that `engine_diff()` is still empty at the end of M5-A. The INCOMPLETE-rate fix (Suchit, 2026-11-05: after M4, before v0.1) is **M5-B**, not this goal.
2. **Nothing is published.** No PyPI or TestPyPI upload, no image push, no tag, no GitHub release, and no change to repo settings or secrets. The workflows are written and tested in dry-run or fixture form only. Configuring Trusted Publishing on PyPI and GHCR is Suchit's step, written down in RELEASE.md.
3. **Action** (`action.yml` at the repo root, a composite action):
   - runs `svalinn scan` on the checked-out repo, then `svalinn diff` against a baseline;
   - writes the job summary (escaped, M1);
   - uploads SARIF **only** on `push` to the default branch;
   - **Baseline (S1):** taken only from a trusted ref, meaning the default branch's stored baseline artifact or a file read from the base branch with `git show <base>:<path>`, **never from the PR's working tree**. If none exists, the first run writes one on the default branch only. On a PR, a missing baseline means every gating finding counts as new.
   - **Config (T12):** gate config and any probe target are read from the base branch, never from the PR head.
   - **Probes (T17):** `svalinn probe` is refused on any `pull_request*` event, by the CLI (environment check) and by the action.
   - **Workflow pattern (T16):** a documented example workflow uses `on: pull_request`, `permissions: contents: read`, `persist-credentials: false` and SHA-pinned actions. The action refuses to run under `pull_request_target` with a head checkout.
   - **Log injection (T15):** all untrusted text written to logs and the summary goes through `::stop-commands::<random>` and the M1 escaping; no `${{ github.event.* }}` appears inside `run:`.
   - **Docker:** the action builds the scanner image from the repo's pinned Dockerfile until M5-B publishes one; it never pulls an unpinned image.
4. **Docs** (`docs/` user guide, separate from `docs/peakskill/`):
   - quickstart for `svalinn scan .` and `svalinn probe`;
   - the probe integration guide (moved or linked from `examples/INTEGRATION.md`);
   - "What a clean result means": statuses, channels observed, approximate bounds, NOT_ASSESSED;
   - untested attack surfaces and known limits (R1, S1 until signing, S4 name matching, experimental rules, INCOMPLETE causes);
   - privacy: Svalinn sends nothing; your app's own traffic does;
   - "not a certification".

   `make docs-test` extracts every shell command from these docs and runs it in a clean container (fresh clone, no cache), failing on any mismatch with the documented output or exit code.
5. **Release dry run** (`make release-dryrun`):
   - build sdist and wheel for `svalinn` and `svalinn-probe`;
   - `twine check`;
   - install each wheel into a fresh venv and run `svalinn --version` and `import svalinn_probe`;
   - check that the version strings agree and that licence files, NOTICE and the register licence are in the right artefacts.

   Write `.github/workflows/release.yml` (tag-triggered, PyPI Trusted Publishing via OIDC, `environment: release` with required reviewer, `id-token: write` only in the publish job) and `.github/workflows/image.yml` (GHCR push gated the same way, digest written to the release notes). Both are **validated** (actionlint, plus a fixture test of their permissions and triggers), **not run**.
6. **RELEASE.md** lists every v0.1 release blocker with its status, evidence and owner:
   - S1 (closed by item 3 when M5-A merges);
   - R1 (narrowed; Suchit accepts what remains, or it gets closed);
   - T16/T17;
   - M4 Phase 3 graduation;
   - the INCOMPLETE-rate fix (M5-B);
   - M0.3 register or the M0.5 clean-room fallback;
   - D11 Ollama recording;
   - NOTICE sources (M0.2);
   - publishing setup (Suchit);
   - the final independent review and security review (M5-B).
7. **Dependencies:** no new `svalinn` runtime dependency. `twine`, `build` and `actionlint` (pinned binary with checksum) are dev or CI only. Anything else is a stop.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| H1 | Engine untouched: `engine_diff()` against the M4 freeze is empty; `scripts/eval_corpus.py --check` passes | `pytest tests/eval`; `python scripts/eval_corpus.py --check` |
| H2 | Action baseline (S1): fixture workflows prove the baseline comes only from the trusted ref; a PR that plants its own baseline file in the working tree can't make the gate pass; a missing baseline on a PR treats every gating finding as new | `pytest tests/action/test_baseline_trust.py` |
| H3 | Config from base (T12): a PR editing gate config or probe target has no effect on that run | `pytest tests/action/test_base_branch_config.py` |
| H4 | Probes refused on PRs (T17): `svalinn probe` exits non-zero with a clear message under any `pull_request*` event, in the CLI and in the action | `pytest tests/action/test_probe_gating.py` |
| H5 | Workflow pattern (T16): the example workflow passes the pattern checks; the action refuses `pull_request_target` with a head checkout; no `${{ github.event.* }}` in `run:` | `pytest tests/action/test_workflow_patterns.py` |
| H6 | Log injection (T15): files named `::error::pwn`, ANSI and CR/LF payloads produce no annotation and no raw control characters in the log or summary | `pytest tests/action/test_log_injection.py` |
| H7 | The action works end to end in this repo's CI on a fixture repo (scan, diff, summary, SARIF only on default-branch push), with read-only permissions | CI job `action-selftest` |
| H8 | Docs: every command in `docs/` runs in a clean container with the documented exit code and output shape; the limits page lists R1, S1, S4 name matching, experimental rules and INCOMPLETE causes | `make docs-test` |
| H9 | Release dry run: both packages build, pass `twine check`, install and run in fresh venvs; release and image workflows pass actionlint and the permission/trigger fixture tests; nothing was uploaded or pushed | `make release-dryrun`; `pytest tests/release` |
| H10 | `docs/peakskill/RELEASE.md` lists every blocker in decided item 6 with status, evidence and owner | review |
| H11 | Meta and CI: every new security test declares its control and goes red when it is disabled; `make check`, `make meta`, `bench`, `image-test`, `bench-static` green; no new runtime dependency | CI |
| H12 | Independent design review and independent security review (Action threat model T12/T15/T16/T17/S1, release workflows T23), each with a re-check of every fix commit; no open blocker, major, Critical or unaccepted High | SECURITY-REVIEW gate log; PR description |

## Steps

### Step 0 — Branch and baseline
Create `peakskill/m5a-release-prep` from `main` and run `make install && make check && make meta`. Confirm `scripts/eval_corpus.py --check` passes **before** any change. Open a draft PR.
*Done when:* CI is green and the freeze check passes.

### Step 1 — CLI guards
Add the PR-event refusal to `svalinn probe` (H4). Add the trusted-baseline loader and the base-branch config loader as library functions, outside the frozen engine paths.
*Done when:* H4 passes, plus unit tests for the loaders.

### Step 2 — The action
Write `action.yml`, its scripts and fixture workflows. Prove H2, H3, H5 and H6 with tests, then add the `action-selftest` CI job for H7.
*Done when:* H2–H7 pass.

### Step 3 — Docs and `make docs-test`
Write the `docs/` user guide (decided item 4) and the docs-test runner (fresh clone in a container, executing every documented command).
*Done when:* H8 passes.

### Step 4 — Release dry run and workflows
Write `make release-dryrun`, `release.yml` and `image.yml` (decided item 5). Validate them with actionlint and fixture tests. Run nothing that uploads.
*Done when:* H9 passes.

### Step 5 — RELEASE.md
Write the checklist (decided item 6), linking every blocker to its evidence.
*Done when:* H10 holds.

### Step 6 — Meta, CI, freeze check
Add control markers, run every gate, and re-run `scripts/eval_corpus.py --check` to show H1.
*Done when:* H1 and H11 pass.

### Step 7 — Independent reviews
Run two fresh-context reviews:
1. **Design:** the action's interface, docs accuracy, and the release workflow structure.
2. **Security:** try to make the gate pass from a PR (planted baseline, config edits, `pull_request_target`, workflow-command injection, artifact poisoning, cache poisoning), and check the release workflows' OIDC and permission scope (T23).

Fix every blocker, major, Critical and High, and re-check every fix commit. If no independent reviewer is available, follow HANDOVER §6.
*Done when:* H12 holds, or the PR is clearly marked review-pending.

### Step 8 — Gate and hand-off
Record H1–H12 as Verified, Partially verified or Untested with evidence in TASKS, PROGRESS and SECURITY-REVIEW. Mark S1 closed (if H2 is verified) and update the release blockers. Write the HANDOVER §9 report in the PR description, and leave the PR as draft until the reviews are done.
*Done when:* the report is in the PR description.

## Out of scope
- Engine, rule, detector, parser or image changes, including the INCOMPLETE-rate fix (M5-B, after M4 Phase 3).
- Publishing anything, tags, releases, repo settings.
- M4 labels and analysis (Suchit; Phase 3).
- The register (M0.3 / M0.5).
- Signed reports and SBOM (v0.2).

## After this goal
**M4 Phase 3**, once Suchit's relabel is in. Then **M5-B**:
- the INCOMPLETE-rate fix (skip and mark files that can't affect any rule, without touching rule logic);
- the final register or the clean-room fallback, and NOTICE;
- the final independent review and security review;
- the release checklist cleared;
- Suchit configures Trusted Publishing and approves the release.
