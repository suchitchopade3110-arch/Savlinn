# Svalinn v0.1 release checklist

Written by M5-A (2026-11-06); §1 rewritten by M5-B (2026-11-29). **Nothing has been published**: no PyPI or TestPyPI upload, no image
push, no tag, no GitHub release, no change to repository settings or secrets. The release is a
person's decision (Suchit's); this file lists what stands between the repository and that decision,
who clears each item and what evidence clears it. Update the Status column as items close.

Status words: **Closed** (evidence exists), **Built, not live** (code and tests exist; needs a step
outside the repository), **Open**, **Decision needed**.

## 1. Blockers (SECURITY-REVIEW release blockers 1–6, TASKS M4/M5, DECISIONS)

Rewritten by M5-B (2026-11-29). **Every row the builder can close is closed or accepted by Suchit with
evidence; the open rows are Suchit's own decisions and publishing steps.**

| # | Blocker | Status | Evidence | Owner | Clears when |
|---|---|---|---|---|---|
| 1 | **S1** baseline only from a trusted ref (M1 High, accepted residual risk; v0.1 blocker 5) | **Closed** (M5-A, merged). The unsigned-baseline residual stays until v0.2 signing and is documented | `tests/action/test_baseline_trust.py`, meta-tests, CI job `action-selftest` green on `main` and on the M5-B PR; `docs/limits.md` §S1 | — | — |
| 2 | **R1** adapter blind to unwrapped clients/tools (v0.1 blocker 6) | **Decision needed (Suchit).** Narrowed by the request counter, the static check and the guide rule; the remainder is written up with a recommendation (accept as a documented v0.1 limit) | `docs/peakskill/R1-DECISION.md`; `docs/limits.md` §R1; the release notes say "decision pending" until `release/inputs.json` changes | **Suchit** | His answer is in DECISIONS, `release/inputs.json` is updated and `python scripts/release_notes.py` re-run |
| 3 | **T16** safe CI pattern, **T17** no probes on PRs, **T12** base-branch config (blocker 4) | **Closed.** M5-A: Action side. M5-B: `svalinn probe` itself refuses `pull_request*` and any event off the allow-list under GitHub Actions. Caveat (in `docs/limits.md`): it reads the runner's environment variables, which a workflow author can clear | `tests/cli/test_probe_guard.py` (meta-tested), `tests/action/test_probe_gating.py` (the strict xfail now passes); the independent reviews in the SECURITY-REVIEW gate log | — | — |
| 4 | **M4 Phase 3** graduation | **Obsolete for v0.1, by Suchit's decision (2026-11-28):** M4 was labelled by Claude models, not human-verified, preliminary; **no rule graduates; every static rule stays `experimental` (warns, never blocks)**. PR #12 merged | `eval/model-labels/REPORT.md`; the release notes disclose it (generated from `metrics.json`) | — | Human labels and a fresh pre-registered evaluation are v0.1.1 work |
| 5 | **INCOMPLETE-rate fix** | **Built; target NOT met** (the rate is in `facts/M5B-incomplete.md`; 25.6% before; 0 findings changed). All remaining causes are files a rule could read, so they stay INCOMPLETE by the decided design. A scanner image on Python 3.12+ alone would remove four of them. Two causes were also never fixed and stay documented: a file name like `a:b.py` makes the whole tree INCOMPLETE, and a sub-directory scan needs `--commit`. **Decision needed (Suchit): accept the rate for v0.1** (the release notes state it) **or ask for more** (options in PROGRESS; recommendation: accept, then a Python 3.12+ image and the two file-name/`--commit` causes in v0.1.1) | `docs/peakskill/facts/M5B-incomplete.md`, `eval/incomplete/final/`, `make eval-incomplete` | **Suchit** | His answer in DECISIONS |
| 6 | **M0.3 register** or **M0.5 clean-room fallback** | **Closed** with option (c); Suchit to confirm the R01-R37 numbering is fine to keep (PROGRESS question 3), register-lite (Suchit, 2026-11-29): 11 assessed risks with Svalinn-written titles, 26 reserved; `svalinn register validate` works; the stub is gone from the package | `tests/core/test_register_lite.py`; DECISIONS 2026-11-29 | — | — |
| 7 | **D11** one recorded Ollama run (`make probe-real`) | Open, **Suchit's** (needs a local Ollama). The release notes list "no recording against a real model" as a limit | `bench/README.md` | **Suchit** | Recording committed (optional for v0.1; the notes say so) |
| 8 | **NOTICE sources** (M0.2) | **Closed** | `NOTICE`, `tests/test_notice.py`, `make license-check policy-check` | — | — |
| 9 | **Publishing setup** | Not started. Written down in §3 | `.github/workflows/release.yml`, `image.yml` (validated, not run) | **Suchit** | §3 steps done and the TestPyPI rehearsal green |
| 10 | **Final independent review and security review** | **Closed** (M5-B): three Highs were found and fixed, none accepted, both re-checks done; one pre-existing Medium (YAML self-reference) is recorded for v0.1.1; see SECURITY-REVIEW "M5-B" | SECURITY-REVIEW "M5-B" section | — | — |
| 11 | **Fork pull request** run (the token is read-only for `pull_request` from a fork) | Open, **Suchit's** (needs a second GitHub account: one fork PR with `examples/ci/svalinn.yml`, result recorded) | — | **Suchit** | One fork PR run recorded |
| 12 | **SARIF in the GitHub UI** (code scanning rendering of escaped text) | Open, **Suchit's** after merge: a push to `main` with `security-events: write` on this public repository, then a screenshot or note | — | **Suchit** | Note in the gate log |
| 13 | **Claim the PyPI names** `svalinn` and `svalinn-probe` (typosquat T23) | Open, **Suchit's** | — | **Suchit** | Pending publishers created (§3.2) |
| 14 | **Repository visibility** | Public since 2026-11-29 (Suchit, to get CI minutes). Confirm it stays public for the release | DECISIONS 2026-11-29 | **Suchit** | Confirmed |
| 15 | **Go-ahead to release** | Not given | — | **Suchit** | §4 release day |

## 2. What M5-A built (all verified locally; CI results on the PR)

| Item | Where | Check |
|---|---|---|
| GitHub Action (composite) | `action.yml`, `action/` | `pytest tests/action`; CI `action-selftest` |
| Example workflow (safe pattern) | `examples/ci/svalinn.yml`, `docs/ci.md` | `tests/action/test_workflow_patterns.py` |
| User guide, tested in a clean container | `docs/` | `make docs-test` |
| Release dry run | `scripts/release_dryrun.py`, `release/requirements.lock` | `make release-dryrun` |
| Release workflow (PyPI Trusted Publishing, approval-gated) | `.github/workflows/release.yml` | actionlint; `tests/release` |
| Scanner image workflow (GHCR, approval-gated, digest to release notes) | `.github/workflows/image.yml` | actionlint; `tests/release` |
| Pinned `actionlint` | `scripts/install_actionlint.py` | checksum-verified install |

## 3. Publishing setup (Suchit; the builder does not touch repository settings)

1. **GitHub environment.** Settings → Environments → create `release`; add yourself as a required
   reviewer; restrict deployment to tags `v*` **and the branch `main`** (the TestPyPI rehearsal runs
   from `main`). Both workflows' publishing jobs use it, so nothing publishes without a click.
   Do not widen "deployment branches" beyond `main` and `v*` tags: any other branch could carry an
   edited `release.yml` and still ask for the approval that grants the OIDC token. Add a **tag
   ruleset** (Settings → Rules) so only maintainers can create `v*` tags, because the "tag is on
   `main`" check inside the workflow is part of the tagged commit and cannot protect against a tag
   on a commit that removed it. When approving, compare the tagged commit with `main` yourself
   (GitHub does not let you block self-review as the only maintainer).
   **Trap:** a job that names an environment that does not exist makes GitHub create it with *no*
   reviewers, and the gate silently disappears. Before the first tag, open the environment and
   confirm it shows the required reviewer; treat the rehearsal as passing only if it *paused* for
   your approval.
2. **PyPI Trusted Publishers.** On pypi.org, create the projects `svalinn` and `svalinn-probe`
   (a "pending publisher" works before the first upload) with: owner `suchitchopade3110-arch`,
   repository `Savlinn`, workflow `release.yml`, environment `release`. Repeat on test.pypi.org.
   No API token is created anywhere.
3. **GHCR.** The first push creates `ghcr.io/suchitchopade3110-arch/svalinn-scanner`; set its
   visibility to public and link it to the repository afterwards.
4. **Branch protection on `main`.** Make the Svalinn check required; require review from code
   owners for `.github/` and `.svalinn/` (a pull request can edit the workflow that runs the check).
5. **TestPyPI rehearsal.** Actions → release → Run workflow on `main` (`target: testpypi`), approve
   the `release` environment. It builds, checks and uploads both packages to TestPyPI only. (A
   version can be uploaded to TestPyPI once; bump it for the real tag.)
6. **Version.** Set `0.1.0` in `pyproject.toml`, `probe/pyproject.toml` and
   `probe/src/svalinn_probe/__init__.py`; update `CHANGELOG.md`. `scripts/release_dryrun.py` fails
   if the versions disagree or the tag is not `v0.1.0`.

## 4. Release day (after §1 is closed)

1. `make check`, `make meta`, `make bench`, `make image-test`, `make docs-test`, `make release-dryrun`
   all green on the commit to release; CI green on `main`.
2. Tag the commit on `main`: `git tag -s v0.1.0 && git push origin v0.1.0`. Both workflows start and
   wait for approval. In `release.yml` the build job runs first without approval, so read its log
   before approving `publish`. `image.yml` has one job, gated before it builds, so its build runs
   only after you approve; its hardening is covered by `make image-test` in CI on the tagged commit
   (check that run is green first).
3. Copy the image digest from the `image` run's summary (or the `release-notes-image` artifact) into
   the GitHub release notes by hand (the workflow has no permission to edit a release).
4. Pin the **tagged commit's** SHA in `examples/ci/svalinn.yml`, `docs/ci.md` and the README (a
   follow-up commit after the tag; replace the placeholder SHA there and update the test that
   checks the docs say it is one).
5. Install from PyPI in a clean environment and run the quickstart again.

## 5. Not part of v0.1

Signed reports and images, SBOM (v0.2). The Action builds the scanner image from the repository's pinned Dockerfile; pinning a published image's digest
is a post-publication step (after the release, §4).
