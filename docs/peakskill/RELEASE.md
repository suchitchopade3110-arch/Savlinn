# Svalinn v0.1 release checklist

Written by M5-A (2026-11-06). **Nothing has been published**: no PyPI or TestPyPI upload, no image
push, no tag, no GitHub release, no change to repository settings or secrets. The release is a
person's decision (Suchit's); this file lists what stands between the repository and that decision,
who clears each item and what evidence clears it. Update the Status column as items close.

Status words: **Closed** (evidence exists), **Built, not live** (code and tests exist; needs a step
outside the repository), **Open**, **Decision needed**.

## 1. Blockers (SECURITY-REVIEW release blockers 1–6, TASKS M4/M5, DECISIONS)

| # | Blocker | Status | Evidence | Owner | Clears when |
|---|---|---|---|---|---|
| 1 | **S1** baseline only from a trusted ref (M1 High, accepted residual risk; v0.1 blocker 5) | **Built; closes on merge** after the independent reviews and a green `action-selftest` (the unsigned-baseline residual stays until v0.2 signing and is documented in `docs/limits.md`) | `tests/action/test_baseline_trust.py` (planted/rewritten/deleted baseline cannot change the gate; missing baseline on a PR = every gating finding new; corrupt = INCOMPLETE), meta-tests red when disabled, CI job `action-selftest` on a fixture repo | Builder (done); Suchit merges | PR merged with `action-selftest` green |
| 2 | **R1** adapter blind to unwrapped clients/tools (v0.1 blocker 6) | **Decision needed.** Narrowed by the request counter (M2-B) and the static check (M3-B); still open for dynamic construction and hosted providers | SECURITY-REVIEW blocker 6; `docs/limits.md` §R1 | **Suchit**: accept the remainder for v0.1 (recommended: accept, it is documented to users) or ask for more | Suchit's answer recorded in DECISIONS |
| 3 | **T16** safe CI pattern, **T17** no probes on PRs, **T12** base-branch config (blocker 4) | **T16 and T12 Closed by M5-A. T17: action side Closed; CLI side needs a decision** (the `svalinn probe` refusal lives in `src/svalinn/cli.py`, which the M4 freeze `engine_diff()` covers) | `tests/action/test_workflow_patterns.py`, `test_base_branch_config.py`, `test_probe_gating.py`; strict-xfail `test_cli_refuses_probe_on_pull_request_events` | **Suchit** decides how to land the CLI guard (options in PROGRESS "Blockers"; recommended after the design review: option B, land the guard in M5-B after Phase 3 (the scanner image copies `src/`, so amending the freeze would also have to cover the image ID); builder implements | The xfail test XPASSes (then the marker is removed) |
| 4 | **M4 Phase 3** graduation: relabel ≥ 14 days after the last round-1 label, release bar, independent methodology review | Open (waiting on Suchit's labels) | `eval/PREREGISTRATION.md`, `goals/M4-evaluation.md` | Suchit (labels), builder (Phase 3) | `make eval-report` published; graduation recorded in `rules/maturity.yaml` only |
| 5 | **INCOMPLETE-rate fix** (Suchit, 2026-11-05: after M4, before v0.1) | Open (M5-B). Known causes found by M5-A: a file whose first path component has a colon as its second character (`a:b.py`) makes the engine refuse the whole tree; a sub-directory scan needs `--commit` | `docs/limits.md` "Causes of INCOMPLETE"; PROGRESS M5-A notes | Builder (M5-B) | M5-B merged; INCOMPLETE rate re-measured |
| 6 | **M0.3 register** (37 risks, CC BY-SA 4.0) or the **M0.5 clean-room fallback** | Open. The CLI still uses the stub register (rows read "Risk R03") | `src/svalinn/data/stub-register.yaml`; M0.5 not answered | Suchit (course permission answer), builder | Real register in the package with its licence beside it, under `src/svalinn/data/` (the sdist is an allow-list: `/src` only, so a top-level `register/` would be left out; `make release-dryrun` checks the licence travels with the data) |
| 7 | **D11** one recorded Ollama run (`make probe-real`) | Open | `bench/README.md`; nothing under `bench/recorded/` for a real model | **Suchit** (needs a local Ollama) | Recording committed |
| 8 | **NOTICE sources** (M0.2) | Open, pending 6 | `NOTICE`, `make license-check` | Builder, after 6 | Every source in NOTICE with URL and changes |
| 9 | **Publishing setup** | Not started. Written down in §3 | `.github/workflows/release.yml`, `image.yml` (validated, not run) | **Suchit** | §3 steps done and the TestPyPI rehearsal green |
| 10 | **Final independent review and security review** | Open (M5-B). M5-A has its own reviews (SECURITY-REVIEW gate log) | — | Builder arranges, independent reviewers | No open blocker, major, Critical or unaccepted High |
| 11 | **Fork pull request** run: the token is read-only for `pull_request` from a fork (M0.4 F7.3 was checked against documentation only) | Untested | — | Suchit or builder (M5-B), needs a real fork | One fork PR run with the example workflow, result recorded |
| 12 | **SARIF in the GitHub UI**: rendering of escaped text in code scanning (M1.4, B4) | Untested | — | Suchit or builder (M5-B), needs a repository with code scanning | A push to `main` with `security-events: write`, screenshot or note in the gate log |
| 13 | **Claim the PyPI names** `svalinn` and `svalinn-probe` (both were unregistered on 2026-11-06; a typosquat is T23) | Open | — | **Suchit** | Pending publishers created on PyPI/TestPyPI (§3.2) soon, not on release day |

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

Signed reports and images, SBOM (v0.2). A published scanner image is used by the Action only after
M5-B pins its digest; until then the Action builds it from the repository's pinned Dockerfile.
