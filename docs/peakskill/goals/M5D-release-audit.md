# Goal: M5-D, post-release audit of v0.1.0 (pre-alpha)

**Status: assigned 2026-12-03.** This is the last check on v0.1.0 before v0.1.1 work starts. Its job is to show that what was **published** matches what the repository **claims**, and that it behaves as the docs say for someone who has never seen the repo.

**Route:** security assessment + review (audit). **This goal is read-only for the product.**
- No change to `src/`, `probe/src/`, rules, the register, workflows or the released files.
- The only output is an audit report, plus evidence files and tests that prove each finding.
- Fixes go into the v0.1.1 goals, not here. The one exception: an exact factual error in docs (a wrong command, flag or number) may be fixed in the same PR, listed as a finding with "fixed (docs only)".

**Gate:** independent review by a fresh-context model different from the auditor (Straw Hat routing: auditor Opus 5.5, reviewer Fable, or Opus 5.5 max in a fresh session if Fable is unavailable); green CI. **Budget:** 3 passes. **Branch:** `peakskill/m5d-release-audit`. **Estimate:** about 1 builder day.

**Hard limits:**
- Never publish, tag, upload, delete or yank anything.
- Never change repository settings, rulesets, environments or package visibility.
- Never use real API keys or real LLM services.
- If a check needs a host this session can't reach (GHCR, PyPI, GitHub API), mark it **"not checked: unreachable"** with the exact error. Never guess a result, and never work around a refusal.

## What was released (facts to audit against)

| Item | Value |
|---|---|
| Tag | `v0.1.0` → commit `a44a51da571b9aec349c1b2636e0cac6bbef3e00` |
| PyPI | `svalinn-scan` 0.1.0 and `svalinn-probe` 0.1.0 (wheel + sdist each), `release.yml` run 46820061433 attempt 2, Trusted Publishing with attestations |
| Image | `ghcr.io/suchitchopade3110-arch/svalinn-scanner@sha256:ab2cc260e88ef1ba39d1fc16be0c71e8a7cdb007cd6f5fe630b9c7b0dab43e5f` (`image.yml` run 46820061509) |
| GitHub Release | `v0.1.0`, pre-release, body = install block + `docs/RELEASE-NOTES-v0.1.md` |
| Action pin in docs | `suchitchopade3110-arch/savlinn@a44a51d…` (`examples/ci/svalinn.yml`, `docs/ci.md`) |
| Known open items (don't re-report as new) | Windows `os.getuid` (scan fails on native Windows); RELEASE.md rows 7, 11 and 12; everything in `docs/limits.md` |

## Audit areas and checks

Each check produces one line in the report:
- **result:** `OK`, `FINDING`, or `not checked: <reason>`;
- **evidence:** a command and its output, kept under `audit/v0.1.0/`;
- **severity:** for a FINDING, one of `critical` (wrong security claim, or a false pass), `high` (a documented use is broken for users), `medium` (wrong docs or metadata), `low` (wording or polish).

### A. The published files are the tagged source
1. Download both wheels and sdists from PyPI (`pip download --no-deps --no-binary`/`--only-binary`, exact `==0.1.0`) and record their sha256.
2. Rebuild both packages from a clean checkout of `v0.1.0` with the same backend (`python -m build`). Compare the **file lists and per-file sha256 inside** each wheel and sdist. Byte-identical archives are not required; identical contents are. Any extra, missing or changed file is a FINDING.
3. Check the PyPI attestations. Use PyPI's integrity API or `pypi-attestations verify pypi --repository https://github.com/suchitchopade3110-arch/Savlinn` for each of the 4 files. Each must name the repo, `release.yml`, the `release` environment and the tag commit.
4. Check the wheel metadata:
   - the name is `svalinn-scan` / `svalinn-probe`;
   - the version is 0.1.0;
   - the licence is `Apache-2.0 AND CC-BY-SA-4.0` for the scanner;
   - `Requires-Dist` matches `pyproject.toml` and the allow-list in `tests/test_policy.py`;
   - `svalinn-probe` has **zero** dependencies;
   - the `LICENSE` and `NOTICE` files are inside both packages.
5. Scan the four files for secrets and stray files (`.env`, keys, tokens, `eval/` data, `.git`, `__pycache__`, test fixtures that look like real credentials). Use a deterministic scanner such as `detect-secrets` or `gitleaks` on the unpacked files, pinned by version.

### B. The published image is the tagged image
6. `docker buildx imagetools inspect` the digest: platforms, the config's user, labels (`org.opencontainers.image.revision` = tag commit, if set), and the entrypoint.
7. Pull it **logged out** (`docker logout ghcr.io` first). It must pull anonymously.
8. Run `make image-test` with the scanner pointed at the published digest, or the image test's checks by hand: non-root user, read-only root, `--network none` honoured, the tool versions match `docker/` pins. Any difference from the locally built image is a FINDING.
9. List what's inside: `pip list` in the image, and confirm that only allow-listed runtime dependencies plus the pinned Semgrep and Bandit are present.

### C. A new user, following the docs exactly (Linux)
10. In a fresh container or VM with only Docker and Python 3.11, follow the README "Usage" block **character for character**: `pipx install svalinn-scan`, `docker pull …`, `svalinn scan . --image …` on `examples/quickstart-app`. Expected: R03 `LIKELY_FAILURE`, gate ok. Record exact output and exit codes.
11. Follow `docs/quickstart.md` the same way, from a source checkout of the tag. Every command must work as written, and every expected output must match.
12. `svalinn-probe` from PyPI: install it in a fresh venv, run the integration example from `examples/INTEGRATION.md` against the demo app (scripted model only, no real LLM), and check the evidence verifies (`svalinn verify`).
13. Error paths a user will hit:
    - Docker not running;
    - an image name that doesn't exist;
    - a scan of a sub-directory without `--commit`;
    - `svalinn probe` with no `--non-prod`;
    - a probe target that isn't running.

    Each must exit with the documented code (2 or 3) and a message that tells the user what to do. A Python traceback shown to the user is a FINDING (medium); exit 0 or 1 on any of these is critical.
14. **Native Windows** (only if a Windows runner or machine is available; otherwise `not checked`): `svalinn scan` on Windows. Record whether it exits 3 with a message or crashes with a traceback. The docs claim "it stops with INCOMPLETE, never a false pass", and this check confirms or refutes that claim. A crash with exit 1 is **critical**, because 1 means "findings" in Svalinn's exit codes.

### D. The GitHub Action as pinned in the docs
15. In a throwaway repository (created by Suchit, or a fixture repo the session is allowed to use), copy `examples/ci/svalinn.yml` unchanged except the project path. Run it on a push and on a pull request. Check:
    - the pinned SHA resolves;
    - the baseline comes from the trusted ref;
    - SARIF uploads and the findings render in Security → Code scanning (this closes RELEASE.md row 12);
    - the job summary is readable.

    If no such repo is available, mark it `not checked` and write the exact steps for Suchit into the report.
16. Fork pull request (RELEASE.md row 11): same rule. Run it if a second account or fork exists, otherwise write the steps.

### E. Claims in docs vs behaviour
17. Make a table of every factual claim in README, `docs/limits.md`, the release notes and the GitHub Release body: statuses, exit codes, flags, numbers, file names and limits. Test each one, or link the existing test that proves it. A claim with no test and no check is a FINDING (low); a false claim is medium, or critical if it overstates safety.
18. Re-run the release-notes generator: `scripts/release_notes.py --check` must pass, and every number in the GitHub Release body must match `docs/RELEASE-NOTES-v0.1.md`.
19. Check every link in README, `docs/` and the release body: no 404s, and no link to a placeholder or a private resource.

### F. The invariants still hold on the release commit
20. On a checkout of `a44a51d`:
    - `SVALINN_REQUIRE_TOOLS=1 make check`
    - `make meta`
    - `make bench`
    - `make bench-static`
    - `make docs-test`
    - `make release-dryrun`

    Record the counts. Every CLAUDE.md invariant must have its test or gate named in the report: no generative AI, fail closed, no PASS status, the probe's zero dependencies, and meta-tests for every control.
21. `git grep` the release commit for secrets and personal data (pinned `gitleaks` over the full history). Fake test fixtures are fine; list them as such.
22. Dependency check of the released runtime closure: `pip-audit` (pinned version) on the scanner's and the probe's runtime requirements. A known vulnerability in a runtime dependency is high; in a dev dependency it's low.

### G. Supply chain and settings (read-only)
23. Read back through the API, where readable:
    - the tag ruleset `release-tags`;
    - the branch ruleset `main-protection`;
    - Dependabot alerts;
    - secret scanning status.

    Settings the session can't read (environments, package visibility) are `not checked`, with steps for Suchit. Don't ask for elevated access.
24. Workflows:
    - every third-party action is pinned by full SHA;
    - `permissions:` are minimal per job;
    - no `pull_request_target` with a checkout of untrusted code;
    - no secrets in fork-reachable jobs.

    Use a pinned `zizmor` or `actionlint` run plus a manual read.

## Deliverables

1. `docs/peakskill/AUDIT-v0.1.0.md`, containing:
   - a summary (counts by severity, and a one-paragraph verdict: "the release is what it claims" or the list of what it isn't);
   - the results table for checks 1–24;
   - each finding with its evidence, its impact, and the v0.1.1 goal it belongs in;
   - a "not checked" list, with what Suchit must do for each.
2. `audit/v0.1.0/`: the raw evidence (command logs, hashes, the claim table). Keep it small; don't commit downloaded archives, only their hashes and file lists.
3. New tests for any finding that can be shown by a test, marked `xfail(strict=True)` with the finding ID. When v0.1.1 fixes it, the test turns into a normal test.
4. DECISIONS, PROGRESS and TASKS updated. HANDOVER's current assignment is cleared at the end.

## Acceptance criteria

1. All 24 checks have a result line. None is left blank, and none says "OK" without evidence.
2. Every `critical` or `high` finding has a reproducible command in `audit/v0.1.0/`, and Suchit is told about it at the top of the PR description.
3. No change outside `docs/`, `audit/`, `tests/` and (docs-only fixes) `README.md`. A test-enforced diff check in the PR description proves this: `git diff --stat main...` with the allowed paths only.
4. `SVALINN_REQUIRE_TOOLS=1 make check` and `make meta` are green, and CI is green.
5. An independent review by a different model has read the report and the evidence. It confirmed or challenged each critical or high finding, and listed what it did not check. Its notes are in the PR.

## Out of scope

- Fixing anything in the product: the Windows bug, S4 precision, the INCOMPLETE causes, R1. Those are v0.1.1.
- New rules, new probes, the ATLAS crosswalk (`goals/M6A-atlas-crosswalk.md`).
- A new evaluation, or relabelling M4.
- Anything that publishes, yanks or re-tags.
