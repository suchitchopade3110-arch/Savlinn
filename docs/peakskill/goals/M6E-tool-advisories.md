# Goal: M6-E, clear the known advisories in the scanner image's tools (v0.1.1, audit F1)

**Status: assigned 2026-12-16.** It comes after M6-C (Python 3.13 image, PR #27, merged at `f5874c1`). The M6-C goal and the build plan both say the audit's advisory fix is "a separate PR with its own 90-repo run, after M6-C". This is that PR.

**Goal.** The shipped scanner image has **no known advisories** in its tool closure (`docker/requirements-tools.lock`), and CI keeps it that way. Today the closure carries 8 advisories in 3 packages, all pulled in by the pinned Semgrep 1.185.0 (audit finding F1, rated high):

| Package (pinned) | Advisories | Fixed in |
|---|---|---|
| `mcp` 1.29.0 | CVE-2026-59951, CVE-2026-116685, CVE-2026-116684, CVE-2026-116686, CVE-2026-115563 | 1.30.0 |
| `opentelemetry-api` 1.37.0 | CVE-2026-114603, CVE-2026-126360 | 1.45.2 |
| `wcmatch` 8.5.2 | CVE-2026-132276 | 11.2 |

Source: `docs/peakskill/AUDIT-v0.1.0.md` (F1) and `audit/v0.1.0/F22-*`, queried 2026-12-03. **Re-run the audit first:** the advisory database may have changed since.

**Why it matters even though exposure is low.** The scan container has no network, starts no MCP server and no OpenTelemetry endpoint, and its time limit turns a hang into `INCOMPLETE`. But Svalinn is a security tool. Shipping known advisories undercuts what it says about other people's code, and a user's own scanner will flag them.

**Route:** dependency update with security impact. **Security gate: yes** (the tool closure that reads hostile repositories changes). **Crew:**
- builder: **Sanji** (Sonnet 5.5, medium effort), escalating to Zoro if the dependency resolution needs overrides;
- reviewer: **Zoro** (Opus 5.5, high effort) in a fresh session that has seen only the diff and this goal.

**Budget:** 3 passes. **Branch:** `peakskill/m6e-tool-advisories`. **Estimate:** 1 builder day, plus Suchit's 90-repo run.

**Read first:**
- `docs/peakskill/AUDIT-v0.1.0.md` (F1, check 22)
- `docs/peakskill/facts/M5B-semgrep-diff.md`: how the last Semgrep bump (1.183.0 → 1.185.0) was measured. Follow the same method.
- DECISIONS 2026-11-29 "Step 2: Dependabot #11"
- `docker/requirements-tools.in` and `.lock`
- `src/svalinn/rules/tools.py` (`PINNED`)
- `src/svalinn/rules/semgrep_runner.py`
- `docker/SEMGREP-SOURCE.txt`
- `scripts/policy_check.py`
- `tests/test_notice.py`

## Order with the M6-C measurement (important)

M6-C is merged, but its 90-repo run (`py313`) has **not been recorded yet**. It's Suchit's, on WSL2. The build plan's rule is one change per measured run, so:

1. **Suchit runs `py313` on `main` at `f5874c1` or later, before this PR merges.** This branch's own run (`semgrep-advisories`) is then compared with `py313`, never with `final`.
2. The builder can build and test this branch now, but the PR **stays draft** until `eval/incomplete/py313/` is on `main`.

## Already decided: build to these, don't redesign

Changing any of these is a **stop**: report back with the options.

1. **Prefer a Semgrep upgrade over overrides.** Pick the **newest Semgrep release** whose own declared dependency ranges allow `mcp >= 1.30.0`, `opentelemetry-api >= 1.45.2` and `wcmatch >= 11.2`, plus fixed versions of anything else pip-audit reports by then.
   - Record the candidate versions you checked and why you chose one.
   - Bandit stays at 1.9.4, unless pip-audit reports Bandit or its closure too. Then the same rule applies.
2. **If no Semgrep release allows the fixed versions,** **stop** and bring back the options, each with its cost:
   - (a) a constraints override that installs the fixed versions against Semgrep's declared ranges, which is only acceptable if Semgrep's own test of our rules and `make bench-static` show no change;
   - (b) keep 1.185.0 and record each advisory as not reachable, with the reasoning written per CVE;
   - (c) wait for a Semgrep release.

   Don't pick one yourself.
3. **Hashes and supply chain unchanged in kind.** The lock is regenerated with `pip-compile --generate-hashes` (or the tool used before; see the lock header), for **Python 3.13 / Debian 13 amd64** wheels, as in M6-C. Every package is installed with `--require-hashes`. No `--no-deps`, no unpinned package, no new index.
4. **The licence policy holds.** N10 must pass with the new closure:
   - no GPL, AGPL or SSPL in the Python closure;
   - Semgrep stays the one LGPL exception (`LGPL_OK`);
   - any new package with a new licence is listed in the PR for Suchit's review, and isn't added to an allow-list without it.
5. **Fail-closed, the hardening flags and determinism are unchanged.** If the new Semgrep changes its JSON output, its `errors` behaviour or its exit codes, the runner must still map every error to `INCOMPLETE`. Prove it with the existing runner tests. If one has to change, that's a **stop**.
6. **One change in this PR:** the tool versions, plus what must change because of them. No rule, detector, cap or budget changes.

## Files that must change

| File | What changes |
|---|---|
| `docker/requirements-tools.in` | the new `semgrep==` pin (and `bandit==` if needed) |
| `docker/requirements-tools.lock` | regenerated with hashes |
| `src/svalinn/rules/tools.py` | `PINNED` |
| `src/svalinn/rules/semgrep_runner.py` | the docstring version; behaviour only if the new version requires it (see decision 5) |
| `docker/SEMGREP-SOURCE.txt` | version, tag and URLs |
| `NOTICE`, `docker/licences/` | regenerated; `tests/test_notice.py` must pass |
| `tests/rules/test_semgrep_runner.py` and any test naming 1.185.0 | the version |
| `.github/workflows/image.yml` and `ci.yml` | **new pip-audit gate** (below) |
| `CHANGELOG.md`, DECISIONS, PROGRESS, TASKS, SECURITY-REVIEW | entries |

Find every other reference first: `git grep -n "1\.185\.0"` outside `eval/` and `audit/`. Change the live ones. Leave historical records (DECISIONS, facts files, CHANGELOG history) as they are.

## New: pip-audit gate

Add a CI step, in the `scanner image` job or its own job, that runs a **pinned** `pip-audit` (version recorded in the workflow and a dev lock) on both lock files:
- `docker/requirements-tools.lock`
- `docker/requirements-runtime.lock`

Use `--require-hashes --disable-pip`.

- **Any advisory fails the job.** A known, reviewed exception may be listed with `--ignore-vuln <ID>` only together with an entry in `docs/peakskill/ADVISORY-EXCEPTIONS.md`: the ID, package, why it isn't reachable, who accepted it, the date, and a review-by date no more than 90 days away. A test checks that every ignored ID has an entry and no entry has expired.
- The job needs network (the OSV/PyPI advisory API). It must not run against a pull request's untrusted code with secrets. pip-audit needs none, so check that `permissions:` stays `contents: read`.
- `image.yml` (release) runs the same gate before pushing an image, so a release can't ship with a new advisory.

## Steps

1. **Re-audit.** Run `pip-audit -r docker/requirements-tools.lock --disable-pip --require-hashes` on `main` and record the output under `docs/peakskill/facts/M6E-advisories-before.md`. If the list differs from the table above, use the new one.
2. **Pick the version.** For each Semgrep release newer than 1.185.0, newest first, read its declared dependency ranges for `mcp`, `opentelemetry-*` and `wcmatch`. Pick the first that allows the fixed versions (decision 1), or stop (decision 2). Write the table into the facts file.
3. **Lock and build.** Regenerate the lock, run `make image` and `make policy-check` (N10), and regenerate NOTICE and licences. Check `semgrep --version` in the image.
4. **Prove fail-closed and behaviour.**
   - Run `pytest tests/rules/test_semgrep_runner.py` and `make image-test` (on CI; the builder's local Docker can't run the hardening flags, as found in M6-C).
   - Run `make bench-static`: every planted vulnerability is still found, with the same statuses as `main`.
   - Run `make bench`, and `make eval-mutation` if it covers Semgrep rules (recall ≥ 0.90).
5. **pip-audit gate.** Add the CI step and the exceptions file with its test. The gate must pass with **zero** ignores if decision 1 worked.
6. **Measure.** Write the exact commands for Suchit in the PR:
   - `python scripts/eval_incomplete.py scan --label semgrep-advisories`
   - `python scripts/eval_incomplete.py report --label semgrep-advisories`

   When the results are on the branch, write `facts/M6E-semgrep-diff.md` in the same form as `M5B-semgrep-diff.md`. It covers, against `py313`: the INCOMPLETE rate, any repository whose complete/INCOMPLETE state changed, and every non-detector finding that appeared or disappeared, each explained. **A finding that disappears without an explanation is a stop.**
7. **Review.** An independent review by a different model, briefed with this goal and the diff only. Ask it to try to:
   - find a dependency that slipped past the hashes;
   - find a Semgrep behaviour change that turns an error into a silent pass;
   - find a way the pip-audit gate can be skipped on a release.

   Fix and re-check, then mark the PR ready once `py313` is on `main` and this branch's run is recorded.

## Acceptance criteria

1. pip-audit on both lock files reports **no advisories**, or only ones Suchit accepted in `ADVISORY-EXCEPTIONS.md` (decision 2b).
2. The pip-audit gate runs in CI and in `image.yml`. A test shows an expired or undocumented `--ignore-vuln` fails.
3. N10 passes, and any new licence is listed for Suchit.
4. `make bench-static` and `make bench` match `main`. Runner tests show every Semgrep error still maps to `INCOMPLETE`. Mutation recall is ≥ 0.90 if measured.
5. The `semgrep-advisories` run is compared with `py313`, with no repository going from complete to `INCOMPLETE` and every finding change explained in `facts/M6E-semgrep-diff.md`.
6. `SVALINN_REQUIRE_TOOLS=1 make check`, `make meta`, `make image-test` (CI), `make docs-test` and `make release-dryrun` pass, and CI is green.
7. AUDIT F1 is marked fixed, with the PR number. Any `xfail(strict=True)` test for F1 in `tests/release/test_audit_v010.py` becomes a normal test.
8. DECISIONS, PROGRESS, TASKS, SECURITY-REVIEW and the CHANGELOG `[Unreleased]` "Security" line are updated. The independent review's notes are in the PR.

## Out of scope

- M6-D lock-file cap, M6-B evaluator, M6-A ATLAS, M7-*.
- Raising caps or budgets, or changing rules.
- The PyPI page text (A1, A2): it ships with the v0.1.1 release itself.
- Publishing: no tag, upload or image push.

## Hard limits

- Never push to `main`, tag, publish, or change repository settings.
- Never use real API keys or real LLM services.
- Files outside `eval/` must not gain new `github.com/<owner>/<repo>` URLs (`scripts/eval_corpus.py --check`). Write `owner/name`.
- Commits: `suchitchopade3110-arch` / `suchitchopade3110@gmail.com`.
