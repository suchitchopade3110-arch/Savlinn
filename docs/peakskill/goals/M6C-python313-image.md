# Goal: M6-C, Python 3.13 scanner image (v0.1.1, fix 4)

**Status: assigned 2026-12-16.** It comes from the build plan for v0.1.1 and v0.2 (fix 4 of the evaluation report). That plan put M6-B (evaluator) first, but M6-B is blocked until Suchit pushes `eval/quality/`, and nothing in this goal needs it. So this goal runs first, with the checks that already exist.

**Goal.** The scanner image runs **Python 3.13** instead of 3.11. A repository that uses Python 3.12+ syntax then parses instead of ending `INCOMPLETE`. This must not weaken any hardening, fail-closed behaviour or determinism, and must not change the tool versions.

**Why.** On the M4 held-out corpus, 16 of 90 scans end `INCOMPLETE` (17.8%; the target is ≤ 10%). Five of those fail because a `.py` file does not parse on 3.11. The lead parsed the five failing files on Python 3.13 (2026-12-16):
- these four now parse: `HarnessRouter/harnessrouter`, `DiTo97/deepagents-backends`, `aws-bench/aws-bench`, `yuyuanweb/ai-ppt-generator`;
- `Duke-CEI-Center/IoT-MCP-Servers` has a real syntax error and must **stay** `INCOMPLETE`.

Projected after this goal: **12/90 (13.3%)**. Report the measured number, not the projection.

**Route:** feature with risky parsing changes (new base image). **Security gate: yes.** **Crew:**
- builder: **Zoro** (Opus 5.5, high effort);
- tests: Sanji (Sonnet 5.5) at low effort;
- reviewer: **Nami** (Fable). If Fable is unavailable, use Opus 5.5 at max effort in a fresh session that has seen only the diff and this goal.

**Budget:** 3 passes; 3 attempts per failing check. **Branch:** `peakskill/m6c-python313-image`. **Estimate:** 2 builder days.

**Read first:**
- `docker/scanner.Dockerfile`: its header explains why the base is distroless (DECISIONS 2026-11-04).
- `docker/make_launchers.py`
- `scripts/policy_check.py`
- `tests/image/`
- `scripts/eval_incomplete.py`
- `docs/peakskill/ARCHITECTURE.md` §1 (container hardening)
- the M3-B goal's image section

## Already decided: build to these, don't redesign

Changing any of these is a **stop**: report back with options.

1. **Base images:** a Debian 13 *distroless* Python runtime that ships Python 3.13, with the matching `python:3.13-slim-trixie` build stage, both **pinned by digest**.
   - Check that both images exist and record their digests in DECISIONS before building.
   - If no distroless Debian 13 Python image exists, or it doesn't ship 3.13, **stop**. Bring back the options, for example a slim runtime image with the shell and package manager removed, and what each costs in hardening.
2. **Same tool versions.** Semgrep, Bandit and every other pinned tool keep the versions they have on `main`.
   - Regenerate lock hashes only where a package needs a different wheel for 3.13 (`cp313`). The pinned version stays the same.
   - If a pinned version has no 3.13 wheel and can't build, **stop**.
   - The audit's advisory fix (F1: newer Semgrep and its `mcp`, `opentelemetry-api`, `wcmatch` dependencies) is a **separate PR with its own 90-repo run**, after this one. Don't mix them.
3. **Hardening unchanged:** no shell, no package manager and no coreutils in the runtime image. The same `docker run` flags: `--network none`, `--read-only`, `--cap-drop ALL`, no-new-privileges, pids and memory limits, tmpfs size, repo `:ro`, only `/out` writable. Runs as the invoking uid:gid, falling back to 65532 when that is root. Any hardening test that has to be loosened is a **stop**.
4. **Fail-closed unchanged.** A file a rule could read and that doesn't parse is still `INCOMPLETE`. Don't add a parse fallback, a `feature_version=` downgrade or skip logic.
5. **Determinism.** Evidence must be byte-identical across three runs on the same input.
6. **One change in this PR:** the interpreter and base images, plus what must change because of them. No rule, detector, cap or budget changes.

## Files that must change

| File | What changes |
|---|---|
| `docker/scanner.Dockerfile` | `BUILD_BASE` and `RUNTIME_BASE` (new digests); `ENTRYPOINT` `/usr/bin/python3.13`; the header comment on the base choice, with a pointer to the new DECISIONS entry |
| `docker/make_launchers.py` | `INTERPRETER = "/usr/bin/python3.13"` |
| `docker/requirements-*.lock` | hashes for `cp313` wheels only where needed (same versions) |
| `scripts/policy_check.py` | the hard-coded `python3.11` path and the Debian package names (`python3.11-minimal`, `libpython3.11-*`, …) for Debian 13 / 3.13. Re-review the base OS package list and licences, and record any new package with its licence |
| `docker/licences/` and `docker/collect_licences.py` output | regenerated for the new base |
| `scripts/release_notes.py` | the "scanner image runs Python 3.11" limit text becomes 3.13: what still fails (syntax errors, templates, 3.14+ syntax) |
| `docs/limits.md` and any doc that says 3.11 **for the image** | updated. The package's own `requires-python >= 3.11` is not changed |
| `tests/image/` | any test that names 3.11, plus new tests (below) |
| `.github/workflows/*.yml` | only if a job pins the image's Python version |

Find every other reference first: `git grep -n "3\.11\|python3\.11\|bookworm\|debian12"`. Classify each hit as "image" (change it) or "package / CI matrix" (leave it), and list both in the PR.

## Steps

1. **Check the bases.** Confirm both images exist, record their digests, and confirm the runtime has `/usr/bin/python3.13` and no shell. Write a DECISIONS entry. If either check fails, stop (decision 1).
2. **Build.** Run `make image` with the same tool versions, regenerating hashes only where wheels differ. Check `semgrep --version` and `bandit --version` inside the image against `main`.
3. **Policy and licences.** Run `make policy-check`, re-review the base OS package and licence list, and update `docker/licences/`.
4. **Hardening.** Run `make image-test`, including the egress test (`tests/image/test_egress.py`) and the real-container tests. Every check must pass unchanged.
5. **Benchmarks.** Run `make bench-static`: every planted vulnerability must still be found, with the same statuses as on `main`. Run `make bench`.
6. **Corpus run.** Run `python scripts/eval_incomplete.py scan --label py313`, then `python scripts/eval_incomplete.py report --label py313`. Commit the report under `eval/incomplete/py313/`. Don't edit `eval/scans/`, `eval/model-labels/` or the frozen part of `eval/PREREGISTRATION.md`.
7. **Compare.** For every repository where anything changed between `final` (on `main`) and `py313`, check:
   - `INCOMPLETE` → complete: is it one of the expected four?
   - complete → `INCOMPLETE`: none is allowed;
   - non-detector findings: they may change only in files that could not be parsed before. Anything else is explained in the PR, or the change is reverted.

   Write the table into `eval/incomplete/py313/COMPARISON.md`.
8. **Determinism.** Scan three repositories three times each (one that became complete, one unchanged complete, and `IoT-MCP-Servers`) and check the evidence is byte-identical.
9. **Docs and release notes.** Regenerate the notes with `scripts/release_notes.py`, which must read the new rate from the files, not hand-written text. Update `docs/limits.md`, and the README if it states the image's Python version.
10. **Review.** An independent review by a different model, briefed with this goal and the diff only. Ask it to try to:
    - find a hardening regression;
    - get a file that doesn't parse treated as complete;
    - spot a tool-version change hidden in a lock file.

    Fix, re-check, open the PR.

## New tests

1. **Python 3.12 syntax parses in the image.** A fixture repository using a PEP 695 `type` alias and generic class syntax, plus PEP 701 nested f-string quotes. The scan is complete and the rules run on it. Mark it as needing the image, like the other image tests.
2. **A real syntax error still fails closed.** A fixture with a broken `.py` file gives `INCOMPLETE`, exit 3, with the parse marker. This is the meta-test for decision 4: it must fail if someone adds a parse fallback.
3. **The interpreter matches the plan.** `make_launchers.INTERPRETER`, the Dockerfile `ENTRYPOINT` and the policy check's interpreter path all name the same `python3.13`, and a test fails if any one differs.
4. **Tool versions are unchanged.** The versions of Semgrep, Bandit and every other pinned tool in `docker/requirements-tools.lock` equal those on the commit this branch started from. Record the list in the test. The F1 PR will update it on purpose.

## Acceptance criteria

1. **The four repositories are complete:** `HarnessRouter/harnessrouter`, `DiTo97/deepagents-backends`, `aws-bench/aws-bench`, `yuyuanweb/ai-ppt-generator`. `Duke-CEI-Center/IoT-MCP-Servers` stays `INCOMPLETE`.
2. **No repository goes from complete to `INCOMPLETE`.**
3. **Non-detector findings** change only in files that could not be parsed before, or the difference is explained in `COMPARISON.md`.
4. The measured INCOMPLETE rate is in `eval/incomplete/py313/` and the regenerated release notes. If it differs from 12/90, the PR explains why.
5. **Hardening and egress tests** pass unchanged. `make policy-check` passes with the new package and licence list reviewed. Evidence is byte-identical across three runs.
6. `make bench-static` and `make bench` match `main`.
7. `SVALINN_REQUIRE_TOOLS=1 make check`, `make meta`, `make image-test` and `make docs-test` pass, and CI is green.
8. DECISIONS (base images and digests, the 3.13 choice, the measured rate), PROGRESS, TASKS and a CHANGELOG `[Unreleased]` "Changed" line are all updated.
9. The independent review's notes are in the PR, with what it did not check.

## Out of scope

- The F1 advisory update (newer Semgrep and its dependencies): separate PR, next.
- M6-D lock-file cap, M7-A Helm templates, M6-B evaluator.
- Raising the Python or configuration budgets.
- Native Windows support.
- Publishing: no tag, no PyPI upload, no image push. The release workflow builds and pushes the image when Suchit tags v0.1.1.
- Changing `requires-python` for the packages or the CI Python matrix (3.11 stays supported for the CLI).

## Hard limits

- Never push to `main`, tag, publish, or change repository settings.
- Never use real API keys or real LLM services.
- Files outside `eval/` must not gain new `github.com/<owner>/<repo>` URLs, because `scripts/eval_corpus.py --check` fails on them. Write `owner/name`.
- Commits: `suchitchopade3110-arch` / `suchitchopade3110@gmail.com`.
