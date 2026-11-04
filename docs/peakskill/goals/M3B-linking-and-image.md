# Goal — M3-B: linking, R1 static check, hardened scanner image, `svalinn scan .`

**Goal.** Finish M3 so a developer can run `svalinn scan .` with Docker running and get a verified report. The work has five parts:

- **Container.** The engine runs inside a hardened, digest-pinned scanner image: no network, read-only, non-root, capped memory and process count. The repo is mounted read-only.
- **One report.** Static findings and probe results for the same tool sit side by side, and the S4 approval-gate check works per tool instead of repository-wide.
- **R1 static check.** Svalinn flags model clients and tools that a probe-integrated app forgot to wrap, the third R1 control alongside the M2-B request count and the guide rule.
- **Proof.** A zero-egress test, the N2/N10 policy checks and the 100 kLOC speed benchmark show that the image keeps its promises and that real repos don't hit the M3-A memory budgets.
- **Misses closed.** The rule misses M3-A reported are fixed, so M4 measures the rules as they should be.

**Why now.** The static engine exists but can't be run by users: `svalinn scan` still exits 3, by design, because in-process scans of untrusted repos were rejected (T6). M3-B also carries three things M4 depends on:
- per-tool S4 gates (M3.8), because M4 evaluates S4;
- budget evidence (M3.9);
- the closed rule misses, because M4 measures recall.

**Route:** new feature inside milestone M3 (second half). It also pulls TASKS **M5.1** forward (the CLI launches the container; no Docker → clear error), because `svalinn scan .` can't work without it. **Security gate: applies** (T6, T9, T11, T22 at the container boundary; R1). **Gate:** independent design review and independent security review, each with a re-check. **Budget:** 5 passes; 3 attempts per failing check. **Branch:** `peakskill/m3b-linking-image`. **Estimate:** about 1.5–2 part-time weeks (much faster at the builder's current pace).

**Read first:**
- ARCHITECTURE §1 (data flow, image digest), §4 and §6
- `facts/M0.4-results.md` F6 (Docker limits; tmpfs is charged to `--memory`)
- SECURITY-REVIEW rows T6, T9, T11, T22 and R1 (release blocker 6)
- TASKS rows M3.6–M3.9 and M5.1
- REQUIREMENTS F14, N2, N3, N5, N10
- the M3-A engine (`src/svalinn/engine.py`, `rules/`, `maturity.yaml`) and its DECISIONS entries
- the M3-A PR #6 report's "open items"

## Already decided: build to these, don't redesign

Changing any of these is a **stop** (HANDOVER §7).

1. **Image** (`docker/scanner.Dockerfile`):
   - **Base:** a digest-pinned distroless Python 3 base, or `python:3.12-slim@sha256:…` if Semgrep's binary needs libraries distroless lacks (log the choice and reason).
   - **Contents:** Svalinn plus the `engine-tools` group (Semgrep 1.183.0, Bandit 1.9.4) installed at build time from pinned versions with hashes. No shell needed at runtime.
   - **User:** a non-root user with a fixed UID.
   - **Entrypoint:** `python -m svalinn.engine scan /repo --out /out/evidence.json`.
   - **Build:** locally and in CI only. **Pushing the image to any registry is publishing**, which is M5 and needs Suchit's go-ahead.
2. **Run flags.** The CLI always passes:
   - `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit`;
   - `--memory` sized as tmpfs size + engine working set, and `--memory-swap` equal to `--memory`;
   - `--tmpfs /tmp` with a `size=` limit;
   - the repo mounted `:ro` at `/repo` and only an output directory mounted read-write;
   - `--user <uid>` and `--rm`.

   Exit 137 or `OOMKilled` → INCOMPLETE with the cap named. Any non-zero engine exit, missing or invalid output, or a timeout → INCOMPLETE. The engine's own 10 GiB `RLIMIT_AS` stays as a second line, and is also set inside `scan()`, not only in the CLI (M3-A open item).
3. **CLI (M5.1 pulled forward).**
   - `svalinn scan [PATH] [--out DIR] [--image REF]` runs the engine in the image and writes the evidence file, then the report (via the M1 report path).
   - **Default image:** the one pinned in a single config constant. Until M5 publishes an image, that constant points at a locally built `svalinn-scanner:dev`, resolved to its image ID with `docker image inspect` and passed into the evidence subject as `image_digest`, because a container can't know its own digest.
   - **No Docker, or the daemon unreachable:** a clear message and **exit 3**. Never fall back to an in-process scan.
   - **`--image` with a tag only:** resolved to a digest before running, and the digest is what gets recorded.
4. **Linking (M3.6, M3.8).** Static tool findings and probe results are linked by **tool name** plus the repo-relative definition site where one exists.
   - In the report row, "control detected" (static) and "enforcement observed" (probe) appear side by side for the same tool.
   - S4 gate detection becomes **per tool**: a gate counts for a tool only when it is bound to that tool (a `HumanInTheLoopMiddleware` `interrupt_on` entry naming it, `approval_gate()` wrapping its call path, or `interrupt_before` naming its node). Otherwise that tool gets "approval not detected". The repository-wide limit text is removed from the finding.
   - Linking never changes a status. It only groups evidence and adds cross-references. Resolver semantics are unchanged; if the report schema changes, it bumps to `svalinn.report/v2` with a DECISIONS entry.
5. **R1 static check.** This check is about probe coverage and applies **only when the repo imports `svalinn_probe`**, so apps that don't use probes get no noise. In that case it flags, as `experimental` STATIC_P evidence (→ LIKELY_FAILURE):
   - OpenAI-compatible clients (`OpenAI`, `AsyncOpenAI`, `AzureOpenAI`, and `ChatOpenAI` built without `client=` from a wrapped client) that never reach `wrap_openai`;
   - `create_agent(...)` calls without `langchain_middleware()` in `middleware=`;
   - `@tool` / LangChain tool definitions not wrapped by `svalinn_probe.tool()` when they aren't passed through the middleware.

   It maps to the T26/R12 sub-control in the stub register (record which one). It reduces R1; it does not close it, because dynamically built clients stay invisible. Record the remaining gap in SECURITY-REVIEW.
6. **Zero egress (T22).** A test runs a full scan inside the image with networking **enabled** but every connect attempt traced (`strace -f -e trace=connect` in a test-only debug image, or an egress-logging network namespace) and asserts **0** AF_INET/AF_INET6 connects. The production run still uses `--network none`.
7. **Policy checks** (`make policy-check`):
   - **N2:** the full installed dependency closure of the image and of both packages is checked against a denylist of generative-model and LLM-client packages. The list includes openai, anthropic, langchain*, transformers, torch, tensorflow, google-generativeai, cohere, mistralai, vllm, ollama, llama-cpp-python and huggingface-hub. Test-only groups are exempt; exempt groups and the denylist are listed in the file.
   - **N10:** no GPL/AGPL/SSPL in the image closure. Semgrep's LGPL-2.1 licence text and source pointer are included in the image and in NOTICE. No Semgrep-registry rule or CodeQL query is in `rules/`, checked by registry-ID and licence-header grep.
8. **Speed and budgets (N5, M3.9)** (`make bench-static`, 4 cores):
   - a pinned ~100 kLOC public Python repo scans in under 5 minutes;
   - at least one large real AI repo at a pinned SHA stays under the 16 MiB Python budget and the 10 GiB `RLIMIT_AS`.

   Every cap-hit INCOMPLETE marker names the cap and its value. If a real repo hits a budget, record it: Suchit decides whether to raise the budget. Benchmark repos are fetched by a script at pinned SHAs, never vendored, and recorded so M4's held-out corpus stays disjoint.
9. **Rule misses from M3-A, closed before M4:**
   - S4 catches `getattr(module, name)(...)` and `__import__(...)` call forms of dangerous functions;
   - S2 catches `**{"trust_remote_code": True}`, `trust_remote_code=1` and other truthy constants.

   Each fix gets positive and negative fixtures. Rules stay `experimental`.
10. **Dependencies:**
    - no new `svalinn` runtime dependency; the CLI talks to Docker by running the `docker` binary, not through a Docker SDK;
    - the image installs only Svalinn and `engine-tools`;
    - anything else is a stop.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| F1 | Image hardening (T11): `docker inspect` of a running scan shows non-root user, read-only rootfs, no network, all caps dropped, no-new-privileges, pids limit, memory = memory-swap, tmpfs size set, repo mounted read-only; base and tools pinned by digest/hash | `make image-test` (CI job with Docker) |
| F2 | Fail-closed at the container boundary (T9): OOM (exit 137), engine crash, timeout, missing/invalid output and a forced cap each give INCOMPLETE with the reason; no Docker / daemon down → clear message, exit 3, no in-process scan | `pytest tests/cli/test_scan_container.py` (Docker-dependent cases in the CI image job) |
| F3 | Zero egress (T22): traced scan of a fixture repo inside the image shows 0 AF_INET/AF_INET6 connects | `make image-test` (egress case) |
| F4 | `svalinn scan .` end to end: on a fixture repo, writes evidence + report; `image_digest` in the subject equals the image actually run; `svalinn verify` passes on the report; the run is byte-identical ×2 apart from timestamps | `pytest tests/cli/test_scan_e2e.py` (CI image job) |
| F5 | Linking (M3.6): an S4 tool finding and the probe result for the same tool appear in one row with both statuses side by side; linking never changes a status (property test over the resolver's goldens); report schema version handled per decided item 4 | `pytest tests/core/test_linking.py` |
| F6 | Per-tool gates (M3.8): a repo with one gated and one ungated tool gives "approval not detected" only for the ungated tool; each gate form in decided item 4 is recognised; the repository-wide limit text is gone | `pytest tests/rules/test_s4_gates.py` |
| F7 | R1 static check: in a repo importing `svalinn_probe`, an unwrapped OpenAI client, a `create_agent` without the middleware and an unwrapped tool are each flagged LIKELY_FAILURE; a fully wrapped repo gives none; a repo not importing `svalinn_probe` gives none; SECURITY-REVIEW R1 updated with the remaining gap | `pytest tests/rules/test_r1_coverage.py` |
| F8 | Policy (N2, N10): `make policy-check` passes on the real image and fails on a fixture that adds a denylisted package, a GPL package or a registry-rule header | `make policy-check` |
| F9 | Speed and budgets (N5, M3.9): ~100 kLOC repo < 5 min on 4 cores; large real repo under both budgets (or the hit recorded for Suchit); cap-hit markers name cap and value | `make bench-static` (results in `docs/peakskill/facts/M3-bench-static.md`) |
| F10 | Rule misses closed: the four call/keyword forms from decided item 9 caught, with fixtures; no regression in the M3-A rule tests | `pytest tests/rules` |
| F11 | Meta, CI, packaging: every new security test declares its control and goes red when it is disabled; a CI job with Docker builds the image and runs F1–F4, F9-light; no new runtime dependency; `make check` green on 3.11–3.13, probe jobs on 3.10, bench job green | `make check`; `make meta`; CI |
| F12 | Independent design review and independent security review (container escape and breakout surface, mount handling, symlinks through the mount, output-dir tampering, digest substitution, the R1 check, linking), each with a re-check of every fix commit; no open blocker, major, Critical or unaccepted High. The reviewers also cover the M3-A commits after `2afc2e8` they never saw | SECURITY-REVIEW gate log; PR description |

## Steps

### Step 0 — Branch, baseline, layout
Create `peakskill/m3b-linking-image` from `main` and run `make install && SVALINN_REQUIRE_TOOLS=1 make check && make bench` (all green). Open a **draft PR**. Record the layout in ARCHITECTURE §0: `docker/`, `src/svalinn/container.py`, `core/linking.py`, `rules/r1_coverage.py`, `scripts/bench_static.py`. Check whether this machine has a Docker daemon. If not, all Docker work is verified in CI, as F6 was in M0.4.
*Done when:* the layout is recorded and CI is green.

### Step 1 — Rule misses (decided item 9)
Fix the S4 and S2 forms with fixtures first, so later steps and M4 build on the corrected rules.
*Done when:* F10 passes.

### Step 2 — Linking and per-tool gates (M3.6, M3.8)
Write `core/linking.py` (grouping by tool name plus definition site, side-by-side row view, cross-references) and rework S4 gate detection to be per tool. Run a property test showing linking never changes any status.
*Done when:* F5 and F6 pass.

### Step 3 — R1 static check
Write `rules/r1_coverage.py` as decided in item 5, add it to `maturity.yaml` as `experimental`, and update SECURITY-REVIEW R1 with what it covers and what remains.
*Done when:* F7 passes.

### Step 4 — Scanner image
Write `docker/scanner.Dockerfile` and a `make image` target, using pinned base, pinned tools with hashes, a non-root user and the entrypoint from decided item 1. Add Semgrep's LGPL text and source pointer to the image and NOTICE. Set `RLIMIT_AS` inside `scan()`.
*Done when:* the image builds in CI and runs the engine on a fixture repo.

### Step 5 — Container runner and `svalinn scan` (M5.1)
Write `container.py`: build the `docker run` argument list exactly as decided in item 2, resolve the image to a digest, stream with timeouts, map every failure shape to INCOMPLETE, validate the output, then hand off to the M1 report path. Wire `svalinn scan`. No Docker → exit 3 with a clear message.
*Done when:* F2 and F4 pass (the Docker-dependent cases in the CI image job).

### Step 6 — Hardening and egress tests (T11, T22)
Add `make image-test`: `docker inspect` assertions for F1 and the traced-egress run for F3. Add a CI job (read-only permissions, SHA-pinned actions) that builds the image and runs `image-test` and the scan end-to-end tests.
*Done when:* F1 and F3 pass in CI.

### Step 7 — Policy checks (N2, N10)
Write `make policy-check` with the denylist and licence scan over the image closure and both packages, plus the rules-dir grep. Include failing fixtures for each.
*Done when:* F8 passes.

### Step 8 — Speed benchmark and budgets (N5, M3.9)
Write `scripts/bench_static.py` and `make bench-static`. Pick and pin the ~100 kLOC repo and the large real AI repo, run them, and commit the results table to `docs/peakskill/facts/M3-bench-static.md`, including machine details. If a budget is hit, record it as a question for Suchit; don't silently raise the budget.
*Done when:* F9 passes, or the hit is recorded.

### Step 9 — Docs
Update the README quickstart: `svalinn scan .` now works with Docker running. Keep the pre-alpha warning. Say plainly that every rule is still `experimental` until M4, so a scan reports LIKELY_FAILURE at most. Update CHANGELOG.
*Done when:* every README command was run and matches.

### Step 10 — Meta and CI
Add control markers to every new security test, confirm `make meta`, and keep all jobs green.
*Done when:* F11 passes.

### Step 11 — Independent reviews
Run two fresh-context reviews:
1. **Design:** container runner, linking, report schema, R1 check, benchmark method.
2. **Security:** container boundary and run flags, mounts (including symlinks inside the read-only repo mount and anything writable in `/out`), image supply chain, digest handling, output parsing, R1 check evasion. Also include the M3-A commits after `2afc2e8`.

Fix every blocker, major, Critical and High, and get a **re-check of every fix commit**. A High can only be accepted by Suchit. If no independent reviewer is available, follow HANDOVER §6.
*Done when:* F12 holds, or the PR is clearly marked review-pending.

### Step 12 — Gate and hand-off
Run `make check`, `make meta`, `make bench`, `make policy-check`, and (in CI) `make image-test` and `make bench-static`, and review `git diff --stat main`. Record F1–F12 as Verified, Partially verified or Untested with evidence in TASKS (M3.6–M3.9, M5.1), PROGRESS and SECURITY-REVIEW. Update R1's status, write the HANDOVER §9 report in the PR description, and leave the PR as draft until the reviews and re-checks are done.
*Done when:* the report is in the PR description.

## Out of scope
- Publishing the image or the package, image signing, SBOM (M5 / v0.2).
- The GitHub Action (M5.2).
- Flipping any rule or detector to `evaluated` (M4).
- Cross-function taint, TS rules, more rules (v0.2).
- Real register data (M0.3).

## After this goal
**M4, evaluation (about 3.5 weeks, and it needs Suchit's time):**
- pre-register the held-out corpus (disjoint from the dev and benchmark repos recorded in M3);
- Suchit labels S1a, S2 and S4 findings, n ≥ 20 each, then blind-relabels 30% at least 2 weeks later;
- mutation recall;
- the release bar decides which rules become `evaluated`;
- the side-by-side benchmark against garak and promptfoo.

Then **M5**: release.
