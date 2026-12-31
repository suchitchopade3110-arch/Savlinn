# Goal: v0.1.1 release-candidate audit, Claude Code (security and runtime lens)

**Status: ready, not started.** Read `goals/AUDIT-v0.1.1-protocol.md` first: it holds the rules, paths, report format and hard limits that apply here. This file lists only your checks.

**Auditor:** Claude Code. Run it on **Suchit's PC (WSL2 Ubuntu with Docker Desktop)**: most checks need a Docker daemon that allows the scanner's hardening flags, which cloud sandboxes have refused before (M6-C).
- **Model:** Opus 5.5 at high effort (Zoro).
- **Your own fresh-context sub-review:** before opening the PR, brief a fresh-context reviewer of a different model (Fable, or Sonnet 5.5 if Fable is unavailable) with this goal, the protocol and your REPORT.md only. Ask it to challenge each critical or high finding and each "OK" on checks C2, C3 and C4. Put its notes in the PR.

**Audited commit:** the SHA in `docs/peakskill/audits/v0.1.1/CANDIDATE` on `main`. **Baseline for "what changed":** the v0.1.0 tag `a44a51da571b9aec349c1b2636e0cac6bbef3e00`.

**Budget:** 3 passes. **Estimate:** about 1 day, plus image builds.

## What v0.1.1 changes (your scope)

These come from the focus list, items 1–7:
- **M6-C:** the Python 3.13 scanner image on Debian 13 distroless, with new reviewed N10 licence acknowledgements, including AGPL text matched by file hash.
- **M6-E:**
  - Semgrep 1.189.0 or newer;
  - the pip-audit gate (`scripts/pip_audit_gate.py`, CI job `advisories`, the `audit` job in `image.yml`);
  - `docs/peakskill/ADVISORY-EXCEPTIONS.md`: six exceptions approved by Suchit on 2026-12-17, plus a **seventh**, CVE-2026-141598 in `wcmatch`, if Suchit accepted it;
  - `eval/incomplete/CURRENT`.
- **M6-D:** an 8 MiB size cap for lock files only (`LOCK_NAMES`), enforced in `walker/walk.py`, `engine.py` and `parsers/safe.py`.
- **Release:** version 0.1.1, the PyPI page text fixes (audit A1, A2), regenerated release notes.
- **Repository settings:** private vulnerability reporting, Dependabot alerts, secret scanning and push protection (audit G1, G2).

## Checks

### C1. The image is what was reviewed
1. Build the candidate image (`make image`). Record the `BUILD_BASE` and `RUNTIME_BASE` digests from the Dockerfile and check they're the ones in DECISIONS.
2. Inside the image:
   - `/usr/bin/python3.13` is the entrypoint;
   - there's no shell (`/bin/sh`, `/bin/bash`, `busybox`), no `apt` or `dpkg` binary, no `pip`;
   - Semgrep and Bandit report the pinned versions.
3. Run `make policy-check`. N10 must pass. Check that `BASE_IMAGE_GPL_ACKNOWLEDGED` equals the GPL-family packages actually in the image, with no stale entry. Check that the AGPL/SSPL acknowledgement is keyed by the copyright file's sha256: change one byte of a copy of that file in a test fixture and show the check fails.
4. Run `make image-test`. Every hardening and egress test must pass. List any test that is skipped and why.

### C2. Fail-closed on the new code paths (try to get a false pass)
Each attempt that gives exit 0, or an absent INCOMPLETE marker, where a file a rule could read was not read is **critical**.

1. **Lock-file cap (M6-D):** fixtures at 8 MiB − 1 byte, exactly 8 MiB and 8 MiB + 1 byte, for each name in `LOCK_NAMES`. Also:
   - a deeply nested lock file;
   - a lock file containing a NUL byte or invalid UTF-8;
   - non-lock files with similar names (`uv.lock.json`, `Uv.lock`, `poetry.lock.bak`, a directory named `uv.lock`, a symlink named `uv.lock` pointing to a large file) must stay at the 2 MiB cap;
   - `pyproject.toml` must stay at 2 MiB.

   Confirm that all three enforcement points agree, by a test that changes one of them.
2. **Peak memory:** scan a worst-case 8 MiB lock file inside the container's memory limit, and record the peak. A kill (exit 137) must give INCOMPLETE, not a crash or a pass.
3. **`CURRENT`:**
   - a `CURRENT` naming a missing label, an empty file, a path with `../`, or a label whose evidence came from another engine must fail `make eval-incomplete`;
   - the release-notes generator must refuse to read a rate from a label that `make eval-incomplete` rejects.
4. **Semgrep errors:** with the candidate Semgrep, check that every error class the runner tests cover still maps to INCOMPLETE, and add one class the tests don't cover, for example a rule that times out on one file. Check that `paths.scanned` equals the input list on the bench-static repos, so no file is silently skipped.

### C3. The advisory gate can't be bypassed
1. Run `pip-audit` (the pinned version from the workflow) on both image lock files at the candidate. Every advisory must be fixed or covered by an exception row.
2. Try to get an unapproved advisory past `scripts/pip_audit_gate.py`:
   - a row with `PENDING`;
   - a row past its review-by date;
   - a review-by date more than 90 days after the accepted date;
   - a bot name ("dependabot", "github-actions", "claude");
   - an alias ID (GHSA instead of CVE);
   - a row for the right ID under another package;
   - the markers removed, duplicated or reordered (that happened by accident on 2026-12-17);
   - a pin whose environment marker is false for Python 3.13;
   - an extra `--ignore-vuln` hidden in a workflow or the Makefile.

   Each must fail.
3. Read `.github/workflows/ci.yml` and `image.yml`:
   - the gate can't be skipped by `if:`, `continue-on-error`, a path filter or `workflow_dispatch` inputs;
   - `image.yml`'s push job `needs:` the audit job;
   - permissions are `contents: read` where nothing more is needed.
4. **The seventh advisory** (CVE-2026-141598, `wcmatch`): check that the first `wcmatch` row's reachability reason still holds for it. `globmatch` must be called 0 times in a real scan; re-run `scripts/semgrep_reachability.py --image svalinn-scanner:dev --repo bench`. Check that `tests/rules/test_semgrep_exception_guard.py` still fails if a rule gains `paths:` or the runner gains `--include` or `--exclude`.
5. Check that the newest Semgrep on PyPI at the time of the audit still pins `mcp==1.29.0` and `wcmatch~=8.3`. If a newer release allows the fixed versions, that's a **high** finding: an exception exists that an upgrade would remove.

### C4. Telemetry and network
1. A real scan through the runner makes **0** network connects (use the reachability script's socket counter). Semgrep's OpenTelemetry exporter doesn't start without `--trace`, and the runner never passes it: check the argv.
2. The container runs `--network none`: check the actual `docker run` argv in a debug log, not only the code.

### C5. Determinism
Scan three repositories three times each on the candidate image, and check the evidence is byte-identical: one bench repo, one repo with a lock file between 2 and 8 MiB (`awslabs/agentcore-rl-toolkit` if available), and one repo with a parse error.

### C6. The release pipeline (dry run only)
1. `make release-dryrun`: the version is 0.1.1 in `pyproject.toml`, `probe/pyproject.toml` and `svalinn_probe.__version__`; the CHANGELOG has a `[0.1.1]` section.
2. **The PyPI page (A1, A2):** render both package READMEs with `python -m readme_renderer` (or `twine check`) on the built sdist and wheel. No relative links; no "nothing published", "Planned usage" or "pre-release" text; the install commands are correct.
3. The release notes are regenerated (`scripts/release_notes.py --check`) and state the **measured** INCOMPLETE rate from the `CURRENT` label, plus the advisory exceptions with their expiry.
4. **Release environment:** the `release` environment must still require Suchit's approval, with "Allow administrators to bypass" off. This can't be read through the API from a builder session, so mark it `not checked` and ask Suchit for a screenshot.

### C7. Repository settings (G1, G2)
Read through the API (`gh api repos/<owner>/<repo>`): `security_and_analysis` (secret scanning, push protection, Dependabot security updates), plus private vulnerability reporting. Record the values. Anything still off is a **high** finding (G1 was rated high in the v0.1.0 audit).

### C8. A new user on Linux / WSL2
In a fresh Ubuntu container or WSL2 distro with only Docker and Python 3.11, follow the candidate README's install-and-scan block character for character, using the locally built candidate image (the v0.1.1 image isn't published yet). Expect: R03 `LIKELY_FAILURE` on `examples/quickstart-app`, gate ok, exit 0. Then run the README's error paths: Docker stopped, a wrong image name, and a sub-directory without `--commit`. Each must exit 2 or 3 with a clear message and no traceback.

## Out of scope (Codex covers these)

- Recomputing published numbers from the committed evidence.
- Meta-test strength by mutation.
- A line-by-line fail-open code review of the whole diff.

Don't repeat them unless a check above leads you there.

## Done when

- `REPORT.md` has a result line for every check C1.1–C8, with evidence.
- The draft PR is open, with the counts in its title.
- The sub-review's notes are in the PR.
- `SVALINN_REQUIRE_TOOLS=1 make check` and `make meta` pass on your branch.
- Suchit has the list of what only he can check.
