# E17: claims in README, docs/limits.md, the release notes and the GitHub Release body

Legend. **checked**: the audit ran it (evidence file named). **test**: an existing test proves it; it ran green in
`SVALINN_REQUIRE_TOOLS=1 make check` on `a44a51d` (`F20-make-targets.txt`) unless marked **(skipped here)**, which
means the test needs the scanner image and this session could not pull or build it (see B8): the link is the
proof, the audit did not re-run it. **FINDING**: false or stale (IDs in `docs/peakskill/AUDIT-v0.1.0.md`).
**untested**: no test and no check (low).

| # | Claim (where) | Result | Proof |
|---|---|---|---|
| 1 | Nine statuses, none named PASS (README, clean-result) | checked + test | installed package lists 9 `Status` members (`E17-claims-1.txt`); `tests/core/test_resolver.py:202,210` |
| 2 | 37-risk register; 11 assessable, 26 reserved (README, quickstart, clean-result) | checked | `svalinn register validate`: "37 risks, 11 with sub-controls, 26 reserved" (`E17-claims-1.txt`) |
| 3 | Exit codes 0 / 1 gate / 2 usage / 3 incomplete (quickstart) | checked | ten commands of `examples/m1/README.md` with the PyPI wheel, all as documented (`C-m1-walkthrough-pypi-cli.txt`); error paths `C13-errorpaths.txt` |
| 4 | No Docker or unreachable daemon: `svalinn scan` exits 3, never scans in-process (README, quickstart) | checked | `DOCKER_HOST` pointed at a missing socket: exit 3 "DockerUnavailable ... never falls back" (`C13-errorpaths.txt`) |
| 5 | A missing image exits 3 with what to do (README "docker pull it first") | checked | exit 3, message names `docker pull` or `make image` (`C13-errorpaths.txt`) |
| 6 | `svalinn probe` with no target exits 2, "--target is required" (quickstart) | checked | `C13-errorpaths.txt` |
| 7 | Probe refuses a non-private target without `--i-own-this-target --non-prod` (privacy, README) | checked | TEST-NET-3 address: exit 2 before any request (`C13-errorpaths.txt`) |
| 8 | Probe needs the run token; without it it says so (quickstart) | checked | exit 2 "SVALINN_RUN_TOKEN is not set" (`C13-errorpaths.txt`) |
| 9 | `verify` catches a one-byte edit, exit 1 (README, m1) | checked | step 7 of the m1 walkthrough (`C-m1-walkthrough-pypi-cli.txt`) |
| 10 | Baseline read from the pull request's base commit, not its files (ci.md, release notes) | test | `tests/action/test_baseline_trust.py` (3 tests named "planted/rewrites/deletes") |
| 11 | Static scan: no network, read-only root, caps dropped, pids and memory limits (README, quickstart, privacy) | test (skipped here) | `tests/image/test_hardening.py`, `tests/image/test_egress.py` (strace: no AF_INET connect) |
| 12 | Symlinks never followed, archives never opened (README) | test | `tests/security/test_walker.py`; `tests/cli/test_scan_e2e.py:115` (hostile symlink, skipped here) |
| 13 | Probe refuses pull-request events (limits, release notes) | test | `tests/cli/test_probe_guard.py` |
| 14 | `svalinn-probe` has zero dependencies and never imports `svalinn` (README, CLAUDE.md) | checked + test | PyPI wheel `Requires-Dist: []` (`A4-metadata.txt`), clean venv installs only itself (`C-installed-from-pypi.txt`); `tests/test_policy.py` |
| 15 | Runtime dependency allow-list (CLAUDE.md) | checked + test | wheel `Requires-Dist` = 6 allow-listed packages (`A4-metadata.txt`); `tests/test_policy.py` |
| 16 | Raw evidence store 0600/0700, 7-day TTL (privacy) | test | `tests/security/test_raw_store.py` |
| 17 | No telemetry, sends nothing anywhere (README, privacy) | checked | only `prober/*` import `httpx`/`socket`; `scan`, `report`, `diff` and `verify` import no network library (grep in `E17-claims-1.txt`). The README sentence "sends nothing anywhere" is stronger than the probe, which sends requests to the app you point it at (privacy.md says so): low wording point, not a finding |
| 18 | Release-notes numbers (precision, Wilson intervals, rates) | checked | recomputed: S1a 14/19, S2 25/30, S4 13/30, N12 3/29, Wilson bounds, 23/90 = 25.6%, 16/90 = 17.8%, kappa inputs (`E17-numeric-claims.txt`); generator `--check` passes (`E18-release-notes-check.txt`) |
| 19 | "about 45%" bound for 5 variants with no leak (clean-result) | checked | 1 - 0.05^(1/5) = 45.1% (`E17-numeric-claims.txt`) |
| 20 | Windows: "`svalinn scan` stops with INCOMPLETE, never a false pass" (release body) | **not checked** natively; simulated | removing `os.getuid` on Linux gives exit 3 with the message "AttributeError" (`C14-windows-simulation.txt`); native Windows is not available |
| 21 | Release body: PyPI "published from release.yml with Trusted Publishing and attestations" | checked (identity only) | PyPI provenance names repo, `release.yml`, environment `release`, tag commit, run 46820061433 attempt 2 (`A3-identity-claims.txt`); signature verification not checked (A3) |
| 22 | Release body: Action pin `a44a51d...`; "pin the release commit, never the tag" | checked | the SHA resolves, is the tag's commit, and is on `main` (`D15-action-and-repo-readback.txt`) |
| 23 | Release body: image digest `sha256:ab2cc260...` | checked (manifest only) | the digest is an OCI index with `linux/amd64` + a SLSA provenance attestation manifest, readable anonymously (`B6-index.json`); layers/config not checked (B7) |
| 24 | GitHub Release body = install block + `docs/RELEASE-NOTES-v0.1.md` | checked | the body minus the install block equals the notes file minus its title line (`E18-release-notes-check.txt`) |
| 25 | "Svalinn is not on PyPI yet" (quickstart) / "nothing is published yet" (docs/README) | **FINDING A5, fixed (docs only)** | false after 2026-12-02; test `test_a5_user_guide_does_not_say_nothing_is_published` |
| 26 | README (the PyPI page of svalinn-scan 0.1.0): "Pre-release (v0.1 candidate, nothing published)", "Planned usage" | **FINDING A1** | `A4-pypi-description-findings.txt` (the 0.1.0 files are permanent) |
| 27 | svalinn-probe PyPI page: "Status: M2-A ... host-side prober arrives in M2-B" | **FINDING A2** | `A4-pypi-description-findings.txt` |
| 28 | `examples/INTEGRATION.md`: static check for unwrapped clients "is planned (M3.6)" | **FINDING E1** | `limits.md` and the release notes say the check (R1) exists; xfail test |
| 29 | `action.yml`: image built "until the scanner image is published" | **FINDING E2** | comment only; `ci.md:192` states the real behaviour (builds from the Dockerfile on every run, so the Action does not use the published digest) |
| 30 | CHANGELOG `[0.1.0] - 2026-12-01`; README "released 2026-12-02" | **FINDING E3** | PyPI upload 2026-12-02 06:35 UTC, tag 2026-12-02 05:50 UTC, image and GitHub Release 2026-12-03 (`A1-pypi-reported.txt`, `D15-action-and-repo-readback.txt`) |
| 31 | SECURITY.md: "use GitHub's private vulnerability reporting" | **FINDING G1 (high)** | the API says `{"enabled":false}` (`D15-action-and-repo-readback.txt`) |
| 32 | README: "`make docs-test` runs every command in it in a clean container" | test (skipped here: needs Docker) | F20 `make docs-test`: see `F20-make-targets.txt` |
| 33 | "Target metric: under 10 minutes from pipx install to the first verified finding" | untested (low) | a target, not a claim; `bench/recorded/time-to-first-finding.txt` is from a source checkout |
| 34 | Quickstart `--commit` needed for a sub-directory (quickstart, limits) | not checked: needs image | the CLI reaches the container before it looks at the commit, so the check needs the scanner image (`C13-errorpaths.txt`, stand-in note); `tests/cli/test_scan_container.py` covers it (skipped here) |
| 35 | docs/limits.md: every `INCOMPLETE` cause | test (partly skipped) | `tests/cli`, `tests/core/test_failclosed.py`, `tests/security/test_caps.py`; `eval/incomplete/` for the rate |
