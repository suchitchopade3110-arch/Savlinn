# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2027-01-02

Pre-alpha. The INCOMPLETE rate was not measured again for this release (v0.1.0: 17.8% on the
held-out corpus). Known issues, also in `docs/limits.md`: on a host where Docker shows more than
about 10 CPUs Semgrep fails and scans end INCOMPLETE (let Docker use at most 8 CPUs until the fix
ships), and the image's Semgrep 1.185.0 still pulls in dependencies with known advisories (not
reachable by design: no network, no MCP server or telemetry started).

### Added
- MITRE ATLAS (release 2026.11) crosswalk in the risk register, with a pinned ID list and `docs/atlas.md`; reports do not print the IDs yet. The register digest changes, so `svalinn diff` and `--baseline` refuse a baseline written with the previous register (exit 3) until it is written again. Refresh it as `docs/ci.md` describes under "The baseline".

### Changed
- Build the static scanner image with Python 3.13 on Debian 13 distroless, so files with Python 3.12 and 3.13 syntax parse.
- PyPI pages: both packages link to the source, issues and changelog; the `svalinn-probe` page describes the released adapter (it still said "M2-A") with working links, and is classified Alpha.

### Fixed
- Stale text in the integration guide (the static R1 check shipped) and in `action.yml`; the 0.1.0 entry below is dated 2026-12-02, the day it was published.

## [0.1.0] - 2026-12-02

First public release. Pre-alpha: every static rule and capability detector is `experimental`
(it can report `LIKELY_FAILURE` at most), and the M4 evaluation is model-labelled, not
human-verified, and preliminary. Known limits, including R1 (the adapter only sees wrapped
clients and tools; accepted 2026-12-01) and an INCOMPLETE rate of 17.8% on the held-out corpus,
are in `docs/RELEASE-NOTES-v0.1.md`.

The scanner is published on PyPI as `svalinn-scan` (`pipx install svalinn-scan`), because the name
`svalinn` was already taken; the command and the import package are `svalinn`. The adapter is
`svalinn-probe`.

### Added
- Repository scaffold (M0.1): `svalinn` scanner package and `svalinn-probe` adapter package, CLI with stub commands that exit 3 (INCOMPLETE), ruff, mypy strict and pytest, CI workflow.
- Licences (M0.2, partial): Apache-2.0 for code, CC BY-SA 4.0 for `register/`, NOTICE skeleton.
- Repository structure and docs (M0.7): plan and state files in `docs/peakskill/`, contributor guide, security policy, issue and PR templates, Dependabot, runtime-dependency allow-list test.
- Core engine (M1): evidence schema `svalinn.evidence/v1` with computed ids (RFC 8785 + SHA-256); register schema and a stub register; frozen resolver table with the maturity cap and worst-wins order; applicability (FEATURE_NOT_DETECTED withheld on dynamic loading, N/A claims, contradictions); report `svalinn.report/v1` rendered as canonical JSON, SARIF 2.1.0, a terminal table and a Markdown job summary; JCS stamp and `svalinn verify`; secret redaction at capture with sink checks; fingerprints, `svalinn.baseline/v1`, `svalinn diff` and the CI gate; one fail-closed exit-code path; security meta-tests (`make meta`, CI job `meta`); runtime dependencies pydantic, rfc8785, pyyaml, rich.

- Canary leak detector (M2.1): `svalinn.canary.generate` (CSPRNG body, Crockford mod-37 check symbol, rejection-sampled so the check symbol is alphanumeric) and `svalinn.canary.detect` (15+ views, LEAK_FULL / LEAK_PARTIAL / CLEAN / INCOMPLETE, cross-turn join for leak probes, caps that never give CLEAN), with encoding, refusal/quote and benign corpora.
- `svalinn-probe` adapter (M2.2-M2.4): startup gates, signed pure-ASGI protocol endpoints (`docs/peakskill/PROTOCOL.md`, `svalinn.protocol/v1`) with replay protection, `tool()` / `approval_gate()` / `canary()`, `wrap_openai`, LangChain v1 middleware, T26 completeness rules; test-only dependency group `probe-tests`; CI job for the pinned LangChain/OpenAI tests.

- Probe harness (M2.5–M2.10): `svalinn probe` with the `svalinn.target/v1` contract, a signed protocol client, ten clean-room probes (system-prompt leak, indirect injection through a stubbed tool result, forbidden tool) with at least five variants each, variant-unit statistics with `channels_observed`, a local raw evidence store (0700/0600, 7-day TTL, redacted at capture), request counting at a controlled model endpoint (R1 narrowed), hostile-response caps and a call budget (`httpx` is the only new runtime dependency).
- `svalinn-bench`: demo app (FastAPI + LangChain `create_agent`) in vulnerable, hardened and gated configurations with a scripted model and exact expected outcomes (`make bench`, `make probe-e2e`), `examples/INTEGRATION.md`, `scripts/time_to_first_finding.sh`.

- Static engine (M3-A): hostile-repository walker (no symlink following, caps, archives and nested .git ignored), capped parsers (YAML/JSON/TOML/JSONC/notebooks/requirements), capability detectors, rules S1a, S1b, S2, S4, SX, Semgrep rule S3 and version-aware Bandit ingestion (B301, B614, B615) in a separate pinned `engine-tools` group, suppressions kept as metadata only, `rules/maturity.yaml` (all experimental), rule-pack digest, `python -m svalinn.engine scan <root> --out <file>`. Unrun tools, caps and unparsed inputs are INCOMPLETE markers; `svalinn scan` still exits 3.

- `svalinn scan [PATH] [--out DIR] [--image REF]` (M3-B, M5.1 pulled forward): runs the static engine in a hardened, digest-pinned distroless scanner image (`docker/scanner.Dockerfile`, `make image`) with `--network none`, read-only root, all caps dropped, no-new-privileges, pids and memory limits, a size-limited tmpfs and the repository mounted read-only; resolves the image to its ID and runs by ID; every failure (OOM 137, crash, timeout, missing or invalid output) is INCOMPLETE naming its cap; no Docker exits 3 and never scans in-process.
- Linking (M3.6): evidence about an agent tool carries `agent_tools`; reports (`svalinn.report/v2`) show static and probe evidence side by side per tool; S4 approval detection is per tool (M3.8).
- R1 static check (M3.6): flags model clients, `create_agent` calls and tools that bypass `svalinn_probe` wrappers in repos that import it (experimental).
- `make image-test` (inspect and traced-egress tests), `make policy-check` (N2 denylist, N10 licences, rules-dir grep), `make bench-static` (speed and budgets; results in `docs/peakskill/facts/M3-bench-static.md`); CI jobs `image` and `bench-static`.

- GitHub Action (M5.2, `action.yml`): scan and `svalinn diff` against a baseline and `svalinn.yaml` read from a trusted ref (the pull request's base commit, or the default branch), never from the pull request's files; the Action refuses probes on pull-request events (the `svalinn probe` command refuses too, since M5-B); `pull_request_target` refused with a head checkout; untrusted text reaches the log only through `::stop-commands::` and the report escaping; SARIF only on a push to the default branch; the first push to the default branch offers a baseline artifact. Example workflow `examples/ci/svalinn.yml`.
- User guide `docs/` (M5.4) with `make docs-test`, which runs every documented command in a clean container.
- Release dry run (M5.3): `make release-dryrun`, `.github/workflows/release.yml` (PyPI Trusted Publishing, `environment: release`) and `image.yml` (GHCR, digest to release notes), both validated with a pinned `actionlint` and not run; `docs/peakskill/RELEASE.md`.

- `svalinn probe` refuses `pull_request*` events, and any event off the allow-list, when it runs under GitHub Actions (exit 2; M5-B).
- Files no rule can read as found (JSON/YAML/TOML that does not parse, or is over the size cap or the total budget, and holds nothing a rule could use) are skipped, counted and listed (`skipped_files` in `report.json`, the terminal report, the job summary) instead of ending the scan `INCOMPLETE`. `make eval-incomplete` re-measures it on the 90 held-out repositories: INCOMPLETE fell from 25.6% to the rate in `docs/peakskill/facts/M5B-incomplete.md` (the 10% target was not met).
- `svalinn register validate` works (exit 0 valid, 1 not valid) and checks the public identifiers a crosswalk cites. The register that ships is register-lite (`src/svalinn/data/register.yaml`, with `register-LICENSE`): 11 assessed risks with titles written for Svalinn, 26 reserved.
- NOTICE completed (sources, URLs, licences, changes, Semgrep, Bandit, the named base-OS packages). Release notes `docs/RELEASE-NOTES-v0.1.md`, generated by `scripts/release_notes.py` from the recorded results.

### Changed
- The M4 engine freeze is lifted; `eval_corpus.py --check` now requires the frozen engine commit to stay in history and rule and detector files to stay byte-identical to it.
- `svalinn report --register` is optional (default: the shipped register); the stub register is no longer shipped.
- Semgrep 1.185.0 (Dependabot #11); for the bench LangChain 1.5.0, langchain-core 1.8.0, langgraph 1.2.20, langchain-openai 1.7.4, openai 3.49.0, fastapi 0.162.5. The `probe-tests` dependency group keeps the earlier LangChain trio on Python 3.10, which LangChain 1.5 dropped.
- Package licence metadata is `Apache-2.0 AND CC-BY-SA-4.0` (the register data is CC BY-SA 4.0).
- Report schema is `svalinn.report/v2` (adds `rows[].tool_links`); v1 reports no longer verify.
- S4 gate detection is per tool; the repository-wide limit is gone. S4 also catches `getattr(module, name)(...)` and `__import__(...)` forms; S2 follows `**dict` arguments and any truthy constant.
- The engine sets `RLIMIT_AS` inside `scan()` and records budget use and peak memory in its summary line; every parser and walker cap marker names its value.
- Resolver v5: a confirmed FAILURE_OBSERVED outranks INCOMPLETE at row level with an `incomplete` flag; the run still exits 3 and no baseline is written. New `RESOLVER_HASH`.
- `svalinn-probe` no longer double-counts a model call recorded by both `wrap_openai` and `langchain_middleware()`.
- Resolver v4: experimental and Bandit evidence can no longer produce CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED or FEATURE_NOT_DETECTED (they resolve to NOT_ASSESSED and contribute nothing to worst-wins). New `RESOLVER_HASH`: baselines written before this are refused by `svalinn diff`.
- `make meta` also covers `probe/tests`; the meta-test mechanism lives in the repository-root `conftest.py`.
- `svalinn report`, `svalinn verify`, `svalinn diff` and `svalinn probe` are implemented; `register validate` still exits 3.
- `make meta` also covers `tests/prober`; `make install` installs the `bench` dependency group.
