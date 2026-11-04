# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

### Changed
- Resolver v5: a confirmed FAILURE_OBSERVED outranks INCOMPLETE at row level with an `incomplete` flag; the run still exits 3 and no baseline is written. New `RESOLVER_HASH`.
- `svalinn-probe` no longer double-counts a model call recorded by both `wrap_openai` and `langchain_middleware()`.
- Resolver v4: experimental and Bandit evidence can no longer produce CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED or FEATURE_NOT_DETECTED (they resolve to NOT_ASSESSED and contribute nothing to worst-wins). New `RESOLVER_HASH`: baselines written before this are refused by `svalinn diff`.
- `make meta` also covers `probe/tests`; the meta-test mechanism lives in the repository-root `conftest.py`.
- `svalinn report`, `svalinn verify`, `svalinn diff` and `svalinn probe` are implemented; `scan` and `register validate` still exit 3.
- `make meta` also covers `tests/prober`; `make install` installs the `bench` dependency group.
