# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Repository scaffold (M0.1): `svalinn` scanner package and `svalinn-probe` adapter package, CLI with stub commands that exit 3 (INCOMPLETE), ruff, mypy strict and pytest, CI workflow.
- Licences (M0.2, partial): Apache-2.0 for code, CC BY-SA 4.0 for `register/`, NOTICE skeleton.
- Repository structure and docs (M0.7): plan and state files in `docs/peakskill/`, contributor guide, security policy, issue and PR templates, Dependabot, runtime-dependency allow-list test.
- Core engine (M1): evidence schema `svalinn.evidence/v1` with computed ids (RFC 8785 + SHA-256); register schema and a stub register; frozen resolver table with the maturity cap and worst-wins order; applicability (FEATURE_NOT_DETECTED withheld on dynamic loading, N/A claims, contradictions); report `svalinn.report/v1` rendered as canonical JSON, SARIF 2.1.0, a terminal table and a Markdown job summary; JCS stamp and `svalinn verify`; secret redaction at capture with sink checks; fingerprints, `svalinn.baseline/v1`, `svalinn diff` and the CI gate; one fail-closed exit-code path; security meta-tests (`make meta`, CI job `meta`); runtime dependencies pydantic, rfc8785, pyyaml, rich.

### Changed
- `svalinn report`, `svalinn verify` and `svalinn diff` are implemented; `scan`, `probe` and `register validate` still exit 3.
