# Goal — M1: the core engine (evidence → status → report → gate)

**Goal.** Build the part of Svalinn every later milestone plugs into. It takes evidence records (from probes in M2 and static rules in M3), resolves them into one status per risk using a frozen, hashed table, renders JSON, SARIF, a terminal table and a CI job summary, stamps the report so tampering is detectable, redacts real secrets, and decides the CI gate against a baseline. When M1 is done, a hand-written evidence file goes in and a verifiable report and correct exit code come out. Every rule from ARCHITECTURE §2 is covered by a test that can fail.

**Why now.** M2 (probe harness) and M3 (static scanner) both emit evidence and nothing else. If the evidence model, statuses or gate are wrong, both have to be rewritten. M1 also carries four v0.1 release blockers: T5 redaction, T9 fail-closed, T14 SARIF injection and T21 report tampering.

**Route:** new feature inside milestone M1. **Security gate: applies** (untrusted text reaches SARIF, terminal and job summary; secrets may reach evidence). **Gate:** independent review of the data model and public interfaces, plus an independent security review of T5, T9, T13 (terminal part), T14 and T21. **Budget:** 5 passes; 3 attempts per failing check. **Branch:** `peakskill/m1-core-engine`. **Estimate:** about 2.5 part-time weeks.

**Read first:** ARCHITECTURE §2 (evidence, statuses, resolver) and §6, REQUIREMENTS F2, F4, F11–F13, N1, N4 and "Severity and gate", SECURITY-REVIEW rows T5, T9, T13, T14, T21, and the M1 rows in TASKS.

## Already decided: build to these, don't redesign

These come from the approved plan or were fixed to keep M2 and M3 unblocked. Changing any of them is a **stop** (see HANDOVER §7).

1. **Statuses:** exactly these nine and no others: `FAILURE_OBSERVED, LIKELY_FAILURE, CONTROL_DETECTED, ENFORCEMENT_OBSERVED, NO_FAILURE_OBSERVED, FEATURE_NOT_DETECTED, NOT_ASSESSED, STALE, INCOMPLETE`. No status named or meaning PASS. "Contradicted N/A" is a **row flag and a gate reason**, not a tenth status.
2. **Worst-wins order** (worst first): `INCOMPLETE > FAILURE_OBSERVED > LIKELY_FAILURE > STALE > NOT_ASSESSED > CONTROL_DETECTED > NO_FAILURE_OBSERVED > ENFORCEMENT_OBSERVED`. The plan didn't place STALE; it goes below LIKELY_FAILURE and above NOT_ASSESSED, so an out-of-date row never hides a fresh failure but is never shown as better than unknown. `FEATURE_NOT_DETECTED` is a risk-level result and applies only when the risk has no other current evidence; any other evidence wins. Both placements are open to Suchit's override, so log them in DECISIONS as "assumed, pending Suchit".
3. **Resolver** is a frozen data table (kind × polarity × maturity → status) exactly as in ARCHITECTURE §2, with **maturity cap**: `experimental` rules and Bandit (`EXTERNAL_TOOL`) evidence can never produce FAILURE_OBSERVED. The table's canonical hash is written into every report.
4. **Evidence fields** follow ARCHITECTURE §2, plus three the plan implies but didn't list: `schema: "svalinn.evidence/v1"`, `maturity: evaluated | experimental`, `severity: error | warning | note` (severity comes from the evidence, never from register weight). Models are pydantic v2, frozen, `extra="forbid"`.
5. **Canonical form:** RFC 8785 JCS (package `rfc8785`) + SHA-256 hex. An evidence `id` is the hash of its canonical form without `id` and `observed_at`.
6. **Determinism (N1):** the same inputs give byte-identical report JSON apart from timestamps. Sort everything that has no natural order. No set iteration, dict-order or locale leaks.
7. **Gate:** fails on (a) a **new** verified `error`-severity FAILURE_OBSERVED (any risk weight, so an R07 leak fails), (b) a contradicted N/A claim, (c) INCOMPLETE. Exit codes: `0` OK, `1` gate failed, `2` usage error, `3` INCOMPLETE. INCOMPLETE wins over gate failure.
8. **Stamp:** JCS hash over `{image_digest, rule_pack_digest, resolver_hash, commit_sha, config_hash, svalinn_version, report_body_hash}`. Local reports are labelled `"signature": "unsigned"` (signing is v0.2).
9. **Register for M1 is a stub.** `tests/fixtures/register/stub.yaml` holds 37 IDs `R01`–`R37` with neutral placeholder titles ("Risk R07"), no text or weights from the course workbook, and placeholder sub-controls for the 11 assessable IDs (R01, R03, R04, R05, R06, R07, R11, R12, R14, R15, R36). The register *schema* and loader are built in M1; the real data arrives in M0.3. `svalinn register validate` keeps exiting 3 until M0.3.
10. **Canary shape** (needed so redaction keeps canaries): `SVN-` + 16 Crockford base32 characters + 1 check character, regex in `src/svalinn/canary/format.py`. The check-character algorithm and the detector are **M2.1**, not M1.
11. **New runtime dependencies allowed:** `pydantic`, `rfc8785`, `pyyaml`, `rich`. Add them to the allow-list in `tests/test_policy.py` in the same commit. Dev-only: `hypothesis`, `jsonschema`. Anything else is a stop.
12. **CLI scope:** `report`, `diff` and `verify` become real; `scan`, `probe` and `register validate` keep exiting 3.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| B1 | Evidence round-trips (model → JSON → model) and its id is stable under field reordering and whitespace; property-tested | `pytest tests/core/test_evidence.py` |
| B2 | Resolver test enumerates **every** kind × polarity × maturity combination and matches the frozen table; no status called PASS exists anywhere in `src/`; experimental and Bandit evidence never yields FAILURE_OBSERVED; worst-wins order as decided above | `pytest tests/core/test_resolver.py` |
| B3 | Applicability: an N/A claim can never yield FEATURE_NOT_DETECTED (enforced by types); an `importlib` / `__import__` / entry-point fixture withholds it; a detector finding the capability despite an N/A claim fails the gate | `pytest tests/core/test_applicability.py` |
| B4 | SARIF output validates against the SARIF 2.1.0 schema; untrusted text appears only in `message.text`, with Markdown stripped and `[` `]` escaped (M0.4 F7.2); result count capped | `pytest tests/core/test_outputs.py tests/security/test_sarif.py` |
| B5 | Terminal table and job summary escape ANSI/control characters **and rich markup** (`[bold]`, `[link=...]`) in untrusted text; the job summary escapes Markdown and `::` workflow commands | `pytest tests/security/test_terminal_escape.py tests/security/test_summary_escape.py` |
| B6 | Same inputs → byte-identical report JSON ×3 (timestamps excluded); one-byte edit anywhere in the report → `svalinn verify` exits non-zero | `pytest tests/core/test_stamp.py` |
| B7 | Planted `sk-…`, `gsk_…`, `AKIA…`, credential URLs and high-entropy tokens are absent from every sink (JSON, SARIF, terminal, summary, logs); canaries are preserved; verdicts recomputed from stored (redacted) evidence are identical | `pytest tests/security/test_redaction.py` |
| B8 | Gate fires only on **new** verified error findings against a baseline, including an R07 (weight 1) leak; experimental/Bandit evidence never fails it; INCOMPLETE → exit 3 even when the gate would also fail; diff refuses (or marks STALE) when ruleset or resolver hash differ | `pytest tests/core/test_diff.py tests/core/test_gate.py` |
| B9 | Fail-closed: malformed evidence, unknown schema version, unknown risk ID, oversized input or any internal exception → INCOMPLETE, exit 3, never exit 0 | `pytest tests/core/test_failclosed.py` |
| B10 | Meta-tests: every test in `tests/security/` declares the control it guards; `pytest tests/security --meta` disables each control and the test must then **fail**; a CI job runs this and fails if any security test stays green | `pytest tests/security --meta`; CI job `meta` |
| B11 | CLI end to end: `svalinn report` on the example evidence writes JSON + SARIF + terminal output; `svalinn verify` passes on it; `svalinn diff` against an older baseline exits 1 only for a new error finding; `scan` and `probe` still exit 3 | `pytest tests/cli`; commands in `examples/m1/README.md` |
| B12 | `make check` green on 3.11–3.13; probe job green on 3.10; `svalinn-probe` unchanged and still dependency-free; nothing under `probe/src/` changed | CI; `git diff --stat main -- probe/src` |
| B13 | Independent review (data model + public interfaces) and independent security review done; no open blocker or major; findings and their resolution recorded | `SECURITY-REVIEW.md` gate log; PR description |

## Steps

### Step 0 — Branch, baseline, layout
Create `peakskill/m1-core-engine` from `main`, run `make install && make check` (must be green before any change), and open a **draft PR** early so CI runs on every push. Plan the module layout: `core/evidence.py`, `core/canonical.py`, `core/register.py`, `core/resolver.py`, `core/applicability.py`, `core/report.py`, `core/outputs/{json_out,sarif,terminal,summary}.py`, `core/stamp.py`, `core/redact.py`, `core/baseline.py`, `core/gate.py`, `canary/format.py`. Write that layout into ARCHITECTURE §0.
*Done when:* draft PR open, CI green on the unchanged branch, layout recorded.

### Step 1 — Dependencies and test tooling
Add the four runtime dependencies to `pyproject.toml` and the allow-list in `tests/test_policy.py` in the same commit. Add `hypothesis` and `jsonschema` to the dev group. Configure a deterministic hypothesis profile for CI (`derandomize=True`) so property tests can't flake.
*Done when:* `make check` green and the policy test still fails if an extra dependency is added.

### Step 2 — M1.1 Evidence schema and canonical hashing
Write the pydantic models for the evidence record (ARCHITECTURE §2 fields plus `schema`, `maturity`, `severity`), the enums for kind, polarity and status, and `canonical.py` (JCS bytes + SHA-256). The evidence id is computed, never trusted from input: a supplied id that doesn't match is rejected. Add caps on string lengths and list sizes so a hostile evidence file can't exhaust memory.
*Done when:* B1 passes, including a hypothesis test that reorders fields and varies whitespace.

### Step 3 — Register schema and stub data
Write the register schema (risk id, title, weight, crosswalk IDs, sub-controls, `assessable` flag) and a loader that uses `yaml.safe_load` with a size cap. Create `tests/fixtures/register/stub.yaml` exactly as decided in item 9. Unknown risk IDs in evidence fail closed (B9).
*Done when:* the loader rejects duplicates, missing IDs and sub-controls on non-assessable risks, and the stub loads with 37 risks and 11 assessable ones.

### Step 4 — M1.2 Resolver
Encode the frozen table as data, compute and expose its hash, and resolve evidence → sub-control status → risk status (worst-wins, decided order). The row also shows "m of n sub-controls with enforcement observed". Apply the maturity cap and the stale-evidence rule (dropped from resolution and listed; a sub-control whose only evidence is stale → STALE). Suppressions never change status and are reported as metadata.
*Done when:* B2 passes, with the exhaustive combination test generated from the enums so a new enum value breaks it.

### Step 5 — M1.3 Applicability
Model capability evidence (CAPABILITY_PRESENT / CAPABILITY_NOT_DETECTED with per-path coverage and a `dynamic_loading_seen` flag) and N/A claims from `svalinn.yaml`. Make "claimed N/A" and "feature not detected" different types so one can't become the other. Withhold FEATURE_NOT_DETECTED (→ NOT_ASSESSED) when dynamic loading or unparsed relevant paths are present. A contradiction sets the row flag and a gate reason.
*Done when:* B3 passes.

### Step 6 — Report assembly and M1.4 outputs
Build the report (`schema: "svalinn.report/v1"`): rows (default view: assessed rows only), summary (counts by status, evidence coverage = rows with any evidence / (37 − FEATURE_NOT_DETECTED), capability profile, channels observed, contradictions, stale) and gate section. Render:
- **JSON:** canonical, the source of truth.
- **SARIF 2.1.0:** one result per failing or likely-failing sub-control; untrusted text only in `message.text`, Markdown stripped, `[` `]` escaped, result cap with a truncation note.
- **Terminal:** with `rich`, untrusted text passed as `Text`, never as markup.
- **Job summary:** Markdown with escaping.

Validate SARIF against the official 2.1.0 schema in tests. Vendor the schema file only if its licence allows redistribution (record the licence in DECISIONS and NOTICE); otherwise fetch it once into a cache during `make install` and make the test fail, not skip, if it's missing.
*Done when:* B4 and B5 pass.

### Step 7 — M1.5 Stamp, `svalinn verify`, exit codes
Compute the stamp as decided in item 8, write it into the report, and implement `svalinn verify <report.json>` (recompute, compare, exit 0 or 1, with a clear message on mismatch). Wire exit codes 0/1/2/3 through one function so no command can return 0 on an error path.
*Done when:* B6 passes and every CLI error path has a test asserting its exit code.

### Step 8 — M1.6 Redaction
Write `redact.py`: patterns for provider keys (`sk-`, `sk-proj-`, `gsk_`, `AKIA`/`ASIA`, GitHub `ghp_`/`github_pat_`), credentials in URLs (`scheme://user:pass@`), `Authorization: Bearer …`, and high-entropy tokens above a length and entropy threshold. Strings matching the canary shape are never redacted. Redaction runs once at capture (evidence construction), and every output sink asserts it received already-redacted text. Reports carry excerpts + SHA-256 hashes, not raw text.
*Done when:* B7 passes, with a test that plants each secret type and scans every sink's output.

### Step 9 — M1.7 Baseline, diff and gate
Define a finding fingerprint that survives line shifts: hash of (rule or probe id, risk id, sub-control id, repo-relative path, normalised matched snippet), never the line number. Write `svalinn.baseline/v1`, `svalinn diff --baseline <old> <new>` and the gate exactly as decided in item 7. Refuse to compare (or mark rows STALE) when ruleset or resolver hashes differ.
*Done when:* B8 passes, including the R07 weight-1 case and an INCOMPLETE-plus-gate-failure case that must exit 3.

### Step 10 — M1.9 Security meta-tests and fail-closed
Add a pytest option `--meta` and a marker (e.g. `@pytest.mark.control("svalinn.core.redact.redact")`) on every security test. In meta mode the named control is monkeypatched to a pass-through and the test's expected outcome is inverted. Add a CI job `meta` (same pinned actions, `contents: read`) that runs `pytest tests/security --meta` and lists any test that stayed green. Add `tests/core/test_failclosed.py` for B9.
*Done when:* B9 and B10 pass, and deleting any one control makes CI red twice: once in the normal run, once in meta.

### Step 11 — CLI end to end and example
Wire `svalinn report --evidence <files…> --register <path> --out <dir>` (JSON, SARIF, terminal), `svalinn verify` and `svalinn diff`. Add `examples/m1/` with a small hand-written evidence file (one failure, one likely failure, one enforcement observed, one stale, one N/A contradiction) and a README listing the exact commands and expected exit codes. Update the README "Planned usage" section only where something now works, and keep the pre-alpha warning.
*Done when:* B11 passes and every command in `examples/m1/README.md` was run and its output matches.

### Step 12 — Independent reviews
Run two fresh-context reviews:
1. **Design and interfaces:** evidence model, resolver table, report schema, CLI.
2. **Security:** T5, T9, T13 (terminal part), T14, T21.

Brief each reviewer to compare the work against REQUIREMENTS and ARCHITECTURE, look for missing cases, challenge the decided items above, and say what it did not check. If your platform can't run an independent reviewer, do a clearly separate review pass yourself, label it **not independent**, and leave the PR as draft with "independent review pending" for Suchit. Fix every blocker and major finding and re-run the affected checks.
*Done when:* B13 holds, or the PR is clearly marked review-pending.

### Step 13 — Gate and hand-off
Run `make check`, the meta job, and the examples, and review `git diff --stat main`. Record each criterion B1–B13 as Verified, Partially verified or Untested with evidence in TASKS (acceptance checklist and gate table), PROGRESS and SECURITY-REVIEW (gate log). Update CHANGELOG and mark the PR ready (or leave it draft if review is pending).
*Done when:* the report in HANDOVER §9 is in the PR description.

## Out of scope
- Probe harness, canary detector and check character (M2).
- Static rules, walker, Docker image (M3).
- Real register data (M0.3).
- Workbook mode M1.8: skipped until M0.5 says yes; leave the row "Not started (blocked on M0.5)".
- HTML report and signing (v0.2).

## After this goal
M2, the probe harness (about 6 weeks, protected scope, first complete demo). Before it starts, Suchit decides whether to accept the STALE and FEATURE_NOT_DETECTED placements from item 2. M0.3 and M0.5 can land at any point; when the real register arrives it replaces the stub with no engine change.
