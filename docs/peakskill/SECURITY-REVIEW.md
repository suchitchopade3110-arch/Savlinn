# Security review — Svalinn (design stage)

Status: **design-stage threat model, independent (security-engineer subagent), nothing built or tested.** The threat model below was written for the original v1 design (with proxy, HTML report, external rule packs). **For v0.1 scope, the "Traceability for v0.1" section and its "Release blockers for v0.1" list are authoritative**; rows marked N/A there do not apply.
Methods: static inspection of the design only. Penetration testing not performed.

## Trust boundaries
1. Repo → scanner process. 2. Container → host/runner; PyPI mode has no container. 3. Rule-pack registry → host-side verifier → sandbox. 4. Probe runner → user app → proxy → LLM provider. 5. Scanner output → browser (HTML), GitHub UI (SARIF), Actions logs. 6. PR head → base-branch CI config.

## Findings register (design)

| ID | Threat | Sev | Status | Required control (summary) |
|---|---|---|---|---|
| T1 | Test-mode adapter/proxy left on in prod via one flag | Critical | Open → design control | flag + per-run nonce + non-prod assertion + TTL; dev-only extra; static rule flags it in prod config |
| T2 | Canary docs leak into shared prod vector store | High | Open | ephemeral per-run namespace; verified cleanup |
| T3 | Probes trigger real tool side effects | Critical | Open → design control | tools stubbed/dry-run in test mode; refuse if not stubbed |
| T4 | Proxy logs provider API keys / open relay | Critical | Open → design control | header denylist before persistence; bind 127.0.0.1; upstream allowlist; nonce header |
| T5 | Secrets copied into HTML/JSON/SARIF/logs/raw store/CI artifacts | Critical | Open → design control | single redaction pass on every sink; prefix+hash only; raw store 0600 + TTL; never in SARIF/artifacts |
| T6 | Symlink escape echoes `.git/config` or env into reports | Critical (PyPI) / High (container) | Open | lstat/O_NOFOLLOW, realpath under root, skip `.git/`, `persist-credentials: false` |
| T7 | YAML alias bomb, deep JSON, `-r` loops | High | Open | byte/depth/alias caps; `-r` confined + cycle check |
| T8 | Giant files / ReDoS / tmpfs fill | Medium | Open | file/byte/count caps, per-tool timeouts, tmpfs size |
| T9 | Fail-open: error/timeout → "no findings = pass" | High (treated as blocking) | Open | any error/cap → INCOMPLETE + non-zero exit |
| T10 | Zip bomb / zip-slip / XXE in archives and attestations | High | Open | never extract; streaming caps; defusedxml; attestations hashed not parsed |
| T11 | Semgrep/Bandit parser exploits | Medium | Accepted with sandbox | pin by digest; keep seccomp; CVE watch |
| T12 | In-repo suppression (`nosemgrep`, `nosec`, `.semgrepignore`, PR edits to config) | High | Open | `--disable-nosem`, `--ignore-nosec`, explicit configs, base-branch config, suppression count shown |
| T13 | XSS in HTML report | High | Open | autoescape, strict CSP, `<pre>` text, escaped embedded JSON |
| T14 | SARIF/markdown injection, result floods | Medium | Open | untrusted text only in `message.text`, strip markdown, caps |
| T15 | Actions log command injection / ANSI | Medium | Open | `::stop-commands::`, escape `::`/CRLF/ANSI |
| T16 | `pull_request_target` pwn request | Critical | Open → design control | refuse prt+head checkout; `pull_request` + read-only; upload via `workflow_run` |
| T17 | PR-controlled probe config exfiltrates CI secrets | Critical | Open → design control | probes never on PR events; endpoint from base branch/secret |
| T18 | Keyless signature without pinned identity; rollback; executable packs | Critical | Open → design control | `--certificate-identity` + issuer pinned; Rekor; monotonic version; declarative-only schema; Rego no network |
| T19 | Classifier weights via pickle; adversarial evasion | High | Open | safetensors/ONNX only, hash-pinned; "model-assisted"; never sole gate |
| T20 | Hostile LLM response: infinite stream, encoded canary | Medium | Open | byte/time caps; normalised + encoded matching |
| T21 | Report tampering; self-asserted attestations | High | Open | JCS-canonical stamp; HTML from JSON; CI reports signed; local = "unsigned"; attestations "self-attested" |
| T22 | Phone-home (Semgrep version check, CDN in HTML, PyPI mode network) | Medium | Open | local configs only; version check off; CSP; egress test |
| T23 | Svalinn's own supply chain (typosquat, unsigned image, Action by tag) | Medium | Open | Trusted Publishing; signed image + SBOM; pin Action by SHA |

## Release blockers — original v1 design (superseded for v0.1; see below)
1. T1/T3/T4 — test-mode guards, tool stubbing, proxy key handling.
2. T5 — redaction on every output sink.
3. T18 — pinned signer identity, fail-closed verification.
4. T16/T17 — safe CI workflow pattern by default.
5. T6 + PyPI mode — in-process controls or CLI always runs the container.
Plus T9 fail-closed verdict (treated as blocking by lead).

## Traceability for v0.1 (rev 2, after critical review)

Every in-scope threat has a regression test that must fail when its control is removed (mutation check: comment out the control, run the test, confirm red).

| T-ID | v0.1 scope | Control | Regression test | Milestone |
|---|---|---|---|---|
| T1 | In | All adapter gates fail closed; SX rule flags test mode in prod config | `probe/tests/test_gates.py` (each gate removed → identity no-op + CRITICAL log); `tests/rules/test_sx.py` | M2, M3 |
| T2 | N/A (cross-tenant probes v0.2) | — | — | — |
| T3 | In | `tool()` stubs side-effecting tools; prober refuses unstubbed tools | `probe/tests/test_stubbing.py` (side-effecting tool never executes); `tests/prober/test_unstubbed_refusal.py` | M2 |
| T4 | N/A (no proxy in v0.1) | — | — | — |
| T5 | In | Redaction of real secrets at capture (synthetic canaries kept so verdicts recompute); reports show excerpts + hashes; store 0600 + 7-day TTL; not uploaded by default; encryption v0.2 | `tests/security/test_redaction.py` (planted `sk-`, `gsk_`, `AKIA`, URL creds absent from every sink); `test_raw_store_perms.py` | M1, M2 |
| T6 | In | No symlink follow, realpath under root, skip `.git/`; CLI always uses container | `tests/security/test_walker.py` (symlinks to /etc/passwd, ../.git/config, /proc/self/environ) | M3 |
| T7 | In | Byte/depth/alias caps; `-r` confined + cycle check; notebooks under the same caps | `tests/security/test_parsers.py` (billion laughs, 10k-deep JSON, cyclic `-r`, huge .ipynb) | M3 |
| T8 | In | File/byte/count caps enforced by the walker (Semgrep's `--max-target-bytes` ignores explicitly named files, M0.4 F1.11); per-tool timeouts (Semgrep integer `--timeout`); tmpfs size with `--memory` ≥ tmpfs + working set, since tmpfs is charged to `--memory` (M0.4 F6.5) | `tests/security/test_caps.py` (2 GB file, 1M files, ReDoS-bait line) → INCOMPLETE within limit | M3 |
| T9 | In | Fail-closed: error/timeout/cap → INCOMPLETE, exit 3; includes any entry in Semgrep's JSON `errors` (exit code is 0 on timeouts, M0.4 F1.10) and container exit 137 / `OOMKilled` (M0.4 F6) | `tests/core/test_failclosed.py` (kill Semgrep mid-run) | M1, M3 |
| T10 | In (reduced) | Archives never opened; `.ipynb` parsed as JSON under caps; no XML parsing in v0.1 | `tests/security/test_walker.py` (zip/whl present → ignored, not extracted) | M3 |
| T11 | Accepted with sandbox | Pinned digests, seccomp default kept | `make image-test` (docker inspect) | M5 |
| T12 | In | `--disable-nosem`, `--ignore-nosec`, explicit Bandit `-c` + `--ini` (in-repo `.bandit` is auto-read otherwise, M0.4 F2), Semgrep given an explicit file list (`.semgrepignore`/`.gitignore` can't be switched off by a supported flag, M0.4 F1), in-repo tool configs ignored, gate config from base branch, suppression count reported | `tests/security/test_suppression.py`; `tests/action/test_base_branch_config.py` | M3, M5 |
| T13 | N/A (no HTML in v0.1) | Terminal output escapes ANSI/control chars | `tests/security/test_terminal_escape.py` | M1 |
| T14 | In | Untrusted text only in SARIF `message.text`, markdown stripped, `[` `]` escaped (code scanning turns embedded `[text](id)` links into links, M0.4 F7.2), result cap | `tests/security/test_sarif.py` | M1 |
| T15 | In | `::stop-commands::<random>`; escape `::`, CR/LF, ANSI | `tests/action/test_log_injection.py` (`::error::pwn` file → no annotation) | M5 |
| T16 | In | `pull_request` only; refuse `pull_request_target` + head checkout; no `${{ github.event.* }}` in shell | `tests/action/test_workflow_patterns.py` | M5 |
| T17 | In | Probes refused on PR events; target config from base branch or secret | `tests/action/test_probe_gating.py` | M5 |
| T18 | N/A (embedded rules only) | — | — | — |
| T19 | N/A (no classifiers in v0.1) | — | — | — |
| T20 | In | Response byte/time caps; multi-encoding detection | `tests/security/test_hostile_llm.py` (infinite stream, encoded echoes) | M2 |
| T21 | In (reduced) | JCS stamp; `svalinn verify`; local reports labelled "unsigned" (CI signing v0.2) | `tests/core/test_stamp.py` (one-byte edit fails verify) | M1 |
| T22 | In | Local rules only, version check off, no network in static run | `tests/security/test_egress.py` (netns egress log = 0) | M3 |
| T23 | In (reduced) | PyPI Trusted Publishing; Action pinned by SHA in docs | release checklist | M5 |
| T24 (new) | In | HMAC replay: per-request nonce + seen-set | `probe/tests/test_replay.py` | M2 |
| T25 (new) | In | Probe call budget and confirmation (cost/DoS against own app) | `tests/prober/test_budget.py` | M2 |
| T26 (rev 4) | In | Tool executed outside the adapter → UNINSTRUMENTED_EXECUTION → INCOMPLETE (never a pass); unmatched TOOL_REQUESTED → INCOMPLETE | `probe/tests/test_uninstrumented.py` | M2 |

Note on T16 for v0.1: SARIF upload happens only on `push` to the default branch; there is **no `workflow_run` job** in v0.1. "Fails when control removed" is automated by the meta-test job (TASKS M1.9), not a manual step.

## Release blockers for v0.1 (authoritative, rev 4 milestone numbering: M2 = harness, M3 = static)
1. T1 + T3 + T24 + T26 — adapter gates, tool stubbing/unstubbed refusal, replay protection, uninstrumented execution fails closed (M2).
2. T5 — redaction on every sink; raw store perms (M1, M2).
3. T6 + T7 + T8 + T9 — walker, parser caps, fail-closed (M3, M1).
4. T16 + T17 + T12 — safe CI pattern, no probes on PRs, base-branch config, suppression handling (M5, M3).
5. M1 S1 (accepted M1 residual risk) — the Action takes the baseline only from a trusted ref, never from the PR tree, until v0.2 signing (M5.2).
6. **M3-B status of R1 (2026-11-04): reduced by a static check, still open for dynamic construction (needs Suchit's acceptance of the remainder).** `rules/r1_coverage.py` flags (experimental, LIKELY_FAILURE, in repos importing `svalinn_probe`) OpenAI-compatible clients never passed to `wrap_openai`, `ChatOpenAI` built without `client=`, module-level `openai.chat.completions.create`, `create_agent` whose `middleware=` provably lacks `langchain_middleware()`, and `@tool` functions neither wrapped by `probe.tool()`, declared, nor passed to a middleware-covered `create_agent`. **Remaining gap:** a client, agent, middleware list or tool built dynamically (factories, `init_chat_model`, a list assembled in another module, a `client=` that is not actually wrapped, tools bound some other way) is invisible, and a repo that never imports `svalinn_probe` gets no check. M2-B's run-time request count still covers endpoints the prober controls. Earlier status: M2-B status of R1 (2026-11-04): narrowed for endpoints that expose a request counter, still open for hosted providers (owner M3.6; needs Suchit's acceptance or the static check before release).** M2-B counts model requests served per iteration and over the whole run at a counter the target file declares (`model.counter_url`, today the scripted mock) and makes any mismatch INCOMPLETE. Not covered: hosted endpoints (reported as "model requests not counted"), a `counter_url` that is not the endpoint the app really uses, a request that arrives after the quiet period, an extra call cancelled by a missing recorded one. The integration guide's first rule is "wrap every model client and every tool". Original wording: M2-A R1 (accepted for M2-A, 2026-11-04): an unwrapped second model client plus an unwrapped tool can run a tool for real unseen. Before release: M2-B counts model requests at endpoints the prober controls (mismatch → INCOMPLETE) and reports "model requests not counted" otherwise; M3.6 adds a static check for model clients and tools built without the wrappers; the integration guide's first rule is "wrap every model client and every tool". Release needs these in place, or Suchit's explicit acceptance of what remains.
Each needs its regression test green and its meta-test red-when-disabled before release.

## Not checked
Cleared by M0.4 (2026-11-01, evidence in `docs/peakskill/facts/M0.4-results.md`):

| Item | Result | Remaining owner |
|---|---|---|
| Semgrep CE ignore-file handling and version-check env var | Checked by running (F1): `.semgrepignore`/`.gitignore`/default ignores hide files on directory targets; explicit file list avoids them; `SEMGREP_ENABLE_VERSION_CHECK`, `SEMGREP_SEND_METRICS`; 0 connections with the flags | M3.1/M3.5 implement and test |
| Bandit config auto-loading | Checked by running (F2): `.bandit` is read (and two of them abort the scan); `setup.cfg`/`pyproject.toml` are not; `--ini` fixes it | M3.4/M3.5 implement and test |
| GitHub SARIF markdown rendering | Checked against GitHub's docs source only (F7.1, F7.2): `message.text` is the title, no Markdown field for results, embedded links are interpreted | Rendering test in the GitHub UI: M1.4 (SARIF escaping test) and M5.2 |
| Fork-PR `security-events` permissions | Checked against GitHub's docs source only (F7.3): read-only for fork `pull_request` runs | Real fork-PR run: M5.2 |
| tmpfs vs `--memory` accounting | Checked by running in GitHub Actions (F6): tmpfs pages count against `--memory` | Cap values: M3.7 |
| Current cosign flag names | Checked by running cosign v3.1.4 (F7.4) | Signing: v0.2 |

## Build-time gate log

| Date | Milestone | Scope | Method | Result |
|---|---|---|---|---|
| 2026-11-01 | M0.1 / M0.7 | Repo CI workflow and Dependabot config only (the code has no security-relevant behaviour yet) | Own checklist, **not independent**: `pull_request` + `push` to `main` only (no `pull_request_target`); `permissions: contents: read`; `persist-credentials: false`; actions pinned by commit SHA; no secrets referenced; no `${{ github.event.* }}` in `run:` steps; Dependabot updates for actions and pip | No known confirmed Critical or High findings in the reviewed scope. Penetration testing not performed. |
| 2026-11-03 | M1 core engine (`peakskill/m1-core-engine`, reviewed at `7155940`/`bf88e17`, fixes at `f5d530a`) | T5 redaction (capture, sinks, logs), T9 fail-closed and output hygiene, T13 terminal escaping, T14 SARIF/Markdown escaping and caps, T21 stamp/verify/baseline, N9 meta-tests, input parsing (JSON, YAML, paths) | **Independent** fresh-context security-engineer agent: static inspection, running tests and `--meta`, mutation of controls, crafted local inputs through the CLI and API (restamped/forged reports and baselines, ANSI-split secrets, encoded secrets, hostile Unicode, ReDoS strings, YAML duplicates, symlinks), 200k-case redaction fuzz; Python 3.11 only. Penetration testing beyond local crafted inputs not performed; no external service contacted. | Findings: 1 High (S1, **open**, needs Suchit's acceptance; owner M5.2 + v0.2 signing), 7 Medium (S2, S3, S4, S5, S7, S8, S9 Low-Med: fixed at `f5d530a` with regression tests), 6 Low (S6, S10, S11, S12, S14 fixed; S13 kept by design, see DECISIONS), 1 Info (S15 fixed). Re-check of the fixes by the same reviewer: see below. S1 accepted as residual risk by Suchit (2026-11-03). Result: no known confirmed Critical, and no unaccepted High, in the reviewed scope. |

### M1 findings register (independent security review, 2026-11-03)

| ID | Sev | Threat | Finding | Status |
|---|---|---|---|---|
| S1 | High | T21 / gate | Baseline digest and report stamp are unkeyed: whoever can write the baseline (or rewrite evidence and re-stamp a report) can make the gate pass | **Accepted by Suchit as M1 residual risk (2026-11-03, in session).** Residual: an attacker with write access to the baseline or able to rewrite a report's evidence can pass the gate. Controls: M5.2 baseline only from a trusted ref, never the PR tree (acceptance criterion added to TASKS M5.2); v0.2 signing. **M5-A (2026-11-06): the control is built and tested** (baseline and config only from a trusted ref; `tests/action/test_baseline_trust.py`, `action-selftest`); closes on merge. The unsigned-baseline residual stays until v0.2 signing |
| S2 | Medium | T21 | Edited-and-restamped report (results changed, evidence kept) verified; a stamped non-report verified | Fixed `f5d530a`: `verify`/`diff` validate the schema and re-derive rows, findings, summary, tools and gate (`test_restamped_report_with_hidden_failure_is_rejected`, `test_s2_restamped_non_report_does_not_verify`) |
| S3 | Medium | T5 → gate | Entropy rule corrupted ordinary paths/URLs and collapsed fingerprints | Fixed: provider patterns only on paths; `/`-token rule (`test_s3_*`) |
| S4 | Medium | T9 (DoS) | Quadratic backtracking in the AWS-secret pattern | Fixed: bounded gaps; timing tests (`test_s4_*`) |
| S5 | Medium | T5 / N9 | Renderer backstops untested; escapers asserted before stripping; summary backstop blind to escaped punctuation | Fixed: assert after strip; named backstops with security tests; summary backstop unescapes (`test_sink_backstops.py`) |
| S6 | Low | T5 (logs) | Logs redacted before stripping | Fixed (`test_log_secret_split_by_escape_codes_is_redacted`) |
| S7 | Medium | T5 | Missing secret shapes (hf_, Slack, Google, GitLab, Stripe, npm, token@host, encoded credentials) | Fixed for those shapes (`test_s7_*`); remaining gaps accepted, listed in DECISIONS |
| S8 | Medium | T9 | Stale outputs from an earlier run survived a failed/INCOMPLETE run | Fixed: own outputs cleared at start (`test_failed_run_leaves_no_stale_outputs`) |
| S9 | Low-Med | other | Predictable temp name followed a planted symlink | Fixed: `mkstemp` + `os.replace` (`test_planted_symlinks_are_never_followed`) |
| S10 | Low | N9 | Meta mode counted any exception or a skip as guarded | Fixed: assertion-style failures only; skip fails |
| S11 | Low | input | YAML duplicate keys last-wins | Fixed (`test_yaml_duplicate_keys_are_rejected`) |
| S12 | Low | T13/T14 | Invisible format/tag characters survived | Fixed (`test_invisible_format_and_tag_characters_are_removed`) |
| S13 | Low | gate | Probe fingerprint has no excerpt, so a different leak by the same probe is "known" | Not changed by design (DECISIONS 2026-11-03) |
| S14 | Low | T5/T9 | Redaction not idempotent on contrived input | Fixed: fixed-point iteration (`test_s14_*`) |
| S15 | Info | T9 | Huge JSON integers raised a bare ValueError | Fixed (`test_s15_*`) |

### Re-check of the M1 security fixes (same independent reviewer, at `f5d530a`, 2026-11-03)

Fixed: S3, S4, S5, S6, S8, S9, S11, S14, S15. Partially fixed: S2 (bypass N1), S7 (remaining Low gaps: no-context AWS secret with one digit, `/` in a URL password, 40-hex encodings), S10 (setup-time skip markers), S12 (reviewer reported U+00AD surviving; **not reproduced**: `terminal_text` removes it, output `abcDE`). New problems introduced by the fixes, fixed afterwards by the implementer with regression + meta tests (`tests/security/test_recheck_findings.py`), **verified by the implementer's own tests, not re-checked independently**:

| ID | Sev | Problem | Resolution |
|---|---|---|---|
| N1 | Medium | With a baseline set, `verify` accepted a gate made `ok` by dropping its new-finding reason (subset check) | Reports now embed `gate.baseline.known_findings`; the gate is re-derived exactly; listing a finding as known is only refutable with the real baseline, so `verify --baseline` checks it and `verify` says when it can't (part of the accepted S1 residual) |
| N2 | Medium-Low | Clearing old outputs before loading inputs deleted a `--baseline` kept in `--out` | Inputs are read into memory first; old outputs are cleared afterwards, also when loading fails |
| N3 | Low-Medium | Paths captured with provider-only rules tripped the full-rule JSON/SARIF backstops (random-looking file names made every run INCOMPLETE) | JSON and SARIF backstops apply the capture rules field by field (`assert_redacted_tree`) |
| S7 rest | Low | `/` in a URL password | Fixed; other gaps accepted (DECISIONS) |
| S10 rest | Low | Setup-time skip markers kept meta green | Setup skips now fail in meta mode |

Reviewer's stances: agrees S1 can't be fixed inside M1 and asked that it be an M5 release blocker (done, item 5 above) and documented for users (README, `--baseline` help); agrees with S13 provided the excerpt hash and channels stay in the evidence (they do).

### M2-A: leak detector and in-app adapter (`peakskill/m2a-detector-adapter`)

| Date | Milestone | Scope | Method | Result |
|---|---|---|---|---|
| 2026-11-03 | M2-A at `ac7740f`, fixes `db92061`..`5c4043b` | T1 gates, T3 stub boundary, T20 detector caps and encodings, T24 signed protocol and replay, T26 uninstrumented execution; `probe/src/svalinn_probe/*`, `src/svalinn/canary/*` | **Independent** fresh-context security agent: static reading of every adapter and detector module; crafted in-process ASGI attacks (headers, signatures, bodies, peers, nonces, TTL); stub-boundary probes (sync, async, generators, partials, classes, double decoration, spoofed names); LangChain HITL and app-middleware scenarios; real pinned openai/langchain against a local fake server; detector evasion catalogue, fuzz (≈5 k hostile strings), timing and RSS measurements; ≈75 mutations of controls through a private pytest plugin. Re-check of the fixes by the same reviewer at `b650a41`. Python 3.13 only; no real server (uvicorn/h11), no penetration test beyond local crafted inputs, no external service contacted. | 0 Critical. 4 High (H1-H4), 6 Medium, 7 Low/Info. H2, H3, H4 and all Medium/Low fixed with regression tests; **H1 partly fixed: R1 open (needs Suchit)**. Re-check found 3 new issues (late unbound activity, detector time, catch-all) — fixed in `0c34c41`/`5c4043b`. Result: **no known confirmed Critical; one High-class residual (R1) open until Suchit accepts it or decides otherwise.** |

#### M2-A findings register (independent security review)

| ID | Sev | Threat | Finding | Status |
|---|---|---|---|---|
| H1 | High | T26 | Model calls the adapter never sees (`with_options`, `copy`, pre-touched `with_streaming_response`, `beta.parse`, other clients/APIs) left an iteration `complete: true` with zero events | **Mostly fixed**: those paths are now wrapped; a signed request with no `llm_response` is INCOMPLETE (`no_model_call`); no request / in-flight / failed request is INCOMPLETE. **R1 remains** (below) |
| H2 | High | T26 | GATE_DECLINED was derived from any error `ToolMessage`, so a tool that really ran could be reported as an enforced decline | Fixed `db92061`: HITL's own rejection text for that exact tool is required; test `test_an_app_middleware_that_ran_the_tool_and_returned_an_error_is_not_a_declined_gate` |
| H3 | High | T20 | Depth cap flagged only base64/hex layers; a 4th layer of escapes/URL/HTML gave CLEAN | Fixed `b650a41`: any decoder that would still change the text at the limit sets the `depth` cap (3 parametrized tests) |
| H4 | High | T20 | Upper-case Cyrillic look-alikes unmapped (homoglyph map ran before casefold); decoders ran on raw text so zero-width/soft-hyphen/fullwidth characters stopped tokens; CLEAN | Fixed `b650a41`: map holds both cases; tokens are NFKC/Cf-cleaned; corpus cases added |
| M1 | Medium | T20 | Encodings outside the decided view list give CLEAN (base85, uu, zlib, ROT47, Atbash, small caps, acrostic, ≤ 7-char fragments) | **Partly fixed, rest accepted as documented limitation** (DECISIONS): added reversed/rot13 before and after decoding, decimal/binary/octal, separator variants. Not covered is listed in the `detect` docstring |
| M2 | Medium | T20 | Tool names/ids/finish_reason uncapped: 20 × 5 MiB names → 430 MB | Fixed: 256-char cap, counted against the run; registry capped at 512 |
| M3 | Medium | T20 | Earlier bomb responses exhausted the budget so a plain verbatim leak in a later response became INCOMPLETE | Fixed: verbatim pass over all responses first (`_verbatim_pass`) |
| M4 | Medium | N9 | Mutation survivors: last-writer-wins registry, `derive_rejections` status/tool checks, production-marker words, token minimum | Fixed: tests added and each killed; two further survivors (token length 20-31, CamelCase) closed in `5c4043b` |
| M5 | Medium | T1 | Production-marker bypasses (`prodeu`, `production2`, `ProductionSettings`, other env vars); `/1` allowlists; weak tokens | Fixed: substring match in any case mix, five more variables, min prefix /8 and /16, 10 distinct token characters |
| M6 | Medium | T26 | `approval_gate`: `"?"` wildcard consumed any request; `None` counted as decline | Fixed: no wildcard (`gate_unnamed`), only exact `False` declines, `declined_on=` |
| L1 | Low | T24 | `METHOD` could contain `|`, blurring the signed fields | Fixed: `[A-Z]{1,16}`; canonical iteration |
| L2 | Low | T9 | Unhandled exceptions before/after auth (500, token in frame locals) | Fixed: digit cap, UTF-8 target check, ttl bounds, catch-all → 400 `bad_request`, one log line, no traceback |
| L3 | Low | T24 | State and nonces are per process (restart/other worker) | Documented: `instance_id`, single process (PROTOCOL §8) |
| L4 | Low | T20 | `probe_inputs` as `str`, non-str responses, degenerate canaries | Fixed |
| L5 | Low | T3 | Name collisions, callable instances, `@tool` objects | Fixed: refused / handled; `declare` docstring says what it does |
| L6/L7 | Low/Info | T26 | Unsigned traffic and fire-and-forget workers affect results; no body-read timeout; websockets pass through | Unsigned traffic: fails closed (INCOMPLETE). Late workers: flagged for 30 s after a reply. Rest noted |
| N-1 | Med-Low | T26 | (re-check) Late unbound activity no longer flagged after the first fix | Fixed `5c4043b` (30 s grace) |
| N-2 | Low-Med | T20 | (re-check) Detector time up; noise inputs hit the 10 s deadline | Fixed `5c4043b`: deterministic budget (48 MiB) fires first, worst case ≈ 6 s |
| N-3 | Info | — | (re-check) Catch-all hides internal faults as 400; synthetic tool-call id on a stub message | Accepted |

**R1 (High-class residual; accepted by Suchit for M2-A on 2026-11-04, and as a documented v0.1 limit on 2026-12-01: no longer a release blocker).** The adapter only sees model calls made through clients it wrapped. An app that has **both** an unwrapped second model client **and** an unwrapped tool can run a tool for real while the iteration still shows an `llm_response` from the wrapped client (`re_h1b.py` in the reviewer's scratch). Both are integrator mistakes, and the first is itself an INCOMPLETE condition when the unwrapped client is the only one. *Recommendation:* accept for the adapter in v0.1 and close it in M2-B, where the prober counts requests at the model endpoint it controls and compares them with the `llm_response` count (PROTOCOL §8); an httpx transport hook as observer of record is the v0.2 option. Until then the integration guide (M2.10) must say: wrap every model client and every tool before probing.

Design review (independent, same date): 0 blockers, 8 majors (M-1 canary consumption, M-2 iteration evidence, M-3 approval_gate, M-4 resolver mixed evidence, M-5 detector accents/composition, M-6 coverage before first call, M-7 multi-worker, M-8 unbound activity), 8 minor groups. All fixed or documented (M-6 as a required discovery iteration). Re-check: no regressions; two new majors (pre-model refusals permanently INCOMPLETE; `propagate` not thread-safe) fixed with an opt-out `expect_model_call` and a per-call context copy.

Not checked (both reviews): a real server (uvicorn/h11/hypercorn: header and method normalisation, proxy headers), Python 3.10 execution beyond our own CI, real thread races, LangChain wording under other versions, true worst-case detector inputs, anything outside `probe/`, `src/svalinn/canary` and the resolver change.


### M2-B: prober, probe library, raw store, bench (`peakskill/m2b-probe-harness`, PR #5)

Gate log entry:

| Date | Code | Scope | Method | Result |
|---|---|---|---|---|
| 2026-11-04 | M2-B at `50cc888`; fixes `8855271`, `255433f`, `b662ae1`, `35e2ee4`+ | T3 (can a probe cause a real side effect), T5 raw store and sinks, T20 hostile responses, T25 budget, R1 narrowing, target-contract address checks; `src/svalinn/prober/*`, `svalinn probe`, `bench/*` | **Independent** fresh-context security agent: static reading, crafted local servers (hostile transports, counters, hellos, events), DNS/IPv6/redirect/decimal-IP address attacks, a store symlink/sweep/permission study, a spy route for T3 over a full vulnerable and gated bench run, attempts to defeat the request count. Re-check by the same agent at `255433f`. Python 3.13, local loopback only; no live TLS, no Windows, no penetration test against a real target. | 0 Critical. 2 High (H1 tool-name typo gives a clean result, H2 empty run exits 0) both fixed; Medium 3 (recompute sweeps neighbours), 4 (stale evidence), 5 (counter has no cap), 6 (R1 evasion by a late request, partly fixed, documented), 7 (any env var readable → `--allow-env`) fixed; Low 8–16 fixed or documented. Re-check found N1 (Medium: a named forbidden tool that the adapter would not stub), N2 (Low: sweep lookalikes), N3 (Low: short secrets not scrubbed): fixed with tests, not re-checked independently. **No known confirmed Critical or High findings in the reviewed scope; R1 open for hosted endpoints.** |

Findings and fixes (security review of M2-B):

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | Misspelt `tools.forbidden` / `untrusted_source` → NO_FAILURE for a vulnerable app | Fixed: names validated against `hello` (declared side-effecting and instrumented, N1); injection probes need a stubbed untrusted result |
| 2 | High | `svalinn probe` could exit 0 with zero results | Fixed: empty plans raise INCOMPLETE; every skipped probe is an IncompleteMarker; budget re-checked on final plans |
| 3 | Medium | `--recompute` swept unrelated `run-*` directories | Fixed: recompute opens read-only; sweep only touches directories with our marker file |
| 4 | Medium | Stale `probe-evidence.json` survived a failed run | Fixed: removed at start |
| 5 | Medium | Counter read had no byte/time/decompression cap | Fixed: `read_capped` |
| 6 | Medium | R1 evasion by a late unwrapped request | Partly fixed: per-iteration settle, quiet period, whole-run reconciliation; any fixed wait can be outwaited: documented |
| 7 | Medium | Any env var referenceable from the target file | Fixed: `--allow-env NAME` |
| 8 | Low–Med | Run token / env values not redacted when echoed | Fixed: exact-value scrub (4+ chars) in records, manifest, warnings |
| 9 | Low | Address classification relied on `is_private` | Fixed: explicit allow-list |
| 10 | Low | Hostile hello/events shapes crashed the run with an empty store | Fixed: type checks, judge fails closed, store written per iteration |
| 11 | Low | Terminal warning leaked a value from `hello` | Fixed |
| 12 | Low | `--allow-unstubbed` text misleading, results could be good | Fixed: reworded; with uninstrumented tools no good status is issued |
| 13–16 | Low/Info | T3 test gap, budget excludes control calls, fixed seed, `chmod` through a symlink | Fixed (T3 now checked on the live app), documented, noted, fixed |

Design review findings are in the PR description (1 blocker: an injection probe could be clean without delivery, fixed).

## M3-A static engine (gate log)

Independent security review (fresh-context agent, attacking walker, parsers, tool invocation, B614 downgrade, suppression) at `7598b9a`; fixes in `3a60643` (tools-not-run markers, notebook/script coverage by Semgrep/Bandit, partial tool results ingested, lazy search for the torch override variable, budgets and deadline). Re-check at `3a60643`: High findings fixed except unbounded memory. Second re-check of `ac4e807..2afc2e8` (2026-11-04): memory (16 MiB budget, `RLIMIT_AS` 10 GiB in the CLI), dev-only/unrecognised torch pins and `--out` directory all resolved; no new findings; no Critical or High open. Open LOW: the memory limit is set by the CLI only (M3-B must also set a cgroup limit, TASKS M3.9); S4 misses `getattr(...)()` and `__import__(...)`; S2 misses `**{...}` and `trust_remote_code=1`. Known limits, documented: test directories are skipped by design, gate detection is repository-wide, notebook line numbers refer to the joined code text, SX is dormant while experimental.

### M3-B (2026-11-04) — container boundary, linking, R1, policy
Independent design and security reviews: see the gate log below once run. Builder's own checks: container tests with a fake docker for every failure shape and with a real daemon (OOM, timeout, forced cap), `docker inspect` of a running scan, traced egress (0 AF_INET/AF_INET6 connects with networking on; positive control sees a connect), policy fixtures, meta-tests (`make meta`, `make image-test`).

## M5-A: GitHub Action, docs, release dry run (draft PR #9, 2026-11-06)

Scope: T12, T15, T16, T17, S1 (the Action: `action.yml`, `action/svalinn_ci/*`, `scripts/workflow_check.py`, `examples/ci/svalinn.yml`) and T23 (`.github/workflows/release.yml`, `image.yml`, `scripts/release_dryrun.py`, `scripts/install_actionlint.py`, the `docs-test` runner). Engine untouched (`engine_diff()` empty).

| Date | Code | Scope | Method | Result |
|---|---|---|---|---|
| 2026-11-06 | M5-A at `29d3f90`; fixes `4a7ffcf`, `bfe413c`, follow-ups `3f5a3d3` | Action trust controls, release workflows, supply chain of the Action | **Independent** fresh-context security agent: static reading; real git repositories shaped like pull requests driven through the pipeline (fake scanner, real `svalinn diff`); hostile `.git/config`, hooks, attributes, filters, `refs/replace`; event, path, symlink, Unicode and separator sweeps; 20-line control mutation run; mutation of the pattern checker. No Docker, no network, no real GitHub run. | Findings: 1 High (F1: the install step ran `python -m venv`/`pip` in the pull request's workspace), 2 Medium (F2 unhashed build backend; F3 release gates are self-enforced by the tagged commit), 4 Low (F4 checker blind spots, F5 `pull_request_target` guard blind to untracked/ignored files, F6 `refs/replace`, F7 four untested controls), Info (F8). All but F3 fixed with regression and meta tests; F3 documented in RELEASE.md §3 (it depends on repository settings only Suchit can set). Re-check by the same reviewer at `bfe413c`: F1, F2, F6, F7 fixed; F4, F5 mostly fixed; remaining Lows (ignored files, `|| true` condition, `WF-PYTHON-M` evasions) fixed in `3f5a3d3` with tests, **verified by the implementer's own tests, not re-checked independently**. Result: no known confirmed Critical, High, or Medium open; accepted/open items below. |

| ID | Sev | Finding | Status |
|---|---|---|---|
| F1 | High | Install step ran Python in the PR workspace (`venv/__main__.py` executes before any control; defeats T16 under `pull_request_target`) | Fixed `bfe413c`: `cd "$RUNNER_TEMP"`, `python -I -m`, `update-environment: false`; `WF-PYTHON-M` rule; test shows the attack works without `-I` |
| F2 | Medium | Wheels built with unpinned build backend | Fixed `4a7ffcf`: `--no-isolation`, hatchling version asserted against the hashed lock |
| F3 | Medium | "Tag is on main" check lives in the tagged commit; release gates depend on environment and tag-ruleset settings | Documented, owner Suchit (RELEASE.md §3, row 9); cannot be fixed in code |
| F4 | Low | Checker blind spots (`REL-TARGET`, `secrets[...]`, `github-script`, tag filter, duplicate keys) | Fixed `bfe413c`/`3f5a3d3`; residual: `secrets[format(...)]`, `toJSON(secrets)`, YAML 1.1 `on`/`"on"` twin keys (real workflows are clean) |
| F5 | Low | `pull_request_target` guard missed untracked, ignored, skip-worktree files and scans of a sub-path | Fixed `bfe413c`/`3f5a3d3` |
| F6 | Low | `refs/replace` honoured; git config/maintenance | Fixed `bfe413c` (`GIT_NO_REPLACE_OBJECTS`, fixed env) |
| F7 | Low | Four controls had no guarding test | Fixed `bfe413c`; unguarded survivors left: `--no-recurse-submodules`, `gc.auto=0` (no test) |
| F8 | Info | Run Svalinn in its own job; `docs-test` runs as root with the Docker socket; sanitiser leaves U+2028/Cf (the M1 escaper runs first) | Documented in `docs/ci.md`, `docs/README.md` |

Attacks tried and **blocked**: planted/edited/deleted baseline and config in the pull request tree; `..`, absolute, `.git`, symlink, submodule and directory baseline paths; hostile `.git/config` (fsmonitor, pager, hooksPath, filters, textconv, aliases, includes), hooks and `.gitattributes`; `GIT_*` environment; event and payload spoofing (only `base.sha`, `head.sha` and `default_branch` are read); probe refusal under every event spelling tried; log, summary, output and annotation injection (every Unicode line separator, OSC/ANSI, NUL, forged resume token, 1 MB lines); artifact and cache poisoning (nothing reads the baseline artifact; no cache); environment leaks to the scanner child; workflow structure of `release.yml`/`image.yml` (OIDC only in `publish`, environment-gated, tag-only, TestPyPI-only manual runs).

**Not checked (both reviews):** a real GitHub run (stop-commands semantics, `GITHUB_EVENT_PATH` overwrite by an earlier step, YAML duplicate keys, `setup-python` outputs, OIDC, environment policies, fork-PR token), third-party action SHAs against the network (the builder resolved them with `git ls-remote`, using the peeled commit for annotated tags), a real `svalinn scan` in Docker through the Action's log path (the builder ran it once by hand and CI `action-selftest` ran it), submodule recursion, Python 3.11 locally. The CLI-side probe refusal does not exist (strict xfail; DECISIONS 2026-11-06).


## M5-B: probe guard, skip logic, register-lite, release prep (draft PR #14, 2026-11-29 to 2026-12-01)

Scope: T17 (CLI probe guard, `src/svalinn/core/ci_guard.py`), the new skip logic (`src/svalinn/rules/relevance.py`, `engine.py`, `walker/walk.py` `stream_file`, evidence `skipped`, report `skipped_files`; release blocker 3, T7 to T9), `svalinn register validate` and the shipped register, the dependency bump (Semgrep 1.185.0, LangChain/OpenAI pins), the eval and release-notes scripts, and the release blockers 1 to 6 as they stand on this branch. Methods: static reading, differential fuzzing with Svalinn's own loaders as the oracle (about 8M inputs, about 39k loader-readable MCP documents), proof-of-concept repositories scanned through `engine.scan` and through the container entry point plus `svalinn report`, mutation of the controls under test, `--meta` runs. Penetration testing against live systems: not performed.

Reviewers: Fable 5.1 had no credits (Suchit's crew rule), so two **fresh Opus 5.5 sessions at max effort**, read-only, independent of the writer (a Sonnet 5.5 session): one design / release-readiness, one security. Both stopped twice at the usage limit and were resumed; their reports were checked against the code before acting.

| Review | Code | Result |
|---|---|---|
| Security, pass 1 | `d8f7596` | **3 confirmed Highs, 1 Medium, 4 Lows** |
| Design, pass 1 | `d8f7596` | 1 blocker, 6 majors, minors |
| Fix commits | `07c8685`, `39e7abc`, `37a6035` | see below |
| Security re-check | `37a6035` (src unchanged since `07c8685` except `core/register.py`) | **H1, H2, H3, M1, L1 to L4 Fixed**; 0 confirmed Critical or High left; N1 (Medium, pre-existing) open |
| Design re-check | `07c8685` plus working tree | B1, M1, M3, M4, M5 Fixed; M2 and M6 fixed after (state files, labels); N1 to N5 and minors fixed after |

| ID | Sev | Finding | Status |
|---|---|---|---|
| H1 | High | The first relevance check looked for an MCP key followed by a separator; a comment between key and colon, a YAML alias or explicit key, a folded key, U+0085/U+2028, a UTF-16 file, or an unrelated parse failure made it miss a key Svalinn's own loaders read, so a hostile pull request could turn INCOMPLETE (exit 3) into `Gate: ok` | **Fixed `07c8685`**: no syntax model; a file is irrelevant only if it holds no MCP word (whole word, whole quoted string in JSON), no escape, no line-end backslash, nothing that is not plain UTF-8, no SX or torch keyword. Re-check: 18 earlier inputs INCOMPLETE; fuzzer found 0 counterexamples. Cost: INCOMPLETE 14.4% → 17.8% |
| H2 | High | A key plus a long whitespace gap straddling a stream chunk was missed (overlap 277 bytes, gap unbounded) | **Fixed** (no gap logic; 64-byte overlap covers the longest pattern) |
| H3 | High | The B614 downgrade searches every text file for `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD`; a config past the structured budget was skipped before it entered the corpus, so B614 could be downgraded wrongly | **Fixed**: `NO_WEIGHTS_ONLY_LOAD` is a relevance keyword with a `RULE_INPUTS` row; every content reader checked against the table |
| M1 | Medium | A skipped file with a random-looking name made `svalinn report` exit 3 (N3 backstop) | **Fixed**: `paths` is a path key; the terminal prints no paths |
| L1 | Low | A skipped file with a non-UTF-8 name made the whole scan INCOMPLETE | **Fixed** (`_listable`: counted, not listed) |
| L2 | Low | A `requirements-*.json` that hit a cap was silent | **Fixed** |
| L3 | Low | Merged skip counts took the maximum | **Fixed** (de-duplicate identical groups, sum the rest); test strengthened after the re-check (N2) |
| L4 | Low | `limits.md` wording | **Fixed** |
| N1 | **Medium** | **Pre-existing, not in this diff:** `parsers/safe.py` `_expanded_size` never finishes on a YAML node that refers to itself (`a: &a [*a]`, 11 bytes): about 19 s and the whole memory cap, then `MemoryError`. Fails closed (exit 3, also on `main`), but any pull request can make the scanner spend its memory limit | **Open, recorded.** Medium never blocks. Owner: v0.1.1 (track nodes on the current path, raise `ParseLimit`; regression and meta test). Not fixed here because it changes `parsers/` and so the engine digest of the recorded re-scan |
| — | Info | A JSON file with unquoted keys (JSON5) that Svalinn cannot parse would be skipped; no mainstream MCP client is known to read one; documented in `limits.md` and the release notes | Accepted limit (documented; not a High) |

Attacks tried and **blocked**: every `pull_request*` event, unknown and empty events, `GITHUB_BASE_REF` / `GITHUB_HEAD_REF`, an event name without `GITHUB_ACTIONS`, and `--recompute` all refuse before anything is written (13 meta-tested cases); linear-time regexes (0.66 s per 2 MiB); `stream_file` against swapped, grown, hard-linked and FIFO files and exhausted budgets; `register validate` on 30 broken or hostile inputs (exit 0 or 1, never 3 for a bad file); Semgrep and structlog hashes against PyPI; the eval scripts fetch only pinned SHAs with hooks off and scan only inside the container. Clearing the runner variables bypasses the guard (the Svalinn bench does): documented in `limits.md`, the release notes and DECISIONS.

**Not checked:** a real GitHub Actions fork pull request, whether a step can override `GITHUB_*` through `GITHUB_ENV`, real MCP clients, interpreters other than Python 3.13 for the fuzzing, the container build from the reviewers' sessions (CI covers it), the 90-repository numbers (the builder's own check, `make eval-incomplete`).

Gate: **no known confirmed Critical or High finding in the reviewed scope.** No High was accepted. One pre-existing Medium (N1) is open with an owner.

## M6-C Debian 13 licence review (2026-12-16)

Suchit approved all eight N10 entries on 2026-12-16. The acknowledged GPL-family list retains reviewed names still installed in the candidate image and adds the six reviewed Debian 13 names. The AGPL text exceptions apply to exact copyright file hashes. A changed or missing file, an unrelated AGPL/SSPL match, or a stale acknowledgement fails N10.

| Debian 13 package and version | Reviewed licence and runtime evidence | Debian 12 acknowledgement |
| --- | --- | --- |
| `libc-bin` `2.41-12+deb13u6` | Distroless glibc utilities and loader cache. The shipped `ldconfig` has GPL-2.0-or-later source, with no linking exception in its file stanza. The launcher traces resolve glibc through `libc6`. | No prior `libc-bin` entry |
| `libdb5.3t64` `5.3.28+dfsg2-9` | Berkeley DB runtime under Sleepycat and BSD-3-Clause by default. Source copyright also names GPL for specific bindings and packaging. CPython's optional `_dbm` resolves the library. | `libdb5.3` |
| `libreadline8t64` `8.2-6` | GPL-3.0-or-later terminal editing library with no listed linking exception. CPython's `readline` extension resolves it, as observed in the Semgrep launcher trace. | `libreadline8` |
| `libssl3t64` `3.5.10-1~deb13u1` | Apache-2.0 Debian OpenSSL libraries. The GPL match is from Artistic-or-GPL-1.0-or-later Perl files in the source tree. CPython, Semgrep's Python launcher and Bandit use the Debian crypto libraries. Native `semgrep-core` resolves the wheel's copies. | `libssl3` |
| `libtirpc3t64` `1.3.6+ds-1` | BSD-3-Clause by default, with file-specific BSD and LGPL-2.1-or-later grants and GPL-2.0-only Debian packaging. Included for `libnsl2`. No load observed in the tool traces. | `libtirpc3` |
| `libzstd1` `1.5.7+dfsg-1+deb13u1` | BSD-3-Clause or GPL-2.0-only compression library. The BSD grant is available. OpenSSL loads it transitively. Native `semgrep-core` resolves the wheel's copy. | None |
| `base-files` `13.8+deb13u8` | GPL-2.0-or-later Debian base files. The reviewed `/usr/share/doc/base-files/copyright` lists the verbatim AGPL text found at `/usr/share/common-licenses/AGPL-3.0`. SHA-256 `c84c664bce3a83eaa327bb9e354c0df588bc535b5e95474aab7ca3cce74937cd`. | `base-files` |
| `ca-certificates` `20250419+deb13u1` | MPL-2.0 CA data and GPL-2.0-or-later Debian packaging. The reviewed `/usr/share/doc/ca-certificates/copyright` mentions AGPLv3 in the MPL secondary licence definition. The CA bundle is TLS trust data. SHA-256 `e85e1bcad3a915dc7e6f41412bc5bdeba275cadd817896ea0451f2140a93967c`. | `ca-certificates` |

Evidence comes from the pinned amd64 image's dpkg inventory, copyright files, ELF loader resolution and tool `--version` traces. The traces cover startup and version reporting only. Full-scan library loads remain unverified by those traces.

## M6-E: advisories in the scanner image's tools (draft PR, `peakskill/m6e-tool-advisories`, 2026-12-16)

Scope: the Python closure of Semgrep 1.189.0 and Bandit 1.9.4 in the image (`docker/requirements-tools.lock`), the new pip-audit gate (`scripts/pip_audit_gate.py`, `ci.yml` job `advisories`, `image.yml` job `audit`) and the proposed exceptions. Methods: automated scanning (pip-audit 2.10.1), dependency resolution (`uv pip compile`), measurement inside the image (`scripts/semgrep_reachability.py`), static reading of Semgrep 1.189.0's wheel. No penetration testing.

| ID | Finding | Severity | Status |
|---|---|---|---|
| F1 (audit) | 8 known advisories in the tool closure | High (audit rating; exposure low) | **Partly fixed**: 2 of 8 fixed by Semgrep 1.189.0 (OpenTelemetry). 6 open (CVE-2026-59951, -116685, -116684, -116686, -115563 in `mcp` 1.29.0; CVE-2026-132276 in `wcmatch` 8.5.2) |
| M6E-1 | `mcp` is imported by every `semgrep scan` (84 modules; Semgrep's `cli` imports its `mcp` command) | Informational | Open, recorded. An import runs no server or client code; 0 socket calls and 0 `globmatch` calls were measured in a real scan; the container has no network |
| M6E-2 | The six exceptions are proposed, not accepted | Governance | Waiting for Suchit. The gate fails closed on `PENDING` rows |
| M6E-3 | Semgrep 1.189.0 contains an OpenTelemetry exporter to `telemetry.semgrep.dev` and a version check | Informational | Off in every Svalinn path: tracing needs `--trace` (not passed); the runner disables version check and metrics. Traced: a runner scan makes 0 AF_INET connects, the container scan 0 (`test_egress.py`); a bare `semgrep --version` does contact the network. The scan container has `--network none` |

Gate controls, each with a regression test (`tests/release/test_advisory_gate.py`): advisories fail the gate; an expired, malformed, over-long or pending exception fails it; unusable pip-audit output, an unaudited pin (markers judged on the image's CPython 3.13 on Linux), an exit code that disagrees with the JSON, or the wrong interpreter is exit 3; `PIP_AUDIT_*` settings never reach pip-audit and the service is fixed to `pypi`. A `--meta` test that fails with the control removed exists for the advisory check, the exceptions validator and the pinned-name check; the exit-3 paths and the workflow checks have regression tests (the workflow mutation tests play the meta role). `image.yml`: `push` needs `audit` and has no `if`; both workflows set no `env` or `defaults`.

Not checked: whether the six advisories are reachable through a path other than a `semgrep scan` of the runner's argv (for example a user running the image with another entrypoint); Semgrep's OCaml core and the Debian packages (not covered by pip-audit); the PyPI advisory database's completeness. The review by a different model is in the PR.

Status: no known confirmed Critical or High findings in the reviewed scope *except* F1, High by the audit's rule, six of eight advisories still open and not yet accepted by Suchit.

