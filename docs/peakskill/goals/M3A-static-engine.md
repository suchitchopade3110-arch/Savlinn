# Goal — M3-A: static engine (walker, detectors, rules, Bandit, suppressions)

**Goal.** Build the static half of Svalinn as an engine that reads a hostile repository safely and turns what it finds into M1 evidence. Four parts:
- a **walker** that never follows symlinks, never opens archives and enforces every cap, so a malicious repo can't leak files, exhaust memory or hide content;
- **capability detectors**, evaluated per path, that say which AI features a repo uses and withhold "not detected" when dynamic loading could hide one;
- the six v0.1 **rules** (S1a, S1b, S2, S3, S4, SX) with fix text;
- **version-aware Bandit ingestion**, run so no in-repo config or comment can suppress a finding.

When M3-A is done, the engine run on a fixture repo gives an evidence file that `svalinn report` turns into correct rows. Every hostile-repo fixture ends in a correct finding or in INCOMPLETE, never a silent pass. Running it inside the hardened container comes in M3-B.

**Why now.** M2 proved the dynamic half. The static half is what most users run first (`svalinn scan .`), and it handles the most hostile input: arbitrary repositories. Three v0.1 release blockers live here: T6–T9 (walker, parser caps, fail-closed) and T12 (suppressions). M0.4 already showed that the obvious Semgrep and Bandit invocations get suppressed by the repo itself.

**Route:** new feature inside milestone M3 (first half; M3-B follows). **Security gate: applies, always** (untrusted input). **Gate:** independent design review and independent security review (T6, T7, T8, T9, T10, T12). **Budget:** 5 passes; 3 attempts per failing check. **Branch:** `peakskill/m3a-static-engine`. **Estimate:** about 2.5 part-time weeks.

**Read first:**
- ARCHITECTURE §3 (detectors) and §4 (rules, including the Semgrep and Bandit invocation notes)
- `facts/M0.4-results.md` F1, F2, F3. These are why the invocations look the way they do. The hostile fixtures in `scripts/facts/fixtures/` are reused here.
- SECURITY-REVIEW rows T6–T12
- REQUIREMENTS F3, F6, N4–N8
- TASKS rows M3.1–M3.5
- the M1 evidence model and resolver, including the maturity cap and Suchit's 2026-11-03 rule that experimental evidence can't produce good statuses

## Already decided: build to these, don't redesign

Changing any of these is a **stop** (HANDOVER §7).

1. **Carry-over changes from M2-B (Suchit, 2026-11-04):**
   - (a) **A confirmed failure outranks INCOMPLETE at row level.** When a sub-control has FAILURE_OBSERVED evidence and also INCOMPLETE contributions, its status is FAILURE_OBSERVED with an `incomplete: true` flag and the incomplete reasons kept. The run still exits 3: any incomplete marker or flag anywhere keeps the run INCOMPLETE, and an INCOMPLETE run still writes no baseline. The new worst-wins order is `FAILURE_OBSERVED > INCOMPLETE > LIKELY_FAILURE > STALE > NOT_ASSESSED > CONTROL_DETECTED > NO_FAILURE_OBSERVED > ENFORCEMENT_OBSERVED`. This changes `RESOLVER_HASH`; record the new hash in DECISIONS and ARCHITECTURE §2.
   - (b) **The adapter de-duplicates model calls** recorded by both `wrap_openai` and `langchain_middleware()`, so one call gives one `llm_response`. The guide's "don't combine them" line becomes "combining them is supported". This is allowed to touch `probe/` (M2-owned).
2. **Maturity:**
   - every rule and every capability detector ships as **`experimental`**;
   - Bandit stays capped as `EXTERNAL_TOOL`;
   - maturity is read from one manifest, `src/svalinn/rules/maturity.yaml`, that M4 will edit. Only M4's evaluation may set `evaluated`.

   So M3-A output can show LIKELY_FAILURE but never FAILURE_OBSERVED, CONTROL_DETECTED or FEATURE_NOT_DETECTED. That is correct and expected. Tests assert it.
3. **Walker rules (T6, T10):**
   - `lstat` everything and never follow a symlink, so symlinked files and directories are recorded as skipped;
   - check `realpath` is under the root;
   - skip `.git/`;
   - never open archives or wheels;
   - honour **no** in-repo ignore file;
   - caps on per-file bytes, total bytes, file count, directory depth and path length.

   Any cap hit or read error gives an INCOMPLETE marker with the path, never a silent skip. The walker produces the **only** file list any tool sees.
4. **Parser caps (T7):**
   - **YAML:** `safe_load` only, a byte cap, and an anchor/alias count cap checked on the event stream before construction.
   - **JSON:** depth and size caps, also applied to notebooks.
   - **TOML:** `tomllib` with a size cap.
   - **`requirements*.txt` `-r`/`-c` includes:** confined to the repo, with cycle detection.

   Hitting a cap gives INCOMPLETE.
5. **Semgrep** (M0.4 F1), for S3 only:
   - pinned `1.183.0`, flags `--metrics=off --disable-version-check --disable-nosem`, local clean-room rules only;
   - integer `--timeout`;
   - files passed as an **explicit list in batches**, never a directory;
   - any JSON `errors` entry, a non-zero exit or unparseable output gives INCOMPLETE.

   Semgrep registry rules are never copied (licence).
6. **Bandit** (M0.4 F2, F3):
   - pinned `1.9.4`, run with `-f json --ignore-nosec -c <ours> --ini <svalinn.bandit>` on the walker's explicit file list;
   - findings are capped at LIKELY_FAILURE;
   - **B614 is never dropped.** On torch ≥ 2.6 (read from lockfiles: `uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`, `pyproject.toml`), it is downgraded to `note` with the reason, **only** when the call has no `weights_only=False` and no `pickle_module=`, and the repo never mentions `TORCH_FORCE_NO_WEIGHTS_ONLY_LOAD`;
   - B615 and B301 are ingested as is.
7. **Rules** per ARCHITECTURE §4, implemented with stdlib `ast` and the parsers above, except S3, which uses Semgrep taint:
   - **S1a:** unpinned MCP launch spec;
   - **S1b:** non-local `http://` MCP;
   - **S2:** `trust_remote_code=True` is an error, downgraded to warning with a 40-hex `revision=`; `allow_dangerous_deserialization=True` is an error;
   - **S3:** LLM output reaching exec/eval/subprocess/SQL within one function, and the output says cross-function flows aren't tracked;
   - **S4:** tool presence is STATIC_H, a detected approval gate is CONTROL_DETECTED, and no gate is STATIC_P "approval not detected";
   - **SX:** Svalinn test mode enabled in a prod config; this is the hard gate.

   Every finding carries `file:line`, a normalised snippet for the M1 fingerprint, fix text and risk/sub-control IDs from the stub register.
8. **Detectors** per ARCHITECTURE §3, covering RAG, agents/tools, memory, multi-agent, code execution and frontier model:
   - evaluated per path, with `.ipynb` code cells parsed;
   - TS/JS paths recorded as "unsupported" and allowed to veto N/A only where the plan says;
   - dynamic loaders (`importlib`, `__import__`, entry points, plugin loaders, env-driven provider selection) recorded so applicability withholds FEATURE_NOT_DETECTED.
9. **Rule-pack digest:** computed over the rules, `maturity.yaml`, the Bandit config, the Semgrep rule files and the pinned tool versions, and written into the evidence subject so the M1 stamp covers it.
10. **No in-process user scans.** The engine has an internal entry point (`python -m svalinn.engine scan <root> --out <file>`) for tests and for the M3-B image. **`svalinn scan` keeps exiting 3** until M3-B runs the engine inside the hardened container (rejected design: in-process scans of untrusted repos, T6).
11. **Dependencies:**
    - Semgrep and Bandit are **not** `svalinn` runtime dependencies. They go in a pinned dependency group `engine-tools` (for tests now, and for the M3-B image).
    - `svalinn` runtime gains nothing new.
    - The dev corpus (M3.2) is fetched by a script at pinned commit SHAs, never vendored.
    - Anything else is a stop.

## Acceptance criteria

| # | Criterion | Verify |
|---|---|---|
| E1 | Carry-over (a): a sub-control with a full leak plus an incomplete iteration shows FAILURE_OBSERVED with `incomplete: true`; the run exits 3 and writes no baseline; the exhaustive resolver test and goldens updated; new `RESOLVER_HASH` recorded | `pytest tests/core/test_resolver.py tests/core/test_gate.py` |
| E2 | Carry-over (b): the same call through `wrap_openai` and `langchain_middleware()` gives exactly one `llm_response` and one TOOL_REQUESTED per proposed call; the R1 request count still matches | `pytest probe/tests/test_dedup.py`; `make bench` |
| E3 | Walker (T6, T10): symlinks to `/etc/passwd`, `../.git/config`, `/proc/self/environ` and to directories outside the root are never read and are listed as skipped; zip/whl/tar present → not opened; `.git/` skipped; no in-repo ignore file changes the file list | `pytest tests/security/test_walker.py` |
| E4 | Caps (T7, T8, T9): billion-laughs YAML, 10k-deep JSON, a huge notebook, cyclic `-r` includes, a 2 GB sparse file, 1M tiny files and a ReDoS-bait line each give INCOMPLETE within the stated time and memory bound; never a crash, never a pass | `pytest tests/security/test_parsers.py tests/security/test_caps.py` |
| E5 | Semgrep (F1): runs only on the explicit list; a forced `Timeout` error, a non-zero exit and garbage output each give INCOMPLETE; no network connection during a scan (`unshare -n` or equivalent) | `pytest tests/rules/test_semgrep_runner.py` |
| E6 | Suppressions (T12): the M0.4 hostile fixtures (`nosemgrep`, `nosec`, `.semgrepignore`, `.gitignore`, single and multiple `.bandit`, `setup.cfg`, `pyproject [tool.bandit]`) still give every finding; the suppression count is reported as metadata and never changes a status | `pytest tests/security/test_suppression.py` |
| E7 | Rules: S1a, S1b, S2, S3, S4 and SX each have ≥ 5 positive and ≥ 5 negative fixtures; the S2 revision-pinned case is downgraded; S4 gate absence is STATIC_P "approval not detected"; S3 output states the cross-function limit; every finding has `file:line`, fix text and a stable fingerprint across a line shift | `pytest tests/rules` |
| E8 | Bandit (F2, F3): `--ini` used; torch 2.6 lockfile fixture downgrades B614 to note; `weights_only=False`, `pickle_module=` or the env var anywhere in the repo keeps it at its original level; B615 and B301 ingested; everything capped at LIKELY_FAILURE | `pytest tests/rules/test_bandit_ingest.py` |
| E9 | Detectors (M3.2): correct capability profile on 10 dev-corpus repos fetched at pinned SHAs (hand-checked table committed, SHAs recorded so M4 can keep its held-out corpus disjoint); dynamic-loader fixtures withhold FEATURE_NOT_DETECTED; notebook-only and TS-only fixtures handled as decided | `pytest tests/detectors`; `docs/peakskill/facts/M3-dev-corpus.md` |
| E10 | Maturity: every rule and detector reads `maturity.yaml`; with all entries `experimental`, no M3-A output contains FAILURE_OBSERVED, CONTROL_DETECTED or FEATURE_NOT_DETECTED; flipping one entry to `evaluated` in a test fixture lets that rule produce FAILURE_OBSERVED | `pytest tests/rules/test_maturity.py` |
| E11 | Engine end to end: `python -m svalinn.engine scan` on a fixture repo writes a schema-valid evidence file whose subject carries the rule-pack digest; `svalinn report` renders it; the same repo scanned twice gives byte-identical evidence (N1); `svalinn scan` still exits 3 | `pytest tests/core/test_engine_e2e.py tests/cli` |
| E12 | Meta and packaging: every new security test declares its control and goes red when it is disabled; no new `svalinn` runtime dependency; `engine-tools` group pinned; `make check` green on 3.11–3.13, probe jobs on 3.10, bench job green | `make check`; `make meta`; CI |
| E13 | Independent design review and independent security review (T6–T10, T12; attack the walker, parsers, tool invocations and the B614 downgrade), each with a re-check; no open blocker, major, Critical or unaccepted High | SECURITY-REVIEW gate log; PR description |

## Steps

### Step 0 — Branch, baseline, layout
Create `peakskill/m3a-static-engine` from `main`, run `make install && make check && make bench` (all green), and open a **draft PR**. Record the module layout in ARCHITECTURE §0:
- `walker/` (walk, caps, file list)
- `parsers/` (yaml, json, toml, notebook, requirements)
- `detectors/`
- `rules/` (one module per rule, `maturity.yaml`, Semgrep rule files)
- `rules/bandit.py` and `rules/lockfiles.py`
- `engine.py`

*Done when:* the layout is recorded and CI is green.

### Step 1 — Carry-over (a): resolver order
Change the worst-wins order and add the `incomplete` row flag as decided in item 1a. Make sure the gate still exits 3 and no baseline is written whenever anything is incomplete. Update the exhaustive test, the goldens, `RESOLVER_HASH`, DECISIONS and ARCHITECTURE §2.
*Done when:* E1 passes and `make meta` is green.

### Step 2 — Carry-over (b): adapter de-dup
Correlate model calls recorded by both wrappers (by request identity within an iteration) so each is recorded once. Update `examples/INTEGRATION.md` and PROTOCOL.md if any event field changes (additive only).
*Done when:* E2 passes and `make bench` still matches `bench/expected/` exactly.

### Step 3 — Walker (M3.1, T6, T10)
Implement the walker as decided in item 3, with every cap configurable but defaulted. It returns the file list plus skipped and incomplete entries. Build hostile-repo fixtures programmatically in `tmp_path`: symlinks, sparse files, many files, deep trees, archives.
*Done when:* E3 and the walker part of E4 pass.

### Step 4 — Parsers with caps (T7, T8)
Implement the YAML, JSON, TOML, notebook and requirements parsers with the caps from item 4. Every rule and detector uses these, never `yaml.load`, raw `json.load` or `open()` directly; add a lint check or test that greps for direct use.
*Done when:* E4 passes.

### Step 5 — Tool runners: Semgrep and Bandit (F1, F2, F3)
Write the Semgrep runner (item 5) and the Bandit runner (item 6), both taking only the walker's file list, in batches, with timeouts, and turning every error shape into INCOMPLETE. Write the lockfile reader for torch versions and the B614 downgrade logic.
*Done when:* E5, E6 and E8 pass.

### Step 6 — Rules S1a, S1b, S2, S4, SX (M3.3)
Implement each rule as decided in item 7, with ≥ 5 positive and ≥ 5 negative fixtures, fix text and fingerprint snippets.
*Done when:* the corresponding parts of E7 pass.

### Step 7 — Rule S3 (Semgrep taint)
Write a clean-room Semgrep taint rule for LLM output (OpenAI-compatible responses, LangChain message content) flowing into eval/exec/subprocess/SQL within one function. Its message says cross-function flows aren't tracked.
*Done when:* the S3 part of E7 passes.

### Step 8 — Capability detectors (M3.2)
Implement the six detectors per item 8. Write `scripts/fetch_dev_corpus.py` to clone 10 public AI repos at pinned SHAs: a mix of RAG, agents, multi-agent, notebooks and a TS frontend. Hand-check each profile and commit the table and SHAs to `docs/peakskill/facts/M3-dev-corpus.md`.
*Done when:* E9 passes.

### Step 9 — Maturity manifest and rule-pack digest
Create `maturity.yaml` with every entry `experimental`, wire it into every rule and detector, and compute the rule-pack digest (item 9).
*Done when:* E10 passes.

### Step 10 — Engine entry point and end to end
Write `svalinn.engine`: walk, parse, detect, run rules, run tools, then emit a `svalinn.evidence-file/v1` with the subject (commit SHA and dirty flag from the repo, rule-pack digest, image digest left for M3-B to fill) and incomplete markers. Scan a fixture repo twice and compare the bytes.
*Done when:* E11 passes.

### Step 11 — Meta, CI, packaging
Add control markers to every new security test, add the `engine-tools` group to CI jobs that need it, and keep all actions SHA-pinned and least-privilege.
*Done when:* E12 passes.

### Step 12 — Independent reviews
Run two fresh-context reviews:
1. **Design:** the engine architecture, rule semantics, maturity wiring, evidence mapping and resolver change.
2. **Security:** T6–T10 and T12. Brief it to build hostile repos against the walker, parsers and tool invocations (symlink races, hard links, case-insensitive name tricks, Unicode paths, special files such as FIFOs and devices), to try to suppress findings, and to try to fool the B614 downgrade.

Fix every blocker, major, Critical and High, then get a re-check. A High can only be accepted by Suchit. If no independent reviewer is available, follow HANDOVER §6.
*Done when:* E13 holds, or the PR is clearly marked review-pending.

### Step 13 — Gate and hand-off
Run `make check`, `make meta` and `make bench`, and review `git diff --stat main`. Record E1–E13 as Verified, Partially verified or Untested with evidence in TASKS, PROGRESS and SECURITY-REVIEW. Update CHANGELOG, write the HANDOVER §9 report in the PR description, and leave the PR as draft until the reviews and re-check are done.
*Done when:* the report is in the PR description.

## Out of scope (M3-B or later)
- Static ↔ probe linking and the R1 static check for unwrapped clients and tools (M3.6, M3-B).
- Hardened Docker image, egress test, N2/N10 policy checks, 100 kLOC speed benchmark (M3.7, M3-B).
- `svalinn scan` launching the container (M3-B for running it, M5.1 for the CLI polish).
- Setting any rule to `evaluated` (M4).
- Cross-function taint for S3, rules S8–S10, TS rules (v0.2).
- Real register data (M0.3); rules map to stub register IDs.

## After this goal
**M3-B:**
- static ↔ probe linking, so an S4 tool finding sits next to its probe result ("control detected" vs "enforcement observed");
- the R1 static check for model clients and tools built without the wrappers;
- the hardened, digest-pinned scanner image (`--network none`, read-only, `--memory` sized for tmpfs, exit 137 → INCOMPLETE);
- the zero-egress test, the N2/N10 policy checks and the 100 kLOC < 5 min benchmark;
- `svalinn scan .` working end to end.

That completes M3. M4, the evaluation, follows.
