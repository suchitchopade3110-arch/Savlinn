# Goal: M6-D, a larger size cap for lock files (v0.1.1, evaluation fix 5)

**Status: assigned 2027-01-01.** From the build plan (project doc `BUILD-PLAN-v0.1.1-v0.2.md`, "M6-D"). Build and test now. The PR **stays draft** until `semgrep-advisories` is recorded on `main` (see "Order").

**Goal.** A lock file up to 8 MiB is read and parsed instead of being marked INCOMPLETE. Every other file keeps the 2 MiB cap. Fail-closed is unchanged: a lock file over 8 MiB, or one that doesn't parse, is still INCOMPLETE.

**Why.** `awslabs/agentcore-rl-toolkit` is INCOMPLETE only because of its `uv.lock` (2,474,210 bytes; marker `uv.lock: 2474210 bytes > 2097152` in `eval/incomplete/final/`). Checked on 2026-12-16: `tomllib` parses it in 0.23 s (373 packages).

**Route:** resource limit on untrusted input. **Security gate: yes.** **Crew:**
- builder: **Sanji** (Sonnet 5.5, medium effort);
- reviewer: **Zoro** (Opus 5.5, high effort) in a fresh session that has seen only the diff and this goal. It tries to get a non-lock file, or a lock file over 8 MiB, read without a marker.

**Budget:** 3 passes. **Branch:** `peakskill/m6d-lockfile-cap`, from `main` at `d564381` or later. **Estimate:** half a builder day, plus Suchit's 90-repo run.

**Read first:**
- `src/svalinn/walker/walk.py`: `WalkLimits.max_file_bytes` (2 MiB), `read_file`, the size check in the reader
- `src/svalinn/engine.py`: `LOCK_NAMES`, and the two `read_file(..., DEFAULT_LIMITS.max_file_bytes)` calls
- `src/svalinn/parsers/safe.py`: `ParseLimits.max_bytes` (2 MiB)
- `src/svalinn/rules/lockfiles.py` (the torch-version filter) and `src/svalinn/rules/relevance.py` (its own `LOCK_NAMES`, which **includes** `pyproject.toml`)
- `src/svalinn/container.py` (memory limit 4352 MiB, including the 256 MiB tmpfs)

## Already decided: build to these, don't redesign

Changing any of these is a **stop**. Report back with the options.

1. The larger cap is **8 MiB**, for `uv.lock`, `poetry.lock` and `Pipfile.lock` only, matched by **exact file name** (case-insensitive, as `engine.py` compares today). `pyproject.toml` stays at 2 MiB.
2. The cap lives in **one place**. A single function, for example `file_cap(name) -> int`, is used by the walker, the engine's reads and the parser limits. A test proves that the three agree, for a lock name and for a non-lock name.
3. The total budgets (`max_total_bytes`, the 16 MiB Python budget, the 32 MiB configuration budget) don't change. Check whether lock files count against the configuration budget today, and keep that behaviour.
4. If the memory measurement (step 4) does not fit, **lower the cap**. Don't raise a container limit.

## Steps

1. Add the single cap function and use it at all three sites.
2. Tests, each with a marker check:
   - lock files of 8 MiB minus 1 byte, exactly 8 MiB, and 8 MiB plus 1 byte (only the last is INCOMPLETE);
   - a 3 MiB non-lock file, including look-alike names: `uv.lock.json`, `uv.lock.bak`, `my-uv.lock`, `uv.LOCK.txt` (all INCOMPLETE);
   - a lock file that grows past the cap while being read (the reader's existing check);
   - a deeply nested `Pipfile.lock` (JSON) and `poetry.lock` (TOML) just under 8 MiB: they hit the depth or parse limit and stay INCOMPLETE, or parse within the limits;
   - a meta-test that fails if a non-lock file gets the 8 MiB cap.
3. Regression: `agentcore-rl-toolkit`'s `uv.lock` pattern (a large, valid lock that pins torch). Use a generated fixture, not the real file.
4. **Memory and time, inside the image:** measure peak memory (`/usr/bin/time -v`, or `tracemalloc` plus RSS) and wall time for the worst case of each format at 8 MiB: many small tables, long strings, deep nesting within the limit. Record them in `docs/peakskill/facts/M6D-lockfile-cap.md`. It fits if peak memory stays under 1 GiB, with the rest of the engine's budget untouched.
5. Run `python scripts/eval_incomplete.py scan --label lockcap`, then `report --label lockcap`, on the branch, after the order below allows it.

## Order

One change per measured run: `py313` (after M6-F), then `semgrep-advisories` (M6-E, PR #29), then `lockcap`. This branch merges `main` after `semgrep-advisories` is on `main`, then Suchit records `lockcap` and commits it to the branch.

## Done when

1. `awslabs/agentcore-rl-toolkit` is complete.
2. No repo goes from complete to INCOMPLETE compared with `semgrep-advisories`.
3. Non-detector findings change only through the torch-version filter in that repo. Anything else is explained, or the change is reverted.
4. Evidence is byte-identical across three runs of that repo.
5. `SVALINN_REQUIRE_TOOLS=1 make check`, `make meta`, `make image-test` and CI are green.
6. DECISIONS, PROGRESS, TASKS and CHANGELOG entries exist, with the measured rate (projected 11/90; report the measured number).

## Out of scope

- Any other file type's cap, including the `.py` over 2 MiB in `Veyllo-Labs/VAF` (it stays INCOMPLETE).
- Requirements `-r` includes that point to a missing path (`microsoft/Simia-Agent-Training`).
- Helm templates (M7-A, v0.2).
