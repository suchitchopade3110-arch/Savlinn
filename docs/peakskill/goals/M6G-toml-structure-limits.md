# Goal: M6-G, structure limits for TOML (v0.1.1 or v0.2, lead's call after M6-D)

**Status: ready, not assigned** (written 2027-01-02). It comes from the independent review of M6-D (PR #35). It is a coverage change, so it needs its own 90-repo run, after `lockcap`.

**Goal.** Parsing one TOML file can't use more than 1 GiB of memory, at any cap. A file over the new structure limits is INCOMPLETE with a named reason, never skipped and never a pass.

**Why.** The M6-D measurement and its review found, on `main` today:
- 1,000-part dotted keys in a 2 MiB `.toml` file need about 4.3 GiB (measured: a 256 KiB file peaked at 572 MiB and scanned complete);
- distinct 8-part table headers need 765 MiB at 2 MiB and 1,465 MiB at 4 MiB; 64-part headers need 1,030 MiB at 2 MiB.

This applies to every `.toml` file, `pyproject.toml` included. In the container it fails closed (cgroup 4352 MiB, then exit 137, then INCOMPLETE), but the whole scan is lost. Outside the container (`python -m svalinn.engine`, tests), an 8 GB host can swap or hit the OOM killer before `RLIMIT_AS` (10 GiB) raises MemoryError.

**Route:** resource limit on untrusted input. **Security gate: yes.** **Crew:** builder **Zoro** (Opus 5.5, high effort). Reviewer **Sanji** (Sonnet 5.5) or **Nami** (Fable 5.1), in a fresh session, trying to get past the limits. **Budget:** 3 passes. **Branch:** `peakskill/m6g-toml-limits`. **Estimate:** 1 builder day, plus Suchit's run.

**Read first:** `src/svalinn/parsers/safe.py` (`load_toml`, `_max_nesting_toml`, `ParseLimits`), `src/svalinn/filecaps.py` (after M6-D), `docs/peakskill/facts/M6D-lockfile-cap.md` and its measurement script, `src/svalinn/engine.py` (where parsed configs stay in memory: `corpus.configs`).

## Decided

1. **Count before parsing, in one linear pass:** table headers (`[...]` and `[[...]]`), dotted-key segments and the longest key, then compare with limits in `ParseLimits`. Over a limit raises `ParseLimit` with a new reason (for example `cap_structure`), and the file becomes INCOMPLETE.
2. The pass must get strings right: basic and literal strings, both multi-line forms, backslash escapes and comments. Fix `_max_nesting_toml` the same way; today it ignores escapes and comments (the `RecursionError` backstop holds).
3. **Limits come from measurement, not guesses.** Measure peak memory for each shape at the 2 MiB and 4 MiB caps, pick limits under which every shape stays below 1 GiB, and check them against every `.toml` and `.lock` file in the 90-repo checkouts and the dev corpus. A real file that hits a limit is a **stop**: bring back the numbers.
4. Record whether the image's Python 3.13 `tomllib` has `MAX_KEY_PARTS` (the host's does). Don't rely on it either way.
5. Option (c) from the M6-D PR (parse in a memory-bounded child process) is the fallback if no count limit can meet 1 GiB without hitting real files. Stop and report before building it.

## Done when

1. Every shape in the M6-D table, including dotted keys and 64-part headers, stays under 1 GiB at the caps in force, or is INCOMPLETE with `cap_structure`.
2. Tests at, just under and just over each limit. Strings, comments and escapes can't hide headers or dots from the count. A meta-test for each limit.
3. Its own 90-repo run (label `tomllimits`) after `lockcap`: no repository goes from complete to INCOMPLETE, and no finding changes.
4. `SVALINN_REQUIRE_TOOLS=1 make check`, `make meta`, `make image-test` and CI green; DECISIONS, PROGRESS, TASKS and CHANGELOG entries.

## Out of scope

YAML and JSON limits (they already have depth limits; report any similar blow-up as a finding), and the total memory of `corpus.configs` across the 32 MiB config budget (record it, separate goal).
