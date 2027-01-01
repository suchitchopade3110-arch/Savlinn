# Goal: M6-F, Semgrep fails on a many-core host (v0.1.1 blocker)

**Status: assigned 2027-01-01.** It blocks recording the `py313` run, and with it M6-E's `semgrep-advisories` run and M6-D's `lockcap` run.

**Goal.** `svalinn scan` gives the same result on a 24-CPU Docker Desktop host as on a 2–4 CPU CI runner. When Semgrep does fail, the INCOMPLETE marker says why.

**Route:** bug fix with security impact. **Security gate: yes** (how the scanner runs a tool on hostile repositories, and tool output that reaches the report). **Crew:**
- builder: **Zoro** (Opus 5.5, high effort). It must run **on Suchit's PC**, because only that machine reproduces the failure;
- reviewer: **Nami** (Fable 5.1) in a fresh session that has seen only the diff, this goal and `facts/M6F-semgrep-many-core.md`.

**Budget:** 3 passes. **Branch:** `peakskill/m6f-semgrep-many-core`, from `main` at `d564381` or later. **Estimate:** 1 builder day.

**Read first:**
- `src/svalinn/rules/semgrep_runner.py` and `src/svalinn/rules/tools.py` (`run_tool`, `clean_env`, `safe_arg`)
- `src/svalinn/engine.py` around `run_semgrep` (two calls: the repository, then `_aux_python` files in a temp dir; the marker detail is cut to 300 characters)
- `src/svalinn/container.py` (`Limits`, `run_args`)
- `docs/peakskill/facts/M0.4-results.md` (Semgrep) and `facts/M5B-semgrep-diff.md`
- `scripts/eval_incomplete.py` (how the 90-repo runs work)

## Facts measured on Suchit's PC (2026-12-31)

Host: Linux with Docker Desktop. `docker info` reports 24 CPUs and 7,929,200,640 bytes of memory. The image is `svalinn-scanner:dev` built from `main` after M6-C (Python 3.13, Debian 13, Semgrep 1.185.0).

| What was run | Result |
|---|---|
| `scan --label py313` on the 90 repos | 68/90 INCOMPLETE. 67 repos have the marker `semgrep exited 2`; in the `final` run that cause hit 1 repo. Python parse failures fell from 6 repos to 2, as M6-C expected |
| `svalinn scan .eval-cache/416rehman__DeepZero` | INCOMPLETE, `semgrep: TOOL_ERROR`, every time. This repo was complete in `final` |
| Semgrep run by hand in the same image on that repo (directory target, no `--json`) | exit 0, with the default worker count and with `--jobs 4` |
| The same, with Svalinn's container flags (`--pids-limit 512`, `--memory 4352m`, the `noexec` 256 MiB `/tmp`, the invoking uid, `--cap-drop ALL`, `no-new-privileges`) | exit 0 with 24 workers, with 4 workers, and without the process cap |
| `svalinn scan examples/quickstart-app` | complete (R03 LIKELY_FAILURE) |
| CI `bench-static` with this image (2–4 CPUs) | green |

**Two things changed between `final` and `py313`, and the measurements so far can't separate them:** the image (Python 3.11 to 3.13, Debian 12 to 13) and the host (WSL2 then, 24-CPU Docker Desktop now).

**Not yet tried:** Svalinn's exact call (each `.py` file by name, `--json --quiet --disable-nosem`, the clean environment). Svalinn drops Semgrep's stderr (`run_tool` keeps `_stderr` unused), so the real error message has never been seen.

## Steps

### Part A: make the failure readable (ships whatever the cause)

1. `run_tool` keeps stderr, capped the same way as stdout. On a non-zero exit, unusable JSON or a JSON `errors` entry, the `ToolFailure` detail adds a short excerpt: the last lines of stderr, and each JSON error's `type` and message. Cap it (about 1 KiB), escape control characters and ANSI sequences with the existing `escape` helpers, and show paths only as repository-relative. Raise the 300-character cut in `engine.py` to fit it, with a fixed cap.
2. The excerpt is for people reading the report. **No status, exit code or gate decision may depend on it.** A non-zero exit stays INCOMPLETE.
3. Tests: the excerpt appears; it is cut at the cap; control characters and ANSI codes are escaped; nothing from the host environment appears in it. Add a meta-test that fails when the excerpt is removed.

### Part B: find the cause (on Suchit's PC)

4. With Part A in the image, run `svalinn scan` on `416rehman__DeepZero` and record the excerpt.
5. Separate the image from the host. Scan the same repo with the released v0.1.0 image (`ghcr.io/suchitchopade3110-arch/svalinn-scanner@sha256:ab2cc260e88ef1ba39d1fc16be0c71e8a7cdb007cd6f5fe630b9c7b0dab43e5f`, Python 3.11, same Semgrep version) on the same PC:
   - fails there too: the **host** is the cause;
   - works there: the **image** is the cause.
6. Bisect the remaining differences between Svalinn's call and the hand-run call that works. Change one at a time, and record each result in the facts file:
   - (a) files passed by name, including the 43 that Semgrep's default ignore list skips in this repo, with the `./` prefix, in batches of up to 200;
   - (b) `--json --quiet --disable-nosem`;
   - (c) `clean_env`: a new empty `HOME` under the `noexec` `/tmp`, `LANG=C.UTF-8`, no `SSL_CERT_*` unless the image sets them;
   - (d) the engine's own memory in the same container while Semgrep runs;
   - (e) the visible CPU count. `--cpuset-cpus 0-3` changes what the container sees; `--cpus` does not;
   - (f) the second, `_aux_python` call.

### Part C: fix it

7. Fix the **cause**, not the symptom. Each of these is a **stop**; bring back the options:
   - retrying Semgrep (a retry hides errors, and its result can differ by machine);
   - ignoring exit code 2, or any non-zero exit;
   - dropping files from the explicit list, or passing a directory;
   - changing the rules, `--disable-nosem`, the per-rule timeout or `--max-memory`;
   - raising a container limit (`container.py`) without a benchmark behind it (that file's own rule).
8. If the fix is a worker count, it is **one constant in code** (`--jobs N`), the same on every host, so results and resource use don't depend on the host's CPU count. Choose N from measurements: `make bench-static` wall time in CI, and the 90-repo scan time on Suchit's PC. Record them.
9. Add a regression test that fails on `main`. If the trigger only exists on a many-core host, CI can't reproduce it. Then add: (a) a unit test pinning the argument or setting that fixes it; (b) its meta-test; (c) the manual reproduction, written in the facts file with the commands and output.

## Done when

1. `svalinn scan .eval-cache/416rehman__DeepZero` is complete on Suchit's PC. Repeated three times, the evidence is byte-identical.
2. On Suchit's PC, a 90-repo run of the branch (label `m6f-check`, **not committed**) has no more Semgrep markers than `final` (1 repo). Every remaining Semgrep marker shows a readable excerpt.
3. The cause is named in `docs/peakskill/facts/M6F-semgrep-many-core.md`, with the bisect table and the commands used.
4. `SVALINN_REQUIRE_TOOLS=1 make check`, `make meta`, `make image-test`, `make bench-static` and CI are green.
5. DECISIONS, PROGRESS, TASKS and CHANGELOG entries exist ("Fixed: Semgrep failed on hosts with many CPUs").

## What comes after (lead's order, DECISIONS 2027-01-01)

1. This PR merges first.
2. Suchit deletes `eval/incomplete/py313` and runs `py313` again on `main`, which now includes this fix. Its report is compared with `final`, as M6-C planned. The Semgrep marker count must not rise above `final`'s; any other change is attributed to Python 3.13.
3. PR #29 (M6-E) merges `main`, then records `semgrep-advisories` against `py313`.
4. M6-D records `lockcap` against `semgrep-advisories`.

## Out of scope

- The Semgrep version (that is M6-E, PR #29). If that branch's Semgrep is needed to test, say so. Don't fold it into this PR.
- Windows (supported only through WSL2).
- Bandit, unless the bisect shows the same cause there. Then the same fix applies, in this PR.
