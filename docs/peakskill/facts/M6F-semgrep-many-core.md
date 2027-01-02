# M6-F: Semgrep fails on a many-core host

Measured 2027-01-01 in a cloud container: 4 CPUs, 15.7 GiB, Linux 6.18, Python 3.13, Semgrep 1.185.0 (`.tools/`). **Not measured on a many-core host** (Suchit's PC, 24 CPUs): see "Open".

## Cause

`engine.scan` sets `RLIMIT_AS` to 10 GiB (`_limit_memory`), and Semgrep inherits it. Semgrep's default worker count is the logical CPU count scaled by 0.85 (`semgrep scan --help`): 3 on 4 CPUs, about 20 on 24. Each worker reserves about 1 GiB of address space, so from about 10 workers Semgrep exits 2 with `SemgrepError: ... the engine was killed`. Resident memory stays under 0.3 GiB, so neither the container's `--memory` nor the host's RAM is involved.

It fits the facts of 2026-12-31: a hand-run Semgrep had no `RLIMIT_AS` (24 workers, exit 0); the quickstart app has few files and CI has few CPUs, so both pass. The Python 3.13 image is not needed to get the failure.

## Measurements

Svalinn's `semgrep_argv` on 200 `.py` files copied from installed packages, `--jobs` added, peak `VmPeak` read from `/proc`:

| `--jobs` | No limit: exit, VmPeak | 10 GiB limit: exit, VmPeak |
|---|---|---|
| 1 | 0, 2.62 GiB | 0, 2.62 GiB |
| 2 | 0, 3.69 GiB | 0, 3.68 GiB |
| 4 | 0, 5.81 GiB | 0, 5.83 GiB |
| 6 | | 0, 7.91 GiB |
| 8 | 0, 10.03 GiB | 0, 9.98 GiB |
| 10, 12, 14 | 12: 0, 14.36 GiB | 2 |
| 16 | 0, 18.43 GiB | 2 |
| 24 | 0, 25.98 GiB | 2 |

With 3 files, `--jobs` 4 to 48 all exit 0 under the limit (peak 4.6 GiB).

The 200 largest installed `.py` files under 2 MB, same limit: 1 worker 17.1 s / 2.65 GiB, 2 10.7 s / 3.66, 3 9.7 s / 4.74, 4 12.1 s / 5.84, 6 27.2 s / 7.99, 8 28.1 s / 9.98.

## Choosing `JOBS`

Median of 3 runs of `run_semgrep` on 1,000 files under the limit; CPUs restricted with `taskset`:

| CPUs | 1 | 2 | 3 | 4 | 6 |
|---|---|---|---|---|---|
| 4 | 17.6 s | 15.2 s | 14.1 s | 16.5 s | 24.1 s |
| 2 | 16.9 s | 18.6 s | 34.7 s | 36.9 s | 41.3 s |

**`JOBS = 2`**: within 8% of the best time on 4 CPUs and 10% on 2, with 6.3 GiB of headroom. Three is best on 4 CPUs but doubles the time on 2.

## Bisect list from the goal

| Difference | Result |
|---|---|
| (a) files by name, (b) `--json --quiet --disable-nosem`, (c) `clean_env` | Present in every run above; with `--jobs` ≤ 8 they exit 0, so they are not sufficient for the failure |
| (d) engine memory | Irrelevant: `RLIMIT_AS` is per process |
| (e) visible CPU count | The cause, through the default worker count |
| (f) the `_aux_python` call | Same argument list, so the same fix applies |
| not listed: `RLIMIT_AS` | Required for the failure |
| not run: `--timeout`, `--max-memory`, the container flags | Not needed to reproduce |

## Manual reproduction

On any Linux machine with `make install` done, in a directory of a few hundred `.py` files:

```bash
(ulimit -v 10485760; SEMGREP_ENABLE_VERSION_CHECK=0 /path/to/Savlinn/.tools/bin/semgrep scan --json --quiet --metrics=off --disable-version-check --jobs 24 --config /path/to/Savlinn/src/svalinn/rules/semgrep/s3-llm-output-to-sink.yaml ./*.py; echo "exit=$?")
```

Expected: `exit=2`, with `the engine was killed` in the JSON errors. With `--jobs 2`: `exit=0`.

An `LD_PRELOAD` shim reporting 24 CPUs was tried to fail the whole engine on `main`. Semgrep's worker count did not change under it, so that run showed nothing.

## The excerpt masks host details

Elapsed times (`[N.N]`) and host counts (CPUs, cores, domains, workers, jobs, `-j N`) are replaced after redaction, so the same failure reads the same on every host. The numbers above are measurements, not excerpt text.

## Open (needs Suchit's PC)

- `416rehman__DeepZero` complete, three byte-identical evidence files (done-when 1).
- 90-repo `m6f-check` run with no more Semgrep markers than `final` (done-when 2). Its wall time is the second input to the choice of `JOBS`.
- The v0.1.0 image on that PC (step 5). The cause above predicts it fails there too.
- Fewer than two CPUs: not measured.
