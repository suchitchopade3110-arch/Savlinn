# M6-D: memory and time for lock files at the cap

**Host Python 3.13.18 (x86_64, 7 GiB), not in the image.** The in-image measurement is **Untested**: Docker Hub and gcr.io are blocked where this was built. The image runs Debian 13's `python3.13`, a different build, so its numbers can differ.

Method: `docs/peakskill/spikes/m6d_lockcap_bench.py`. Each case is a repository with one lock file just under the size and a one-line Python file, scanned by `svalinn.engine.scan` with production limits (10 GiB `RLIMIT_AS`; Semgrep and Bandit not run, they read no lock file), one process per case. Memory is the process's peak RSS (`ru_maxrss`, baseline included); time is the whole scan. The runs used `ulimit -v 5000000`.

```
python docs/peakskill/spikes/m6d_lockcap_bench.py all 4     # likewise 2 and 8
```

## Result

The goal's rule: it fits if peak memory stays under 1 GiB; if not, lower the cap.

* **8 MiB does not fit.** Distinct two-part table headers (`[kN.a]`), an ordinary "many small tables" file, reach 1,475 MiB.
* **4 MiB fits real lock files and one- and two-part table headers.** `[[package]]` files as `uv.lock` and `poetry.lock` are written, and `Pipfile.lock` JSON, are well under 1 GiB; the largest of the one- and two-part shapes is 763 MiB (`[kN.a]`). agentcore's `uv.lock` (2,474,210 bytes) is under the cap.
* **Hostile many-part headers do not fit.** At 4 MiB, distinct 8-part headers reach 1,465 MiB and 64-part headers 2,021 MiB (765 and 1,030 MiB at 2 MiB). About 2 GiB is below the container's 4,352 MiB, so such a file is parsed. That memory is still held while Semgrep runs (up to 2,000 MiB) beside the 256 MiB tmpfs, so the scan may be killed then (exit 137); it ends INCOMPLETE, never a pass.
* **Dotted keys go further, at today's cap too.** At **2 MiB**, 1,000-part dotted keys reach 4,367 MiB and 1,000-part headers 1,075 MiB, in any `.toml` file, `pyproject.toml` included. A scan that exceeds the container limit is killed (exit 137) and reported INCOMPLETE with a named reason (`container.py`, existing test `test_oom_exit_137_is_incomplete_and_names_the_memory_cap`), never a pass. Not measured in the image.
* **Lead decision (2027-01-02): keep 4 MiB.** It departs from a strict reading of goal decision 4 ("lower the cap"), because hostile shapes already exceed 1 GiB on `main` through dotted keys. Suchit can overturn it before merge. Follow-up goal: M6-G (DECISIONS).
* Time: at most 14.1 s at 4 MiB for the cases that finished.
* JSON: at most 240 MiB at 4 MiB and 446 MiB at 8 MiB.

## Numbers (peak RSS, wall time)

| Case | Shape | 2 MiB (today) | 4 MiB (shipped) | 8 MiB (goal) |
|---|---|---|---|---|
| `toml-real-packages` | `[[package]]` entries, as a real lock file | 70 MiB, 0.4 s | 106 MiB, 1.3 s | 177 MiB, 2.5 s |
| `toml-array-tables` | `[[a]]` repeated (many small tables) | 87 MiB, 1.0 s | 139 MiB, 2.1 s | 245 MiB, 4.1 s |
| `toml-distinct-tables` | distinct `[tN]` (many small tables) | 256 MiB, 1.5 s | 461 MiB, 3.4 s | 879 MiB, 6.3 s |
| `toml-two-part-tables` | distinct `[kN.a]` (many small tables) | 407 MiB, 2.2 s | 763 MiB, 4.7 s | 1475 MiB, 9.9 s |
| `toml-many-keys` | distinct `kN=1` | 82 MiB, 1.3 s | 129 MiB, 2.1 s | 223 MiB, 3.0 s |
| `toml-two-part-keys` | distinct `kN.a=1` | 139 MiB, 1.1 s | 242 MiB, 2.2 s | 463 MiB, 4.3 s |
| `toml-empty-arrays` | one array of `[]` | 94 MiB, 1.0 s | 154 MiB, 2.3 s | 274 MiB, 3.1 s |
| `toml-inline-tables` | one array of `{a={}}` | 121 MiB, 1.2 s | 210 MiB, 2.7 s | 385 MiB, 3.8 s |
| `toml-deep-in-limit` | arrays nested 60 deep, repeated | 141 MiB, 0.9 s | 248 MiB, 2.2 s | 462 MiB, 4.2 s |
| `toml-long-string` | one long string | 48 MiB, 0.2 s | 62 MiB, 0.4 s | 90 MiB, 0.9 s |
| `toml-wide-unicode` | one long string with an astral character (4 bytes per char in memory) | 74 MiB, 0.2 s | 114 MiB, 0.4 s | 194 MiB, 0.8 s |
| `toml-short-lines` | short comment lines | 59 MiB, 0.2 s | 83 MiB, 0.4 s | 132 MiB, 0.8 s |
| `toml-8-part-headers` | distinct headers of 8 dotted parts | 765 MiB, 6.1 s | 1465 MiB, 9.9 s | 2860 MiB, 19.4 s |
| `toml-64-part-headers` | distinct headers of 64 dotted parts | 1030 MiB, 4.8 s | 2021 MiB, 9.0 s | 4002 MiB, 21.0 s |
| `toml-dotted-headers` | distinct headers of 1,000 dotted parts | 1075 MiB, 8.6 s | 2117 MiB, 14.1 s | 4201 MiB, 34.2 s |
| `toml-dotted-keys` | distinct keys of 1,000 dotted parts | 4367 MiB, 12.3 s | MemoryError (5,000 MB address-space limit) | MemoryError (5,000 MB address-space limit) |
| `toml-one-huge-key` | one key of millions of parts | 53 MiB, 0.1 s | 71 MiB, 0.2 s | 108 MiB, 0.5 s |
| `json-many-objects` | `{"a":{}}` repeated | 101 MiB, 0.2 s | 168 MiB, 0.6 s | 295 MiB, 1.1 s |
| `json-empty-arrays` | `[]` repeated | 90 MiB, 0.3 s | 146 MiB, 0.5 s | 258 MiB, 1.3 s |
| `json-many-keys` | distinct keys, empty objects | 85 MiB, 0.3 s | 127 MiB, 0.5 s | 219 MiB, 1.3 s |
| `json-deep-in-limit` | arrays nested 60 deep, repeated | 137 MiB, 0.5 s | 240 MiB, 1.3 s | 446 MiB, 2.6 s |
| `json-long-string` | long strings | 44 MiB, 0.1 s | 54 MiB, 0.5 s | 67 MiB, 0.6 s |
| `json-short-lines` | one number per line | 80 MiB, 0.2 s | 127 MiB, 0.5 s | 220 MiB, 1.0 s |

`toml-one-huge-key` is refused by `tomllib`'s limit of 1,000 key parts (a `ParseLimit`, so INCOMPLETE).

## A Python without `tomllib`'s key-part limit

The host's 3.13.18 has `tomllib._parser.MAX_KEY_PARTS = 1000`. **Unverified:** whether the image's Debian build has it. With the limit lifted in the script (`toml-one-huge-key MiB nokeylimit`), one dotted key costs quadratic memory: 0.02 MiB used 457 MiB, 0.04 MiB used 1,720 MiB, 0.08 MiB ran out of memory. This does not depend on the cap.

## Total budgets

Unchanged. Lock files count against the walker's `max_total_bytes` (512 MiB), as before. They do not count against the 32 MiB configuration budget or the 16 MiB Python budget: their suffix is `.lock`.
