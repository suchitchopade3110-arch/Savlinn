# M6-E: advisories before the change, and why the version pick stopped

Date: 2026-12-16. Branch `peakskill/m6e-tool-advisories` from `main` at `f5874c1`. Method: goal steps 1 and 2.

## 1. Re-audit of `main` (step 1)

```
$ pip-audit -r docker/requirements-tools.lock --disable-pip --require-hashes     # pip-audit 2.10.1
Found 8 known vulnerabilities in 3 packages
mcp               1.29.0  CVE-2026-59951   fix 1.30.0, 2.2.0
mcp               1.29.0  CVE-2026-116685  fix 1.30.0, 2.2.0
mcp               1.29.0  CVE-2026-116684  fix 1.30.0, 2.2.0
mcp               1.29.0  CVE-2026-116686  fix 1.30.0, 2.2.0
mcp               1.29.0  CVE-2026-115563  fix 1.30.0, 2.2.0
opentelemetry-api 1.37.0  CVE-2026-114603  fix 1.45.1
opentelemetry-api 1.37.0  CVE-2026-126360  fix 1.45.2
wcmatch           8.5.2   CVE-2026-132276  fix 11.2

$ pip-audit -r docker/requirements-runtime.lock --disable-pip --require-hashes
No known vulnerabilities found
```

The list is identical to the goal's table. Bandit 1.9.4 and its closure report nothing.

## 2. Candidate Semgrep releases (step 2)

Declared `Requires-Dist` from the PyPI JSON of each release (queried 2026-12-16). 1.189.0 is the newest release. Nothing is yanked.

| Semgrep | `mcp` | `opentelemetry-api` / `-sdk` / `-exporter-otlp-proto-http` | `wcmatch` | Allows `mcp >= 1.30.0`, `otel >= 1.45.2`, `wcmatch >= 11.2`? |
|---|---|---|---|---|
| 1.185.0 (pinned) | `==1.29.0` | `~=1.37.0` | `~=8.3` | no, no, no |
| 1.186.0 | `==1.29.0` | `~=1.37.0` | `~=8.3` | no, no, no |
| 1.187.0 | `==1.29.0` | `~=1.37.0` | `~=8.3` | no, no, no |
| 1.188.0 | `==1.29.0` | `~=1.45.2` | `~=8.3` | **no**, yes, **no** |
| 1.189.0 | `==1.29.0` | `~=1.45.2` | `~=8.3` | **no**, yes, **no** |

`mcp==1.29.0` is an exact pin. `wcmatch~=8.3` means `>=8.3,<9`, so it excludes 11.2. No release allows the fixed `mcp` or `wcmatch`.

Confirmed by resolution (`uv pip compile --universal --generate-hashes --python-version 3.13`, Semgrep and Bandit 1.9.4 only):

- Semgrep 1.188.0 and 1.189.0 resolve to `mcp==1.29.0`, `wcmatch==8.5.2`, `opentelemetry-api==1.45.3`. pip-audit on both: 6 advisories left (5 `mcp`, 1 `wcmatch`). The two OpenTelemetry advisories are gone.
- `semgrep==1.189.0` with `mcp>=1.30.0` and `wcmatch>=11.2` added: `No solution found` ("semgrep>=1.189.0 depends on wcmatch>=8.3,<9.dev0").

## 3. Decision 2 applies: stop

Goal decision 2: if no Semgrep release allows the fixed versions, stop and bring back the options. Nothing was locked, built or changed beyond this file and the state files.

### Facts that bear on the options

- `mcp` is imported only by Semgrep's own `semgrep mcp` subcommand (`semgrep/commands/mcp.py`, `semgrep/mcp/*`). The runner calls `semgrep scan` with an explicit file list. In this image `mcp` is installed but is not imported by a scan.
- `wcmatch` is used in one place: `semgrep/target_manager.py:1004`, `glob.globmatch(path, pattern, flags=glob.GLOBSTAR | glob.DOTGLOB)`, for path-include patterns. Svalinn passes an explicit file list and its own rules, so this path is exercised only lightly. That is a reading of the code, not a measurement.
- `wcmatch 11.2` needs Python >= 3.11 and `bracex >= 3.2` (new floor; the lock has an older `bracex`). The image is Python 3.13, so the interpreter is fine. `mcp 1.30.0` is MIT, `wcmatch 11.2` is MIT: no licence change expected for N10. Not yet run through `make policy-check`.
- Fixed `mcp` also fixes `mcp 2.2.0`, a major version Semgrep's `==1.29.0` pin certainly does not cover. 1.30.0 is the conservative target.

### Options (each with its cost)

| | Option | Cost / risk |
|---|---|---|
| (a1) | Bump to **Semgrep 1.189.0** (fixes the 2 OpenTelemetry advisories) and override `mcp>=1.30.0` and `wcmatch>=11.2` with a constraints file, installed against Semgrep's declared ranges | Closes all 8. The install violates Semgrep's own metadata (`pip check` would be expected to report the conflict; not run; `--no-deps` is barred by decision 3, so the override must come through the resolver or an override file). Acceptable only if Semgrep's test of our rules, `make bench-static` and the 90-repo run show no change. `wcmatch` 8 to 11 is three majors on the path-matching code. |
| (a2) | Keep **1.185.0** and apply the same override for all three packages | Same override risk, and no OpenTelemetry fix from upstream. Strictly worse than a1 except for a smaller diff. |
| (b1) | Bump to **1.189.0** (closes the 2 OpenTelemetry advisories properly) and record the 6 remaining advisories as not reachable, per CVE, in `ADVISORY-EXCEPTIONS.md` | Gate runs with 6 `--ignore-vuln` entries and a 90-day review-by date. Needs Suchit's acceptance. The v0.1.1 claim becomes "no *unreviewed* advisories", not "none". A user's own scanner still flags 6. |
| (b2) | Keep **1.185.0** and record all 8 as not reachable | Smallest change. 8 exceptions. Weakest message for a security tool. |
| (c) | Wait for a Semgrep release that moves `mcp` and `wcmatch` | Zero risk to behaviour. F1 stays open on the shipped image for an unknown time. |
| (d) | Not in the goal, noted only: remove `mcp` from the image by building without Semgrep's `mcp` extra | Not possible: `mcp` is a hard `Requires-Dist`, not an extra, and `--no-deps` is barred. Listed so the option is not rediscovered. |

Recommendation: **(a1) for the measured run, with (b1) as the fallback.** Reason: it is the only route that gets to zero advisories, the `mcp` code path is not on the scan path, and the `wcmatch` path is one glob call that the existing bench and the 90-repo run can check. The override is the part that needs Suchit's yes, because the goal says not to choose it. If Suchit declines the override, take (b1) and review each `mcp` and `wcmatch` CVE text for reachability before accepting it.

Nothing else was built. The pip-audit gate (goal step 5) does not depend on this choice and can go ahead once the choice is made; with (b1) it would carry the 6 documented ignores.
