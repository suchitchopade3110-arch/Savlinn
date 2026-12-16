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

## 3. Decision 2 applied: stop (2026-12-16, first pass)

Goal decision 2: if no Semgrep release allows the fixed versions, stop and bring back the options.
Nothing was locked or built in that pass. The options, each with its cost, and the recommendation
(a1, fallback b1) are in the PR description of that pass and in DECISIONS 2026-12-16.

Facts that bore on the options (read from Semgrep 1.189.0's wheel, not measured then):

- `mcp` is imported by Semgrep's own `semgrep mcp` command; `wcmatch` is called in one place,
  `semgrep/target_manager.py:1004`, `glob.globmatch(...)`, to apply a rule's `paths: include/exclude`.
- `wcmatch 11.2` needs Python >= 3.11 and `bracex >= 3.2`; `mcp 1.30.0` and `wcmatch 11.2` are MIT.

## 4. Resolution (Suchit, 2026-12-16)

Suchit chose (a1), Semgrep 1.189.0 plus the override `mcp>=1.30.0`, `wcmatch>=11.2`, on three
conditions, and said that if any fails the fallback is (b1) with the six exceptions written for
approval. The outcome is in `M6E-advisories-after.md`: conditions 1 (same files scanned) and 3 (same
results, N10) held; **condition 2 failed** (a real scan imports `mcp`), so (b1) is what this branch
ships. Chosen version: **Semgrep 1.189.0**, the newest release, with Semgrep's own declared closure
(it fixes the two OpenTelemetry advisories); `mcp 1.29.0` and `wcmatch 8.5.2` stay, with six
exceptions proposed and not yet approved.
