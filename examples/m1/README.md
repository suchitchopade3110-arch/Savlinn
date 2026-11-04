# M1 example: hand-written evidence in, verifiable report and exit code out

This directory exercises the M1 core engine without any probe or static scanner (those are
M2 and M3). The register is the M1 stub (`tests/fixtures/register/stub.yaml`: neutral
placeholder titles, no weights), so titles read "Risk R07".

| File | What it holds |
|---|---|
| `evidence.json` | Six records: a system-prompt canary leak (R07, FAILURE_OBSERVED), an unpinned MCP server (R14, LIKELY_FAILURE), the app's approval gate declining two forbidden tool calls (R12, ENFORCEMENT_OBSERVED on both sub-controls), an `eval()` finding from an older commit (R05, STALE), and a detector that found agent tools (R11) |
| `svalinn.yaml` | An N/A claim for R11, which the detector evidence contradicts |
| `baseline-evidence.json` | An earlier run without the R07 leak |

Run from the repository root after `make install`. Each command's expected exit code is in
its comment (`tests/cli/test_examples.py` runs these exact lines and checks them).

```bash
# 1. Baseline from the earlier run: only a LIKELY_FAILURE, nothing gating.
svalinn report --evidence examples/m1/baseline-evidence.json --register tests/fixtures/register/stub.yaml --out out/m1/base  # exit 0

# 2. Current run. Evidence spans two commits, so name the commit; the R05 record becomes STALE.
#    Gate fails: new verified error finding (R07 leak) and a contradicted N/A claim (R11).
svalinn report --evidence examples/m1/evidence.json --config examples/m1/svalinn.yaml --register tests/fixtures/register/stub.yaml --commit 4f1c2a9e7b3d5f60812a4c6e8b0d2f4a6c8e0b1d --allow-sha-mismatch --out out/m1/current --summary out/m1/summary.md  # exit 1

# 3. The report's stamp and canonical form check out.
svalinn verify out/m1/current/report.json  # exit 0

# 4. Against the earlier baseline: the R07 leak is new, and the contradiction always fails.
svalinn diff --baseline out/m1/base/report.json out/m1/current/report.json  # exit 1

# 5. Same evidence without the N/A claim, then a re-run compared with its own baseline:
#    the R07 finding is already known, so nothing new fails the gate.
svalinn report --evidence examples/m1/evidence.json --register tests/fixtures/register/stub.yaml --commit 4f1c2a9e7b3d5f60812a4c6e8b0d2f4a6c8e0b1d --allow-sha-mismatch --out out/m1/no-claim  # exit 1
svalinn diff --baseline out/m1/no-claim/baseline.json out/m1/no-claim/report.json  # exit 0

# 6. Without --commit / --allow-sha-mismatch, mixing commits is refused (usage error).
svalinn report --evidence examples/m1/evidence.json --register tests/fixtures/register/stub.yaml --out out/m1/refused  # exit 2

# 7. A one-byte edit makes verify fail.
sed 's/"R07"/"R08"/' out/m1/current/report.json > out/m1/tampered.json && svalinn verify out/m1/tampered.json  # exit 1

# 8. `scan` is not built yet (M3) and fails closed; `probe` (M2-B) needs a target file.
svalinn scan  # exit 3
svalinn probe  # exit 2
```

What to look at:

- `out/m1/current/report.json`: the canonical report (source of truth), with every
  evidence record (redacted at capture), all 37 rows, findings, summary, gate and stamp.
- `out/m1/current/report.sarif`: SARIF 2.1.0, one result per failing or likely-failing
  sub-control.
- `out/m1/current/baseline.json`: the fingerprints a later run is compared with.
- `out/m1/summary.md`: the Markdown job summary.
- The terminal table shows only assessed rows; add `--all` for all 37.
