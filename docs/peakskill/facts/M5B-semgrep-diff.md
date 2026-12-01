# M5-B: what changed with Semgrep 1.183.0 → 1.185.0 (J4)

Written by the builder from `eval/incomplete/semgrep-only/report.json` (made by
`python scripts/eval_incomplete.py scan --label semgrep-only` and `... report --label semgrep-only`).

## Method

The 90 repositories of the M4 held-out corpus were scanned once each at their pinned commits in the
hardened scanner image built from this branch with **only** the dependency bump applied (Semgrep
1.185.0, the other lock entries unchanged except `structlog`, a new transitive dependency of
Semgrep; engine code otherwise identical to the frozen M4 engine). The findings were compared with
the M4 scans of the same repositories (`eval/scans/evidence/`, Semgrep 1.183.0, the frozen engine).
A finding is identified by rule, path, line, polarity, severity and message; detector rows are
compared separately and are not findings.

## Result

| | M4 scans (Semgrep 1.183.0) | Bump only (Semgrep 1.185.0) |
|---|---|---|
| Repositories scanned | 90 | 90 |
| Non-detector records (all rules) | 6525 | 6525 |
| Records present in one set and not the other | 0 | 0 |
| S3 records (the only rule that uses Semgrep) | n/a | 1 |
| INCOMPLETE repositories | 23 | 23 |

**No finding changed**, for any rule. The expectation was S3-only differences; there were none, and
S3 itself produced a single record on this corpus, so the comparison says little about S3 in
particular. The same pair of versions was also run through `make bench-static` on four pinned public
repositories (scrapy, langchain, llama_index, transformers): finding counts are identical to the
M4-era run (17, 16, 83, 6000) and `docs/peakskill/facts/M3-bench-static.md` was regenerated with
the new engine summary lines.

## Other checks with the bump

* `make bench`: **BENCH OK** with LangChain 1.5.0, langchain-core 1.8.0, langgraph 1.2.20,
  langchain-openai 1.7.4, openai 3.49.0, fastapi 0.162.5 (the Dependabot PR #11 versions).
* `make image-test` (image built with Semgrep 1.185.0): 126 passed, 1 skipped (the skip is the
  root-host case documented in the test).
* LangChain 1.5.0 and langchain-core 1.8.0 require Python 3.11, so the `probe-tests` dependency
  group keeps the earlier LangChain trio on Python 3.10 (`pyproject.toml`, environment markers):
  `svalinn-probe` still supports Python 3.10 and the `py3.10` CI job still installs.
