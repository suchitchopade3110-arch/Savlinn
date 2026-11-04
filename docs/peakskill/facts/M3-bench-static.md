# M3 static-scan benchmark (N5, M3.9)

Written by `make bench-static` (`scripts/bench_static.py`). Repositories are fetched at pinned commits into `.bench-cache/` and are never vendored. **They are the benchmark corpus: M4's held-out corpus must be disjoint from them.**

## Machine

- date: 2026-11-04 15:11 UTC
- cpu: Intel(R) Xeon(R) Processor @ 2.10GHz
- cores: 4
- memory: 16091 MiB
- kernel: 6.18.44-fc-v233
- docker: 29.9.2 (linux/amd64)
- image: sha256:78d34cf2d9f361efe40782498ffc86bb9d690cb47db322467f9bef9e0dd4b3b7
- python (host): 3.13.18
- container limits: memory = memory-swap = 4352 MiB (tmpfs 256 MiB + working set 4096 MiB), pids 512, timeout 2100 s; engine budgets: Python 16 MiB, `RLIMIT_AS` 10 GiB

## Results

| Repo | Commit | Role | Python LOC | Python MiB | Wall time | Gate | Findings | Peak memory (engine / sampled) | Budget verdict |
|---|---|---|---|---|---|---|---|---|---|
| [scrapy](https://github.com/scrapy/scrapy) | `596523da9120` | speed | 109,922 | 3.7 | 32 s | complete | 17 | engine 184 MiB, largest tool 183 MiB / 336 MiB | within (3.7 of 16 MiB Python budget) |
| [langchain](https://github.com/langchain-ai/langchain) | `aa2528fb980a` | budget | 425,696 | 14.1 | 126 s | complete | 16 | engine 581 MiB, largest tool 581 MiB / 759 MiB | within (14.1 of 16 MiB Python budget) |

## Targets

- N5 speed: scrapy (109,922 LOC) in 32 s on 4 cores: **MET** (limit 300 s)
- M3.9 budgets: langchain: under the 16 MiB Python budget and the 10 GiB `RLIMIT_AS` (no cap marker, no memory failure)

## Markers (every cap-hit INCOMPLETE marker names its cap and value)

- none

## Engine summary lines

- scrapy: `scanned 578 files; 11 findings; 0 incomplete markers; pinned tools {'semgrep': '1.183.0', 'bandit': '1.9.4'}; python source 3891645 of 16777216 bytes; peak memory engine 184 MiB, largest tool 183 MiB`
- langchain: `scanned 3067 files; 10 findings; 0 incomplete markers; pinned tools {'semgrep': '1.183.0', 'bandit': '1.9.4'}; python source 14762171 of 16777216 bytes; peak memory engine 581 MiB, largest tool 581 MiB`
