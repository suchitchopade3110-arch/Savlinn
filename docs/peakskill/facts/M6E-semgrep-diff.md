# M6-E: what changed with Semgrep 1.185.0 to 1.189.0 (same method as `M5B-semgrep-diff.md`)

Status: **part 1 (the builder's measurement) done; part 2 (the 90-repository run `semgrep-advisories`
against `py313`) is Suchit's and is not run.** The change under test is (b1): Semgrep 1.189.0 with
Semgrep's own declared closure (OpenTelemetry 1.45.3; `mcp` 1.29.0 and `wcmatch` 8.5.2 unchanged).

## Part 1: which files Semgrep scanned (Suchit's condition 1)

`python scripts/semgrep_scanned_paths.py --baseline svalinn-scanner:main --candidate
svalinn-scanner:dev --fixtures --bench --dir <planted>`. Inside each image it runs Svalinn's walker
for the file list and the runner's own `semgrep_argv` and `run_tool` (batches of 200, the same
flags, clean environment), under the scan container's flags (`--network none`, read-only, all
capabilities dropped), and reads Semgrep's `paths.scanned`, `errors` and `results`. `main` image
`sha256:bd53804...`, candidate `sha256:8e73669...`. Full output: `M6E-scanned-paths.json`.

| Repository | Python files given | scanned (1.185.0) | scanned (1.189.0) | same list | S3 findings | list sha256 (first 12) |
|---|---|---|---|---|---|---|
| fixture:bandit_hostile | 1 | 1 | 1 | yes | 0 | `568470d013cd` |
| fixture:bandit_ours | 0 | 0 | 0 | yes | 0 | `e3b0c44298fc` |
| fixture:semgrep_hostile | 5 | 5 | 5 | yes | 0 | `80c4d26f2f63` |
| fixture:semgrep_rules | 0 | 0 | 0 | yes | 0 | `e3b0c44298fc` |
| fixture:bench | 7 | 7 | 7 | yes | 0 | `39925766e301` |
| fixture:examples | 1 | 1 | 1 | yes | 0 | `91530f8e96da` |
| bench:scrapy | 541 | 541 | 541 | yes | 0 | `ed763b197986` |
| bench:langchain | 2649 | 2649 | 2649 | yes | 0 | `9e636d5ecfde` |
| bench:llama_index | 3215 | 3215 | 3215 | yes | 0 | `50fc570473c8` |
| bench:transformers | 5036 | 5036 | 5036 | yes | 0 | `c549f3a72e4a` |
| bench:flask | 83 | 83 | 83 | yes | 0 | `6b7535d7249f` |
| dir:planted | 1 | 1 | 1 | yes | 7 | `38069a2806b8` |

Result: **12 repositories, 11,539 Python files: every file given was scanned by both versions, the
lists are identical, no Semgrep error in either, no difference in findings.** The bench repositories
are the `bench-static` ones at their pinned commits. Their S3 finding count is 0 in both; the
non-zero case is a planted directory with seven tainted model-output flows and three sanitised ones
(both versions: the same 7). "bandit_ours" and "semgrep_rules" hold no Python file, so they compare
nothing; the script says so and refuses a run where every repository is empty.

The whole-engine numbers (all rules, not only S3) are in `M6E-advisories-after.md` §4: `bench-static`
equals the recorded 1.185.0 run for files, findings, markers and Python bytes.

What this does **not** show: that the recorded INCOMPLETE rate of the 90-repository corpus is
unchanged (part 2), and anything about repositories outside this list.

## Part 2: the 90-repository run (Suchit, WSL2 with Docker Desktop)

Prerequisites: `eval/incomplete/py313/` on `main` (the M6-C run), then on this branch:

```bash
python scripts/eval_incomplete.py scan --label semgrep-advisories
python scripts/eval_incomplete.py report --label semgrep-advisories
```

Optional, and the direct answer to "the same files, in all 90": build the `main` image and this
branch's image, then

```bash
docker build -f docker/scanner.Dockerfile -t svalinn-scanner:main <a checkout of main at f5874c1>
make image            # this branch: svalinn-scanner:dev
python scripts/semgrep_scanned_paths.py --baseline svalinn-scanner:main --candidate svalinn-scanner:dev --corpus --out semgrep-advisories-paths.json
```

Then compare against `py313`: the INCOMPLETE rate, every repository whose complete/INCOMPLETE state
changed, and every non-detector finding that appeared or disappeared, each explained. A finding that
disappears without an explanation is a stop. Results to be filled in here.

| | `py313` | `semgrep-advisories` |
|---|---|---|
| INCOMPLETE rate | (Suchit) | (Suchit) |
| repositories that changed state | | |
| findings appeared / disappeared | | |
