# M6-E: advisories after the change, and what was measured

Date: 2026-12-16. Branch `peakskill/m6e-tool-advisories`. Machine: 4 cores, 16 GiB, Docker 29.9.3
(local `dockerd`, hardening flags accepted). `main` image = `svalinn-scanner:main` built from
`f5874c1`; candidate image = `svalinn-scanner:dev` built from this branch. Both built with the CA
build secret the Dockerfile provides for a TLS-inspecting proxy.

## 1. What shipped: option (b1)

Semgrep 1.189.0 with Semgrep's own declared closure; Bandit 1.9.4 unchanged. Lock change
(`docker/requirements-tools.lock`, regenerated with `uv pip compile --universal --generate-hashes
--python-version 3.13` seeded from the old lock, so no unrelated pin moved):

| Change | Packages |
|---|---|
| bumped | `semgrep` 1.185.0 to 1.189.0; `opentelemetry-api`, `-sdk`, `-proto`, `-exporter-otlp-proto-common`, `-exporter-otlp-proto-http` 1.37.0 to 1.45.3; `opentelemetry-instrumentation`, `-instrumentation-requests`, `-instrumentation-threading`, `-semantic-conventions`, `-util-http` 0.58b0 to 0.66b3; `pywin32` 311 to 312 (Windows-only marker; not installed in the image) |
| added | `opentelemetry-instrumentation-logging`, `opentelemetry-exporter-http-transport`, `opentelemetry-exporter-otlp-common` (0.66b3) |
| removed | `importlib-metadata`, `zipp`, `ruamel-yaml-clib` |
| unchanged | `mcp` 1.29.0, `wcmatch` 8.5.2, `bracex` 3.2.1, Bandit and the rest |

Licences of the new and bumped packages, read from the installed image's metadata
(`importlib.metadata` in `svalinn-scanner:dev`): all Apache-2.0 (the OpenTelemetry packages),
Semgrep LGPL-2.1-or-later (the one exception, unchanged). **No new licence type, nothing for
Suchit's licence review.** `make policy-check` (N2, N10): OK on the image (91 Python packages,
38 base-image packages), as on `main`.

pip-audit (2.10.1, `--require-hashes --disable-pip --strict`):

| | `requirements-tools.lock` | `requirements-runtime.lock` |
|---|---|---|
| before (`main`) | 8 advisories in 3 packages | none |
| after | 6 advisories in 2 packages (`mcp` 1.29.0: CVE-2026-59951, -116685, -116684, -116686, -115563; `wcmatch` 8.5.2: CVE-2026-132276) | none |

The gate `scripts/pip_audit_gate.py` on `main`'s lock: exit 1, the 8 advisories. On this lock as
shipped: exit 1 (6 advisories, and the six rows are `PENDING`). On a temporary copy of the exceptions
file with the six rows approved: exit 0. Past the review-by date: exit 1 ("expired"). With the
`wcmatch` row removed: exit 1, naming CVE-2026-132276.

## 2. Why not (a1): the three conditions

(a1) was Semgrep 1.189.0 plus `mcp==1.30.0` and `wcmatch==11.2` as an override (`uv pip compile
--override`), which gave zero advisories (pip-audit: none on both locks) and resolved cleanly
(`bracex` stayed 3.2.1; no new licence: `mcp` 1.30.0 and `wcmatch` 11.2 are MIT). Measured on that
build before it was dropped:

1. **Same files scanned: held.** `scripts/semgrep_scanned_paths.py` ran Svalinn's walker and the
   runner's own `semgrep_argv`/`run_tool` in both images and compared Semgrep's `paths.scanned`:
   identical for the 6 fixture directories, scrapy (541 Python files given, 541 scanned) and
   langchain (2649 of 2649); the run was stopped at llama_index when condition 2 failed.
2. **`mcp` never loads during a scan: FAILED.** A real `semgrep scan` with the runner's argv, in
   a working container (exit 0, `PYTHONPROFILEIMPORTTIME=1`), imported 84 to 89 `mcp` modules on both
   images (`main`: Semgrep 1.185.0 and `mcp` 1.29.0; candidate): the scan starts the Python front end
   `pysemgrep`, and Semgrep's `semgrep/cli.py` imports `semgrep.commands.mcp`, which imports
   `mcp.server`. The first `mcp` import comes right after `semgrep.commands.login`. (An earlier
   trace showed zero `mcp` imports; that scan had crashed at start-up, exit 2, for want of
   `SSL_CERT_FILE` in my environment. A test that asserted the scan's exit code caught it. The final
   trace uses the runner's own `clean_env`.)
3. Same results: N10 passed on the (a1) image. `make bench`, `make bench-static` and the runner tests
   were not run on it after condition 2 failed.

Per Suchit's instruction, (b1) it is.

## 3. Reachability of the six advisories (why the rows say "not reachable")

`python scripts/semgrep_reachability.py --image svalinn-scanner:dev --repo bench`, a real in-image
scan (7 Python files) of the runner's argv, in Semgrep's Python front end, with counters:

```
scan            exit 0   files 7   wcmatch.glob.globmatch calls 0    socket connect/bind/listen calls 0   mcp modules imported 84
control         exit 0   files 7   globmatch calls 14  (a rule with `paths: include`)
socket-control  socket calls 1   (a deliberate connect, counted)
problems: none
```

Both controls fired, so the zeros are not a blind probe. What this supports:

* `mcp` (five advisories: the Streamable HTTP server session manager, redirect-following HTTP client
  transports, server bearer-audience check, client `call_tool` schema `$ref` fetch, OAuth client
  credential binding): each is in server or client network code that `semgrep mcp` would start. A scan
  imports the package and runs none of it; it opens no socket (0 calls) and the container has
  `--network none`.
* `wcmatch` (CVE-2026-132276): Semgrep calls `globmatch` only to apply a rule's `paths:
  include/exclude` (`TargetManager.filter_includes/excludes`; 0 calls in a scan, 14 in the control).
  `tests/rules/test_semgrep_exception_guard.py` fails if a Svalinn rule gains a `paths:` block or the
  runner an `--include`/`--exclude`. Even if reached, a backtracking hang hits the batch's 600 s wall
  clock and is INCOMPLETE (fail closed).

Limits: the counters see the `pysemgrep` process only (`semgrep-core`, the native binary, does not
load either library); a user running the image with another entrypoint is not covered; an exception
is a judgement for Suchit, not a proof.

## 4. Checks run (this branch, builder's sandbox)

| Check | Result |
|---|---|
| `SVALINN_REQUIRE_TOOLS=1 make check` | ruff lint and format OK; mypy `--strict` OK; pytest 1935 passed, 12 skipped, 8 xfailed (the audit's known defects, none for F1); run again after the review fixes. `make meta`: 619 passed, 703 deselected. `make release-dryrun`: `tests/release` 132 passed, 8 xfailed |
| `make policy-check` (N10) | OK on the image |
| `make bench` | `BENCH OK: outcomes, counts and coverage match bench/expected/ exactly` |
| `scripts/bench_static.py --no-write` (the body of `make bench-static`) | OK. Files, findings, incomplete markers and Python bytes equal the Semgrep 1.185.0 run in `M3-bench-static.md` for scrapy (578 / 11 / 0 / 3891645), langchain (3067 / 10 / 0 / 14762171), llama_index (8227 / 77 / 26 / 15419953), transformers (6657 / 5994 / 1 / 79826245); all 27 marker lines identical; N5 speed: scrapy 19 s (limit 300 s). The recorded file was not rewritten |
| `scripts/semgrep_scanned_paths.py`, `main` image vs candidate | see `M6E-semgrep-diff.md` |
| `tests/release/test_advisory_gate.py` | 58 passed (62 with `tests/rules/test_semgrep_exception_guard.py`); `--meta`: the 13 controlled tests all fail with their control removed |
| runner tests (`tests/rules/test_semgrep_runner.py`) | unchanged apart from the version string; they pass (inside `make check`) |

## 5. Not run in this sandbox

* `make image-test` here: see the PR; CI's "scanner image (make image-test)" job is the proof.
* The 90-repository run `semgrep-advisories` (Suchit's, WSL2): `M6E-semgrep-diff.md`.
* `make docs-test` locally: green in CI; fails here at `make install` inside its container (`SSL: CERTIFICATE_VERIFY_FAILED, self-signed certificate in certificate chain`: this sandbox's TLS-inspecting proxy; the step never reaches any file M6-E touched). CI's job runs it; not a result for this branch either way.
* `make eval-mutation` needs the 90 scan checkouts (`.eval-cache`), so it belongs with Suchit's run.
