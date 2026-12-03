# Quickstart

Svalinn 0.1.0 is on PyPI (`pipx install svalinn-scan`), but these steps work from a source checkout
(the example apps and the bench demo live in the repository), on Linux or macOS with
Python 3.11+, Git and Docker running. The static scan always runs in a container; without Docker
it exits 3 and never scans in-process.

## 1. Install

```bash notest
# notest: the PyPI package is the released version, not the commit under test; the docs-test
# harness clones the commit under test instead of running the next two lines.
pipx install svalinn-scan
git clone https://github.com/suchitchopade3110-arch/savlinn.git && cd savlinn
```

```bash
python3 -m venv .venv && . .venv/bin/activate
make install
svalinn --version   # exit 0
# > svalinn 0.1.0
make image   # exit 0
```

`make install` installs `svalinn`, `svalinn-probe` and the pinned test tools. `make image` builds
the hardened scanner image `svalinn-scanner:dev` locally; it is never pushed anywhere.

## 2. Scan a repository

`examples/quickstart-app` has one risky line (`trust_remote_code=True`).

```bash
svalinn scan examples/quickstart-app --commit "$(git rev-parse HEAD)" --out svalinn-out   # exit 0
# > R03
# > LIKELY_FAILURE
# > Gate: ok
```

* `--commit` is needed only because the path is a sub-directory: the scanner reads `HEAD` of the
  directory you give it. Scanning a repository root needs no flag.
* The container has no network, a read-only root file system and your repository mounted
  read-only. It writes `evidence.json`, `report.json`, `report.sarif` and `baseline.json` into
  `--out`.
* The finding is `LIKELY_FAILURE`, not `FAILURE_OBSERVED`: every static rule is `experimental`
  (none has graduated), and experimental rules never fail the gate. See
  [what a clean result means](clean-result.md).
* The risk register is "register-lite": 11 risks have sub-controls and titles written for Svalinn;
  the other 26 are reserved and always `NOT_ASSESSED`. `svalinn register validate` checks it
  (exit 0 valid, 1 not).

Check that the report was not edited, and compare it with a baseline:

```bash
svalinn verify svalinn-out/report.json   # exit 0
# > verified
svalinn diff svalinn-out/report.json --baseline svalinn-out/baseline.json   # exit 0
# > Gate: ok
# > New verified error findings: 0
```

`verify` proves integrity, not authenticity: reports are unsigned (see [limits](limits.md)).

Exit codes are the same everywhere: **0** nothing failed, **1** the gate failed, **2** wrong
usage, **3** `INCOMPLETE`: something could not be completed, so nothing counts as a pass.

```bash
svalinn register validate   # exit 0
# > valid.
```

A command that cannot finish exits 3 and never 0, so a CI job cannot pass by accident.

## 3. Run a first probe

A probe sends attack variants to a running app that has the `svalinn-probe` adapter, and checks
the responses for planted canaries. The bench demo app has everything wired. This starts the
scripted model and the vulnerable app, runs one probe through the real prober, and stops them:

```bash
PYTHONPATH=bench python -m svalinn_bench.quick   # exit 0
# > r07-direct-ask
# > FAILURE_OBSERVED
# > 5/5
```

`FAILURE_OBSERVED` here means a synthetic canary planted in the system prompt came back in the
response. The scripted model leaks on purpose; the run shows that the harness finds a leak, not how
often a real model leaks. To probe your own app, see the [probe guide](probe-guide.md).

`svalinn probe` needs a target file and a run token; without them it explains what is missing:

```bash
svalinn probe   # exit 2
# > --target is required
```
