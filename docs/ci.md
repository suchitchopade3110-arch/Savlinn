# CI: the GitHub Action

**What the gate can do in v0.1.** Every static rule is `experimental`, and an experimental
finding (`LIKELY_FAILURE`) never fails the gate. Until a rule graduates (none has), the gate
fails on `INCOMPLETE`, on a contradicted "not applicable" claim and on probe results
(`FAILURE_OBSERVED` from a canary leak or a forbidden tool call); a static finding shows up in the
summary but does not block a pull request. The baseline machinery below is already in place for
the day rules graduate.

The action scans the checked-out repository in the hardened container and compares the result with
a **baseline read from a trusted ref**. The gate fails only on findings that are new compared with
that baseline, on a contradicted "not applicable" claim, and on `INCOMPLETE`. The job summary works
without GitHub Advanced Security; SARIF goes to code scanning when you want it.

## The workflow

This is [`examples/ci/svalinn.yml`](../examples/ci/svalinn.yml), checked by the test suite:

```yaml
# Svalinn in CI: the safe pattern (T12, T15, T16, T17, S1).
#
# * `pull_request`, never `pull_request_target`: the pull request's code runs with a read-only token
#   and no secrets.
# * `permissions: contents: read` for the whole workflow. Only the job that runs on a push to the
#   default branch also gets `security-events: write`, to upload SARIF.
# * `persist-credentials: false`, and every action pinned to a full commit SHA.
# * `fetch-depth: 0` so the pull request's base commit is in the checkout: the baseline and
#   `svalinn.yaml` are read from it, never from the pull request's files.
# * No probes here. `svalinn probe` is refused on pull-request events; run it in a separate
#   workflow on `push` or `schedule`.
name: svalinn

on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch: # run by hand on main to get a refreshed baseline

permissions:
  contents: read

concurrency:
  group: svalinn-${{ github.ref }}
  cancel-in-progress: true

jobs:
  pull-request:
    name: Svalinn (pull request)
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      # The v0.1.0 release commit. Pin a full commit SHA you have reviewed, never a tag.
      - uses: suchitchopade3110-arch/savlinn@a44a51da571b9aec349c1b2636e0cac6bbef3e00 # v0.1.0
        with:
          upload-sarif: "false"

  default-branch:
    name: Svalinn (default branch)
    if: github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      security-events: write # SARIF upload; drop this and set upload-sarif: "false" without code scanning
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      - uses: suchitchopade3110-arch/savlinn@a44a51da571b9aec349c1b2636e0cac6bbef3e00 # v0.1.0
```

Replace the action's SHA with the commit of the release you reviewed: **pin by full commit SHA, not
by tag**. (The example pins the v0.1.0 release commit, `a44a51d`.)

Why it looks like this:

* **`pull_request`, never `pull_request_target`.** The pull request's code runs with a read-only
  token and no secrets. The action refuses to run under `pull_request_target` unless the checkout is
  the clean base commit, and refuses any event it was not written for.
* **`permissions: contents: read`** for the whole workflow. Only the job that runs on a push to the
  default branch also gets `security-events: write`, to upload SARIF. A pull request never holds it.
* **`persist-credentials: false`** and **`fetch-depth: 0`**: no token is left in the checkout, and
  the pull request's base commit is present so the baseline can be read from it.
* **No `${{ github.event.* }}` inside `run:`** in the action or in the examples. Untrusted text
  (file names, finding text) reaches the log only through `::stop-commands::<random>` and the same
  escaping the report uses, so a file named `::error::pwn` produces no annotation.
* **No cache** is used, so a pull request cannot poison what a later run restores.

## The baseline (S1)

A baseline lists the verified findings that are already accepted. If a pull request could supply
its own, it could always make the gate pass. So:

* On a **pull request**, the action reads `.svalinn/baseline.json` from the pull request's **base
  commit** with `git`, not from the checked-out files. A baseline the pull request adds, edits or
  deletes has no effect on its own run.
* If the base commit has **no baseline**, every gating finding counts as new on the pull request.
* On a **push to the default branch** the baseline is read from the pushed commit (already
  reviewed). If there is none, **this run defines the first one**: it is attached as the artifact
  `svalinn-baseline` and the gate does not fail on existing findings. Commit the file to
  `.svalinn/baseline.json` through a reviewed pull request. A pull request never writes a baseline.
* A baseline that exists but is corrupt, edited or from a different resolver or register is
  `INCOMPLETE`, never "missing".
* To accept new findings later, start the workflow by hand on the default branch
  (`workflow_dispatch`): it attaches a refreshed baseline to commit the same way. This also works
  after upgrading Svalinn or the register, when the old baseline can no longer be compared
  (`INCOMPLETE`): the refresh needs only a completed scan.
* **A pull request that updates the baseline cannot pass its own check**, because it is judged
  against the baseline of its base commit: its new findings are new. That is the point (a
  pull request cannot approve itself). Merge it with a code owner's bypass of the required check
  (or an administrator override), after reviewing the baseline diff. The same applies to the first
  baseline when gating findings already exist, and to bumping the action's pinned SHA when the
  new version changes the resolver or tool versions: update the baseline in the same change and
  expect that one pull request to need the bypass.

`svalinn.yaml` (the "not applicable" claims) and any probe target follow the same rule: they are
read from the trusted commit, so a pull request cannot grant itself an exemption.

Reports and baselines are integrity-checked, not signed (signing is planned for v0.2); see
[limits](limits.md).

## Run Svalinn in its own job, first

Put the action in a job of its own, **before any step that runs the pull request's code** (tests,
builds, scripts). A step that ran that code earlier in the same job can rewrite the event file the
action reads, put its own programs first on `PATH`, or change files the action trusts. Use
GitHub-hosted runners for pull requests from forks; a self-hosted runner keeps state between jobs.

## What a pull request can still do

A pull request can edit the workflow file that runs Svalinn, or remove the check. No action can stop
that. Protect the default branch: make the Svalinn check **required**, and require review from code
owners for changes under `.github/` and `.svalinn/`.

## Probes in CI

**The Action** refuses a probe on every `pull_request*` event, and on any event that is not
`push`, `schedule` or `workflow_dispatch`. **`svalinn probe` itself refuses too** (exit 2, before it
reads anything): under GitHub Actions it applies the same rule to `GITHUB_EVENT_NAME`,
`GITHUB_BASE_REF` and `GITHUB_HEAD_REF`, so a workflow that calls it directly is covered as well. Put
probes in a separate workflow started on a schedule or on a push, after your app is
up, with the run token in the job's `env` (the action does not create one):

```yaml notest
# notest: a template, it needs your app; the workflow patterns are checked by the test suite
on:
  schedule:
    - cron: "17 3 * * *"
permissions:
  contents: read
jobs:
  probe:
    runs-on: ubuntu-latest
    env:
      SVALINN_RUN_TOKEN: ${{ secrets.SVALINN_RUN_TOKEN }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      # start your app here, in test mode, with the same token
      - uses: suchitchopade3110-arch/savlinn@a44a51da571b9aec349c1b2636e0cac6bbef3e00 # v0.1.0
        with:
          probe-target: svalinn.target.yaml
```

The probe step also runs the scan (it is one action); the target file is read from the pushed
commit, not from the working tree.

## Inputs and outputs

| Input | Default | |
|---|---|---|
| `path` | `.` | Directory to scan, inside the workspace (for a sub-directory the action passes the commit to the scanner) |
| `baseline-path` | `.svalinn/baseline.json` | Read from the trusted ref |
| `config-path` | `svalinn.yaml` | Read from the trusted ref |
| `upload-sarif` | `true` | Only ever acts on a push to the default branch |
| `probe-target` | empty | Refused on pull requests |
| `probe-allow-env` | empty | Variables the target file may reference |

Outputs: `gate` (`ok`, `failed`, `incomplete`), `report-path`, `sarif-path`, `upload-sarif`,
`baseline-written`, `baseline-source`.

The scanner image is built from the repository's pinned Dockerfile on every run (digest-pinned base
images, hash-locked packages) until a signed image is published; an unpinned image is never pulled.
Svalinn is installed from the action's own checkout with hash-checked dependencies.

To run the same comparison by hand:

```bash
svalinn scan examples/quickstart-app --commit "$(git rev-parse HEAD)" --out ci-out   # exit 0
# > Gate: ok
svalinn diff ci-out/report.json --baseline ci-out/baseline.json --summary ci-out/diff.md   # exit 0
# > New verified error findings: 0
```
