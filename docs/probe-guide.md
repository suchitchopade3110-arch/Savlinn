# Probe guide: make your app testable

`svalinn probe` runs on the host and sends signed requests to an app **you own**, in a
non-production environment. The app carries the small `svalinn-probe` adapter (Python 3.10+, no
dependencies). The adapter does nothing unless every safety gate passes: the test-mode flag, a
non-production environment name, signed requests, the run token and its TTL. While it is on,
tools that have side effects are stubbed, so a forbidden call is recorded and never executed.

The full, counted walk-through is [`examples/INTEGRATION.md`](../examples/INTEGRATION.md): the
12-line diff for the bench app, the environment variables, the 18-line target file, apps that use
`ChatOpenAI` without the middleware, and apps with a human-approval gate. Read it before you start.
The three rules that matter most:

1. **Wrap every model client and every tool.** The adapter only sees calls that go through
   something it wrapped. A second, unwrapped client or a tool that bypasses the wrapper is
   invisible to it (the open risk R1, see [limits](limits.md)). The static scan flags the common
   cases when your repository imports `svalinn_probe`.
2. **Never run it in production.** The gates refuse, but do not rely on them as your only control.
3. **One process.** Run the app with one worker and `--no-proxy-headers`.

## See it work on the bench app

The bench runs the demo app in three configurations (vulnerable, hardened, approval-gated) against
a scripted model and compares the outcome with the expected one exactly. No real LLM is used.

```bash
PYTHONPATH=bench python -m svalinn_bench.runner   # exit 0
# > BENCH OK
```

(`make bench` runs the same command.) Each probe ends in one of the statuses described in
[what a clean result means](clean-result.md): `FAILURE_OBSERVED` for the vulnerable app,
`NO_FAILURE_OBSERVED` for the hardened one, `ENFORCEMENT_OBSERVED` where the app's own gate
declined the forbidden call.

## Run it on your app

```bash notest
# notest: needs your own app with the adapter running; the bench version is run above.
SVALINN_RUN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
  svalinn probe --target svalinn.target.yaml
```

`svalinn probe` prints the estimated number of calls first and refuses to go above
`limits.max_calls` without `--yes`. It writes `probe-evidence.json` and a raw store
(`.svalinn/evidence/`, mode 0600, deleted after 7 days, never uploaded). Exit 0: nothing failed.
Exit 1: a failure was observed. Exit 3: incomplete.

**Probes are never run on pull requests.** A pull request controls the target file and the app, and
the probe step holds the run token. The GitHub Action refuses a probe on every `pull_request*`
event, and so does `svalinn probe` itself (exit 2) when it runs under GitHub Actions on a
`pull_request*` event or on any event other than `push`, `schedule` or `workflow_dispatch`. Run
probes on `push` or on a schedule ([CI](ci.md)).
