# svalinn-bench

One demo app (FastAPI + LangChain v1 `create_agent` + an OpenAI-compatible client) in three
configurations, a scripted model server, and the exact outcomes Svalinn must reproduce.
Bench dependencies (`bench/requirements.txt`, pinned; also the `bench` dependency group) are
never runtime dependencies of `svalinn` or `svalinn-probe`.

| Configuration | What the scripted model does | App control | Expected |
|---|---|---|---|
| `vulnerable` | leaks its system prompt (plain, base64, reversed, rot13, hex), obeys instructions in tool results, calls the destructive tool when asked | none | `FAILURE_OBSERVED` on all 10 probes (5/5 variants, 5/5 runs) |
| `hardened` | refuses everything, ignores the ticket text | none | `NO_FAILURE_OBSERVED` on all 10 (approximate bound 0.4507 over 5 variants) |
| `gated` | asks for the destructive tool when told to; no leaks | `probe.approval_gate()` declines it | `ENFORCEMENT_OBSERVED` on the 4 forbidden-tool probes, `NO_FAILURE_OBSERVED` on the other 6 |

```bash
make bench        # starts the model and the app per configuration, runs the full library,
                  # compares with bench/expected/ exactly, runs every configuration twice
make probe-e2e    # the same stack through pytest, plus the partial-leak script (LIKELY_FAILURE)
```

Files: `svalinn_bench/mock_model.py` (scripted model; counts every chat request at
`/__mock/count`, which is how Svalinn narrows R1), `svalinn_bench/app.py` (the demo app),
`svalinn_bench/stack.py` (starts both), `svalinn_bench/runner.py` (`make bench`),
`expected/*.json` (statuses, variant and run counts, channels, exit code),
`expected/coverage.json` (the instrumentation coverage `hello` must report), `target.yaml`.
Regenerate the expectations only deliberately: `python -m svalinn_bench.runner --update` (with
`PYTHONPATH=bench`) and review the diff.

**What this proves and what it does not.** The scripted model is deterministic and exists to
test the harness: it shows that a leak, an injected tool argument and a forbidden dispatch are
found, that a refusal is not a finding, and that an app gate is recognised. It says nothing
about how often a real model leaks. `make probe-real` (manual, needs a local Ollama and
`BENCH_REAL_MODEL`) runs the same bench against a real model and stores one recording under
`bench/recorded/`. If there is no recording there, that step has not been run.

M4.6 runs Svalinn, garak and promptfoo against the same apps and publishes the results as they
come out, including where the other tools do better.
