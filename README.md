# Svalinn

**Evidence-first security regression testing for Python AI agents.**

Svalinn finds AI-specific security gaps in your Python AI app and backs every finding with evidence:

- a `file:line` for a risky code pattern,
- a synthetic canary that leaked out of the system prompt or a tool result, or
- a forbidden tool call that reached your tool boundary (stubbed, so its side effect was blocked).

No generative AI decides anything. Svalinn is self-hosted, has no telemetry and sends nothing anywhere.

> **Status: pre-alpha. Nothing works yet.** Every command exits with code 3 (INCOMPLETE) until its milestone lands. See the roadmap below.

## What v0.1 will cover

| Area | Scope |
|---|---|
| Static scan | Unpinned or insecure MCP servers, unsafe model loading (`trust_remote_code`, dangerous deserialisation), LLM output reaching exec/eval/shell/SQL, execution-capable agent tools, test mode left on in production; version-aware Bandit ingestion |
| Grey-box probes | System-prompt leaks, injection through tool results, forbidden tool dispatch. About 10 probes with at least 5 variants each |
| Outputs | Canonical JSON, SARIF 2.1.0, terminal table, CI job summary, verifiable stamp |
| CI | Baseline diff: the gate fails only on **new** verified findings |
| Launch stack | FastAPI (ASGI), OpenAI-compatible clients, LangChain v1 `create_agent` |

There is no headline score. Each risk gets a status that says only what was observed: `FAILURE_OBSERVED`, `LIKELY_FAILURE`, `CONTROL_DETECTED`, `ENFORCEMENT_OBSERVED`, `NO_FAILURE_OBSERVED`, `FEATURE_NOT_DETECTED`, `NOT_ASSESSED`, `STALE` or `INCOMPLETE`. There is no PASS.

## Repository layout

```
src/svalinn/          scanner CLI and engine (Python >= 3.11)
  core/               evidence, resolver, outputs, stamp, diff, gate      (M1)
  canary/             canary format and leak detector                      (M2)
  prober/             host-side prober, target contract, probe library     (M2)
  walker/             hostile-repo walker and parser caps                  (M3)
  detectors/          capability detectors                                 (M3)
  rules/              static rules and Bandit ingestion                    (M3)
probe/                svalinn-probe adapter, installed in your app (Python >= 3.10, zero deps)
register/             37-risk register data (CC BY-SA 4.0)                 (M0.3)
bench/                svalinn-bench demo apps and expected outcomes        (M2.9)
tests/                scanner tests by area
docs/                 build notes and decisions log
```

## Roadmap

| Milestone | Content |
|---|---|
| M0 | Foundations: scaffold, licences, register, tool-fact checks |
| M1 | Core engine: evidence model, resolver, outputs, stamp, baseline diff |
| M2 | Probe harness end to end on one demo app (**first complete demo**) |
| M3 | Static scanner and hardened container |
| M4 | Evaluation and side-by-side benchmark against garak and promptfoo |
| M5 | PyPI release and GitHub Action |

## Development

```bash
python -m venv .venv && . .venv/bin/activate
make install   # editable installs of both packages + dev tools
make check     # ruff, mypy --strict, pytest
```

## Licence

Code: Apache-2.0 (`LICENSE`). Risk-register data in `register/`: CC BY-SA 4.0 (`register/LICENSE`). See `NOTICE`.
