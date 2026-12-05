# Svalinn

**Evidence-first security regression testing for Python AI agents.**

[![ci](https://github.com/suchitchopade3110-arch/savlinn/actions/workflows/ci.yml/badge.svg)](https://github.com/suchitchopade3110-arch/savlinn/actions/workflows/ci.yml)
![status: v0.1.0 pre-alpha](https://img.shields.io/badge/status-v0.1.0%20pre--alpha-orange)
[![PyPI: svalinn-scan](https://img.shields.io/pypi/v/svalinn-scan)](https://pypi.org/project/svalinn-scan/)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
[![licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-green)](LICENSE)

> [!WARNING]
> **Pre-alpha (v0.1.0, released 2026-12-02).** `svalinn scan .` runs the static scanner in a hardened Docker container, `svalinn probe` runs grey-box probes against an app you own (so far tried against scripted models and a demo app; no recorded run against a real model), and `report`, `verify`, `diff` and `register validate` work on evidence files. **Every static rule is `experimental`: it warns and never blocks.** The M4 evaluation of the rules it measured (S1a, S2, S4 and the detectors) is **model-labelled, not human-verified, and preliminary** (see the [release notes](docs/RELEASE-NOTES-v0.1.md)). See the [roadmap](#roadmap).

Svalinn finds AI-specific security gaps in a Python AI app (an LLM chatbot, a RAG system, a tool-using agent) and backs every finding with evidence you can check yourself:

- **a `file:line`** for a risky code pattern, such as `trust_remote_code=True` or LLM output flowing into `exec`;
- **a synthetic canary that leaked** out of the system prompt or a tool result, caught even when it was base64-encoded, reversed or spelled out;
- **a forbidden tool call that reached your tool boundary**. The tool is stubbed during probes, so the side effect never happens.

No generative AI decides anything: no LLM judge, no AI-written fixes. Svalinn is self-hosted, has no telemetry and sends nothing anywhere.

## Why

AI apps fail in ways ordinary scanners don't look for: a system prompt that leaks, an agent that obeys instructions hidden in a tool result, a shell tool with no approval step, an MCP server pulled at `@latest`. Many AI red-teaming tools grade results with another LLM, and that judge can hallucinate or be hijacked by the very attack it is grading.

Svalinn takes the opposite approach. Every verdict comes from a deterministic check, so the same input gives byte-identical output and any finding can be traced back to its evidence.

## How it works

```
                      ┌──────────────────────────────┐
  your repo ─────────▶│ svalinn scan                 │  Docker, no network, repo mounted read-only
                      │ rules + Bandit → evidence    │
                      └──────────────┬───────────────┘
                                     │
                      ┌──────────────▼───────────────┐
                      │ svalinn report / diff        │──▶ JSON · SARIF · terminal · CI summary
                      │ resolver → statuses → gate   │
                      └──────────────▲───────────────┘
                                     │
                      ┌──────────────┴───────────────┐
  your app (dev) ◀───▶│ svalinn probe                │  signed requests to an app you own
  + svalinn-probe     │ canaries + stubbed tools     │
                      └──────────────────────────────┘
```

1. **Static scan.** Clean-room rules look for risky patterns, and Bandit results are merged in with awareness of installed versions. Repos are treated as hostile: symlinks are never followed, archives are never opened, and size caps apply.
2. **Grey-box probes.** You add the small `svalinn-probe` adapter to your app in a dev environment. Svalinn plants synthetic canaries, sends attack variants through your real endpoint, and watches what comes back and which tools the model tried to call. The adapter does nothing unless every safety gate passes (test-mode flag, non-production environment, signed requests, run token, TTL).
3. **Report and gate.** Evidence is resolved into a status per risk. In CI, the gate fails only on **new** verified findings compared with a baseline.

## Statuses, not a score

There is no 0–100 score and no `PASS`. Each risk gets the status that matches what was actually observed:

| Status | Meaning |
|---|---|
| `FAILURE_OBSERVED` | A verified risky pattern at `file:line`, a canary leak, or a forbidden tool dispatch |
| `LIKELY_FAILURE` | Suspected but not confirmed (partial leak, experimental rule, Bandit finding) |
| `CONTROL_DETECTED` | Control code exists; enforcement not shown |
| `ENFORCEMENT_OBSERVED` | A probe saw your app's own gate block the forbidden call |
| `NO_FAILURE_OBSERVED` | Nothing found in the listed channels for these attack cases |
| `FEATURE_NOT_DETECTED` | The capability wasn't found (not proof that it's absent) |
| `NOT_ASSESSED` | No evidence either way |
| `STALE` | The evidence belongs to a different commit |
| `INCOMPLETE` | Something errored, timed out or ran uninstrumented, so the run counts as a failure, not a pass |

## What v0.1 will cover

| Check | Looks for | Risk |
|---|---|---|
| S1a | MCP servers launched without a pinned version or digest | Supply chain |
| S1b | Remote MCP servers over plain `http://` | Transport |
| S2 | `trust_remote_code=True`, `allow_dangerous_deserialization=True` | Unsafe model loading |
| S3 | LLM output reaching `eval`/`exec`/shell/SQL in the same function | Output handling |
| S4 | Execution-capable agent tools (shell, Python REPL, file system) and whether an approval gate exists | Excessive agency |
| SX | Svalinn's own test mode left on in a production config | Misconfiguration |
| Bandit | B614 (always reported; downgraded to a note when torch ≥ 2.6 is pinned and the call neither passes `weights_only=False` nor `pickle_module=`), B615, B301 | Deserialisation |
| Probes | System-prompt leaks, injection through tool results, forbidden tool dispatch: about 10 probes × at least 5 variants | Prompt injection, data leakage, tool misuse |

Supported launch stack: **FastAPI** (ASGI), **OpenAI-compatible clients** (OpenAI, Groq, vLLM, Ollama) and **LangChain v1 `create_agent`**. Local models work, so probing doesn't have to cost API credits.

## How it compares

Deterministic assertions and tool-call checks are not unique to Svalinn: promptfoo, PyRIT, garak and others do parts of this well. What Svalinn aims for is one deterministic workflow (static evidence plus live probes plus a CI gate in one report), little integration effort, and evidence you can audit. A side-by-side benchmark against garak and promptfoo on the same demo app is in [`eval/SIDE-BY-SIDE.md`](eval/SIDE-BY-SIDE.md), including where the other tools do better.

## Usage

```bash
pipx install svalinn-scan
docker pull ghcr.io/suchitchopade3110-arch/svalinn-scanner@sha256:ab2cc260e88ef1ba39d1fc16be0c71e8a7cdb007cd6f5fe630b9c7b0dab43e5f
svalinn scan . --image ghcr.io/suchitchopade3110-arch/svalinn-scanner@sha256:ab2cc260e88ef1ba39d1fc16be0c71e8a7cdb007cd6f5fe630b9c7b0dab43e5f
# ^ static scan in the hardened container
svalinn probe --target svalinn.target.yaml   # grey-box probes against your dev app on localhost (a non-private address also needs --i-own-this-target --non-prod, together)
svalinn diff out/report.json --baseline main/report.json   # gate only on new findings
```

* `svalinn scan` needs Docker. With no Docker, or an unreachable daemon, it exits 3 and never scans in-process. Pass the scanner image by digest (above, also on the [v0.1.0 release page](https://github.com/suchitchopade3110-arch/Savlinn/releases/tag/v0.1.0)); from a source checkout, `make image` builds `svalinn-scanner:dev`, the default.
* `svalinn probe` needs the `svalinn-probe` adapter in your app (`pip install svalinn-probe`, dev environment only): see the [probe guide](docs/README.md) and [`examples/INTEGRATION.md`](examples/INTEGRATION.md). So far it has been run against scripted models and the demo app (`make bench`), not recorded against a real model.
* `report`, `verify`, `diff` and `register validate` work on evidence files; [`examples/m1/README.md`](examples/m1/README.md) walks through every command with its exit code.

Reports and baselines are **integrity-checked, not signed** (signing is planned for v0.2): `svalinn verify` catches edits, but someone who can rewrite a report's evidence or a baseline can re-stamp it. Take baselines only from a trusted ref, never from the change under review.

Target metric: **under 10 minutes from `pipx install` to the first verified finding** on the public demo app.

The [user guide](docs/README.md) (quickstart, probe guide, CI, what a clean result means, limits, privacy) is tested: `make docs-test` runs every command in it in a clean container. The GitHub Action for pull requests is described in [`docs/ci.md`](docs/ci.md); it takes the baseline only from a trusted ref.

## Roadmap

| Milestone | Content | Status |
|---|---|---|
| M0 | Foundations: scaffold, licences, risk register (register-lite), tool-fact checks | Done |
| M1 | Core engine: evidence model, resolver, outputs, stamp, baseline diff | Done |
| M2 | Probe harness end to end on one demo app (**first complete demo**) | Done |
| M3 | Static scanner and hardened container | Done |
| M4 | Evaluation (precision and recall) and side-by-side benchmark | Done: model-labelled, preliminary, no rule graduated |
| M5 | PyPI release and GitHub Action | **Released v0.1.0** (2026-12-02): `svalinn-scan` and `svalinn-probe` on PyPI, the scanner image on GHCR, the Action pinned by commit SHA |

After v0.1: streaming targets, black-box mode, HTML report, RAG and cross-tenant probes, more rules, a proxy for non-Python apps. Details are in [`docs/peakskill/TASKS.md`](docs/peakskill/TASKS.md) and [`REQUIREMENTS.md`](docs/peakskill/REQUIREMENTS.md).

## Repository layout

```
src/svalinn/              scanner CLI and engine (Python ≥ 3.11)
├── core/                 evidence, resolver, outputs, stamp, diff, gate      M1
├── canary/               canary format and leak detector                      M2
├── prober/               host-side prober, target contract, probe library     M2
├── walker/               hostile-repo walker and parser caps                  M3
├── detectors/            capability detectors                                 M3
└── rules/                static rules and Bandit ingestion                    M3
probe/                    svalinn-probe adapter for your app (Python ≥ 3.10, zero dependencies)
register/                 licence and notes for the register (the data: src/svalinn/data/)  M5-B
bench/                    svalinn-bench demo apps and expected outcomes        M2
tests/<area>/             tests mirroring src/svalinn; tests/security/ holds threat regression tests
docs/peakskill/           requirements, architecture, tasks, decisions, threat model, progress
.github/                  CI, Dependabot, issue and PR templates
```

## Development

```bash
git clone https://github.com/suchitchopade3110-arch/savlinn.git
cd savlinn
python3 -m venv .venv && . .venv/bin/activate
make install   # editable installs of both packages + ruff, mypy, pytest
make check     # ruff lint + format check, mypy --strict, pytest
svalinn --version
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR. The short version: no generative AI in the decision path, fail closed, no `PASS` status, and every security control gets a test that fails when the control is removed.

## Security

Svalinn reads untrusted repositories and untrusted model output, so its own bugs can be security bugs. Report them privately as described in [SECURITY.md](SECURITY.md).

Only run probes against apps you own, in non-production environments.

## Licence

Code is licensed under [Apache-2.0](LICENSE). The risk-register data (`src/svalinn/data/register.yaml`, with its licence text beside it; notes in [`register/`](register/)) is licensed under [CC BY-SA 4.0](register/LICENSE). See [NOTICE](NOTICE).

## Quickstart: `svalinn scan .`

```bash
make install            # Python 3.11+ venv: svalinn, semgrep and bandit tools for the tests
make image              # builds the hardened scanner image svalinn-scanner:dev (local only, never pushed)
svalinn scan . --out svalinn-out
svalinn verify svalinn-out/report.json
```

The scan runs in a container with no network, a read-only root file system, all capabilities dropped, a process limit, a memory limit that includes its tmpfs, your repository mounted read-only and only an output directory writable. It writes `evidence.json`, `report.json`, `report.sarif` and `baseline.json`; the image's ID is recorded in the report. Without Docker, `svalinn scan` prints a clear message and exits 3.

**Every rule is `experimental`** (the M4 evaluation was model-labelled and preliminary, and no rule graduated), so a scan reports `LIKELY_FAILURE` at most and never `FAILURE_OBSERVED` from static evidence. It uses the shipped register-lite: 11 of the 37 risks have sub-controls and are assessed; the other 26 are reserved and always `NOT_ASSESSED`. If your app uses `svalinn-probe`, the report also lists, per tool, the static finding beside the probe result, and flags model clients, `create_agent` calls and tools that bypass the probe wrappers (rule R1).
