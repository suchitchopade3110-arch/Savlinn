# Svalinn

**Evidence-first security testing for Python AI agents. No AI judges the results.**

[![ci](https://github.com/suchitchopade3110-arch/savlinn/actions/workflows/ci.yml/badge.svg)](https://github.com/suchitchopade3110-arch/savlinn/actions/workflows/ci.yml)
![status: v0.1.0 pre-alpha](https://img.shields.io/badge/status-v0.1.0%20pre--alpha-orange)
[![PyPI: svalinn-scan](https://img.shields.io/pypi/v/svalinn-scan)](https://pypi.org/project/svalinn-scan/)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
[![licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-green)](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/LICENSE)

Svalinn finds AI-specific security gaps in a Python AI app (an LLM chatbot, a RAG system, a tool-using agent), and backs every finding with evidence you can check yourself:

- **a `file:line`** for a risky code pattern, such as `trust_remote_code=True` or LLM output flowing into `exec`;
- **a synthetic canary that leaked** out of the system prompt or a tool result, caught even when it was base64-encoded, reversed or spelled out;
- **a forbidden tool call that reached your tool boundary**. During probes the tool is stubbed, so the side effect never happens.

No generative AI decides anything: there is no LLM judge and there are no AI-written fixes. Svalinn is free, self-hosted, has no telemetry and sends nothing anywhere.

> [!WARNING]
> **Pre-alpha: v0.1.0, released 2026-12-02.** It works, but it's early.
> - **Static rules are `experimental`.** They warn and never fail your build.
> - **Probe findings do fail the build.** A leaked canary or a forbidden tool call is proof.
> - 11 of the 37 risks in the register are checked so far.
> - The evaluation of the rules is model-labelled and preliminary.
>
> Read the [release notes](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/RELEASE-NOTES-v0.1.md) and the [limits](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/limits.md) before you rely on a result.

## What it checks

**`svalinn scan`: reads your code** (in a locked-down container)

| Check | What it flags |
|---|---|
| S1a | MCP servers launched without a pinned version or digest (`npx some-server`, `uvx tool@latest`) |
| S1b | Remote MCP servers reached over plain `http://` |
| S2 | Unsafe model loading: `trust_remote_code=True`, `allow_dangerous_deserialization=True` |
| S3 | LLM output reaching `eval` / `exec` / a shell / SQL in the same function |
| S4 | Agent tools that can run shell or Python code or touch the file system, and whether an approval gate exists |
| SX | Svalinn's own test mode left on in a production config |
| R1 | Model clients, `create_agent` calls or tools that bypass the `svalinn-probe` wrappers |
| Bandit | B614 (`torch.load`), B615, B301 (`pickle`), with awareness of the installed versions |

It also detects what your app uses (agent tools, code execution, a frontier model API, memory, multi-agent, RAG), so the report only lists risks that can apply.

**`svalinn probe`: attacks your dev app, safely**

- **System-prompt leaks.** A synthetic canary is planted in the prompt. Svalinn catches it if it comes back, even when it's encoded.
- **Injection through tool results.** Hidden instructions are planted in tool output, and Svalinn watches what the agent does next.
- **Forbidden tool calls.** Svalinn checks whether the model tries a tool it shouldn't. The tool is a stub, so nothing real runs.

There are about 10 probes, each with at least 5 attack variants. The supported stack is **FastAPI** (ASGI), **OpenAI-compatible clients** (OpenAI, Groq, vLLM, Ollama) and **LangChain v1 `create_agent`**. Local models work too, so probing doesn't have to cost API credits.

## Requirements

| For | You need |
|---|---|
| `svalinn scan` | **Linux, macOS or WSL2** · Python 3.11+ · **Docker running** |
| `svalinn probe` | Python 3.11+ on the host; your app on Python 3.10+ with the `svalinn-probe` adapter, in a **non-production** environment |

> [!NOTE]
> **Windows:** use WSL2 (Ubuntu) with Docker Desktop's WSL integration turned on. In v0.1.0 and v0.1.1, `svalinn scan` does not run from native Windows PowerShell; it stops with `INCOMPLETE` (exit 3) and never gives a false pass. A fix is planned for a later release.

## Install

```bash
pipx install svalinn-scan     # the CLI; the command is `svalinn`
svalinn --version             # svalinn 0.1.0
```

No pipx? `python3 -m pip install --user pipx && python3 -m pipx ensurepath`, then open a new terminal.

Get the scanner image (pin it by digest, as below):

```bash
docker pull ghcr.io/suchitchopade3110-arch/svalinn-scanner@sha256:ab2cc260e88ef1ba39d1fc16be0c71e8a7cdb007cd6f5fe630b9c7b0dab43e5f
```

## Scan your project

```bash
cd your-project
svalinn scan . --image ghcr.io/suchitchopade3110-arch/svalinn-scanner@sha256:ab2cc260e88ef1ba39d1fc16be0c71e8a7cdb007cd6f5fe630b9c7b0dab43e5f
svalinn verify svalinn-out/report.json
```

- **What runs:** the scan runs in a container with no network, a read-only root file system and all capabilities dropped. Your repository is mounted read-only.
- **What you get:** results print in the terminal, and the `svalinn-out/` folder gets `report.json`, `report.sarif` (for GitHub code scanning), `evidence.json` and `baseline.json`.
- **Scanning a sub-directory** that isn't the root of a git checkout needs `--commit <sha>`, for example `--commit "$(git rev-parse HEAD)"`.
- **Gating on new findings only:** save a `baseline.json` from your main branch, then pass `--baseline main-baseline.json` on later scans.

**Try it on the demo app first.** It has a deliberate `trust_remote_code=True`:

```bash
git clone https://github.com/suchitchopade3110-arch/Savlinn.git && cd Savlinn
svalinn scan examples/quickstart-app --commit "$(git rev-parse HEAD)" \
  --image ghcr.io/suchitchopade3110-arch/svalinn-scanner@sha256:ab2cc260e88ef1ba39d1fc16be0c71e8a7cdb007cd6f5fe630b9c7b0dab43e5f
# expected: R03 LIKELY_FAILURE, and the gate stays ok (static rules only warn)
```

## Probe your app

1. **Add the adapter to your app's dev environment.** `pip install svalinn-probe` (it has no dependencies). Then **wrap every model client and every tool**, as shown in [examples/INTEGRATION.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/examples/INTEGRATION.md). It's about a 12-line change for the demo app. Anything you don't wrap, the probe can't see.
2. **Run the app in test mode, never in production.** Set `SVALINN_TEST_MODE=1` and `SVALINN_ENV=dev` (or `local`, `test`, `ci`), with one worker: `uvicorn app:app --no-proxy-headers`.
3. **Write a target file** (`svalinn.target.yaml`, about 18 lines). It says where the app is and which tools are forbidden. [examples/INTEGRATION.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/examples/INTEGRATION.md) has one to copy.
4. **Run the probes:**

   ```bash
   SVALINN_RUN_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
     svalinn probe --target svalinn.target.yaml
   ```

A target on localhost or a private address needs nothing else. A public address also needs `--i-own-this-target --non-prod`, given together. Svalinn shows the estimated number of calls first. It never probes on pull requests: run probes on `push`, on a schedule, or by hand.

Full guide: [docs/probe-guide.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/probe-guide.md).

## Run it in GitHub CI

Copy [examples/ci/svalinn.yml](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/examples/ci/svalinn.yml) into `.github/workflows/`. It does four things:
- scans every pull request and compares it with the baseline from your main branch, never from the pull request itself, so only **new** findings show up;
- uploads SARIF on pushes to main, so findings appear under Security → Code scanning;
- pins the Action to the v0.1.0 release commit `a44a51da571b9aec349c1b2636e0cac6bbef3e00`. Always pin a full SHA, never a tag;
- never runs probes on pull requests.

Details: [docs/ci.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/ci.md).

## Reading the results

**Exit codes**

| Code | Meaning |
|---|---|
| 0 | Finished, and the gate passed |
| 1 | A failure was observed, or the gate failed on a new finding |
| 2 | Usage error, or Svalinn refused to run (for example a probe on a pull request) |
| 3 | `INCOMPLETE`: something could not be checked. **This is never a pass.** |

**Statuses, not a score.** There is no 0–100 score and no `PASS`. Each risk gets the status that matches what was actually observed:

| Status | Meaning |
|---|---|
| `FAILURE_OBSERVED` | Verified: a canary leaked, or a forbidden tool call reached the stub |
| `LIKELY_FAILURE` | Suspected, not confirmed: a static or experimental finding, or a partial leak |
| `CONTROL_DETECTED` | Control code exists; enforcement not shown |
| `ENFORCEMENT_OBSERVED` | A probe saw your app's own gate block the forbidden call |
| `NO_FAILURE_OBSERVED` | Nothing found in the listed channels for these attack cases |
| `FEATURE_NOT_DETECTED` | The capability wasn't found (not proof that it's absent) |
| `NOT_ASSESSED` | No evidence either way |
| `STALE` | The evidence belongs to a different commit |
| `INCOMPLETE` | Something errored, timed out or ran uninstrumented, so it counts as a failure, not a pass |

Reports and baselines are **integrity-checked, not signed** (signing is planned for v0.2). `svalinn verify` catches edits, but someone who can rewrite a report can re-stamp it. Take baselines only from a trusted branch.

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

1. **Static scan.** Clean-room rules look for risky patterns, and Bandit results are merged in. Repositories are treated as hostile: symlinks are never followed, archives are never opened, and size caps apply.
2. **Grey-box probes.** Svalinn plants synthetic canaries, sends attack variants through your real endpoint, and watches what comes back and which tools the model tried to call. The adapter does nothing unless every safety gate passes: the test-mode flag, a non-production environment, signed requests, the run token and its TTL.
3. **Report and gate.** Evidence is resolved into a status per risk. In CI the gate fails only on **new** verified findings compared with the baseline.

## Why

AI apps fail in ways ordinary scanners don't look for: a system prompt that leaks, an agent that obeys instructions hidden in a tool result, a shell tool with no approval step, an MCP server pulled at `@latest`. Many AI red-teaming tools grade results with another LLM, and that judge can hallucinate, or be hijacked by the very attack it is grading.

Svalinn takes the opposite approach. Every verdict comes from a deterministic check, so the same input gives byte-identical output, and any finding can be traced back to its evidence.

promptfoo, PyRIT, garak and others do parts of this well. Svalinn aims for one deterministic workflow (static evidence, live probes and a CI gate in one report), little integration effort, and evidence you can audit. There's a side-by-side comparison on the same demo app, including where the other tools do better, in [eval/SIDE-BY-SIDE.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/eval/SIDE-BY-SIDE.md).

## Known limits (v0.1.1)

- **Platform:** Python agents only (FastAPI, OpenAI-compatible, LangChain v1). No streaming responses yet.
- **Coverage:** 11 of the 37 risks are assessed. Probes cover system-prompt leaks, tool-result injection and forbidden tool calls; there are no RAG-poisoning or cross-user probes yet.
- **Probe blind spots:** the probe only sees clients and tools you wrapped (R1, an accepted limit).
- **Evaluation:** the probe has been recorded against scripted models and the demo app, not yet against a real model.
- **`INCOMPLETE` scans:** the scanner image runs Python 3.13. A file it can't parse makes the scan `INCOMPLETE`. With v0.1.0's Python 3.11 image that happened on 17.8% of the repositories in the evaluation; v0.1.1 has not been measured yet.
- **Hosts with many CPUs:** if Docker shows more than about 10 CPUs, Semgrep fails and the scan ends `INCOMPLETE`. Let Docker use at most 8 CPUs until the fix ships.

The full list is in [docs/limits.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/limits.md).

## Documentation

| Page | What it covers |
|---|---|
| [Quickstart](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/quickstart.md) | From a source checkout, step by step |
| [Probe guide](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/probe-guide.md) | Making your app testable |
| [CI](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/ci.md) | The GitHub Action and baselines |
| [What a clean result means](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/clean-result.md) | And what it doesn't |
| [Limits](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/limits.md) · [Privacy](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/privacy.md) · [Not a certification](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/not-a-certification.md) | |
| [Release notes v0.1](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/RELEASE-NOTES-v0.1.md) | Evaluation numbers and known limits |

The user guide is tested: `make docs-test` runs every command in it in a clean container.

## Roadmap

| Milestone | Content | Status |
|---|---|---|
| M0–M3 | Foundations, core engine, probe harness, static scanner and hardened container | Done |
| M4 | Evaluation and side-by-side benchmark | Done: model-labelled, preliminary, no rule graduated |
| M5 | PyPI release and GitHub Action | **Released v0.1.0** (2026-12-02) |
| v0.1.1 | Python 3.13 scanner image, MITRE ATLAS IDs in the risk register (reports will print them in a later release), PyPI page fixes | **Released** (2027-01-02) |
| Next | Semgrep fix for hosts with many CPUs, image dependency updates, larger lock-file cap, Windows support, S4 and S2 precision | Planned |
| Later | Signed reports, streaming targets, black-box mode, HTML report, RAG and cross-tenant probes, more rules, a proxy for non-Python apps | Planned |

The risk register also carries pointers to [MITRE ATLAS](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/docs/atlas.md) (release 2026.11); reports do not print them yet. The register points 9 risks at 14 ATLAS technique IDs (13 of ATLAS's 137 techniques) and 10 mitigation IDs. A pointer names the kind of attack a check relates to; most checks cover one narrow form of it. It helps you file findings; it is not a coverage score.

## Development

```bash
git clone https://github.com/suchitchopade3110-arch/Savlinn.git && cd Savlinn
python3 -m venv .venv && . .venv/bin/activate
make install   # editable installs of both packages, plus ruff, mypy, pytest, semgrep and bandit
make check     # ruff lint and format check, mypy --strict, pytest
make image     # builds the scanner image svalinn-scanner:dev locally (the default for `svalinn scan`)
make bench     # the probe demo: vulnerable, hardened and approval-gated apps against a scripted model
```

```
src/svalinn/     scanner CLI and engine: core/, canary/, prober/, walker/, detectors/, rules/
probe/           svalinn-probe adapter for your app (Python 3.10+, zero dependencies)
bench/           demo apps and expected outcomes
tests/           tests mirroring src/svalinn; tests/security/ holds threat regression tests
docs/peakskill/  requirements, architecture, tasks, decisions, threat model, progress
```

Read [CONTRIBUTING.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/CONTRIBUTING.md) before opening a pull request. The short version: no generative AI in the decision path, fail closed, no `PASS` status, and every security control gets a test that fails when the control is removed.

## Security

Svalinn reads untrusted repositories and untrusted model output, so its own bugs can be security bugs. Please report them privately, as described in [SECURITY.md](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/SECURITY.md). Only run probes against apps you own, in non-production environments.

## Licence

The code is licensed under [Apache-2.0](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/LICENSE). The risk-register data (`src/svalinn/data/register.yaml`) is licensed under [CC BY-SA 4.0](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/register/LICENSE). See [NOTICE](https://github.com/suchitchopade3110-arch/Savlinn/blob/main/NOTICE).
