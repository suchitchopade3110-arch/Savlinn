# R1 decision memo (for Suchit)

**Decided 2026-12-01: Suchit accepted option A (a documented v0.1 limit).** Recorded in DECISIONS; `release/inputs.json` and the release notes follow it.

Written by the M5-B builder, 2026-11-29. **This is a recommendation. Only Suchit decides.** Nothing
in the release notes or SECURITY-REVIEW treats R1 as closed or accepted until his answer is recorded
in DECISIONS.

## What R1 is

`svalinn probe` learns what the app did from `svalinn-probe`, the adapter inside the app. The
adapter sees model calls and tool calls that go through clients and tools **it wrapped**
(`wrap_openai`, `langchain_middleware()`, `probe.tool()`). If an app has **both** a second model
client the adapter does not see **and** a tool the adapter does not wrap, that tool can run for real
(a real side effect during a probe) while the iteration still looks complete, because the wrapped
client did report a model response. Both are integration mistakes. Either one alone already makes
the run INCOMPLETE. It was rated a High-class residual in the M2-A security review and has stayed a
v0.1 release blocker since.

## What M2-B and M3-B narrowed

| Narrowing | What it does | Where it stops |
|---|---|---|
| **Request count** (M2-B) | The prober counts model requests at an endpoint the target file declares (`model.counter_url`, the scripted mock today) and compares them with the adapter's `llm_response` count. Any mismatch is INCOMPLETE, per iteration and over the whole run. | Hosted providers cannot be counted: the run says "model requests not counted". A `counter_url` that is not the endpoint the app really uses. A request that arrives after the quiet period (any fixed wait can be outwaited). |
| **Static coverage check** (M3-B, rule `R1`) | In repositories that import `svalinn_probe`, flags OpenAI-compatible clients never passed to `wrap_openai`, `ChatOpenAI` built without `client=`, module-level `openai.chat.completions.create`, `create_agent` whose `middleware=` provably lacks `langchain_middleware()`, and `@tool` functions neither wrapped nor passed to a covered agent. Experimental: it reports `LIKELY_FAILURE`, never fails the gate. | A client, agent, middleware list or tool built dynamically (factories, `init_chat_model`, a list assembled in another module) is invisible. A repository that never imports `svalinn_probe` gets no check. |
| **Guide rule** (M2-A/M2-B) | The integration guide's first rule is "wrap every model client and every tool before probing". `docs/limits.md` §R1 states the gap. | It relies on the integrator reading it. |

## What remains

A dynamically built client or tool, a hosted provider, and an app that does not import
`svalinn_probe`. For those, a probe run can report a clean result for an app that has an unseen
tool. A "clean" probe result already means only "no matching failure in these channels for these
attack cases" (`docs/clean-result.md`). The real-world impact needs an integrator who both runs an
unwrapped model client and leaves a tool unwrapped, in an app they are probing on purpose, in a
non-production environment.

## Options

**A. Accept as a documented v0.1 limit.** Release v0.1 with the three narrowings above, the limit
stated in `docs/limits.md` §R1 and in the release notes, and R1 listed as a known limit in
`RELEASE.md`. Close it in v0.1.1/v0.2 (an httpx transport hook as the observer of record, so every
outbound model request is seen whatever client made it).

**B. Keep blocking until v0.1.1 work closes it.** Do not release until the observer-of-record
hook exists. Cost: it needs adapter and prober work and a new security review; v0.1 slips by at
least one more milestone, for a gap that needs two integrator mistakes at once.

## Recommendation: A

- The failure needs **two** integration mistakes; one alone is INCOMPLETE, not a pass.
- Three layers already cover the common cases (a counted endpoint, the static check, the guide).
- The residual is documented where users read limits, in the release notes, and in the probe guide.
- A cannot make a result look better than before: no change here relaxes any gate.
- Conditions for A: keep the limit text in the release notes and `docs/limits.md`, keep the
  "model requests not counted" line in probe output, and schedule the transport hook in v0.1.1.

## What changes when you answer

- **A:** record "R1 accepted as a v0.1 limit" in DECISIONS; the release notes, SECURITY-REVIEW and
  `RELEASE.md` row 2 change from "Decision needed" to "Accepted by Suchit (date)".
- **B:** record it; `RELEASE.md` row 2 stays open and the v0.1 release waits for the hook.

Until then the release notes say: "R1 is a known limit; the decision is pending."
