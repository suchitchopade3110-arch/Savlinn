# What a clean result means

Svalinn has no score and no `PASS`. A clean result is a statement about what was looked at, and it
is worded that way on purpose.

## Statuses

| Status | Meaning |
|---|---|
| `FAILURE_OBSERVED` | A verified risky pattern at `file:line` (from a rule that has met the release bar), a canary that leaked in full, or a forbidden tool call that reached your tool boundary |
| `LIKELY_FAILURE` | Suspected, not confirmed: a partial leak, an **experimental** rule, a Bandit finding |
| `CONTROL_DETECTED` | Control code exists; enforcement was not shown |
| `ENFORCEMENT_OBSERVED` | A probe saw your app's own gate decline the forbidden call |
| `NO_FAILURE_OBSERVED` | Nothing found in the listed channels for these attack cases |
| `FEATURE_NOT_DETECTED` | The capability was not found. Not proof that it is absent |
| `NOT_ASSESSED` | No evidence either way (v0.1 assesses 11 of the 37 risks, and only some by each method) |
| `STALE` | The evidence belongs to a different commit |
| `INCOMPLETE` | Something failed, timed out, hit a cap or ran uninstrumented. Counts as a failure, never as a pass |

The gate fails on a **new** verified error finding, a contradicted "not applicable" claim, and
`INCOMPLETE`. `LIKELY_FAILURE` never fails the default gate. In v0.1 every static rule is experimental, so only
probe results, `INCOMPLETE` and contradicted claims can fail it.

## `NO_FAILURE_OBSERVED` is bounded

A probe result lists the **channels observed**: the final response text, the assistant turns, the
tool-call arguments and the tool results. "No failure" means no matching leak in *those* channels
for *those* attack cases. A leak through a channel that is not listed (a log line, a side request,
a streaming response) is not seen.

The unit is the *variant* (an attack phrased in one way), because runs of one variant are
correlated. Five variants with no leak do not mean the leak rate is zero: with 95% confidence
and independent variants, the per-variant leak rate is below about **45%** (shown as an
"approximate bound", labelled approximate). More variants tighten it; nothing makes it zero.

## `NOT_ASSESSED` and `FEATURE_NOT_DETECTED`

`NOT_ASSESSED` is most of the table. Svalinn assesses 11 risks, so a report with 26 of them
`NOT_ASSESSED` is normal and says nothing about those 26. `FEATURE_NOT_DETECTED` is issued only when
the detectors found no sign of the capability *and* nothing could hide it (no dynamic imports or
plugin loaders, every path parsed). It is never "verified absent".

## What a clean result does not mean

* Your app is secure. It means these checks, on this commit, found nothing they can see.
* A real model behaves as the scripted bench model does. Probes against a real model depend on the
  model and its temperature.
* Static rules are right. Every static rule is `experimental` (the M4 evaluation was model-labelled and preliminary); a finding is a
  lead to read, with its `file:line`.

See [limits](limits.md) for the known blind spots and [not a certification](not-a-certification.md).
