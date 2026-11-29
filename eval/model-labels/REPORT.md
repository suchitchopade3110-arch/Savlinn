# M4 evaluation — MODEL-LABELLED, NOT HUMAN-VERIFIED

> **Every label in this report was written by Claude models, not by a human.** Suchit chose
> this on 2026-11-28 instead of labelling the items himself, with no human check. Claude
> models also helped build the rules being measured, so these numbers are a model's
> judgement of a model-built tool. They are published as **preliminary**. Per Suchit's
> decision **no rule graduates on them**: every rule stays `experimental`. Human labels
> (`eval/labels/`, `scripts/label.py`) remain the path to graduation.

Labellers: claude-opus-5-5-max. Agreement check: claude-opus-5-5-high-check.

## Precision per rule (pre-registered bars shown for reference only)

| Rule | n | strict TP | strict precision | Wilson 95% | lenient acceptable | lenient precision | would meet bar? |
|---|---|---|---|---|---|---|---|
| S1a | 19 | 14 | 0.737 | 0.512 to 0.882 | 14 | 0.737 | no (n < 20) |
| S2 | 30 | 25 | 0.833 | 0.664 to 0.927 | 25 | 0.833 | no |
| S4 | 30 | 13 | 0.433 | 0.274 to 0.608 | 18 | 0.600 | no |

## Agreement between the two models (strict outcome, seeded 30% sample)

n = 24 · observed agreement 0.917 · Cohen's κ 0.814 · PABAK 0.833. This is model-vs-model agreement, not the pre-registered human intra-rater check.

## Detector error (N12)

120 cells labelled (0 unsure). Eligible 'not detected' cells: 29, decided 29, labelled present 3 → rate 0.103 (Wilson upper 0.264; bar ≤ 0.05). Model-vs-model agreement on the 30% detector sample: 1.000 over 36 cells.

### Detector verdict vs label, per capability (all labelled cells)

| Capability | detector present & label present | not detected & absent | not detected but labelled present (miss) | present but labelled absent |
|---|---|---|---|---|
| agents_tools | 14 | 5 | 1 | 0 |
| code_execution | 9 | 9 | 0 | 2 |
| frontier_model | 14 | 3 | 2 | 1 |
| memory | 1 | 10 | 9 | 0 |
| multi_agent | 0 | 14 | 6 | 0 |
| rag | 4 | 13 | 3 | 0 |

## Label-free results (unchanged, from Phase 1)

Mutation recall, robustness, determinism and the side-by-side comparison do not depend on labels; see `eval/PHASE1-RESULTS.md` and `eval/SIDE-BY-SIDE.md`.

## Decision

No rule changes maturity. `src/svalinn/rules/maturity.yaml` is untouched. The numbers above are preliminary and model-labelled; graduation needs human labels.
