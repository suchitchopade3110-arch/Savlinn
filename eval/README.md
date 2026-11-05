# eval/ — the M4 evaluation

Everything here belongs to one **single-labeller evaluation** of the rules S1a, S2 and S4 (pre-registered in
[`PREREGISTRATION.md`](PREREGISTRATION.md)). Nothing in this directory was labelled by the builder.

| Path | What it is | Written by |
|---|---|---|
| `PREREGISTRATION.md` | procedure, seed, queries, filters, frozen engine, metrics, rubric, limits; amendments at the end | builder, frozen before any query or scan |
| `rubric.yaml` | the yes/no questions per rule and the detector question (`draft-1` until Suchit approves it) | builder, approved by Suchit |
| `corpus/snapshot.json` | every raw GitHub search hit and every repository examined, with its metadata | `scripts/eval_corpus.py collect` |
| `manifest.json` | the held-out repository list with pinned SHAs, the frozen engine and image ID | `scripts/eval_corpus.py pick` |
| `scans/` | three-run scan summary, run log with timestamps, the first run's evidence of every repository (`.json.gz`) | `scripts/eval_scan.py` |
| `items/items.jsonl` | the findings Suchit labels (what he sees: rule, file, code, link; **no** severity or status) | `scripts/eval_items.py` |
| `items/linkage.jsonl` | what Svalinn said about each item (severity, status inputs): used only by the report, never shown | `scripts/eval_items.py` |
| `items/detector-items.jsonl`, `detectors/evidence-lists.json` | the detector round cells and the evidence lists for every scanned repository | `scripts/eval_items.py` |
| `mutation/` | mutation recall: every mutant, what was inserted, whether it was caught, miss classes | `scripts/eval_mutation.py` |
| `side-by-side/`, `SIDE-BY-SIDE.md` | Svalinn, garak and promptfoo on the bench apps | `scripts/bench_compare.py` |
| `labels/*.csv` | **Suchit's labels**, written only by `scripts/label.py` from his typed answers (Phase 2/3) | `scripts/label.py` |

Commands (all from the repository root, in the venv):

```bash
make eval-corpus        # the pick is what procedure + seed + snapshot give; disjoint from every recorded repository
make eval-determinism   # the recorded scans: no crash, identical x3, every scan after the manifest commit
make eval-mutation      # rebuild the mutants and re-run them in the scanner image (Docker)
make bench-compare      # needs `make bench-compare-setup` once (garak, promptfoo in .compare-tools/)
python scripts/label.py             # Suchit: round 1
python scripts/label.py --round detectors
python scripts/label.py --relabel   # Suchit, 14 days or more after round 1
```
