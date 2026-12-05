# Evidence for the M5-D audit of v0.1.0

Report: `docs/peakskill/AUDIT-v0.1.0.md`. File names start with the check number (`A1`... `G24`).
The four helper scripts are stored as `*.py.txt` so that `make lint` (ruff) does not treat throwaway
audit code as product code; copy one to `.py` to run it (`python -I script.py ...`, arguments in its docstring).
Downloaded archives are not committed, only their hashes and file lists (`A1-*`, `A2-*`).
Paths such as `$W` stand for the auditor's scratch directory.
