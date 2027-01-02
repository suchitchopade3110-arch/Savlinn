# Svalinn user guide

Svalinn v0.1.0 is **pre-alpha** and published on PyPI (`svalinn-scan` and `svalinn-probe`). This guide describes what works today and says plainly where it does not.

| Page | What it covers |
|---|---|
| [Quickstart](quickstart.md) | Install from a checkout, scan a repository, check the report, run a first probe |
| [Probe guide](probe-guide.md) | Make your own app testable with `svalinn probe` (the integration guide) |
| [CI: the GitHub Action](ci.md) | The safe pull-request pattern, baselines, SARIF |
| [What a clean result means](clean-result.md) | Statuses, channels observed, approximate bounds, `NOT_ASSESSED` |
| [Limits and untested attack surfaces](limits.md) | R1, S1, S4 name matching, experimental rules, every cause of `INCOMPLETE` |
| [Privacy](privacy.md) | What Svalinn sends (nothing) and what your own app sends |
| [Not a certification](not-a-certification.md) | What a report is not |
| [MITRE ATLAS crosswalk](atlas.md) | The ATLAS identifiers the risk register points to (not a coverage claim) |
| [Release notes v0.1](RELEASE-NOTES-v0.1.md) | What blocks and what warns, the model-labelled evaluation, every known limit (generated from the recorded results) |

**These pages are tested.** `make docs-test` clones the repository into a clean container and runs
every command in these pages in order, checking the exit code and the output lines shown under the
command. In a command block, `# exit N` after a command is the expected exit code (0 if absent) and
each `# > text` line under it must appear in the command's output. A block tagged `bash notest`
is not run and must say why on its first line. `make docs-test` runs the commands as root in a
container that can reach the host's Docker daemon: use it on a throwaway or GitHub-hosted machine,
not on a shared self-hosted runner.
