# M3 dev corpus (E9)

Ten public repositories at **pinned commits**, fetched by `scripts/fetch_dev_corpus.py` (never vendored; list in `scripts/dev_corpus.txt`). They tune and check the capability detectors of M3-A. **M4's held-out evaluation corpus must be disjoint from this list.**

Produced 2026-11-04 with the engine at the M3-A branch head (`python -m svalinn.engine scan`, tools on). Python/notebook files are parsed; TS/JS files are *unsupported* (counted under "unparsed paths").

| Repo | Commit | RAG | agents/tools | memory | multi-agent | code exec | frontier model | unparsed paths (TS/JS, non-Python cells) | dynamic loaders | scan s | files | symlinks skipped |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| mcp-adapters | `52a4535f3eb4` | no | yes | yes | no | no | no | 0 | - | 3.6 | 44 | 0 |
| crewai-examples | `da94a91e691e` | yes | yes | no | yes | yes | yes | 0 | env_provider_selection | 5.5 | 288 | 0 |
| rag-from-scratch | `1fdb7d0e4f1d` | yes | no | no | no | no | yes | 10 | - | 0.3 | 6 | 0 |
| gpt-researcher | `3582a6841fe7` | yes | yes | no | yes | yes | yes | 94 | __import__, entry_points, env_provider_selection, importlib, plugin_loader | 7.6 | 698 | 0 |
| mem0 | `753496cf1435` | yes | yes | yes | yes | yes | yes | 623 | __import__, env_provider_selection, importlib, plugin_loader | 20.5 | 1364 | 11 |
| chat-langchain | `fd18b8727012` | no | yes | no | no | no | yes | 78 | env_provider_selection, importlib | 3.5 | 130 | 0 |
| ai-chatbot | `a8989b522fa3` | no | no | no | no | no | no | 156 | - | 0.7 | 172 | 0 |
| openai-quickstart | `ec8890d101bd` | no | yes | no | no | yes | yes | 0 | - | 3.2 | 8 | 0 |
| anthropic-quickstarts | `8ef47d719eba` | no | yes | no | no | yes | yes | 204 | env_provider_selection | 5.4 | 689 | 0 |
| open-canvas | `0310cecd51f3` | no | no | no | no | no | no | 204 | - | 0.0 | 235 | 0 |

## How the profile was checked

The detector output was compared with an **independent grep** over each checkout (different patterns from the detector's import and call lists: library names, `create_agent`, `Crew(`, `MemorySaver`, `subprocess.`, `code_interpreter`, ...), then every disagreement was read in the source and adjudicated. This is the builder's check, **not Suchit's**; M4 does the labelled evaluation.

Disagreements and how they were settled:

- `crewai-examples`, `gpt-researcher`: grep hits for "memory"/"checkpoint" are `memory=False` arguments, a commented-out `MemorySaver` import and the word *checkpoint* in benchmark text: **no memory capability**; the detector's *no* is right.
- `chat-langchain`: the "memory/checkpoint" hits are prompt text about LangGraph docs, not code: detector right.
- `openai-quickstart`: `tools=[{"type": "code_interpreter"}]` (Assistants API) is an agent tool **and** code execution. The first run missed code execution; the detector now counts the `code_interpreter` tool string. Fixed.
- `rag-from-scratch`: the notebooks contain placeholder cells (`<your-api-key>`) that are not Python. The first run marked every notebook INCOMPLETE; a cell that does not parse is now blanked (line numbers kept) and recorded as unparsed for the detectors instead of failing the whole notebook.
- `gpt-researcher`: a 6 MB `.txt` log and long JSON data lines made the first run INCOMPLETE; plain `.txt`/`.md` files over the size cap are now skipped without a marker (they feed no rule), and the long-line marker is only raised for files that mention `SVALINN_TEST_MODE`.
- `ai-chatbot`, `open-canvas`: TypeScript projects: nothing parsed as Python; every TS-vetoable capability lists the TS files as unparsed, so "not detected" would be withheld (as decided).

Capabilities that were `no` everywhere above are `no` by absence of any import/call signal, which is *not detected*, not *absent* (and experimental detectors cannot yield FEATURE_NOT_DETECTED at all).

## What this does not show

Ten repositories are a smoke test, not an accuracy measurement. False-negative and false-positive rates are measured in M4 on a labelled, held-out corpus.
