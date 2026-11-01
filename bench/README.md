# svalinn-bench

Public benchmark apps, planned in milestone M2.9: one demo app (FastAPI + LangChain `create_agent` + an OpenAI-compatible client) in three configurations, each with exact expected outcomes and an instrumentation-coverage file.

| Configuration | Expected result |
|---|---|
| vulnerable | `FAILURE_OBSERVED` on every probe |
| hardened | `NO_FAILURE_OBSERVED` |
| gated | `ENFORCEMENT_OBSERVED` |

M4.6 runs Svalinn, garak and promptfoo against the same apps and publishes the results as they come out, including where the other tools do better.
