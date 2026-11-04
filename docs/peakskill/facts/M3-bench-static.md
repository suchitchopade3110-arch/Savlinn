# M3 static-scan benchmark (N5, M3.9)

Written by `make bench-static` (`scripts/bench_static.py`). Repositories are fetched at pinned commits into `.bench-cache/` and are never vendored. **They are the benchmark corpus: M4's held-out corpus must be disjoint from them.**

## Machine

- date: 2026-11-04 16:00 UTC
- cpu: Intel(R) Xeon(R) Processor @ 2.10GHz
- cores: 4
- memory: 16091 MiB
- kernel: 6.18.44-fc-v233
- docker: 29.9.2 (linux/amd64)
- image: sha256:23fee7add58806d26dd907cb45b61f6d8269dab689b9f2dd9df0302711fef331
- python (host): 3.13.18
- container limits: memory = memory-swap = 4352 MiB (tmpfs 256 MiB + working set 4096 MiB), pids 512, timeout 2100 s; engine budgets: Python 16 MiB, `RLIMIT_AS` 10 GiB

## Results

| Repo | Commit | Role | Python LOC | Python MiB | Wall time | Gate | Findings | Peak memory (engine / sampled) | Budget verdict |
|---|---|---|---|---|---|---|---|---|---|
| [scrapy](https://github.com/scrapy/scrapy) | `596523da9120` | speed | 109,922 | 3.7 | 47 s | complete | 17 | engine 183 MiB, largest tool 183 MiB / 451 MiB | within (3.7 of 16 MiB Python budget) |
| [langchain](https://github.com/langchain-ai/langchain) | `aa2528fb980a` | budget | 425,696 | 14.1 | 126 s | complete | 16 | engine 581 MiB, largest tool 581 MiB / 767 MiB | within (14.1 of 16 MiB Python budget) |
| [llama_index](https://github.com/run-llama/llama_index) | `444fdf068470` | budget | 355,388 | 12.1 | 629 s | INCOMPLETE | 69 | engine 1302 MiB, largest tool 1239 MiB / 1397 MiB | HIT: svalinn-parsers: more than 16777216 bytes of Python source: the rest was not parsed; svalinn-walker: docs/examples/discover_llamaindex/document_management/discord_dumps/help_channel_dump_05_25_23.json: 5751512 b; svalinn-walker: docs/examples/discover_llamaindex/document_management/discord_dumps/help_channel_dump_06_02_23.json: 5962964 b; svalinn-walker: docs/examples/evaluation/UpTrain.ipynb: 3072959 bytes > 2097152; svalinn-walker: docs/examples/index_structs/knowledge_graph/index_kg_embeddings.json: 3825325 bytes > 2097152; svalinn-walker: docs/examples/llm/google_genai.ipynb: 4873037 bytes > 2097152; svalinn-walker: docs/examples/multi_modal/image_to_image_retrieval.ipynb: 2130555 bytes > 2097152; svalinn-walker: docs/examples/multi_modal/multi_modal_rag_nomic.ipynb: 6296499 bytes > 2097152; svalinn-walker: docs/examples/multi_modal/multi_modal_retrieval.ipynb: 5617675 bytes > 2097152; svalinn-walker: docs/examples/multi_modal/structured_image_retrieval.ipynb: 3584677 bytes > 2097152; svalinn-walker: docs/examples/node_postprocessor/index_recency_test.json: 8254066 bytes > 2097152; svalinn-walker: llama-index-integrations/tools/llama-index-tools-openai/examples/multimodal_openai_image.ipynb: more than 5368 |
| [transformers](https://github.com/huggingface/transformers) | `4abc4e580a22` | budget-probe | 1,811,685 | 76.1 | 234 s | INCOMPLETE | 6000 | engine 761 MiB, largest tool 672 MiB / 851 MiB | HIT: svalinn-parsers: more than 16777216 bytes of Python source: the rest was not parsed |

## Targets

- N5 speed: scrapy (109,922 LOC) in 47 s on 4 cores: **MET** (limit 300 s)
- M3.9 budgets: langchain: under the 16 MiB Python budget and the 10 GiB `RLIMIT_AS` (no cap marker, no memory failure)
- M3.9 budgets: llama_index: **a budget was hit; recorded as a question for Suchit** (see Markers)
- M3.9 budgets: transformers: **a budget was hit; recorded as a question for Suchit** (see Markers)

## Markers (every cap-hit INCOMPLETE marker names its cap and value)

- llama_index: `svalinn-parsers` OTHER: docs/examples/evaluation/multi_modal/multi_modal_rag_evaluation.ipynb: code cell(s) [9, 46] are not Python and were not scanned
- llama_index: `svalinn-parsers` OTHER: docs/examples/evaluation/retrieval/retriever_eval.ipynb: code cell(s) [24] are not Python and were not scanned
- llama_index: `svalinn-parsers` OTHER: docs/examples/finetuning/embeddings/finetune_embedding_adapter.ipynb: code cell(s) [53] are not Python and were not scanned
- llama_index: `svalinn-parsers` OTHER: docs/examples/index_structs/knowledge_graph/NebulaGraphKGIndexDemo.ipynb: code cell(s) [20] are not Python and were not scanned
- llama_index: `svalinn-parsers` OTHER: docs/examples/llama_dataset/ragdataset_submission_template.ipynb: code cell(s) [14, 22, 33, 40, 48] are not Python and were not scanned
- llama_index: `svalinn-parsers` OTHER: docs/examples/llm/ai21.ipynb: code cell(s) [8] are not Python and were not scanned
- llama_index: `svalinn-parsers` OTHER: docs/examples/llm/deepinfra.ipynb: code cell(s) [0] are not Python and were not scanned
- llama_index: `svalinn-parsers` CAP_EXCEEDED: more than 16777216 bytes of Python source: the rest was not parsed
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/discover_llamaindex/document_management/discord_dumps/help_channel_dump_05_25_23.json: 5751512 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/discover_llamaindex/document_management/discord_dumps/help_channel_dump_06_02_23.json: 5962964 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/evaluation/UpTrain.ipynb: 3072959 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/index_structs/knowledge_graph/index_kg_embeddings.json: 3825325 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/llm/google_genai.ipynb: 4873037 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/multi_modal/image_to_image_retrieval.ipynb: 2130555 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/multi_modal/multi_modal_rag_nomic.ipynb: 6296499 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/multi_modal/multi_modal_retrieval.ipynb: 5617675 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/multi_modal/structured_image_retrieval.ipynb: 3584677 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: docs/examples/node_postprocessor/index_recency_test.json: 8254066 bytes > 2097152
- llama_index: `svalinn-walker` CAP_EXCEEDED: llama-index-integrations/tools/llama-index-tools-openai/examples/multimodal_openai_image.ipynb: more than 536870912 bytes to scan
- transformers: `svalinn-parsers` CAP_EXCEEDED: more than 16777216 bytes of Python source: the rest was not parsed

## Engine summary lines

- scrapy: `scanned 578 files; 11 findings; 0 incomplete markers; pinned tools {'semgrep': '1.183.0', 'bandit': '1.9.4'}; python source 3891645 of 16777216 bytes; peak memory engine 183 MiB, largest tool 183 MiB`
- langchain: `scanned 3067 files; 10 findings; 0 incomplete markers; pinned tools {'semgrep': '1.183.0', 'bandit': '1.9.4'}; python source 14762171 of 16777216 bytes; peak memory engine 581 MiB, largest tool 581 MiB`
- llama_index: `scanned 8227 files; 63 findings; 19 incomplete markers; pinned tools {'semgrep': '1.183.0', 'bandit': '1.9.4'}; python source 53128932 of 16777216 bytes; peak memory engine 1302 MiB, largest tool 1239 MiB`
- transformers: `scanned 6657 files; 5994 findings; 1 incomplete markers; pinned tools {'semgrep': '1.183.0', 'bandit': '1.9.4'}; python source 79826245 of 16777216 bytes; peak memory engine 761 MiB, largest tool 672 MiB`
