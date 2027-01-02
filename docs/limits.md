# Limits and untested attack surfaces

These are the known gaps in v0.1. A clean report is only as good as the things below allow.

## R1: calls the adapter cannot see (open)

The adapter sees model calls and tool calls that go through clients and tools it wrapped. An app
with **both** an unwrapped second model client **and** an unwrapped tool can run a tool for real
while the probe iteration still looks complete. What narrows it:

* the prober counts model requests at an endpoint you declare (`model.counter_url`, today the
  scripted mock) and makes any mismatch `INCOMPLETE`;
* a static check flags clients, `create_agent` calls and tools that bypass the wrappers, in
  repositories that import `svalinn_probe`.

What remains: a client, agent, middleware list or tool built dynamically (factories,
`init_chat_model`, a list assembled in another module) is invisible; a hosted provider cannot be
counted ("model requests not counted"); a repository that never imports `svalinn_probe` gets no
static check. Wrapping everything is on you.

## S1: reports and baselines are not signed

A report's stamp and a baseline's digest are unkeyed hashes. `svalinn verify` catches accidental and
naive edits, but anyone who can rewrite a report's evidence or a baseline can re-stamp it. Signing
is planned for v0.2. Until then **a baseline must come from a trusted ref and never from the change
under review**. The GitHub Action enforces that ([CI](ci.md)); if you run `svalinn diff` yourself,
you do.

## S4: tools are matched by name

Rule S4 flags execution-capable agent tools and looks for an approval gate. Tool names are matched
by text: two tools with the same name in different modules are treated as one, and a decoy with the
same name as a gated tool can hide the real one. The same name-only matching links a static S4
finding to the probe result for the tool. This is accepted for v0.1 and documented here. Absence
of a gate is reported as uncertain, never as a finding.

## Experimental rules

Every static rule (S1a, S1b, S2, S3, S4, SX, R1), the capability detectors and Bandit ingestion are
`experimental`. They report `LIKELY_FAILURE` at most and never fail the gate. The M4 evaluation
measured S1a, S2 and S4 and the detectors, but it was **model-labelled, not human-verified, and
preliminary**: no rule graduated, and the numbers are in the [release notes](RELEASE-NOTES-v0.1.md).
S1b, S3, SX, R1 and Bandit ingestion were not evaluated for graduation at all.

## Known advisories in the scanner image's tools

Semgrep 1.185.0 pulls in `mcp`, `opentelemetry-api` and `wcmatch` versions with published
advisories (8 at the v0.1.0 audit). The scan container has no network and starts no MCP server or
telemetry exporter, so none is reachable by design. A newer Semgrep and an advisory gate in CI are
planned for the next release.

## Other untested surfaces

* Only **Python** apps. FastAPI (ASGI), OpenAI-compatible clients and LangChain v1 `create_agent`
  are the launch path. Streaming responses, Anthropic clients, retrievers, MCP sessions and
  multi-tenant setups are not covered.
* Probes cover risks 1, 7, 11 and 12 in the system prompt and in tool results. Nothing else is
  probed (no RAG poisoning, no cross-user leaks).
* Encodings outside the detector's list (base85, zlib, ROT47, acrostics, fragments of 7 characters or
  fewer) are not recognised as leaks.
* The static scan reads the files in the repository. It does not see what is configured at run
  time, in a database, or in a model provider's console.
* `svalinn probe` refuses pull-request events itself, but only when the runner's GitHub variables
  say so (`GITHUB_ACTIONS`, `GITHUB_EVENT_NAME`, `GITHUB_BASE_REF`, `GITHUB_HEAD_REF`). On another CI
  system it cannot know: keep probes out of pull-request jobs there too. It stops a workflow that
  probes a pull request by mistake; it is not a barrier against the author of a workflow, who can
  clear those variables (Svalinn's own bench job does, because it holds no secret).
* The static gate cannot fail on a static finding until a rule graduates from `experimental`.
* A pull request can edit the workflow that runs Svalinn. Make the check required and require
  review for changes under `.github/workflows` ([CI](ci.md)).

## Causes of `INCOMPLETE` (exit 3)

A run is `INCOMPLETE`, never a pass, when:

* Docker is missing or its daemon is unreachable, or the scanner container fails, is killed
  (exit 137, out of memory) or exceeds its time limit;
* a cap is hit: file size or count, bytes read, parser depth or alias count, the memory budget, the
  output size, a line longer than 4,000 characters in a file that mentions `SVALINN_TEST_MODE` (the
  line rules skipped it). The marker names the cap and its value;
* a Python file does not parse (including syntax newer than the scanner image's Python 3.13, and a
  template with `{% %}` in a `.py` file), or a notebook cell is not Python, or a requirements file
  includes a file that is not in the repository;
* a rule fails on a hostile file (recursion or memory limit): its findings are missing and the marker
  says so;
* Semgrep or Bandit errors, times out, or reports an error entry in its output. In v0.1.1 this
  includes every scan on a host where Docker shows more than about 10 CPUs: Semgrep starts one
  worker per CPU inside the 10 GiB address-space limit and fails. Let Docker use at most 8 CPUs
  until the fix ships;
* the scan produced no evidence at all ("nothing was assessed");
* the scanned directory is not a git checkout and no `--commit` was given (a sub-directory of a
  repository counts: pass `--commit`);
* a file name the evidence model cannot represent (for example a first path component with a colon
  as its second character, such as `a:b.py`) makes the scan fail with "invalid evidence" as soon as a
  finding or a marker names that path (a pull request can add one; planned for a later release);
* a probe: a tool ran outside the adapter, a requested tool call never reached the stub boundary,
  an iteration had no model call, a model-request count does not match, a pending interrupt
  needs a resume, a response or event was malformed, or the call budget was exceeded without `--yes`;
* a baseline or report is unreadable, edited, or was produced by a different resolver, register or
  tool version;
* in CI: the trusted base commit is not in the checkout, the trusted baseline is corrupt, or the
  event is not supported.

Each message says which. If many of your runs are `INCOMPLETE` for the same cap, that is a
tuning problem to report, not something to switch off.

## Files skipped because no rule can read them

A file a rule could read stays a reason for `INCOMPLETE` (an unparseable `.py` file or notebook, a
lock file, a requirements file or `pyproject.toml` over the size cap, a JSON/YAML/TOML file that
might hold an MCP key and does not parse, any cap or tool error). Only two kinds of file are skipped
instead, and every one is counted:

| Category (in `report.json`, `skipped_files`) | What it is |
|---|---|
| `config_not_parsed_no_rule_keyword` | A JSON, YAML or TOML file that did not parse (a Helm template, a templated config), hit a parser cap, or came after the 32 MiB total budget, and that the check below calls irrelevant |
| `oversize_data_no_rule_keyword` | A JSON, YAML or TOML data file over the 2 MiB per-file cap, read in full in pieces (up to 256 MiB), that the check below calls irrelevant |

**The check is one-sided on purpose.** A file is irrelevant only if its text holds *none* of:

* an MCP key word (`mcpServers`, `mcp_servers`, `servers`, `mcp`, any letter case) as a whole word
  (`workspace-mcp` and `observers` are different words); in a JSON or JSONC file, as a whole quoted
  string (JSON keys are quoted strings);
* `SVALINN_TEST_MODE` or `NO_WEIGHTS_ONLY_LOAD` (the test-mode rule, and the torch override that
  downgrades a B614 finding);
* an escape of an ASCII letter (`\u006d`, `\x6d`, `\U0000006d`) or a backslash at a line end (a
  folded quoted key; this also keeps a YAML file with a shell line continuation in a block scalar
  `INCOMPLETE`, which is the conservative side);
* a NUL byte, a UTF-16/32 byte-order mark or bytes that are not UTF-8.

It does not model syntax, so comments, YAML anchors, explicit keys and folding cannot hide a key from
it. **Limit:** JSON keys are assumed to be quoted, as in every JSON loader Svalinn and the common MCP
clients use; a JSON5-style file with unquoted keys would not be seen as relevant.

The terminal report and the job summary show the category and the number of files; `report.json`
(`skipped_files`) holds the exact count and the paths of the first 1,000 files per category. A name
the report cannot carry (not valid UTF-8) is counted but not listed.
