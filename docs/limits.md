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

Every static rule (S1a, S1b, S2, S3, S4, SX), the capability detectors and Bandit ingestion are
`experimental` until the M4 evaluation. They report `LIKELY_FAILURE` at most, never fail the gate,
and have not been measured for precision or recall. S1b, S3, SX, R1 and Bandit ingestion stay
experimental after M4 whatever the numbers say.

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
* `svalinn probe` run directly (not through the Action) does not refuse pull-request events yet.
  Never call it from a workflow that runs on pull requests.
* The static gate cannot fail on a static finding until a rule graduates from `experimental`.
* A pull request can edit the workflow that runs Svalinn. Make the check required and require
  review for changes under `.github/workflows` ([CI](ci.md)).

## Causes of `INCOMPLETE` (exit 3)

A run is `INCOMPLETE`, never a pass, when:

* Docker is missing or its daemon is unreachable, or the scanner container fails, is killed
  (exit 137, out of memory) or exceeds its time limit;
* a cap is hit: file size or count, bytes read, parser depth or alias count, the memory budget, the
  output size. The marker names the cap and its value;
* Semgrep or Bandit errors, times out, or reports an error entry in its output;
* the scan produced no evidence at all ("nothing was assessed");
* the scanned directory is not a git checkout and no `--commit` was given (a sub-directory of a
  repository counts: pass `--commit`);
* a file name the evidence model cannot represent (for example a first path component with a colon
  as its second character, such as `a:b.py`) makes the engine refuse the tree;
* a probe: a tool ran outside the adapter, a requested tool call never reached the stub boundary,
  an iteration had no model call, a model-request count does not match, a pending interrupt
  needs a resume, a response or event was malformed, or the call budget was exceeded without `--yes`;
* a baseline or report is unreadable, edited, or was produced by a different resolver, register or
  tool version;
* in CI: the trusted base commit is not in the checkout, the trusted baseline is corrupt, or the
  event is not supported.

Each message says which. If many of your runs are `INCOMPLETE` for the same cap, that is a
tuning problem to report, not something to switch off.
