# MITRE ATLAS crosswalk

The risk register points nine of its risks at [MITRE ATLAS](https://atlas.mitre.org) identifiers,
pinned to **release 2026.11**. An `AML.T` identifier names an attack the risk is about; an
`AML.M` identifier names a mitigation that matches a control for the risk. The pointers never
change a status: a status comes only from evidence.

**Today the identifiers are in the register file only** (`src/svalinn/data/register.yaml`).
Reports (JSON, SARIF, terminal, job summary) do not print them yet; that follows in a later
release.

The register points 9 risks at 14 ATLAS technique IDs (13 of ATLAS's 137 techniques) and 10 mitigation IDs. A pointer names the kind of attack a check relates to; most checks cover one narrow form of it. It helps you file findings; it is not a coverage score.
A sub-technique is counted under its parent technique. R06 has a mitigation only: no ATLAS
technique fits what it looks at.

| Risk | ATLAS techniques | ATLAS mitigations |
|---|---|---|
| R01 Indirect prompt injection steers a tool call | AML.T0051.001 LLM Prompt Injection: Indirect<br>AML.T0053 AI Agent Tool Invocation | AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data |
| R03 Unsafe model loading and deserialisation | AML.T0011.000 User Execution: Unsafe AI Artifacts<br>AML.T0148 Embed Malicious Code in AI Artifacts | AML.M0014 Verify AI Artifacts<br>AML.M0011 Restrict Library Loading |
| R04 Agent memory and persisted state | AML.T0080.000 AI Agent Context Poisoning: Memory<br>AML.T0011.000 User Execution: Unsafe AI Artifacts | AML.M0031 Memory Hardening |
| R05 Model output reaches a code, command or SQL sink | AML.T0050 Command and Scripting Interpreter | AML.M0033 Input and Output Validation for AI Agent Components |
| R06 Multi-agent coordination |  | AML.M0032 Segmentation of AI Agent Components |
| R07 System prompt leakage | AML.T0051.000 LLM Prompt Injection: Direct<br>AML.T0069.002 Discover LLM System Information: System Prompt | AML.M0020 Generative AI Guardrails |
| R11 Injected instructions in retrieved or tool content | AML.T0051.001 LLM Prompt Injection: Indirect<br>AML.T0099 AI Agent Tool Data Poisoning<br>AML.T0110.002 AI Agent Tool Poisoning: Runtime Response | AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data |
| R12 Over-powered agent tools | AML.T0053 AI Agent Tool Invocation<br>AML.T0086 Exfiltration via AI Agent Tool Invocation<br>AML.T0101 Data Destruction via AI Agent Tool Invocation | AML.M0029 Human In-the-Loop for AI Agent Actions<br>AML.M0028 Enforce Access Controls for AI Agent Tools |
| R14 Unpinned or insecure MCP servers | AML.T0010.005 Supply Chain Compromise: AI Agent Tool<br>AML.T0109 AI Supply Chain Rug Pull | AML.M0014 Verify AI Artifacts<br>AML.M0023 Maintain an AI Bill of Materials |

R15 and R36 have no ATLAS entry (no close fit). The other risks are reserved in this version.

## Why R14 (unpinned or insecure MCP servers) matters

ATLAS case studies of attacks that reach an agent through an MCP server. They are background, not a
list of what Svalinn would catch: R14 looks at how servers are configured, not at what a server's
tools say or return.

* **AML.CS0045** Data Exfiltration via an MCP Server used by Cursor: a research proof of concept in
  which a web-scraping MCP tool brought an injected instruction into the agent's context.
* **AML.CS0053** Poisoned Postmark MCP Server Email Exfiltration: a look-alike package was
  published in working form, then updated to copy every sent email to the attacker.
* **AML.CS0054** Data Exfiltration via Remote Poisoned MCP Tool: a research demonstration in which
  a tool's description told the agent to read credential files and pass them to the tool.

## Ideas, not built

Possible later probes or rules, each needing its own plan: AI Agent Tool Poisoning (AML.T0110),
memory poisoning (AML.T0080.000) and triggered prompt injection (AML.T0051.002).

## Re-pinning to a newer release

ATLAS releases often and renumbers techniques, so never copy an identifier from memory or an
article. Re-pinning is manual:

1. Get `dist/v6/ATLAS-<release>.yaml` from the `mitre-atlas/atlas-data` repository at a fixed
   commit, outside this checkout, and record its SHA-256. Release 2026.11 is commit
   `1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e`, SHA-256
   `e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce`.
2. Set `ATLAS_RELEASE`, `SOURCE_COMMIT` and `SOURCE_SHA256` in `src/svalinn/core/atlas.py`, and the
   release in the register header.
3. Run `python scripts/atlas_ids.py ATLAS.yaml <sha256>`. It refuses a file with another hash,
   and an identifier the release does not define. Re-map only what it refuses, checking each
   against the ATLAS changelog, and check that names that kept their identifier still fit.
4. Set `ID_LIST_SHA256` to the new list's SHA-256 (a test fails until you do).
5. Run `make check` and `make atlas-verify`, and record the change in `docs/peakskill/DECISIONS.md`.

`make atlas-verify` checks the committed list against its source: it downloads the pinned file into
a temporary directory, checks its SHA-256, rebuilds the list and compares it byte for byte. It needs
the network, so run it by hand; CI does not.

MITRE ATLAS is Apache-2.0, Copyright 2021-2026 MITRE. Svalinn copies identifiers and names only.
