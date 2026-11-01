# svalinn-probe

Test-mode adapter that lets [Svalinn](../README.md) run grey-box probes against an AI app you own.

**Status: not implemented.** Planned in milestone M2.

When built, it will:

- wrap your ASGI app, OpenAI-compatible client, LangChain v1 agent and tools
- plant synthetic canaries in the system prompt and tool results
- stub side-effecting tools so a forbidden call reaches the boundary but its side effect is blocked
- do nothing at all (identity no-op) unless every safety gate passes

Never enable it in production. Svalinn's static rule SX flags test mode left on in a production config.
