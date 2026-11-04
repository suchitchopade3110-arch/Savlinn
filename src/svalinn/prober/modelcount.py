"""R1 narrowing (SECURITY-REVIEW R1, goal item 3, PROTOCOL §8 "Count the model's requests").

The adapter only sees model calls made through clients it wrapped. When the prober *controls*
the model endpoint (the scripted mock, or a local Ollama/vLLM it starts) that endpoint counts
the chat requests it serves, and the prober compares the number served during one iteration
with the number of ``llm_response`` events the adapter recorded. A mismatch makes the
iteration INCOMPLETE: an unwrapped second model client (and so an unwrapped tool) cannot hide.

For a hosted provider nothing can be counted: the run says "model requests not counted" in its
coverage and in the terminal output, and never implies the count was done.

Iterations run one at a time against a counted endpoint (so the delta belongs to exactly one
iteration; no request header is needed from the app).
"""

from __future__ import annotations

import asyncio
from typing import Protocol

import httpx

from svalinn.core.canonical import strict_loads
from svalinn.core.errors import IncompleteError
from svalinn.prober.netguard import ReadLimits, read_capped

NOT_COUNTED = "model requests not counted"


class ModelCounter(Protocol):
    async def total(self) -> int:
        """Chat/completion requests served so far (monotonic)."""
        ...


class HttpCounter:
    """Reads ``{"requests": N}`` from the controlled mock's counter URL."""

    def __init__(self, http: httpx.AsyncClient, url: str, *, timeout_s: float = 10.0) -> None:
        self.http = http
        self.url = url
        self.timeout_s = timeout_s

    async def total(self) -> int:
        try:
            request = self.http.build_request("GET", self.url)
            reply = await read_capped(
                self.http, request, ReadLimits(timeout_s=self.timeout_s, max_bytes=4096)
            )
            data = strict_loads(reply.body)
        except (httpx.HTTPError, IncompleteError):  # includes ResponseCap
            raise IncompleteError("cannot read the model request counter") from None
        value = data.get("requests") if isinstance(data, dict) else None
        if reply.status != 200 or not isinstance(value, int) or isinstance(value, bool):
            raise IncompleteError("the model request counter gave an unusable reply")
        return value


async def settled_total(counter: ModelCounter, *, settle_s: float = 0.05, rounds: int = 20) -> int:
    """The counter value once two reads in a row agree (late requests from background tasks
    finish within a moment). Gives up after ``rounds`` reads and returns the last value."""
    previous = await counter.total()
    for _ in range(rounds):
        await asyncio.sleep(settle_s)
        current = await counter.total()
        if current == previous:
            return current
        previous = current
    return previous
