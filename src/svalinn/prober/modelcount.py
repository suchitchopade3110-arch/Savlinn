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
import time
from typing import Protocol

import httpx

from svalinn.core.canonical import strict_loads
from svalinn.core.errors import IncompleteError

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
            reply = await self.http.get(self.url, timeout=self.timeout_s)
            data = strict_loads(reply.content[:4096])
        except (httpx.HTTPError, IncompleteError):
            raise IncompleteError("cannot read the model request counter") from None
        value = data.get("requests") if isinstance(data, dict) else None
        if reply.status_code != 200 or not isinstance(value, int) or isinstance(value, bool):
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


def monotonic() -> float:
    return time.monotonic()
