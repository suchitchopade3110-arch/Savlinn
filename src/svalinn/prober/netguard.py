"""Network policy for the prober (T20, goal items 2 and 8).

* ``check_address``: only loopback and private addresses are allowed unless the user passed
  both ``--i-own-this-target`` and ``--non-prod``. ``0.0.0.0``/``::``, link-local (cloud
  metadata), multicast, reserved and CGNAT ranges are never allowed to count as "private"; an
  IPv4-mapped IPv6 address is judged by its IPv4 part.
* ``GuardedTransport``: resolves the host at **connect time**, checks every address, and
  connects to the checked IP literal itself, so a DNS answer that changes between the check
  and the connection (rebinding) cannot reach another address. No redirects are followed
  (the caller treats a 3xx as INCOMPLETE) and the environment's proxy settings are ignored.
* ``read_capped``: reads one response with a byte cap, a total-time cap and a slow-drip cap.
  Hitting any cap raises ``ResponseCap``; the iteration becomes INCOMPLETE, never a pass.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from dataclasses import dataclass
from typing import Any

import httpx

from svalinn.core.errors import IncompleteError, UsageError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ResponseCap(IncompleteError):
    """A response hit a byte, time or slow-drip cap (the iteration is INCOMPLETE)."""

    def __init__(self, kind: str) -> None:
        super().__init__(f"response cap hit: {kind}")
        self.kind = kind


_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def classify(address: IPAddress) -> str | None:
    """``None`` if ``address`` may be probed without the ownership flags, else why not."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_unspecified:
        return "unspecified address"
    if address.is_loopback:
        return None
    if address.is_link_local:
        return "link-local address"
    if address.is_multicast or address.is_reserved:
        return "multicast or reserved address"
    if isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network(
        "100.64.0.0/10"
    ):
        return "carrier-grade NAT address"
    # An explicit allow-list: anything not listed (6to4, documentation, benchmarking and
    # other special-purpose ranges included) is treated as public.
    if any(address in net for net in _PRIVATE_NETS if net.version == address.version):
        return None
    return "public address"


def check_address(address: IPAddress, *, allow_public: bool) -> None:
    """Raise ``UsageError`` unless ``address`` is allowed. ``allow_public`` is only true when
    both ``--i-own-this-target`` and ``--non-prod`` were given. Unspecified, link-local and
    multicast addresses are refused even then (they are never a real app address)."""
    reason = classify(address)
    if reason is None:
        return
    if reason == "public address" and allow_public:
        return
    if reason == "public address":
        raise UsageError(
            "the target resolves to a public address; probing it needs both "
            "--i-own-this-target and --non-prod"
        )
    raise UsageError(f"the target resolves to a {reason}, which is never probed")


async def resolve(host: str, port: int, *, allow_public: bool) -> list[IPAddress]:
    """Resolve ``host`` and check every address. One bad address refuses the whole name:
    a name that answers with a mix of private and public addresses is a rebinding setup."""
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None:
        check_address(literal, allow_public=allow_public)
        return [literal]
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise IncompleteError("cannot resolve the target host name") from None
    found: list[IPAddress] = []
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        check_address(address, allow_public=allow_public)
        if address not in found:
            found.append(address)
    if not found:
        raise IncompleteError("the target host name resolved to nothing")
    return found


def resolve_sync(host: str, port: int, *, allow_public: bool) -> list[IPAddress]:
    return asyncio.run(resolve(host, port, allow_public=allow_public))


class GuardedTransport(httpx.AsyncBaseTransport):
    """Connects only to addresses that passed ``check_address`` at connect time."""

    def __init__(self, *, allow_public: bool, inner: httpx.AsyncBaseTransport | None = None):
        self.allow_public = allow_public
        self._inner = inner or httpx.AsyncHTTPTransport(retries=0, trust_env=False)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        address = (await resolve(host, port, allow_public=self.allow_public))[0]
        pinned = request.url.copy_with(host=str(address))
        extensions = dict(request.extensions)
        if request.url.scheme == "https":
            extensions["sni_hostname"] = host.encode("ascii")
        # The original headers already carry the original Host and Content-Length.
        rebuilt = httpx.Request(
            request.method,
            pinned,
            headers=request.headers,
            content=request.content,
            extensions=extensions,
        )
        return await self._inner.handle_async_request(rebuilt)

    async def aclose(self) -> None:
        await self._inner.aclose()


@dataclass(frozen=True)
class ReadLimits:
    """Per-response limits. ``min_rate_bps`` is the slow-drip floor, checked after
    ``rate_grace_s`` seconds of body reading."""

    timeout_s: float = 60.0
    max_bytes: int = 262_144
    min_rate_bps: float = 256.0
    rate_grace_s: float = 5.0


@dataclass(frozen=True)
class Capped:
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_s: float


def is_redirect(status: int) -> bool:
    """A 3xx from the app is never followed: it could point at an address the policy forbids."""
    return 300 <= status < 400


async def _chunks(response: httpx.Response) -> Any:
    if response.is_stream_consumed:
        return
    async for chunk in response.aiter_raw():
        yield chunk


async def read_capped(
    client: httpx.AsyncClient,
    request: httpx.Request,
    limits: ReadLimits,
    *,
    clock: Any = time.monotonic,
) -> Capped:
    """Send ``request`` and read the whole response under ``limits``.

    Raises ``ResponseCap`` with kind ``time`` (total deadline, covers a server that never
    answers), ``bytes`` (declared or actual size over the cap) or ``slow_drip``
    (average body rate under the floor), and ``httpx.HTTPError`` for transport errors.
    """
    start = clock()

    async def run() -> Capped:
        response = await client.send(request, stream=True, follow_redirects=False)
        try:
            encoding = response.headers.get("content-encoding", "identity").strip().lower()
            if encoding not in ("", "identity"):
                raise ResponseCap("encoding")  # never decompress hostile data (zip bomb)
            declared = response.headers.get("content-length")
            if declared is not None and declared.isdigit() and int(declared) > limits.max_bytes:
                raise ResponseCap("bytes")
            body_start = clock()
            chunks: list[bytes] = []
            total = 0
            if response.is_stream_consumed:  # an in-memory response (test transports)
                chunks = [response.content]
                total = len(response.content)
                if total > limits.max_bytes:
                    raise ResponseCap("bytes")
            async for chunk in _chunks(response):
                chunks.append(chunk)
                total += len(chunk)
                if total > limits.max_bytes:
                    raise ResponseCap("bytes")
                spent = clock() - body_start
                if spent > limits.rate_grace_s and total / spent < limits.min_rate_bps:
                    raise ResponseCap("slow_drip")
            return Capped(
                response.status_code,
                {k.lower(): v for k, v in response.headers.items()},
                b"".join(chunks),
                clock() - start,
            )
        finally:
            await response.aclose()

    try:
        async with asyncio.timeout(limits.timeout_s):
            return await run()
    except TimeoutError:
        raise ResponseCap("time") from None
