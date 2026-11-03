"""Request signature (PROTOCOL §3)."""

from __future__ import annotations

import hashlib
import hmac

PROTOCOL = "svalinn.protocol/v1"

H_PROTOCOL = "x-svalinn-protocol"
H_RUN = "x-svalinn-run"
H_PROBE = "x-svalinn-probe"
H_ITER = "x-svalinn-iter"
H_TS = "x-svalinn-ts"
H_NONCE = "x-svalinn-nonce"
H_SIG = "x-svalinn-sig"


def signature_string(
    run: str, probe: str, iteration: str, ts: str, nonce: str, method: str, target: str, body: bytes
) -> str:
    return "|".join(
        [run, probe, iteration, ts, nonce, method, target, hashlib.sha256(body).hexdigest()]
    )


def sign(token: bytes, string: str) -> str:
    return hmac.new(token, string.encode("utf-8"), hashlib.sha256).hexdigest()


def verify(token: bytes, string: str, signature: str) -> bool:
    return hmac.compare_digest(sign(token, string), signature)
