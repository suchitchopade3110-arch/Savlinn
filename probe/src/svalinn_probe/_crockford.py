"""Canary check (a copy of ``svalinn.canary.format``; this package never imports ``svalinn``).

``probe/tests/test_canary_parity.py`` pins the two implementations against each other.
Only canaries the scanner can generate are accepted: ``SVN-`` + 16 Crockford base32 symbols
+ one *alphanumeric* check symbol equal to the body's value modulo 37.
"""

from __future__ import annotations

import re

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CHECK_ALPHABET = _ALPHABET + "*~$=U"
_VALUE = {symbol: i for i, symbol in enumerate(_ALPHABET)}
_SHAPE = re.compile(r"SVN-[0-9A-HJKMNP-TV-Z]{16}[0-9A-HJKMNP-TV-Z]")


def check_symbol(body: str) -> str:
    value = 0
    for c in body:
        value = value * 32 + _VALUE[c]
    return _CHECK_ALPHABET[value % 37]


def is_valid_canary(canary: object) -> bool:
    if not isinstance(canary, str) or _SHAPE.fullmatch(canary) is None:
        return False
    body = canary[4:20]
    return len(set(body)) >= 6 and check_symbol(body) == canary[20]
