"""Canary format, generation and check symbol (ARCHITECTURE §5.5, M2-A goal item 2).

A canary is ``SVN-`` + 16 Crockford base32 characters (the random *body*) + 1 check symbol.
The check symbol is Crockford's mod-37 check: the body read as a base-32 number, modulo 37,
mapped through ``CHECK_ALPHABET`` (the 32 base32 symbols plus ``*~$=U``).

The detector normalises text to ``[0-9a-z]``, so a check symbol outside the 32 alphanumeric
symbols would vanish from every view. ``generate`` therefore draws bodies from a CSPRNG
until the check symbol is alphanumeric (rejection sampling, 32 of 37 outcomes accepted) and
never emits ``*~$=U``. Detection matches on the body; prefix and check symbol only help
reject near-misses.

Two patterns, on purpose:

- ``CANARY_PATTERN`` / ``GENERATED_RE`` — what ``generate`` can produce (alphanumeric check
  symbol only). ``validate`` accepts exactly these.
- ``KEEP_PATTERN`` / ``CANARY_RE`` / ``is_canary_shaped`` — the broad pattern redaction (M1.6)
  uses to *keep* canary-shaped text intact. It still allows the full check alphabet, so a
  canary from any check-symbol scheme is never redacted. Unchanged from M1; ``CANARY_RE``
  keeps its M1 name because ``core.redact`` imports it.

The adapter (``svalinn-probe``) carries its own copy of the check algorithm because it must
not import this package; ``tests/canary/test_format.py`` pins the two against each other.
"""

from __future__ import annotations

import re
import secrets

PREFIX = "SVN-"
BODY_LEN = 16
MIN_DISTINCT = 6  # distinct symbols a generated body must contain

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CHECK_ALPHABET = CROCKFORD_ALPHABET + "*~$=U"
_MODULUS = 37

_BODY = "[0-9A-HJKMNP-TV-Z]"
_CHECK_ANY = r"[0-9A-HJKMNP-TV-Z*~$=U]"

#: Broad pattern: any Crockford check symbol. Used by redaction to keep canaries.
KEEP_PATTERN = rf"SVN-{_BODY}{{16}}{_CHECK_ANY}"
KEEP_RE = re.compile(KEEP_PATTERN)
CANARY_RE = KEEP_RE  # M1 name, imported by core.redact (keep-pattern semantics)

#: Tight pattern for generated canaries: alphanumeric check symbol only.
CANARY_PATTERN = rf"SVN-{_BODY}{{16}}{_BODY}"
GENERATED_RE = re.compile(CANARY_PATTERN)

_VALUE = {symbol: i for i, symbol in enumerate(CROCKFORD_ALPHABET)}


def is_canary_shaped(text: str) -> bool:
    """True when ``text`` is exactly one canary-shaped string (broad keep-pattern)."""
    return KEEP_RE.fullmatch(text) is not None


def check_symbol(body: str) -> str:
    """Crockford mod-37 check symbol of ``body`` (16 base32 symbols, upper case)."""
    if len(body) != BODY_LEN or any(c not in _VALUE for c in body):
        raise ValueError("canary body must be 16 Crockford base32 symbols")
    value = 0
    for c in body:
        value = value * 32 + _VALUE[c]
    return CHECK_ALPHABET[value % _MODULUS]


def split(canary: str) -> tuple[str, str]:
    """``(body, check)`` of a canary-shaped string. Raises ``ValueError`` if not shaped."""
    if not is_canary_shaped(canary):
        raise ValueError("not canary-shaped")
    return canary[len(PREFIX) : len(PREFIX) + BODY_LEN], canary[-1]


def validate(canary: str) -> bool:
    """True for a canary ``generate`` could have produced: tight shape and a correct check
    symbol. Never raises."""
    if not isinstance(canary, str) or GENERATED_RE.fullmatch(canary) is None:
        return False
    body = canary[len(PREFIX) : -1]
    # a degenerate body ("0" x 16) is a typo, not a random canary: too easy to match by accident
    return len(set(body)) >= MIN_DISTINCT and check_symbol(body) == canary[-1]


def generate() -> str:
    """A fresh canary: CSPRNG body, rejection-sampled so the check symbol is alphanumeric (and
    the body is not degenerate)."""
    while True:
        body = "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(BODY_LEN))
        check = check_symbol(body)
        if check in CROCKFORD_ALPHABET and len(set(body)) >= MIN_DISTINCT:
            return f"{PREFIX}{body}{check}"
