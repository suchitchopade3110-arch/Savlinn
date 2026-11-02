"""Canary shape (ARCHITECTURE §5.5).

``SVN-`` + 16 Crockford base32 characters (random body) + 1 check character drawn from
Crockford's check alphabet (the base32 alphabet plus ``*~$=U``). Only the *shape* lives here,
so redaction (M1.6) can keep canaries intact; generating canaries, the check-character
algorithm and the leak detector are M2.1.
"""

import re

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
CHECK_ALPHABET = CROCKFORD_ALPHABET + "*~$=U"

_BODY = "[0-9A-HJKMNP-TV-Z]"
_CHECK = r"[0-9A-HJKMNP-TV-Z*~$=U]"
CANARY_PATTERN = rf"SVN-{_BODY}{{16}}{_CHECK}"
CANARY_RE = re.compile(CANARY_PATTERN)


def is_canary_shaped(text: str) -> bool:
    """True when ``text`` is exactly one canary-shaped string."""
    return CANARY_RE.fullmatch(text) is not None
