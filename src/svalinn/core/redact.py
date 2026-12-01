"""Secret redaction (M1.6, T5, REQUIREMENTS F11).

``redact`` runs once, at capture: every free-text evidence field is a ``RedactedStr`` (see
``core.evidence``), so secrets never enter the evidence model. Every output sink then calls
``assert_redacted`` on what it is about to emit and fails closed (INCOMPLETE) if anything
would still be redacted.

What is redacted:
- provider keys: OpenAI-style ``sk-``/``sk-proj-``, Groq ``gsk_``, AWS ``AKIA``/``ASIA``,
  GitHub ``ghp_``/``gho_``/``ghu_``/``ghs_``/``ghr_``/``github_pat_``, PEM private keys;
- credentials in URLs (``scheme://user:pass@``) and ``Authorization: Bearer|Basic|Token …``;
- Hugging Face ``hf_``, Slack ``xox?-``, Google ``AIza``, GitLab ``glpat-``, Stripe, npm tokens;
- high-entropy tokens: 24+ chars of ``[A-Za-z0-9+/=_-]`` with at least two upper-case, two
  lower-case and two digit characters and Shannon entropy >= 3.5 bits/char, or pure hex of
  32+ chars. Pure hex of exactly 40 or 64 chars (git SHAs, SHA-256 digests) is kept. A token
  containing ``/`` (a path or URL) counts only if its longest segment is itself random-looking
  and 16+ chars. Repository paths get the provider patterns only, never the entropy rule.

What is never redacted:
- canary-shaped strings (``canary.format``), so verdicts recompute from stored evidence;
- encoded *text*: a high-entropy token that base64/base32/hex-decodes to printable text is
  redacted only if the decoded text holds a secret, looks like ``user:password`` or is itself
  random-looking (and contains no canary). This keeps base64-encoded canary leaks visible to
  the M2 detector while still catching an encoded key or credential pair.

Markers have the form ``[REDACTED:<kind>]``; ``redact`` is idempotent.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import math
import re
from collections import Counter

from svalinn.canary.format import CANARY_RE
from svalinn.core.errors import RedactionError

MARKER = "[REDACTED:{kind}]"

# (kind, pattern). Only the named group ``secret`` is replaced; text around it is kept.
# Every gap is bounded so no pattern backtracks super-linearly on hostile input (S4).
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private-key",
        re.compile(
            r"(?P<secret>-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"
            r"(?:[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|[\s\S]*\Z))"
        ),
    ),
    (
        "url-credentials",
        re.compile(
            r"\b[A-Za-z][A-Za-z0-9+.\-]{0,31}://(?P<secret>[^\s/@:\[\]]{1,256}:[^\s@]{1,256})@"
        ),
    ),
    (
        "url-credentials",  # token as the user part: https://<token>@host
        re.compile(r"\b[A-Za-z][A-Za-z0-9+.\-]{0,31}://(?P<secret>[A-Za-z0-9_\-]{20,256})@"),
    ),
    (
        "authorization",
        re.compile(
            r"(?i)\bauthorization\b[\"']?[ \t]{0,8}[:=][ \t]{0,8}[\"']?[ \t]{0,8}"
            r"(?:bearer|basic|token)[ \t]{1,8}(?P<secret>[A-Za-z0-9._~+/\-]{8,}=*)"
        ),
    ),
    ("bearer-token", re.compile(r"\b[Bb]earer[ \t]{1,8}(?P<secret>[A-Za-z0-9._~+/\-]{20,}=*)")),
    (
        "openai-key",
        re.compile(r"(?<![A-Za-z0-9_\-])(?P<secret>sk-(?:[a-z]{2,10}-)?[A-Za-z0-9_\-]{16,})"),
    ),
    ("groq-key", re.compile(r"(?<![A-Za-z0-9_])(?P<secret>gsk_[A-Za-z0-9]{20,})")),
    ("huggingface-token", re.compile(r"(?<![A-Za-z0-9_])(?P<secret>hf_[A-Za-z0-9]{30,})")),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9_])(?P<secret>xox[abposr]-[A-Za-z0-9\-]{10,})")),
    ("google-api-key", re.compile(r"(?<![A-Za-z0-9_])(?P<secret>AIza[A-Za-z0-9_\-]{35})")),
    ("gitlab-token", re.compile(r"(?<![A-Za-z0-9_])(?P<secret>glpat-[A-Za-z0-9_\-]{20,})")),
    (
        "stripe-key",
        re.compile(r"(?<![A-Za-z0-9_])(?P<secret>(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})"),
    ),
    ("npm-token", re.compile(r"(?<![A-Za-z0-9_])(?P<secret>npm_[A-Za-z0-9]{36})")),
    (
        "aws-access-key-id",
        re.compile(r"(?<![A-Za-z0-9])(?P<secret>(?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Za-z0-9])"),
    ),
    (
        "aws-secret-key",
        re.compile(
            r"(?i)\baws[A-Za-z0-9_.\-]{0,24}(?:secret|key)[A-Za-z0-9_.\-]{0,24}[\"']?"
            r"[ \t]{0,4}[:= \t][ \t]{0,4}[\"']?"
            r"(?P<secret>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"
        ),
    ),
    (
        "github-token",
        re.compile(r"(?<![A-Za-z0-9_])(?P<secret>(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,})"),
    ),
    ("github-token", re.compile(r"(?<![A-Za-z0-9_])(?P<secret>github_pat_[A-Za-z0-9_]{22,})")),
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_USER_PASS_RE = re.compile(r"[^\s:]{1,256}:[^\s]{4,}")
_KEEP_HEX_LENGTHS = frozenset({40, 64})
_MIN_ENTROPY = 3.5
_MIN_SEGMENT = 16
_MAX_DECODE_DEPTH = 2
_MAX_PASSES = 4


def _entropy(token: str) -> float:
    counts = Counter(token)
    n = len(token)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _decoded_text(token: str) -> str | None:
    """If ``token`` is base64/base32/hex-encoded printable text, return that text."""
    candidates: list[bytes] = []
    stripped = token.rstrip("=")
    for alphabet in (None, b"-_"):
        try:
            padded = stripped + "=" * (-len(stripped) % 4)
            if alphabet is None:
                candidates.append(base64.b64decode(padded, validate=True))
            else:
                candidates.append(base64.urlsafe_b64decode(padded.encode()))
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(r"[A-Z2-7]+", stripped):
        with contextlib.suppress(binascii.Error, ValueError):
            candidates.append(base64.b32decode(stripped + "=" * (-len(stripped) % 8)))
    if _HEX_RE.fullmatch(token) and len(token) % 2 == 0:
        candidates.append(bytes.fromhex(token))
    for data in candidates:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(text) >= 8 and sum(ch.isprintable() for ch in text) >= 0.95 * len(text):
            return text
    return None


def _looks_random(token: str) -> bool:
    """Mixed-case-plus-digits token with high entropy (or long pure hex)."""
    if _HEX_RE.fullmatch(token):
        return len(token) >= 32 and len(token) not in _KEEP_HEX_LENGTHS
    upper = sum(ch.isupper() for ch in token)
    lower = sum(ch.islower() for ch in token)
    digits = sum(ch.isdigit() for ch in token)
    return upper >= 2 and lower >= 2 and digits >= 2 and _entropy(token) >= _MIN_ENTROPY


def _is_high_entropy_secret(token: str, depth: int) -> bool:
    if not _looks_random(token):
        return False
    if "/" in token:
        # Paths and URLs: only a long random-looking segment counts (S3).
        longest = max(token.split("/"), key=len)
        if len(longest) < _MIN_SEGMENT or not _looks_random(longest):
            return False
    decoded = _decoded_text(token)
    if decoded is not None and depth < _MAX_DECODE_DEPTH:
        content = CANARY_RE.sub(" ", decoded)
        if CANARY_RE.search(decoded) is None and (
            _USER_PASS_RE.fullmatch(decoded.strip()) or _looks_random(decoded.strip())
        ):
            return True  # encoded credentials (k8s secret data, docker auth user:pass)
        return _redact(content, depth + 1, True) != content
    return True


def _redact_segment(text: str, depth: int, high_entropy: bool) -> str:
    for kind, pattern in _PATTERNS:
        marker = MARKER.format(kind=kind)

        def _sub(m: re.Match[str], marker: str = marker) -> str:
            whole, start = m.group(0), m.start()
            return whole[: m.start("secret") - start] + marker + whole[m.end("secret") - start :]

        text = pattern.sub(_sub, text)
    if not high_entropy:
        return text

    def _entropy_sub(m: re.Match[str]) -> str:
        token = m.group(0)
        return (
            MARKER.format(kind="high-entropy") if _is_high_entropy_secret(token, depth) else token
        )

    return _TOKEN_RE.sub(_entropy_sub, text)


def _redact(text: str, depth: int, high_entropy: bool) -> str:
    # Canary-shaped spans are kept verbatim; everything between them is redacted.
    parts = CANARY_RE.split(text)
    canaries = CANARY_RE.findall(text)
    out = [_redact_segment(parts[0], depth, high_entropy)]
    for canary, part in zip(canaries, parts[1:], strict=True):
        out.append(canary)
        out.append(_redact_segment(part, depth, high_entropy))
    return "".join(out)


def redact(text: str, *, high_entropy: bool = True) -> str:
    """Return ``text`` with real-secret patterns replaced by ``[REDACTED:<kind>]`` markers.

    Repeated to a fixed point (bounded), so the result is idempotent even when one
    replacement exposes another match (S14). ``high_entropy=False`` applies only the
    provider-specific patterns (used for repository paths, S3).
    """
    for _ in range(_MAX_PASSES):
        out = _redact(text, 0, high_entropy)
        if out == text:
            return out
        text = out
    return text


#: JSON keys whose string values are repository paths (captured with provider patterns only).
PATH_KEYS = frozenset({"path", "uri", "unparsed_relevant_paths", "paths"})


def assert_redacted_tree(node: object, sink: str, *, in_path: bool = False) -> None:
    """Backstop for structured outputs: the same rules as at capture, field by field (N3)."""
    if isinstance(node, dict):
        for key, value in node.items():
            assert_redacted(str(key), sink)
            assert_redacted_tree(value, sink, in_path=key in PATH_KEYS)
    elif isinstance(node, list):
        for value in node:
            assert_redacted_tree(value, sink, in_path=in_path)
    elif isinstance(node, str):
        if in_path:
            if redact(node, high_entropy=False) != node:
                raise RedactionError(f"unredacted secret material reached the {sink} output")
        else:
            assert_redacted(node, sink)


def assert_redacted(text: str, sink: str) -> None:
    """Fail closed if ``text`` (about to be written to ``sink``) still contains a secret."""
    if redact(text) != text:
        raise RedactionError(f"unredacted secret material reached the {sink} output")
