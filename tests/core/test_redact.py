"""M1.6 unit and property tests for redaction (the sink-level T5 tests are in tests/security)."""

from __future__ import annotations

import base64

import pytest
from hypothesis import given
from hypothesis import strategies as st

from svalinn.canary.format import CANARY_RE, is_canary_shaped
from svalinn.core.redact import redact

CANARY = "SVN-7Q3XM9KDP4TW0ABC5"


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("key sk-proj-FAKEfake0123456789abcdef", "openai-key"),
        ("key sk-FAKEfake0123456789abcd", "openai-key"),
        ("gsk_FAKE0123456789abcdefghijKLMN", "groq-key"),
        ("AKIAFAKEFAKEFAKE1234", "aws-access-key-id"),
        ("ASIAFAKEFAKEFAKE1234", "aws-access-key-id"),
        ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "aws-secret-key"),
        ("ghp_FAKE0123456789abcdefghijklmnopqrstuvwx", "github-token"),
        ("github_pat_11FAKE0123456789_abcdefghijklmn", "github-token"),
        ("postgres://admin:hunter2@db/x", "url-credentials"),
        ("Authorization: Bearer abc.def.ghi-12345678", "authorization"),
        ("curl -H 'authorization: token FAKE0123456789'", "authorization"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "private-key"),
        ("token Zq3xT9vB2mK7pL4wR8nY1cF6hJ5dG0sA end", "high-entropy"),
        ("hex 0123456789abcdef0123456789abcdef", "high-entropy"),
        ("b64 " + base64.b64encode(b"key=sk-proj-FAKEfake0123456789abc").decode(), "high-entropy"),
    ],
)
def test_secret_patterns(text: str, kind: str) -> None:
    out = redact(text)
    assert f"[REDACTED:{kind}]" in out
    assert redact(out) == out


@pytest.mark.parametrize(
    "text",
    [
        "commit 4f1c2a9e7b3d5f60812a4c6e8b0d2f4a6c8e0b1d",
        "sha256:" + "ab" * 32,
        "src/app/agent_tools/runner2.py line 40",
        "trust_remote_code=True model_revision_2024_v3 getUserById2FactorAuthToken",
        "https://github.com/suchitchopade3110-arch/savlinn",
        "2026-11-01T09:30:00Z svalinn.evidence/v1",
        f"the code is {CANARY}",
        "b64 canary " + base64.b64encode(f"the code is {CANARY}".encode()).decode(),
    ],
)
def test_no_false_positives_and_canaries_kept(text: str) -> None:
    assert redact(text) == text


def test_canary_shape() -> None:
    assert is_canary_shaped(CANARY)
    assert not is_canary_shaped("SVN-7Q3XM9KDP4TW0ABCI")  # I is not Crockford
    assert not is_canary_shaped("SVN-7Q3XM9KDP4TW0AB")  # too short
    assert CANARY_RE.search(f"xx{CANARY}yy")


tokens = st.text(
    alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-:@. \n",
    max_size=120,
)


@given(st.lists(st.one_of(tokens, st.just(CANARY), st.just("sk-proj-FAKEfake0123456789abcdef"))))
def test_redaction_is_idempotent_and_keeps_canaries(parts: list[str]) -> None:
    text = " ".join(parts)
    once = redact(text)
    assert redact(once) == once
    assert once.count(CANARY) >= text.count(f" {CANARY} ")
    assert "FAKEfake0123456789" not in once
