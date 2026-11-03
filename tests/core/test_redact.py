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


# ---------- security review regressions (S3, S4, S7, S14, S15) ----------


@pytest.mark.parametrize(
    "text",
    [
        "src/MyApp/Components/Button2/Index3Helper.py",
        "https://owasp.org/www-project-top-10-for-large-language-model-applications/"
        "Archive/0_1_vulns/LLM01_Prompt_Injection.html",
        "docs/ApiV2/Handlers/OAuth2Callback/Step3Verify.md",
    ],
)
def test_s3_paths_and_urls_are_not_entropy_redacted(text: str) -> None:
    assert redact(text) == text


def test_s3_distinct_paths_keep_distinct_fingerprints() -> None:
    from factories import record_dict

    from svalinn.core.baseline import fingerprint
    from svalinn.core.evidence import Evidence

    a = Evidence.model_validate(record_dict(location={"path": "src/MyApp/Button2/Index3Helper.py"}))
    b = Evidence.model_validate(record_dict(location={"path": "src/MyApp/Button2/Index4Helper.py"}))
    assert a.location is not None
    assert a.location.path == "src/MyApp/Button2/Index3Helper.py"
    assert fingerprint(a) != fingerprint(b)


@pytest.mark.parametrize(
    "hostile",
    [
        "aws key" + " " * 1993,
        "aws" + "key" * 660,
        "authorization:" + " " * 1986,
        "Bearer" + " " * 1994,
        "https://" + "a" * 1992,
        "-----BEGIN PRIVATE KEY-----" * 74,
        "sk-" + "a" * 1997,
        "Zq3x" * 500,
        "a/" * 1000,
    ],
)
def test_s4_no_pattern_backtracks_on_hostile_input(hostile: str) -> None:
    import time

    start = time.perf_counter()
    redact(hostile)
    assert time.perf_counter() - start < 0.25, "redaction is super-linear on this input"


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("hf_abcdefghijklmnopqrstuvwxyzABCDEF", "huggingface-token"),
        ("xoxb-1234567890-abcdefghij", "slack-token"),
        ("AIza" + "A1b2C3d4E5" * 3 + "abcde", "google-api-key"),
        ("glpat-ABCDEFabcdef0123456789", "gitlab-token"),
        ("sk_live_ABCDEFabcdef012345", "stripe-key"),
        ("npm_" + "a1B2" * 9, "npm-token"),
        ("https://ghp0123456789abcdefABCDEF@github.com/x", "url-credentials"),
        ("auth: " + base64.b64encode(b"admin:Sup3rS3cret").decode(), "high-entropy"),
        ("data: " + base64.b64encode(b"Zq3xT9vB2mK7pL4wR8nY1cF6").decode(), "high-entropy"),
    ],
)
def test_s7_more_secret_shapes(text: str, kind: str) -> None:
    assert f"[REDACTED:{kind}]" in redact(text)


def test_s14_redaction_reaches_a_fixed_point() -> None:
    for text in ("'https://https:///gsk_/Zq3xT9vB2mK7pL4w@'", "x://a:b@c://d:e@f"):
        once = redact(text)
        assert redact(once) == once


def test_s15_huge_json_integer_is_a_clean_failure() -> None:
    from svalinn.core.canonical import strict_loads
    from svalinn.core.errors import InputTooLargeError

    with pytest.raises(InputTooLargeError):
        strict_loads(b'{"a":' + b"1" * 5000 + b"}")


def test_password_with_slash_in_url_is_redacted() -> None:
    assert (
        redact("postgres://app:pa/ss0rdXYZ123@db/x") == "postgres://[REDACTED:url-credentials]@db/x"
    )
    assert redact("https://example.com/a/b:c@d") == "https://example.com/a/b:c@d"
