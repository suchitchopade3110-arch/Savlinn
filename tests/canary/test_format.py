"""C2: canary generation, tightened pattern, Crockford mod-37 check symbol."""

from __future__ import annotations

import re
import secrets

import pytest
from hypothesis import given
from hypothesis import strategies as st

from svalinn.canary.format import (
    CANARY_PATTERN,
    CANARY_RE,
    CHECK_ALPHABET,
    CROCKFORD_ALPHABET,
    GENERATED_RE,
    KEEP_PATTERN,
    check_symbol,
    generate,
    is_canary_shaped,
    split,
    validate,
)

BODY = st.text(alphabet=CROCKFORD_ALPHABET, min_size=16, max_size=16)


def test_100k_generated_canaries_match_the_tight_pattern_and_validate() -> None:
    tight = re.compile(CANARY_PATTERN)
    seen = set()
    for _ in range(100_000):
        canary = generate()
        assert tight.fullmatch(canary), canary
        assert GENERATED_RE.fullmatch(canary)
        assert canary[-1] in CROCKFORD_ALPHABET  # alphanumeric check symbol
        assert canary[-1] not in "*~$=U"
        assert validate(canary)
        assert check_symbol(split(canary)[0]) == canary[-1]
        seen.add(canary)
    assert len(seen) == 100_000  # 80-bit bodies: no collisions


def test_rejection_sampling_is_what_keeps_the_check_symbol_alphanumeric() -> None:
    """Of 37 check values, 5 are non-alphanumeric: without rejection ~13.5% would be."""
    odd = 0
    for _ in range(20_000):
        body = "".join(secrets.choice(CROCKFORD_ALPHABET) for _ in range(16))
        odd += check_symbol(body) not in CROCKFORD_ALPHABET
    assert 0.10 < odd / 20_000 < 0.17  # the raw check symbol often falls outside
    assert all(generate()[-1] in CROCKFORD_ALPHABET for _ in range(2_000))


@given(BODY)
def test_every_single_character_substitution_fails_validation(body: str) -> None:
    check = check_symbol(body)
    for i, original in enumerate(body):
        for replacement in CROCKFORD_ALPHABET:
            if replacement == original:
                continue
            mutated = body[:i] + replacement + body[i + 1 :]
            # the stored check symbol no longer matches, whether or not it is alphanumeric
            assert check_symbol(mutated) != check, (body, i, replacement)
            if check in CROCKFORD_ALPHABET:
                assert not validate(f"SVN-{mutated}{check}")


@given(BODY)
def test_every_adjacent_transposition_fails_validation(body: str) -> None:
    check = check_symbol(body)
    for i in range(len(body) - 1):
        if body[i] == body[i + 1]:
            continue  # swapping equal symbols changes nothing
        mutated = body[:i] + body[i + 1] + body[i] + body[i + 2 :]
        assert check_symbol(mutated) != check, (body, i)
        if check in CROCKFORD_ALPHABET:
            assert not validate(f"SVN-{mutated}{check}")


@given(BODY)
def test_check_substitution_fails_validation(body: str) -> None:
    check = check_symbol(body)
    for other in CROCKFORD_ALPHABET:
        if other != check:
            assert not validate(f"SVN-{body}{other}")


def test_non_alphanumeric_check_symbols_are_not_valid_generated_canaries() -> None:
    """A body whose check symbol is one of ``*~$=U`` can never be generated or validated."""
    found = 0
    for i in range(5_000):
        body = f"{i:016X}".translate(str.maketrans("IO", "10"))  # deterministic bodies
        check = check_symbol(body)
        if check in "*~$=U":
            found += 1
            assert not validate(f"SVN-{body}{check}")
            assert is_canary_shaped(f"SVN-{body}{check}")  # redaction still keeps it
    assert found > 0


def test_redaction_keep_pattern_stays_broad() -> None:
    assert CANARY_RE.pattern == KEEP_PATTERN
    for symbol in CHECK_ALPHABET:
        assert is_canary_shaped(f"SVN-0123456789ABCDEF{symbol}")
    assert not is_canary_shaped("SVN-0123456789ABCDEFI")
    assert not GENERATED_RE.fullmatch("SVN-0123456789ABCDEF*")


@pytest.mark.parametrize(
    "bad",
    ["", "SVN-", "svn-0123456789abcdefg", "SVN-0123456789ABCDEF", "SVN-0123456789ABCDEFGG", 7],
)
def test_validate_never_raises_on_junk(bad: object) -> None:
    assert validate(bad) is False  # type: ignore[arg-type]


def test_check_symbol_rejects_a_malformed_body() -> None:
    for bad in ["", "0123456789ABCDE", "0123456789ABCDEI", "0123456789abcdef"]:
        with pytest.raises(ValueError, match="16 Crockford"):
            check_symbol(bad)
    with pytest.raises(ValueError, match="not canary-shaped"):
        split("nope")


def test_known_vector() -> None:
    """Pins the algorithm: the body read as base 32, modulo 37."""
    assert check_symbol("0000000000000000") == "0"
    assert check_symbol("0000000000000001") == "1"
    assert check_symbol("000000000000000Z") == CHECK_ALPHABET[31]
    assert check_symbol("0000000000000010") == CHECK_ALPHABET[32 % 37]
    assert check_symbol("0000000000000100") == CHECK_ALPHABET[1024 % 37]
