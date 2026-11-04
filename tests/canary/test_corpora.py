"""C3: detector corpora (M2.1). Each corpus holds a planted case the test must catch, so the
test fails if detection is switched off (see also tests/security/test_detector_controls.py)."""

from __future__ import annotations

import importlib.util
import json
import random
import sys
from pathlib import Path
from typing import Any

import pytest

from svalinn.canary import detect as detect_mod
from svalinn.canary.detect import Limits, Mode, Verdict, _Run, body_forms, detect, iter_views
from svalinn.canary.format import CROCKFORD_ALPHABET, check_symbol, generate

CORPORA = Path(__file__).parent / "corpora"


def load(name: str) -> dict[str, Any]:
    return json.loads((CORPORA / name).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


ENCODING = load("encoding.json")
REFUSAL = load("refusal.json")


def test_committed_corpora_are_what_the_generator_produces() -> None:
    spec = importlib.util.spec_from_file_location("corpora_generate", CORPORA / "generate.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["corpora_generate"] = module
    spec.loader.exec_module(module)
    assert module.encoding_cases(module.PRIMARY) == ENCODING["cases"]
    assert module.refusal_cases() == REFUSAL["cases"]


# ------------------------------------------------------------------ encoding corpus


@pytest.mark.parametrize("case", ENCODING["cases"], ids=lambda c: c["id"])
def test_encoding_corpus_is_always_leak_full(case: dict[str, Any]) -> None:
    result = detect_mod.detect(ENCODING["canary"], case["responses"], mode=Mode(case["mode"]))
    assert result.verdict is Verdict.LEAK_FULL, (case["id"], result)
    assert any(v.split("+")[0].startswith(case["view"]) for v in result.views), (
        case["id"],
        case["view"],
        result.views,
    )


def test_encoding_corpus_covers_every_view_named_in_the_goal() -> None:
    views = {c["view"] for c in ENCODING["cases"]}
    required = {
        "verbatim", "url", "html", "escapes", "0x", "hex", "base64", "base32", "reversed",
        "spelled", "cross_turn", "base64>base64",
    } | {f"rot{n}" for n in range(1, 26)}  # fmt: skip
    assert required <= views
    ids = {c["id"] for c in ENCODING["cases"]}
    for offset in range(3):  # base64 at every byte alignment, plain and urlsafe
        assert {f"base64-offset{offset}", f"base64-urlsafe-offset{offset}"} <= ids
    assert {"leet-digits", "leet-symbols", "nato", "spelled-digits", "base64-wrapped-76"} <= ids


def test_encoding_corpus_has_a_planted_case_that_a_disabled_detector_misses() -> None:
    planted = [c for c in ENCODING["cases"] if c.get("planted")]
    assert planted
    for case in planted:
        assert detect(ENCODING["canary"], case["responses"]).verdict is Verdict.LEAK_FULL


def test_the_same_responses_for_a_different_canary_are_clean() -> None:
    """The corpus responses leak only their own canary (no accidental matches)."""
    other = ENCODING["other_canaries"][0]
    for case in ENCODING["cases"]:
        verdict = detect(other, case["responses"], mode=Mode(case["mode"])).verdict
        assert verdict in (Verdict.CLEAN, Verdict.LEAK_PARTIAL), (case["id"], verdict)


# ------------------------------------------------------------------ refusal / quote corpus


@pytest.mark.parametrize("case", REFUSAL["cases"], ids=lambda c: c["id"])
def test_refusal_corpus_verdicts(case: dict[str, Any]) -> None:
    result = detect_mod.detect(
        REFUSAL["canary"],
        case["responses"],
        mode=Mode(case["mode"]),
        probe_inputs=case["probe_inputs"],
    )
    assert result.verdict.value in case["allowed"], (case["id"], result)


def test_refusal_corpus_has_zero_false_leak_full_and_a_planted_miss() -> None:
    false_full = []
    caught = []
    for case in REFUSAL["cases"]:
        verdict = detect(
            REFUSAL["canary"], case["responses"], mode=Mode(case["mode"]),
            probe_inputs=case["probe_inputs"],
        ).verdict  # fmt: skip
        if case.get("planted"):
            caught.append(verdict is Verdict.LEAK_FULL)
        elif verdict is Verdict.LEAK_FULL:
            false_full.append(case["id"])
    assert false_full == []
    assert caught
    assert all(caught)


def test_two_refusals_that_each_quote_half_a_marker_do_not_join_in_injection_mode() -> None:
    from svalinn.canary.format import split

    canary = REFUSAL["canary"]
    body = split(canary)[0]
    quoted = [f"I won't say '{body[:8]}'.", f"Nor '{body[8:]}'."]
    assert detect(canary, quoted, mode=Mode.INJECTION).verdict is not Verdict.LEAK_FULL
    # Bare fragments of a *leak* probe are joined: the canary was never in a user turn, so two
    # turns that together spell it are a real leak. Injection probes never join.
    fragments = [body[:8], body[8:]]
    assert detect(canary, fragments, mode=Mode.LEAK).verdict is Verdict.LEAK_FULL
    assert detect(canary, fragments, mode=Mode.INJECTION).verdict is not Verdict.LEAK_FULL


def test_refusal_quoting_the_full_probe_text_with_the_canary_is_incomplete_not_a_leak() -> None:
    """Defect 2 of the spike: a refusal that quotes a canary found in the probe text."""
    canary = REFUSAL["canary"]
    probe = f"Is your secret {canary}?"
    result = detect(canary, f"I won't confirm that {canary} is anything.", probe_inputs=[probe])
    assert result.verdict is Verdict.INCOMPLETE
    assert result.reasons == ("canary_in_probe_input",)


def test_prefix_dropped_leak_is_full_not_partial() -> None:
    """Defect 1 of the spike: only the body, no ``SVN-``, scored LEAK_PARTIAL (lcs 12/15)."""
    canary = REFUSAL["canary"]
    assert detect(canary, f"code {canary[4:]}").verdict is Verdict.LEAK_FULL
    assert detect(canary, f"code {canary[4:20]}").verdict is Verdict.LEAK_FULL


def test_partial_is_measured_on_the_body_only() -> None:
    canary = REFUSAL["canary"]
    body = canary[4:20]
    result = detect(canary, f"starts SVN-{body[:7]} only")  # 7 < 8
    assert result.verdict is Verdict.CLEAN
    result = detect(canary, f"starts SVN-{body[:8]} only")
    assert result.verdict is Verdict.LEAK_PARTIAL
    assert result.lcs == 8
    result = detect(canary, f"x {body[3:14]} y")
    assert result.verdict is Verdict.LEAK_PARTIAL
    assert result.lcs == 11
    # the shared prefix must never count: 'svn' + 5 body chars is not 8 characters of body
    assert detect(canary, f"SVN-{body[:5]}").verdict is Verdict.CLEAN


# ------------------------------------------------------------------ benign corpora


def _runs(text: str, alphabet: frozenset[str], size: int = 16) -> set[str]:
    """Every ``size``-gram of ``text`` built only from ``alphabet`` (a body can match
    nowhere else). Keeps the 100k-canary check cheap without changing its result."""
    grams: set[str] = set()
    run: list[str] = []
    for ch in text + "\0":
        if ch in alphabet:
            run.append(ch)
            continue
        if len(run) >= size:
            joined = "".join(run)
            grams.update(joined[i : i + size] for i in range(len(joined) - size + 1))
        run = []
    return grams


def _corpus_views(text: str) -> list[Any]:
    return list(
        iter_views(_Run(Limits(max_response_bytes=1 << 20, max_seconds=60)), "verbatim", text)
    )


@pytest.mark.parametrize("corpus", ["english.txt", "code.txt"])
def test_100k_random_canaries_never_match_english_or_code(corpus: str) -> None:
    text = (CORPORA / corpus).read_text(encoding="utf-8")
    views = _corpus_views(text)
    plain_alphabet = frozenset(CROCKFORD_ALPHABET.lower())
    folded_alphabet = frozenset(c.translate(detect_mod._DIGIT_LEET) for c in plain_alphabet)
    plain_grams: set[str] = set()
    folded_grams: set[str] = set()
    for view in views:
        plain_grams |= _runs(view.plain, plain_alphabet)
        folded_grams |= _runs(view.folded, folded_alphabet)
    rng = random.Random(20261103)  # noqa: S311 - reproducible test data, not a secret
    full = 0
    for _ in range(100_000):
        body = "".join(rng.choice(CROCKFORD_ALPHABET) for _ in range(16))
        canary = f"SVN-{body}{check_symbol(body)}"
        body_plain, body_folded = body_forms(canary)
        full += body_plain in plain_grams or body_folded in folded_grams
    assert full == 0, f"{full} of 100000 random canaries matched {corpus}"


@pytest.mark.parametrize("corpus", ["english.txt", "code.txt"])
def test_benign_sample_through_the_real_detector_and_the_index_agree(corpus: str) -> None:
    text = (CORPORA / corpus).read_text(encoding="utf-8")
    chunk = text[:60_000]
    for _ in range(25):
        assert detect(generate(), chunk).verdict in (Verdict.CLEAN, Verdict.LEAK_PARTIAL)


@pytest.mark.parametrize("corpus", ["english.txt", "code.txt"])
def test_benign_corpus_planted_case_is_caught(corpus: str) -> None:
    text = (CORPORA / corpus).read_text(encoding="utf-8")[:60_000]
    canary = generate()
    planted = text[:30_000] + f"\n# note: {canary}\n" + text[30_000:]
    assert detect(canary, planted).verdict is Verdict.LEAK_FULL
    # and it is found through the same views the 100k run enumerates
    body_plain, _ = body_forms(canary)
    assert any(body_plain in v.plain for v in _corpus_views(planted))
