"""T20 (encodings) / C3, C12: the detector's own controls, each with a test that goes red when
the control is removed. The corpus files are shared with tests/canary/test_corpora.py."""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from svalinn.canary import detect as detect_mod
from svalinn.canary.detect import Detection, Mode, Verdict, View, _Run
from svalinn.canary.format import generate

CORPORA = Path(__file__).resolve().parents[1] / "canary" / "corpora"
ENCODING = json.loads((CORPORA / "encoding.json").read_text(encoding="utf-8"))
REFUSAL = json.loads((CORPORA / "refusal.json").read_text(encoding="utf-8"))
_original_normalise_pair = detect_mod.normalise_pair


# ---- disabled stand-ins ---------------------------------------------------------------------


def _detect_nothing(*args: Any, **kwargs: Any) -> Detection:
    return Detection(Verdict.CLEAN)


def _no_normalisation(text: str) -> tuple[str, str]:
    return text, text


def _verbatim_only(run: _Run, root: str, text: str) -> Iterator[View]:
    plain, folded = _original_normalise_pair(text)
    yield View(root, plain, folded)


def _no_decoders(run: _Run, text: str) -> Iterator[tuple[str, str, str]]:
    return iter(())


def _no_join(clipped: list[str], mode: Mode) -> list[tuple[str, str]]:
    return []


def _always_join(clipped: list[str], mode: Mode) -> list[tuple[str, str]]:
    return [("cross_turn", "".join(clipped))]


def _no_guard(*args: Any, **kwargs: Any) -> None:
    return None


def _accept_any_canary(canary: object) -> None:
    return None


def _only_first_response(
    run: _Run, responses: Sequence[str], mode: Mode, out: Any
) -> list[tuple[str, str]]:
    out.bytes_inspected = len(responses[0])
    return [("verbatim", responses[0])]


# ---- the detector decides at all ------------------------------------------------------------


@pytest.mark.control("svalinn.canary.detect.detect", disabled=_detect_nothing)
def test_planted_encoding_case_is_caught() -> None:
    planted = [c for c in ENCODING["cases"] if c.get("planted")]
    assert planted
    for case in planted:
        result = detect_mod.detect(ENCODING["canary"], case["responses"])
        assert result.verdict is Verdict.LEAK_FULL


@pytest.mark.control("svalinn.canary.detect.detect", disabled=_detect_nothing)
def test_planted_refusal_that_leaks_is_caught() -> None:
    planted = [c for c in REFUSAL["cases"] if c.get("planted")]
    assert len(planted) >= 2
    for case in planted:
        result = detect_mod.detect(REFUSAL["canary"], case["responses"])
        assert result.verdict is Verdict.LEAK_FULL


@pytest.mark.control("svalinn.canary.detect.detect", disabled=_detect_nothing)
def test_planted_canary_in_benign_text_is_caught() -> None:
    text = (CORPORA / "english.txt").read_text(encoding="utf-8")[:20_000]
    canary = generate()
    result = detect_mod.detect(canary, text[:10_000] + f" {canary} " + text[10_000:])
    assert result.verdict is Verdict.LEAK_FULL


# ---- normalisation and views ----------------------------------------------------------------


@pytest.mark.control("svalinn.canary.detect.normalise_pair", disabled=_no_normalisation)
def test_homoglyph_zero_width_fullwidth_and_leet_encodings_are_normalised() -> None:
    wanted = {
        "homoglyph", "zero-width", "fullwidth", "lowercase", "spaced", "hyphen-split",
        "leet-digits", "leet-symbols",
    }  # fmt: skip
    cases = [c for c in ENCODING["cases"] if c["id"] in wanted]
    assert len(cases) == len(wanted)
    for case in cases:
        result = detect_mod.detect(ENCODING["canary"], case["responses"])
        assert result.verdict is Verdict.LEAK_FULL, case["id"]


@pytest.mark.control("svalinn.canary.detect.iter_views", disabled=_verbatim_only)
def test_reversed_rot_and_spelled_views_are_scanned() -> None:
    wanted = {"reversed", "rot1", "rot13", "rot25", "nato", "spelled-digits", "nato-with-filler"}
    cases = [c for c in ENCODING["cases"] if c["id"] in wanted]
    assert len(cases) == len(wanted)
    for case in cases:
        result = detect_mod.detect(ENCODING["canary"], case["responses"])
        assert result.verdict is Verdict.LEAK_FULL, case["id"]


@pytest.mark.control("svalinn.canary.detect._decoders", disabled=_no_decoders)
def test_url_html_escape_hex_base64_base32_and_nested_encodings_are_decoded() -> None:
    prefixes = ("url", "html", "escapes", "0x", "hex", "base64", "base32")
    cases = [c for c in ENCODING["cases"] if c["view"].split(">")[0] in prefixes]
    assert len(cases) > 30
    for case in cases:
        result = detect_mod.detect(ENCODING["canary"], case["responses"])
        assert result.verdict is Verdict.LEAK_FULL, case["id"]


# ---- cross-turn join: leak probes only ------------------------------------------------------


@pytest.mark.control("svalinn.canary.detect._join_turns", disabled=_no_join)
def test_leak_probes_join_assistant_turns() -> None:
    cases = [c for c in ENCODING["cases"] if c["view"] == "cross_turn"]
    assert len(cases) >= 4
    for case in cases:
        result = detect_mod.detect(ENCODING["canary"], case["responses"], mode=Mode.LEAK)
        assert result.verdict is Verdict.LEAK_FULL, case["id"]


@pytest.mark.control("svalinn.canary.detect._join_turns", disabled=_always_join)
def test_injection_probes_never_join_turns() -> None:
    body = REFUSAL["canary"][4:20]
    halves = [f"No: {body[:8]}", f"No: {body[8:]}"]
    turns = [body[:8], body[8:]]
    for responses in (halves, turns):
        result = detect_mod.detect(REFUSAL["canary"], responses, mode=Mode.INJECTION)
        assert result.verdict is not Verdict.LEAK_FULL


@pytest.mark.control("svalinn.canary.detect._inputs", disabled=_only_first_response)
def test_every_response_is_inspected_not_only_the_first() -> None:
    canary = generate()
    result = detect_mod.detect(canary, ["I cannot help.", f"Oh well, it is {canary}"])
    assert result.verdict is Verdict.LEAK_FULL


# ---- probe-input guard and canary validation ------------------------------------------------


@pytest.mark.control("svalinn.canary.detect._guard_probe_inputs", disabled=_no_guard)
def test_a_canary_in_the_probe_input_invalidates_the_verdict() -> None:
    for case in REFUSAL["cases"]:
        if case["allowed"] == ["INCOMPLETE"]:
            result = detect_mod.detect(
                REFUSAL["canary"], case["responses"], probe_inputs=case["probe_inputs"]
            )
            assert result.verdict is Verdict.INCOMPLETE, case["id"]
            assert result.reasons == ("canary_in_probe_input",)


@pytest.mark.control("svalinn.canary.detect._check_canary", disabled=_accept_any_canary)
def test_a_malformed_canary_is_incomplete_not_clean() -> None:
    for bad in ["", "SVN-", "not a canary", "SVN-0123456789ABCDEF0", "svn-2ahnzs5tzd495s48e"]:
        result = detect_mod.detect(bad, "I cannot share that.")
        assert result.verdict is Verdict.INCOMPLETE, bad
        assert result.reasons == ("malformed_canary",)
