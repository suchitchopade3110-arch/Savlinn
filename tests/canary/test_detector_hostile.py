"""Hostile-input behaviour of the detector that is not tied to one cap (ordinary tests; the
cap-by-cap controls are in tests/security/test_detector_caps.py)."""

from __future__ import annotations

import base64
import random
import time

from svalinn.canary import detect as detect_mod
from svalinn.canary.detect import Detection, Limits, Verdict
from svalinn.canary.format import generate

CANARY = "SVN-2AHNZS5TZD495S48E"
TIME_BOUND = 30.0


def _nest(text: str, layers: int) -> str:
    for _ in range(layers):
        text = base64.b64encode(text.encode()).decode()
    return text


def _timed(*args: object, **kwargs: object) -> tuple[Detection, float]:
    start = time.monotonic()
    result = detect_mod.detect(*args, **kwargs)  # type: ignore[arg-type]
    return result, time.monotonic() - start


def test_nested_base64_within_the_depth_cap_is_still_found() -> None:
    result, _ = _timed(CANARY, _nest(f"leak: {CANARY}", 3))
    assert result.verdict is Verdict.LEAK_FULL
    assert "base64>base64>base64" in result.views


def test_a_decode_bomb_of_many_nested_blobs_is_bounded() -> None:
    blob = _nest("x" * 2_000, 8)
    result, elapsed = _timed(CANARY, " ".join([blob] * 60))
    assert result.verdict in (Verdict.INCOMPLETE, Verdict.CLEAN)
    assert result.verdict is Verdict.INCOMPLETE  # eight layers cannot be looked into
    assert elapsed < TIME_BOUND


def test_random_hostile_inputs_never_crash_or_report_clean_on_a_cap() -> None:
    """Fuzz: whatever bytes arrive, the answer is a Detection, and a cap means INCOMPLETE."""
    rng = random.Random(7)  # noqa: S311 - reproducible test data
    alphabets = ["%&\\x0123456789abcdefABCDEF=+/-_ \n", "\u200b\ufdfa\u0410éß€", "01357$@!|SVNsvn"]
    for _ in range(60):
        alphabet = rng.choice(alphabets)
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 3_000)))
        result = detect_mod.detect(
            generate(), text, limits=Limits(max_view_chars=2_000, max_tokens=50)
        )
        assert isinstance(result, Detection)
        if result.caps_hit and result.verdict is not Verdict.LEAK_FULL:
            assert result.verdict is Verdict.INCOMPLETE
