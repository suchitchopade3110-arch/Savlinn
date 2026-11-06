"""H1: M5-A did not touch the engine. ``engine_diff()`` compares ``src/``, ``probe/src/`` and
``docker/`` (the scanner image's Dockerfile and locks) with the M4 frozen engine commit and must
be empty, and the frozen rule-pack digest must be unchanged. Needs the full git history (CI
checks out with ``fetch-depth: 0``)."""

from __future__ import annotations

import eval_corpus
import pytest


@pytest.mark.control("eval_corpus.engine_diff", disabled=lambda: ["src/svalinn/engine.py"])
def test_the_engine_is_byte_identical_to_the_m4_freeze() -> None:
    assert eval_corpus.engine_diff() == []


@pytest.mark.control("eval_corpus.current_digest", disabled=lambda: "0" * 64)
def test_the_rule_pack_digest_is_the_frozen_one() -> None:
    assert eval_corpus.current_digest() == eval_corpus.ENGINE_DIGEST


def test_m5a_added_nothing_under_the_frozen_paths() -> None:
    # the new code lives in action/, scripts/, tests/, docs/, release/ and .github/
    assert eval_corpus.ENGINE_PATHS == ("src", "probe/src", "docker")
    assert eval_corpus.ENGINE_MAY_CHANGE == {"src/svalinn/rules/maturity.yaml"}
