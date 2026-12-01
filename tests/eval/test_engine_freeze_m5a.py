"""The M4 engine freeze and its lift (M5-B).

M5-A (H1) kept ``engine_diff()`` empty. The merge of PR #12 ended M4 and lifted the freeze
(``FREEZE_LIFTED_AT``); M5-B changes the engine on purpose. What stays checked: the frozen engine
commit and the lifting merge are ancestors of HEAD (the recorded scans stay reproducible), and the
rules' and detectors' logic and data are byte-identical to the frozen engine (M5-B changes no
rule; the rule-pack digest as a whole cannot say so any more, because it also covers the walker,
parsers and engine). Needs the full git history (CI checks out with ``fetch-depth: 0``).
"""

from __future__ import annotations

import eval_corpus
import pytest


@pytest.mark.control(
    "eval_corpus.rule_logic_diff", disabled=lambda: ["src/svalinn/rules/python_rules.py"]
)
def test_no_rule_or_detector_changed_since_the_m4_freeze() -> None:
    assert eval_corpus.rule_logic_diff() == []


def test_the_pack_digest_changed_because_the_engine_did_and_the_m4_one_is_still_recorded() -> None:
    assert eval_corpus.current_digest() != eval_corpus.ENGINE_DIGEST
    assert len(eval_corpus.ENGINE_DIGEST) == 64


def test_the_frozen_engine_commit_and_the_lifting_merge_are_in_history() -> None:
    assert eval_corpus.git_is_ancestor(eval_corpus.ENGINE_COMMIT)
    assert eval_corpus.git_is_ancestor(eval_corpus.FREEZE_LIFTED_AT)


def test_engine_paths_and_the_single_data_exception_are_unchanged() -> None:
    assert eval_corpus.ENGINE_PATHS == ("src", "probe/src", "docker")
    assert {"src/svalinn/rules/maturity.yaml"} == eval_corpus.ENGINE_MAY_CHANGE


def test_check_no_longer_fails_on_engine_drift(capsys: pytest.CaptureFixture[str]) -> None:
    assert eval_corpus.cmd_check(online=False) == 0
    assert "OK" in capsys.readouterr().out
