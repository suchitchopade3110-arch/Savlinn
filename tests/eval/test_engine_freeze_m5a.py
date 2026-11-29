"""The M4 engine freeze and its lift (M5-B).

M5-A (H1) kept ``engine_diff()`` empty. The merge of PR #12 ended M4 and lifted the freeze
(``FREEZE_LIFTED_AT``); M5-B changes the engine on purpose. What stays checked: the frozen engine
commit and the lifting merge are ancestors of HEAD (the recorded scans stay reproducible), and the
rule pack, the rules' logic, is byte-identical to the frozen one (M5-B changes no rule). Needs the
full git history (CI checks out with ``fetch-depth: 0``).
"""

from __future__ import annotations

import eval_corpus
import pytest


@pytest.mark.control("eval_corpus.current_digest", disabled=lambda: "0" * 64)
def test_the_rule_pack_digest_is_the_frozen_one() -> None:
    assert eval_corpus.current_digest() == eval_corpus.ENGINE_DIGEST


def test_the_frozen_engine_commit_and_the_lifting_merge_are_in_history() -> None:
    assert eval_corpus.git_is_ancestor(eval_corpus.ENGINE_COMMIT)
    assert eval_corpus.git_is_ancestor(eval_corpus.FREEZE_LIFTED_AT)


def test_engine_paths_and_the_single_data_exception_are_unchanged() -> None:
    assert eval_corpus.ENGINE_PATHS == ("src", "probe/src", "docker")
    assert {"src/svalinn/rules/maturity.yaml"} == eval_corpus.ENGINE_MAY_CHANGE


def test_check_no_longer_fails_on_engine_drift(capsys: pytest.CaptureFixture[str]) -> None:
    assert eval_corpus.cmd_check(online=False) == 0
    assert "OK" in capsys.readouterr().out
