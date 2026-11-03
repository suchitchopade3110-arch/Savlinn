"""The adapter carries its own copy of the canary check (it must not import ``svalinn``). Pin it
to the scanner's implementation: they must agree on every input."""

from __future__ import annotations

import random

from support import make_canary, require

from svalinn_probe._crockford import is_valid_canary

fmt = require("svalinn.canary.format")


def test_the_two_implementations_agree_on_generated_and_mutated_canaries() -> None:
    rng = random.Random(5)  # noqa: S311 - reproducible test data
    alphabet = fmt.CHECK_ALPHABET + "ilou" + "abc-_ *"
    samples: list[str] = []
    for _ in range(3000):
        canary = fmt.generate()
        samples.append(canary)
        position = rng.randrange(len(canary))
        samples.append(canary[:position] + rng.choice(alphabet) + canary[position + 1 :])
        samples.append(canary[:position] + canary[position + 1 :])
        samples.append(canary.lower())
    samples += ["", "SVN-", make_canary(1), make_canary(2), "SVN-" + "0" * 17, "SVN-" + "Z" * 17]
    for sample in samples:
        assert is_valid_canary(sample) == fmt.validate(sample), sample


def test_the_independent_test_helper_agrees_too() -> None:
    for seed in range(200):
        assert fmt.validate(make_canary(seed))
