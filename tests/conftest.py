"""Shared test configuration: hypothesis runs with a derandomized profile so property tests
can't flake in CI (M1 goal step 1). Set HYPOTHESIS_PROFILE=dev locally for random exploration.

The security meta-test mechanism lives in the repository-root ``conftest.py``.
"""

from __future__ import annotations

import os

from hypothesis import HealthCheck, settings

settings.register_profile(
    "ci",
    derandomize=True,
    database=None,
    deadline=None,
    max_examples=200,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.register_profile("dev", deadline=None, max_examples=500)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))
