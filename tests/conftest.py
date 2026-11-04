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


def pytest_sessionstart(session: object) -> None:
    """``SVALINN_REQUIRE_TOOLS=1`` (set in CI): a missing Semgrep or Bandit stops the run instead
    of letting the tool-dependent tests skip silently."""
    if os.environ.get("SVALINN_REQUIRE_TOOLS"):
        from engine_support import require_tools

        require_tools()


def pytest_configure(config: object) -> None:
    """``SVALINN_REQUIRE_DOCKER=1`` (set in the CI image job): the Docker-dependent tests must
    run, not skip. Without a daemon, the built image or strace the session stops here."""
    if os.environ.get("SVALINN_REQUIRE_DOCKER"):
        import shutil

        from docker_support import docker_ready

        missing = []
        if not docker_ready():
            missing.append("a Docker daemon and the image `svalinn-scanner:dev` (make image)")
        if shutil.which("strace") is None:
            missing.append("strace")
        if missing:
            raise RuntimeError(
                "SVALINN_REQUIRE_DOCKER is set but there is no " + " or no ".join(missing)
            )
