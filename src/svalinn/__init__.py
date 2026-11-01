"""Svalinn: evidence-first security regression testing for Python AI agents.

Every finding is backed by evidence (a file:line, a leaked synthetic canary, or a
forbidden tool call that reached a stubbed tool boundary). No generative AI is
used anywhere in the decision path.
"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("svalinn")
except PackageNotFoundError:  # running from a source tree without install
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
