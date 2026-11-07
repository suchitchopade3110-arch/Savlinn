"""CI glue for the Svalinn GitHub Action (M5.2).

Standard library only, plus the installed ``svalinn`` package for its escaping and report
parsing. It lives outside ``src/`` on purpose: it is not part of the scanner, and the M4 freeze
covers ``src/``, ``probe/src/`` and ``docker/``. The action runs it from its own (pinned)
checkout, never from the repository under scan.

Trust rules, in one place (SECURITY-REVIEW T12, T15, T16, T17, S1):

* the baseline and the gate configuration come from a **trusted ref** (the pull request's base
  commit, or the default branch), read with ``git`` as bytes and never from the working tree;
* a probe is refused on any pull-request event;
* ``pull_request_target`` is refused unless the checkout is the base commit;
* every untrusted string reaches the log through ``::stop-commands::`` and the M1 escaping.
"""

from __future__ import annotations

__all__ = ["__version__"]
__version__ = "0.1.0"
