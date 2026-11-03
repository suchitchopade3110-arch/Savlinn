"""The single exception → exit-code mapping (M1.5, T9, N4).

Every CLI command runs through ``run_guarded``: the command returns an ``ExitCode``, and any
exception, expected or not, is mapped by ``exit_code_for``. Nothing on an error path can
produce 0. Messages written to stderr are redacted and stripped of control characters.
"""

from __future__ import annotations

import sys
from collections.abc import Callable

from svalinn.core import redact as _redact
from svalinn.core.errors import TamperedError, UsageError
from svalinn.core.escape import strip_controls
from svalinn.exitcodes import ExitCode


def exit_code_for(exc: BaseException) -> ExitCode:
    """Usage errors exit 2, failed integrity checks 1, everything else INCOMPLETE (3)."""
    if isinstance(exc, UsageError):
        return ExitCode.USAGE_ERROR
    if isinstance(exc, TamperedError):
        return ExitCode.GATE_FAILED
    return ExitCode.INCOMPLETE


def safe_message(text: str) -> str:
    """De-fang, then redact, a message before it reaches a log or terminal.

    Stripping first means a secret split by escape sequences is reassembled before
    redaction sees it (S6).
    """
    return _redact.redact(strip_controls(text))


def err(text: str) -> None:
    print(safe_message(text), file=sys.stderr)


def run_guarded(command: str, body: Callable[[], ExitCode]) -> ExitCode:
    try:
        code = body()
    except (KeyboardInterrupt, SystemExit, Exception) as exc:
        code = exit_code_for(exc)
        if isinstance(exc, Exception):
            detail = str(exc) if exc.__class__.__module__.startswith("svalinn") else ""
            err(f"svalinn {command}: {type(exc).__name__}{': ' + detail if detail else ''}")
        if code is ExitCode.INCOMPLETE:
            err(f"svalinn {command}: INCOMPLETE (exit 3); the result can't be trusted.")
        return code
    if not isinstance(code, ExitCode):
        err(f"svalinn {command}: internal error (no exit code); INCOMPLETE.")
        return ExitCode.INCOMPLETE
    return code
