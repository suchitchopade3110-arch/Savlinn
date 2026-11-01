"""Error classes. Each maps to one exit code in ``core.failclosed.exit_code_for``.

Messages must never contain untrusted input verbatim (it may hold secrets or terminal
escapes); callers describe *where* the problem is, not *what* the data said.
"""


class SvalinnError(Exception):
    """Base class. Anything not more specific is INCOMPLETE (fail closed)."""


class UsageError(SvalinnError):
    """Wrong or contradictory command-line use (exit 2)."""


class IncompleteError(SvalinnError):
    """Input or processing problem: the result can't be trusted (exit 3)."""


class InputTooLargeError(IncompleteError):
    """An input exceeded a size, count or depth cap (exit 3)."""


class RedactionError(IncompleteError):
    """Unredacted secret material reached an output sink (exit 3)."""


class TamperedError(SvalinnError):
    """A report or baseline failed its integrity check (exit 1 from ``verify``)."""
