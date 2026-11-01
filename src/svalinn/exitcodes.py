"""Process exit codes (ARCHITECTURE §2, TASKS M1.5).

Fail-closed: anything Svalinn cannot complete exits INCOMPLETE, never OK.
"""

from enum import IntEnum


class ExitCode(IntEnum):
    OK = 0
    GATE_FAILED = 1
    USAGE_ERROR = 2
    INCOMPLETE = 3
