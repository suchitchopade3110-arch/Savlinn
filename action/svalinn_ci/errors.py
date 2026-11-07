"""Errors of the CI glue. Exit codes follow ``svalinn.exitcodes``: 2 usage/policy, 3 incomplete."""

from __future__ import annotations


class CIError(Exception):
    """Base class. ``exit_code`` is what the action step exits with."""

    exit_code = 3


class Refused(CIError):
    """A policy refusal (probe on a pull request, ``pull_request_target`` with a head checkout,
    an unsupported event). Exit 2: the workflow is wrong, not the scan."""

    exit_code = 2


class Incomplete(CIError):
    """The trusted inputs could not be read or the scan did not complete. Exit 3: fail closed,
    never a pass."""

    exit_code = 3
