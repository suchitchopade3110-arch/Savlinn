"""Refuse ``svalinn probe`` where a pull request could drive it (T17).

A pull request controls the probe target file and the app under test, and a probe run holds the
run token and the app's variables. The GitHub Action refuses before it reads anything; this is the
same rule inside the CLI, so a workflow that calls ``svalinn probe`` directly is covered too.

The rule is the Action's (``action/svalinn_ci/context.py``): every ``pull_request*`` event, every
event not on a short allow-list, and any run where the runner reports a pull request
(``GITHUB_BASE_REF`` / ``GITHUB_HEAD_REF``) is refused. It applies whenever the process looks like
it runs under GitHub Actions. A local run, with none of those variables set, is not affected.
"""

from __future__ import annotations

from collections.abc import Mapping

from svalinn.core.errors import UsageError

#: Events a probe may run on. Deliberately a short allow-list (the Action's ``PROBE_EVENTS``).
PROBE_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})

_RUNNER_VARIABLES = ("GITHUB_ACTIONS", "GITHUB_EVENT_NAME", "GITHUB_BASE_REF", "GITHUB_HEAD_REF")


def ensure_probe_allowed(environ: Mapping[str, str]) -> Mapping[str, str]:
    """Raise ``UsageError`` (exit 2) when the environment says a pull request, or an event nobody
    reasoned about, is running this command. Returns ``environ`` when the probe may go on."""
    if not any(environ.get(name) for name in _RUNNER_VARIABLES):
        return environ
    event = environ.get("GITHUB_EVENT_NAME", "")
    if event.startswith("pull_request"):
        raise UsageError(
            "svalinn probe is refused on a pull request event: a pull request controls the probe "
            "target and the app under test. Run probes on push to the default branch, a schedule "
            "or workflow_dispatch."
        )
    if event not in PROBE_EVENTS:
        raise UsageError(
            "svalinn probe is refused: this event is not on the allow-list "
            f"({', '.join(sorted(PROBE_EVENTS))}) or the event is unknown."
        )
    if environ.get("GITHUB_BASE_REF") or environ.get("GITHUB_HEAD_REF"):
        raise UsageError(
            "svalinn probe is refused: the runner reports a pull request "
            "(GITHUB_BASE_REF or GITHUB_HEAD_REF is set)."
        )
    return environ
