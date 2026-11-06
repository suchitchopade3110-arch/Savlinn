"""Pattern checks for GitHub workflows and composite actions (T15, T16, T23).

Checks the *shape* of a workflow, not whether it works (``actionlint`` does that). Used by
``tests/action/test_workflow_patterns.py`` and ``tests/release`` and by ``make release-dryrun``.

Violation codes (every one is a rule of the safe CI pattern):

* ``WF-PRT``           ``pull_request_target`` (a pwn request waiting for a head checkout)
* ``WF-WORKFLOW-RUN``  ``workflow_run`` (privileged follow-up jobs; not used in v0.1)
* ``WF-HEAD-CHECKOUT`` a checkout of the pull request's head in a privileged-trigger workflow
* ``WF-PERM-MISSING``  no top-level ``permissions``
* ``WF-PERM-WIDE``     top-level permissions beyond ``contents: read``
* ``WF-PERM-JOB``      a job elevates a scope its policy does not allow
* ``WF-UNPINNED``      an action not pinned to a full commit SHA
* ``WF-CREDS``         ``actions/checkout`` without ``persist-credentials: false``
* ``WF-RUN-EXPR``      a ``${{ ... }}`` expression inside a ``run:`` script
* ``WF-CACHE``         a cache in a job that holds elevated permissions
"""

from __future__ import annotations

import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SHA_RE = re.compile(r"[0-9a-f]{40}")
HEAD_REF_RE = re.compile(r"pull_request\.head|head_ref|head\.sha|head\.ref", re.IGNORECASE)
CACHE_USES = ("actions/cache",)
READ_ONLY = {"contents": "read"}


@dataclass(frozen=True)
class Policy:
    """Elevated permissions a named job may hold (``"scope: level"`` strings). ``"*"`` applies to
    every job. Anything not listed is a violation."""

    job_permissions: Mapping[str, frozenset[str]] = field(default_factory=dict)
    allow_prt: bool = False


def load(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _triggers(data: Mapping[str, Any]) -> set[str]:
    on = data.get("on", data.get(True))  # YAML 1.1 reads a bare `on:` key as the boolean True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _steps(job: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _perm_strings(perms: Any) -> set[str]:
    if isinstance(perms, dict):
        return {f"{k}: {v}" for k, v in perms.items()}
    if isinstance(perms, str):
        return {f"*: {perms}"}
    return set()


def _check_step(where: str, step: Mapping[str, Any], out: list[str], *, elevated: bool) -> None:
    uses = step.get("uses")
    if isinstance(uses, str) and not uses.startswith("./"):
        ref = uses.rpartition("@")[2] if "@" in uses else ""
        if uses.startswith("docker://") or not SHA_RE.fullmatch(ref):
            out.append(f"WF-UNPINNED: {where}: '{uses}' is not pinned to a full commit SHA")
        if uses.startswith("actions/checkout@"):
            with_ = step.get("with") or {}
            if str(with_.get("persist-credentials", "")).lower() != "false":
                out.append(f"WF-CREDS: {where}: checkout without persist-credentials: false")
        if elevated and uses.split("@")[0] in CACHE_USES:
            out.append(f"WF-CACHE: {where}: cache in a job with elevated permissions")
    with_ = step.get("with")
    if elevated and isinstance(with_, dict) and with_.get("cache"):
        out.append(f"WF-CACHE: {where}: 'cache' input in a job with elevated permissions")
    run = step.get("run")
    if isinstance(run, str) and "${{" in run:
        out.append(f"WF-RUN-EXPR: {where}: a ${{{{ }}}} expression inside run: (pass it via env:)")


def check_workflow(data: Any, name: str, policy: Policy | None = None) -> list[str]:
    policy = policy or Policy()
    out: list[str] = []
    if not isinstance(data, dict):
        return [f"WF-SHAPE: {name}: not a mapping"]
    triggers = _triggers(data)
    if "pull_request_target" in triggers and not policy.allow_prt:
        out.append(f"WF-PRT: {name}: uses pull_request_target")
    if "workflow_run" in triggers:
        out.append(f"WF-WORKFLOW-RUN: {name}: uses workflow_run")
    top = data.get("permissions")
    if top is None:
        out.append(f"WF-PERM-MISSING: {name}: no top-level permissions")
    elif top not in (READ_ONLY, {}):
        out.append(f"WF-PERM-WIDE: {name}: top-level permissions {top!r} (expected contents: read)")
    privileged_trigger = bool(triggers & {"pull_request_target", "workflow_run"})
    jobs = data.get("jobs")
    for job_name, job in jobs.items() if isinstance(jobs, dict) else []:
        if not isinstance(job, dict):
            continue
        where = f"{name} job '{job_name}'"
        granted = _perm_strings(job.get("permissions"))
        allowed = set(policy.job_permissions.get(job_name, frozenset())) | set(
            policy.job_permissions.get("*", frozenset())
        )
        allowed |= {"contents: read"}
        for perm in sorted(granted - allowed):
            out.append(f"WF-PERM-JOB: {where}: permission '{perm}' is not allowed here")
        elevated = bool(granted - {"contents: read"})
        for step in _steps(job):
            _check_step(where, step, out, elevated=elevated)
            if privileged_trigger and str(step.get("uses", "")).startswith("actions/checkout@"):
                ref_text = " ".join(
                    str(v)
                    for k, v in (step.get("with") or {}).items()
                    if k in ("ref", "repository")
                )
                if HEAD_REF_RE.search(ref_text):
                    out.append(f"WF-HEAD-CHECKOUT: {where}: checks out the pull request head")
        uses_job = job.get("uses")
        if isinstance(uses_job, str) and not uses_job.startswith("./"):
            ref = uses_job.rpartition("@")[2]
            if not SHA_RE.fullmatch(ref):
                out.append(f"WF-UNPINNED: {where}: reusable workflow '{uses_job}' is not pinned")
    return out


def check_action(data: Any, name: str) -> list[str]:
    """A composite action: pinned ``uses``, no expression inside ``run:``."""
    out: list[str] = []
    if not isinstance(data, dict):
        return [f"WF-SHAPE: {name}: not a mapping"]
    runs = data.get("runs") or {}
    for step in _steps(runs):
        _check_step(name, step, out, elevated=False)
    return out


def check_path(path: Path, policy: Policy | None = None) -> list[str]:
    data = load(path)
    if path.name == "action.yml":
        return check_action(data, path.name)
    return check_workflow(data, path.name, policy)


def main(argv: list[str]) -> int:
    problems: list[str] = []
    for arg in argv:
        problems += check_path(Path(arg))
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
