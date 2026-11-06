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
* ``WF-PYTHON-M``      in a composite action, ``python -m`` without ``-I`` (the workspace is the
  pull request's tree and ``python -m`` imports from the current directory)
* ``WF-DUPLICATE``     a duplicated key in the YAML (PyYAML keeps the last one, a reader may not)

Release workflows (``check_release``) add:

* ``REL-TRIGGER``      anything but a version-tag push (and, for ``release.yml``, a manual run)
* ``REL-ENV``          a job with permissions beyond ``contents: read`` that is not in the
  ``release`` environment (the one with a required reviewer)
* ``REL-OIDC``         ``id-token: write`` anywhere but the publish job
* ``REL-SECRET``       any secret other than the workflow's own token, or a PyPI password/user
* ``REL-NEEDS``        a publishing job that does not need the build job
* ``REL-TARGET``       a manual run that can reach the real PyPI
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


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate mapping keys."""


def _no_duplicates(loader: _StrictLoader, node: yaml.MappingNode, deep: bool = False) -> Any:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"WF-DUPLICATE: duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def load(path: Path) -> Any:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)  # noqa: S506 (SafeLoader subclass)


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
    script = (step.get("with") or {}).get("script") if "github-script" in str(uses) else None
    if isinstance(script, str) and "${{" in script:
        out.append(f"WF-RUN-EXPR: {where}: a ${{{{ }}}} expression inside a github-script script")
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


RELEASE_JOBS = {
    # workflow -> (job allowed to hold the elevated scope, the scope)
    "release.yml": ("publish", "id-token: write"),
    "image.yml": ("push", "packages: write"),
}


def check_release(data: Any, name: str) -> list[str]:
    """``release.yml`` and ``image.yml``: tag-triggered, approval-gated, least privilege (T23)."""
    job_name, scope = RELEASE_JOBS[name]
    policy = Policy({job_name: frozenset({scope})})
    problems = check_workflow(data, name, policy)
    if not isinstance(data, dict):
        return problems
    on = data.get("on", data.get(True))
    allowed = {"push", "workflow_dispatch"} if name == "release.yml" else {"push"}
    triggers = _triggers(data)
    if not triggers <= allowed or "push" not in triggers:
        problems.append(
            f"REL-TRIGGER: {name}: triggers {sorted(triggers)}, allowed {sorted(allowed)}"
        )
    push = on.get("push") if isinstance(on, dict) else None
    tags = push.get("tags") if isinstance(push, dict) else None
    if not isinstance(push, dict) or set(push) != {"tags"}:
        problems.append(f"REL-TRIGGER: {name}: push must filter on version tags only (no branches)")
    elif list(tags or []) != ["v[0-9]+.[0-9]+.[0-9]+"]:
        problems.append(f"REL-TRIGGER: {name}: the tag filter is not a version pattern")
    jobs = data.get("jobs") or {}
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        granted = _perm_strings(job.get("permissions")) - {"contents: read"}
        if granted and job.get("environment") != "release":
            problems.append(
                f"REL-ENV: {name} job '{jname}': elevated permissions without environment: release"
            )
        if "id-token: write" in granted and jname != "publish":
            problems.append(
                f"REL-OIDC: {name} job '{jname}': id-token: write outside the publish job"
            )
        if jname == job_name and "build" in jobs:
            needs = job.get("needs")
            needs = [needs] if isinstance(needs, str) else (needs or [])
            if "build" not in needs:
                problems.append(f"REL-NEEDS: {name} job '{jname}': does not need the build job")
        for step in _steps(job):
            with_ = step.get("with") or {}
            if "pypi-publish" in str(step.get("uses", "")) and ({"password", "user"} & set(with_)):
                problems.append(
                    f"REL-SECRET: {name}: a PyPI password/user is set (use Trusted Publishing)"
                )
            if "pypi-publish" in str(step.get("uses", "")):
                url = str(with_.get("repository-url", ""))
                cond = str(step.get("if", ""))
                exact = cond.replace("${{", "").replace("}}", "").replace(" ", "")
                if "test.pypi.org" not in url and exact != "github.event_name=='push'":
                    problems.append(
                        f"REL-TARGET: {name}: a step publishing to the real PyPI is not limited "
                        "to a tag push"
                    )
                elif "workflow_dispatch" in cond and "test.pypi.org" not in url:
                    problems.append(
                        f"REL-TARGET: {name}: a manual run can publish to the real PyPI"
                    )
    text = yaml.safe_dump(data)
    for secret in re.findall(r"secrets\s*(?:\.\s*|\[\s*['\"])([A-Za-z0-9_]+)", text):
        if secret != "GITHUB_TOKEN":  # noqa: S105 (a name, not a value)
            problems.append(f"REL-SECRET: {name}: uses secrets.{secret}")
    if re.search(r"secrets:\s*inherit", text):
        problems.append(f"REL-SECRET: {name}: secrets: inherit")
    inputs = (
        ((on or {}).get("workflow_dispatch") or {}).get("inputs") if isinstance(on, dict) else None
    )
    for iname, spec in (inputs or {}).items():
        if isinstance(spec, dict) and spec.get("options") not in (["testpypi"], None):
            problems.append(
                f"REL-TARGET: {name}: manual input '{iname}' allows {spec.get('options')}"
            )
    return problems


PYTHON_M = re.compile(
    r"(?:python[\w.]*|\bpy\b|\"?\$\{?\w+\}?\"?|\$\(which python[\w.]*\))(?P<mid>[^;&|\n]*?)\s-m\b"
)


def check_action(data: Any, name: str) -> list[str]:
    """A composite action: pinned ``uses``, no expression inside ``run:``, and ``python -m`` only
    isolated (``-I``), because a composite step starts in the pull request's workspace."""
    out: list[str] = []
    if not isinstance(data, dict):
        return [f"WF-SHAPE: {name}: not a mapping"]
    runs = data.get("runs") or {}
    for step in _steps(runs):
        _check_step(name, step, out, elevated=False)
        run = step.get("run")
        if isinstance(run, str):
            code = "\n".join(ln for ln in run.splitlines() if not ln.lstrip().startswith("#"))
            for match in PYTHON_M.finditer(code.replace("\\\n", " ")):
                if "-I" not in match["mid"].split():
                    out.append(f"WF-PYTHON-M: {name}: `{match.group(0)}...` runs without -I")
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
