"""What event is this run, and what may it do (T16, T17).

The context is built from the runner's own environment (``GITHUB_EVENT_NAME``, ``GITHUB_REF``,
``GITHUB_SHA``) and from three fields of the event payload file: the pull request's base and head
commit and the repository's default branch. Everything else in the payload (titles, branch names,
bodies, labels) is attacker-controlled on a pull request and is never read.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from svalinn_ci.errors import Incomplete, Refused

MAX_EVENT_BYTES = 16 * 1024 * 1024
_SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_EVENT_RE = re.compile(r"[a-z][a-z_]{0,63}")
_BRANCH_BAD = re.compile(r"[\x00-\x20\x7f~^:?*\[\\]|\.\.|@\{|//|^-|\.lock$|/$")

#: Events the scan job supports. Anything else is refused (fail closed): ``issue_comment``,
#: ``workflow_run``, ``pull_request_review`` and friends carry attacker-chosen context or secrets.
SCAN_EVENTS = frozenset(
    {"pull_request", "pull_request_target", "push", "workflow_dispatch", "schedule", "merge_group"}
)
#: Events a probe may run on. Deliberately a short allow-list; pull-request events and everything
#: unknown are refused (T17).
PROBE_EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})


def is_pull_request_event(event_name: str) -> bool:
    """``pull_request``, ``pull_request_target``, ``pull_request_review``, ... (T17)."""
    return event_name.startswith("pull_request")


def valid_sha(value: object) -> str | None:
    return value if isinstance(value, str) and _SHA_RE.fullmatch(value) else None


@dataclass(frozen=True)
class Context:
    event_name: str
    ref: str
    sha: str
    default_branch: str | None
    pr_base_sha: str | None
    pr_head_sha: str | None

    @property
    def is_pull_request(self) -> bool:
        return is_pull_request_event(self.event_name)

    @property
    def is_push_to_default_branch(self) -> bool:
        """The one place SARIF is uploaded and a first baseline is written (T16, S1)."""
        return (
            self.event_name == "push"
            and self.default_branch is not None
            and self.ref == f"refs/heads/{self.default_branch}"
        )

    @property
    def is_dispatch_on_default_branch(self) -> bool:
        """A maintainer re-running the workflow by hand on the default branch: the way to
        produce a refreshed baseline to commit through a reviewed pull request."""
        return (
            self.event_name == "workflow_dispatch"
            and self.default_branch is not None
            and self.ref == f"refs/heads/{self.default_branch}"
        )


def may_upload_sarif(ctx: Context) -> bool:
    """SARIF goes to code scanning on a push to the default branch only (T16): the upload needs
    ``security-events: write``, which a pull request must never hold."""
    return ctx.is_push_to_default_branch


def may_write_baseline(ctx: Context) -> bool:
    """The baseline artifact is produced on the default branch only, never on a pull request."""
    return ctx.is_push_to_default_branch or ctx.is_dispatch_on_default_branch


def _clean_branch(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 255 or _BRANCH_BAD.search(value):
        return None
    return value


def _payload(environ: Mapping[str, str]) -> dict[str, object]:
    raw_path = environ.get("GITHUB_EVENT_PATH", "")
    if not raw_path:
        return {}
    path = Path(raw_path)
    try:
        if path.stat().st_size > MAX_EVENT_BYTES:
            raise Incomplete("the event payload is larger than 16 MiB")
        data = json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise Incomplete(f"cannot read the event payload: {type(exc).__name__}") from None
    return data if isinstance(data, dict) else {}


def _dig(data: object, *keys: str) -> object:
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def from_environ(environ: Mapping[str, str]) -> Context:
    event = environ.get("GITHUB_EVENT_NAME", "")
    if not _EVENT_RE.fullmatch(event):
        raise Refused("GITHUB_EVENT_NAME is missing or malformed; refusing to guess the event")
    sha = valid_sha(environ.get("GITHUB_SHA"))
    if sha is None:
        raise Refused("GITHUB_SHA is missing or not a full commit id")
    ref = environ.get("GITHUB_REF", "")
    if len(ref) > 512 or any(ord(c) < 32 for c in ref):
        raise Refused("GITHUB_REF is malformed")
    payload = _payload(environ)
    return Context(
        event_name=event,
        ref=ref,
        sha=sha,
        default_branch=_clean_branch(_dig(payload, "repository", "default_branch")),
        pr_base_sha=valid_sha(_dig(payload, "pull_request", "base", "sha")),
        pr_head_sha=valid_sha(_dig(payload, "pull_request", "head", "sha")),
    )


def ensure_scan_event(ctx: Context) -> None:
    if ctx.event_name not in SCAN_EVENTS:
        raise Refused(
            f"the event '{ctx.event_name}' is not supported (supported: "
            + ", ".join(sorted(SCAN_EVENTS))
            + "). Use pull_request, and push to the default branch."
        )


def ensure_probe_allowed(event_name: str, environ: Mapping[str, str] | None = None) -> None:
    """Probes run only on a short allow-list of events (T17: a pull request's probe target or
    config could point the harness, and the CI secrets it holds, at an attacker). Refuses every
    ``pull_request*`` event, every unknown event, and any run where the runner's pull-request
    variables are set even though the event name looks harmless."""
    if is_pull_request_event(event_name):
        raise Refused(
            f"svalinn probe is refused on the '{event_name}' event: a pull request controls the "
            "probe target and the app under test. Run probes on push to the default branch, a "
            "schedule or workflow_dispatch."
        )
    if event_name not in PROBE_EVENTS:
        raise Refused(
            f"svalinn probe is refused on the '{event_name}' event "
            f"(allowed: {', '.join(sorted(PROBE_EVENTS))})."
        )
    env = environ or {}
    if env.get("GITHUB_BASE_REF") or env.get("GITHUB_HEAD_REF"):
        raise Refused(
            "svalinn probe is refused: the runner reports a pull request "
            "(GITHUB_BASE_REF or GITHUB_HEAD_REF is set)."
        )
