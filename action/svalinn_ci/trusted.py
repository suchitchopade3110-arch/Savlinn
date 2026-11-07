"""Which commit is trusted, and the baseline and gate configuration read from it (S1, T12).

The trusted commit is chosen from the event, never from the pull request's own content:

* ``pull_request`` and friends: the pull request's **base commit** (``pull_request.base.sha``
  in the event payload, a field the head cannot write);
* ``push`` to the default branch: the pushed commit, which is already on the default branch;
* anything else (a push to another branch, ``workflow_dispatch``, ``schedule``): the default
  branch's remote ref if it is present locally, otherwise there is no trusted ref and no
  baseline (every gating finding is then new).

The baseline and ``svalinn.yaml`` are read from that commit with ``git`` (see ``gitread``). If
the file does not exist there the answer is "none": a pull request then sees every gating finding
as new (S1), and a push to the default branch writes the first baseline (never a pull request).
If the file exists but cannot be read or parsed, that is an error, not "none".
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from svalinn_ci import gitread
from svalinn_ci.context import Context
from svalinn_ci.errors import Incomplete

DEFAULT_BASELINE_PATH = ".svalinn/baseline.json"
DEFAULT_CONFIG_PATH = "svalinn.yaml"


@dataclass(frozen=True)
class TrustedRef:
    """``commit`` is None when there is no trusted commit at all."""

    commit: str | None
    source: str  # "base-commit" | "default-branch-push" | "default-branch-ref" | "none"
    note: str


def pick_trusted_ref(repo: Path, ctx: Context, *, allow_fetch: bool = True) -> TrustedRef:
    if ctx.is_pull_request:
        if ctx.pr_base_sha is None:
            raise Incomplete(
                "the event has no pull_request.base.sha, so there is no trusted base commit"
            )
        commit = gitread.ensure_commit(repo, ctx.pr_base_sha, allow_fetch=allow_fetch)
        return TrustedRef(commit, "base-commit", f"pull request base commit {commit[:12]}")
    if ctx.is_push_to_default_branch:
        commit = gitread.ensure_commit(repo, ctx.sha, allow_fetch=False)
        return TrustedRef(commit, "default-branch-push", f"pushed commit {commit[:12]}")
    if ctx.default_branch is not None:
        for name in (
            f"refs/remotes/origin/{ctx.default_branch}",
            f"refs/heads/{ctx.default_branch}",
        ):
            commit_or_none = gitread.resolve_ref(repo, name)
            if commit_or_none is not None:
                return TrustedRef(
                    commit_or_none,
                    "default-branch-ref",
                    f"default branch '{ctx.default_branch}' at {commit_or_none[:12]}",
                )
    return TrustedRef(None, "none", "no trusted ref is available for this event")


@dataclass(frozen=True)
class TrustedFile:
    data: bytes | None  # None: the trusted commit has no such file
    path: str
    ref: TrustedRef

    @property
    def found(self) -> bool:
        return self.data is not None


def read_trusted(repo: Path, ref: TrustedRef, path: str) -> TrustedFile:
    """The file at ``path`` in the trusted commit. ``data`` is ``None`` when it does not exist
    there (or there is no trusted commit). Never reads the working tree."""
    gitread.safe_repo_path(path, "trusted path")
    if ref.commit is None:
        return TrustedFile(None, path, ref)
    return TrustedFile(gitread.read_blob(repo, ref.commit, path), path, ref)


def validate_baseline(data: bytes, where: str) -> None:
    """The trusted baseline must be a well-formed baseline (or an earlier report). Unreadable is
    never "missing": an attacker who can only corrupt it must get INCOMPLETE, not a pass."""
    from svalinn.core.baseline import BASELINE_SCHEMA, parse_baseline_bytes
    from svalinn.core.canonical import strict_loads
    from svalinn.core.errors import SvalinnError
    from svalinn.core.report import REPORT_SCHEMA, parse_report

    try:
        parsed = strict_loads(data)
        schema = parsed.get("schema") if isinstance(parsed, dict) else None
        if schema == REPORT_SCHEMA:
            parse_report(data, "trusted baseline report")
        elif schema == BASELINE_SCHEMA:
            parse_baseline_bytes(data, "trusted baseline")
        else:
            raise Incomplete("not a baseline or report file")
    except Incomplete as exc:
        raise Incomplete(f"the trusted baseline ({where}) is unusable: {exc}") from None
    except SvalinnError as exc:
        raise Incomplete(f"the trusted baseline ({where}) is unusable: {exc}") from None


def stage(file: TrustedFile, directory: Path, name: str) -> Path | None:
    """Write the trusted bytes to ``directory/name`` (outside the workspace, mode 0600) for the
    CLI to read; returns ``None`` when there is nothing to stage."""
    if file.data is None:
        return None
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = directory / name
    target.unlink(missing_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(target, flags, 0o600), "wb") as handle:
        handle.write(file.data)
    return target
