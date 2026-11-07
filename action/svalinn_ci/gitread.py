"""Read files from a trusted commit, never from the working tree (S1, T12).

``read_blob(repo, commit, path)`` returns the bytes a path has *in that commit*, using ``git``
plumbing only (``ls-tree``, ``cat-file``). The working tree is never consulted, so a pull request
that plants its own baseline or edits the gate configuration in the checkout cannot influence
what is read. A missing path is a normal answer (``None``); a commit that cannot be read, a
symlink, a submodule, a directory, an oversize file or a git failure is an error (fail closed).
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from svalinn_ci.context import valid_sha
from svalinn_ci.errors import Incomplete, Refused

MAX_BLOB_BYTES = 16 * 1024 * 1024
_PATH_RE = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._/\-]*")
_GIT_TIMEOUT = 120


def git_env() -> dict[str, str]:
    """A minimal, fixed environment for git: no user or system config, no prompts."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("RUNNER_TEMP") or os.environ.get("TMPDIR") or "/tmp",  # noqa: S108
        "LC_ALL": "C",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        # refs/replace/* could point a trusted commit's objects at others (S1): never honour them
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
    return env


def run_git(
    repo: Path, *args: str, check: bool = True, max_output: int = MAX_BLOB_BYTES + 4096
) -> subprocess.CompletedProcess[bytes]:
    try:
        done = subprocess.run(  # noqa: S603
            [  # noqa: S607
                "git",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "-C",
                str(repo),
                *args,
            ],
            capture_output=True,
            env=git_env(),
            timeout=_GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Incomplete(f"git {args[0]} did not run: {type(exc).__name__}") from None
    if len(done.stdout) > max_output:
        raise Incomplete(f"git {args[0]} produced more than {max_output} bytes")
    if check and done.returncode != 0:
        detail = done.stderr.decode("utf-8", "replace").strip().splitlines()[:1]
        raise Incomplete(f"git {args[0]} failed: {detail[0][:200] if detail else done.returncode}")
    return done


def repo_root(repo: Path) -> Path:
    out = run_git(repo, "rev-parse", "--show-toplevel").stdout.decode("utf-8", "replace").strip()
    return Path(out)


def safe_repo_path(path: str, what: str) -> str:
    """A repository-relative POSIX path with a conservative alphabet, no ``..``, no ``.git``."""
    parts = path.split("/")
    if (
        not path
        or len(path) > 255
        or not _PATH_RE.fullmatch(path)
        or any(p in ("", ".", "..") for p in parts)
        or parts[0].lower() == ".git"
    ):
        raise Refused(f"{what}: '{path[:80]}' is not a plain repository-relative path")
    return path


def has_commit(repo: Path, sha: str) -> bool:
    if valid_sha(sha) is None:
        return False
    return run_git(repo, "cat-file", "-e", f"{sha}^{{commit}}", check=False).returncode == 0


def ensure_commit(repo: Path, sha: str, *, allow_fetch: bool = True) -> str:
    """The trusted commit must exist locally. If it does not, try one unauthenticated shallow
    fetch of exactly that id (works for public repositories); otherwise fail closed with the
    fix (``fetch-depth: 0``)."""
    if valid_sha(sha) is None:
        raise Incomplete("the trusted ref is not a full commit id")
    if has_commit(repo, sha):
        return sha
    if allow_fetch:
        run_git(
            repo, "fetch", "--no-tags", "--no-recurse-submodules", "--depth=1",
            "--no-write-fetch-head", "origin", sha,
            check=False,
        )  # fmt: skip
        if has_commit(repo, sha):
            return sha
    raise Incomplete(
        f"the trusted commit {sha[:12]} is not in this checkout, so the baseline and the "
        "configuration cannot be read from it. Check out with `fetch-depth: 0` "
        "(actions/checkout) so the base branch is present. Refusing to fall back to the "
        "working tree."
    )


def resolve_ref(repo: Path, ref: str) -> str | None:
    """A named ref to a commit id, or ``None`` when it does not exist locally."""
    done = run_git(repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False)
    if done.returncode != 0:
        return None
    return valid_sha(done.stdout.decode("ascii", "replace").strip())


def read_blob(
    repo: Path, commit: str, path: str, *, max_bytes: int = MAX_BLOB_BYTES
) -> bytes | None:
    """The bytes of ``path`` at ``commit``, or ``None`` if the commit has no such file."""
    safe = safe_repo_path(path, "trusted path")
    if valid_sha(commit) is None:
        raise Incomplete("the trusted ref is not a full commit id")
    listing = run_git(repo, "ls-tree", "-z", "--full-tree", commit, "--", safe).stdout
    if not listing:
        return None
    entries = [e for e in listing.split(b"\0") if e]
    if len(entries) != 1:
        raise Incomplete(f"{safe}: ambiguous entry in the trusted commit")
    meta, _, name = entries[0].partition(b"\t")
    fields = meta.split(b" ")
    if len(fields) != 3 or name.decode("utf-8", "replace") != safe:
        raise Incomplete(f"{safe}: unexpected entry in the trusted commit")
    mode, kind, obj = (f.decode("ascii", "replace") for f in fields)
    if kind != "blob" or mode not in ("100644", "100755"):
        raise Incomplete(f"{safe}: in the trusted commit this is not a regular file (mode {mode})")
    if valid_sha(obj) is None:
        raise Incomplete(f"{safe}: malformed object id")
    size_text = run_git(repo, "cat-file", "-s", obj).stdout.decode("ascii", "replace").strip()
    if not size_text.isdigit() or int(size_text) > max_bytes:
        raise Incomplete(f"{safe}: larger than {max_bytes} bytes in the trusted commit")
    return run_git(repo, "cat-file", "blob", obj, max_output=max_bytes).stdout


def head_commit(repo: Path) -> str | None:
    done = run_git(repo, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", check=False)
    return (
        valid_sha(done.stdout.decode("ascii", "replace").strip()) if done.returncode == 0 else None
    )


def tracked_tree_is_clean(repo: Path) -> bool:
    """Nothing differs from HEAD: no modified or untracked file, and no file hidden from git with
    ``skip-worktree`` or ``assume-unchanged`` (used to refuse a ``pull_request_target`` checkout
    that has had pull-request content copied over the base commit)."""
    done = run_git(
        repo, "status", "--porcelain", "--untracked-files=normal", "--ignored", check=False
    )
    if done.returncode != 0 or done.stdout.strip():
        return False
    flags = run_git(repo, "ls-files", "-v", check=False)
    hidden = [ln for ln in flags.stdout.splitlines() if ln[:1] != b"H"]
    return flags.returncode == 0 and not hidden
