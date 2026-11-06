"""Helpers for tests/action: real git repositories shaped like a pull request, event payloads,
runner environments, and a fake scanner that stands in for the Docker container.

The fake scanner writes the same files ``svalinn scan`` writes (report, SARIF, baseline) from
evidence records, so the rest of the pipeline (trusted-ref reading, ``svalinn diff``, summary)
runs for real.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from factories import build_report_from, record_dict

from svalinn_ci import runner

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": os.environ["PATH"], "HOME": str(repo), **GIT_ENV},
    )
    return done.stdout.strip()


def write_files(repo: Path, files: Mapping[str, str | bytes | None]) -> None:
    """``None`` deletes the file."""
    for name, content in files.items():
        path = repo / name
        if content is None:
            path.unlink(missing_ok=True)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)


def commit(repo: Path, files: Mapping[str, str | bytes | None], message: str = "c") -> str:
    write_files(repo, files)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", message)
    return git(repo, "rev-parse", "HEAD")


def new_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", "main")
    return path


@dataclass
class Scenario:
    """A repository as a CI runner sees it for one event."""

    repo: Path
    base: str
    head: str | None
    merge: str
    environ: dict[str, str]
    event_file: Path
    workdir: Path = field(default_factory=Path)


def payload(
    *, base: str | None = None, head: str | None = None, default_branch: str = "main"
) -> dict[str, Any]:
    data: dict[str, Any] = {"repository": {"default_branch": default_branch}}
    if base or head:
        data["pull_request"] = {
            "number": 7,
            "title": "::error::pwn \x1b[31m",
            "base": {"sha": base, "ref": "main"},
            "head": {"sha": head, "ref": "::set-output name=x::y"},
        }
    return data


def runner_env(
    tmp: Path,
    *,
    event: str,
    sha: str,
    ref: str,
    event_data: Mapping[str, Any],
    workspace: Path,
) -> dict[str, str]:
    event_file = tmp / "event.json"
    event_file.write_text(json.dumps(event_data), encoding="utf-8")
    temp = tmp / "runner-temp"
    temp.mkdir(exist_ok=True)
    summary = tmp / "summary.md"
    summary.touch()
    output = tmp / "github-output"
    output.touch()
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp),
        "RUNNER_TEMP": str(temp),
        "GITHUB_EVENT_NAME": event,
        "GITHUB_EVENT_PATH": str(event_file),
        "GITHUB_SHA": sha,
        "GITHUB_REF": ref,
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_OUTPUT": str(output),
    }


def pull_request(
    tmp: Path,
    base_files: Mapping[str, str | bytes | None],
    pr_files: Mapping[str, str | bytes | None],
    *,
    event: str = "pull_request",
) -> Scenario:
    """``main`` gets ``base_files``; a branch off it gets ``pr_files``; the checkout is the merge
    commit of the two (what ``actions/checkout`` gives a ``pull_request`` run)."""
    repo = new_repo(tmp / "repo")
    base = commit(repo, {"app.py": "print('hi')\n", **base_files}, "base")
    git(repo, "checkout", "-q", "-b", "pr")
    head = commit(repo, pr_files, "pull request")
    git(repo, "checkout", "-q", "-b", "merge", base)
    git(repo, "merge", "-q", "--no-ff", "-m", "merge", "pr")
    merge = git(repo, "rev-parse", "HEAD")
    data = payload(base=base, head=head)
    env = runner_env(
        tmp, event=event, sha=merge, ref="refs/pull/7/merge", event_data=data, workspace=tmp
    )
    return Scenario(repo, base, head, merge, env, tmp / "event.json")


def push_to_default(tmp: Path, files: Mapping[str, str | bytes | None]) -> Scenario:
    repo = new_repo(tmp / "repo")
    sha = commit(repo, {"app.py": "print('hi')\n", **files}, "push")
    env = runner_env(
        tmp, event="push", sha=sha, ref="refs/heads/main", event_data=payload(), workspace=tmp
    )
    return Scenario(repo, sha, None, sha, env, tmp / "event.json")


GATING = record_dict(
    "STATIC_H", "VULN_PRESENT", "R05", "R05.sc1", severity="error", maturity="evaluated"
)


#: An experimental finding: LIKELY_FAILURE, never gates (and gives the report some evidence, since
#: a report with no evidence at all is INCOMPLETE).
NONGATING = record_dict(
    "STATIC_H", "VULN_PRESENT", "R05", "R05.sc1", severity="warning", maturity="experimental"
)


def fake_scanner(*records: dict[str, Any], seen: dict[str, Any] | None = None) -> Any:
    """A stand-in for the container scan: writes report.json, report.sarif and baseline.json for
    ``records`` and remembers the configuration file it was given in ``seen``."""
    from svalinn.core.canonical import canonical_bytes
    from svalinn.core.outputs import json_out, sarif
    from svalinn.core.report import report_to_baseline

    def scan(
        path: Path,
        out: Path,
        config: Path | None,
        image: str,
        commit: str | None,
        environ: Mapping[str, str],
    ) -> runner.CliResult:
        if seen is not None:
            seen["commit"] = commit
            seen["config"] = config.read_bytes() if config is not None else None
            seen["path"] = path
        result = build_report_from(*records)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.json").write_bytes(json_out.render(result))
        (out / "report.sarif").write_text(sarif.render(result), encoding="utf-8")
        baseline = report_to_baseline(result)
        (out / "baseline.json").write_bytes(canonical_bytes(baseline.to_json_dict()) + b"\n")
        return runner.CliResult(1 if result.gate.result.value == "failed" else 0, "scan ok\n", "")

    return scan


def baseline_listing(*records: dict[str, Any]) -> bytes:
    """The bytes of a baseline that already knows the gating findings of ``records``."""
    from svalinn.core.canonical import canonical_bytes
    from svalinn.core.report import report_to_baseline

    baseline = report_to_baseline(build_report_from(*records))
    return canonical_bytes(baseline.to_json_dict()) + b"\n"
