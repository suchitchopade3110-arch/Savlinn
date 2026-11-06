"""H9 / T23: the release and image workflows are validated, not run.

* ``actionlint`` (pinned binary, checksum-verified by ``scripts/install_actionlint.py``) accepts them;
* a fixture test of their triggers and permissions: a version-tag push only (and a manual
  TestPyPI rehearsal), ``id-token: write`` only in the publish job, ``packages: write`` only in
  the image job, both behind ``environment: release``, no secret but the workflow token, every
  action pinned by SHA, nothing here can be reached from a pull request.
"""

from __future__ import annotations

import copy
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import workflow_check as wc

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
RELEASE = WORKFLOWS / "release.yml"
IMAGE = WORKFLOWS / "image.yml"


def load(path: Path) -> dict[str, Any]:
    data = wc.load(path)
    assert isinstance(data, dict)
    return data


def actionlint() -> str | None:
    local = ROOT / ".tools-ci" / "bin" / "actionlint"
    return str(local) if local.is_file() else shutil.which("actionlint")


def test_actionlint_accepts_every_workflow() -> None:
    binary = actionlint()
    if binary is None:
        if os.environ.get("SVALINN_REQUIRE_ACTIONLINT"):
            pytest.fail("SVALINN_REQUIRE_ACTIONLINT is set but actionlint is not installed")
        pytest.skip("actionlint not installed (python scripts/install_actionlint.py)")
    files = sorted(str(p) for p in WORKFLOWS.glob("*.yml"))
    done = subprocess.run([binary, *files], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize("path", [RELEASE, IMAGE], ids=lambda p: p.name)
def test_the_real_release_workflows_pass_the_release_checks(path: Path) -> None:
    assert wc.check_release(load(path), path.name) == []


def test_release_triggers_are_version_tags_and_a_manual_testpypi_run() -> None:
    release = load(RELEASE)
    on = release.get("on", release.get(True))
    assert set(on) == {"push", "workflow_dispatch"}
    assert on["push"] == {"tags": ["v[0-9]+.[0-9]+.[0-9]+"]}
    assert on["workflow_dispatch"]["inputs"]["target"]["options"] == ["testpypi"]
    image = load(IMAGE)
    assert set(image.get("on", image.get(True))) == {"push"}


def test_oidc_is_only_in_the_publish_job_and_ghcr_write_only_in_the_image_job() -> None:
    release, image = load(RELEASE), load(IMAGE)
    assert release["permissions"] == {"contents": "read"}
    assert image["permissions"] == {"contents": "read"}
    for name, job in release["jobs"].items():
        has = "id-token" in (job.get("permissions") or {})
        assert has == (name == "publish"), name
    assert release["jobs"]["publish"]["permissions"] == {"contents": "read", "id-token": "write"}
    assert image["jobs"]["push"]["permissions"] == {"contents": "read", "packages": "write"}


def test_every_privileged_job_waits_for_the_release_environment() -> None:
    assert load(RELEASE)["jobs"]["publish"]["environment"] == "release"
    assert load(IMAGE)["jobs"]["push"]["environment"] == "release"
    assert load(RELEASE)["jobs"]["publish"]["needs"] == "build"


def test_no_long_lived_credential_exists() -> None:
    for path in (RELEASE, IMAGE):
        text = path.read_text(encoding="utf-8")
        assert "secrets." not in text.replace("secrets.GITHUB_TOKEN", "")
        assert "PYPI_API_TOKEN" not in text
        assert "password:" not in text.replace("password: ${{ github.token }}", "")
    publish = [
        s for s in load(RELEASE)["jobs"]["publish"]["steps"] if "pypi-publish" in str(s.get("uses"))
    ]
    assert len(publish) == 4
    assert all(not ({"password", "user"} & set(s.get("with", {}))) for s in publish)


def test_nothing_in_the_release_workflows_can_run_on_a_pull_request() -> None:
    for path in (RELEASE, IMAGE):
        data = load(path)
        triggers = set(data.get("on", data.get(True)))
        assert not any(t.startswith("pull_request") for t in triggers)


# ---- the checks themselves catch the unsafe variants (so they cannot rot) -------------------------


def mutate(path: Path, change: Any) -> dict[str, Any]:
    data = copy.deepcopy(load(path))
    change(data)
    return data


def codes(problems: list[str]) -> set[str]:
    return {p.split(":", 1)[0] for p in problems}


def _oidc_at_top(d: dict[str, Any]) -> None:
    d["permissions"] = {"contents": "read", "id-token": "write"}


def _oidc_in_build(d: dict[str, Any]) -> None:
    d["jobs"]["build"]["permissions"] = {"contents": "read", "id-token": "write"}


def _no_env(d: dict[str, Any]) -> None:
    del d["jobs"]["publish"]["environment"]


def _pr_trigger(d: dict[str, Any]) -> None:
    d[True if True in d else "on"]["pull_request"] = None


def _branch_push(d: dict[str, Any]) -> None:
    key = True if True in d else "on"
    d[key]["push"] = {"branches": ["main"]}


def _token(d: dict[str, Any]) -> None:
    step = next(s for s in d["jobs"]["publish"]["steps"] if "pypi-publish" in str(s.get("uses")))
    step["with"]["password"] = "${{ secrets.PYPI_API_TOKEN }}"


def _dispatch_to_pypi(d: dict[str, Any]) -> None:
    key = True if True in d else "on"
    d[key]["workflow_dispatch"]["inputs"]["target"]["options"] = ["testpypi", "pypi"]


def _manual_real_pypi(d: dict[str, Any]) -> None:
    for s in d["jobs"]["publish"]["steps"]:
        if "workflow_dispatch" in str(s.get("if")):
            s["with"].pop("repository-url", None)


def _unpinned(d: dict[str, Any]) -> None:
    d["jobs"]["build"]["steps"][0]["uses"] = "actions/checkout@v7"


def _no_needs(d: dict[str, Any]) -> None:
    del d["jobs"]["publish"]["needs"]


def _wide_top(d: dict[str, Any]) -> None:
    d["permissions"] = "write-all"


def _publish_any_event(d: dict[str, Any]) -> None:
    for step in d["jobs"]["publish"]["steps"]:
        if "pypi-publish" in str(step.get("uses")) and "test.pypi.org" not in str(
            step.get("with", {}).get("repository-url", "")
        ):
            step.pop("if", None)


MUTANTS = {
    "real-pypi-step-without-a-push-condition": ("REL-TARGET", RELEASE, _publish_any_event),
    "oidc-in-build-job": ("REL-OIDC", RELEASE, _oidc_in_build),
    "oidc-at-top-level": ("WF-PERM-WIDE", RELEASE, _oidc_at_top),
    "write-all": ("WF-PERM-WIDE", RELEASE, _wide_top),
    "no-environment": ("REL-ENV", RELEASE, _no_env),
    "pull-request-trigger": ("REL-TRIGGER", RELEASE, _pr_trigger),
    "branch-push": ("REL-TRIGGER", RELEASE, _branch_push),
    "pypi-token": ("REL-SECRET", RELEASE, _token),
    "dispatch-to-pypi": ("REL-TARGET", RELEASE, _dispatch_to_pypi),
    "manual-run-real-pypi": ("REL-TARGET", RELEASE, _manual_real_pypi),
    "unpinned-action": ("WF-UNPINNED", RELEASE, _unpinned),
    "publish-without-build": ("REL-NEEDS", RELEASE, _no_needs),
}


@pytest.mark.control("workflow_check.check_release", disabled=lambda data, name: [])
@pytest.mark.parametrize("key", sorted(MUTANTS))
def test_each_unsafe_release_workflow_is_flagged(key: str) -> None:
    expected, path, change = MUTANTS[key]
    problems = wc.check_release(mutate(path, change), path.name)
    assert expected in codes(problems), (key, problems)


@pytest.mark.control("workflow_check.check_release", disabled=lambda data, name: [])
def test_an_image_job_without_the_environment_is_flagged() -> None:
    data = mutate(IMAGE, lambda d: d["jobs"]["push"].pop("environment"))
    assert "REL-ENV" in codes(wc.check_release(data, "image.yml"))
