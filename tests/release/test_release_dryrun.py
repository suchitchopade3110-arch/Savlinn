"""H9: the release dry run checks versions and artefact contents, and nothing publishes.

``make release-dryrun`` builds and installs the real packages; these tests drive the same checks
with small synthetic archives, so a wrong version, a missing licence or register data without its
licence are shown to fail.
"""

from __future__ import annotations

import io
import re
import tarfile
import zipfile
from pathlib import Path

import install_actionlint as ia
import pytest
import release_dryrun as rd

ROOT = Path(__file__).resolve().parents[2]
CC = "Creative Commons Attribution-ShareAlike 4.0 International"


def wheel(tmp: Path, name: str, files: dict[str, str]) -> Path:
    path = tmp / name
    with zipfile.ZipFile(path, "w") as z:
        for member, text in files.items():
            z.writestr(member, text)
    return path


def sdist(tmp: Path, name: str, files: dict[str, str]) -> Path:
    path = tmp / name
    with tarfile.open(path, "w:gz") as t:
        for member, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(member)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return path


def problems(path: Path, package: str) -> list[str]:
    names, read = rd.members(path)
    return rd.artifact_problems(path, names, read, package=package)


GOOD_WHEEL = {
    "svalinn/__init__.py": "",
    "svalinn-1.dist-info/licenses/LICENSE": "Apache",
    "svalinn-1.dist-info/licenses/NOTICE": "notice",
}


def test_the_real_pyproject_versions_agree() -> None:
    found = rd.versions()
    assert set(found) == {"svalinn", "svalinn-probe"}
    assert len(set(found.values())) == 1, found


def test_the_probe_module_version_matches_pyproject() -> None:
    text = (ROOT / "probe" / "src" / "svalinn_probe" / "__init__.py").read_text(encoding="utf-8")
    module = re.search(r'__version__ = "([^"]+)"', text)
    assert module is not None
    assert module.group(1) == rd.versions()["svalinn-probe"]


@pytest.mark.control("release_dryrun.version_problems", disabled=lambda *a, **k: [])
@pytest.mark.parametrize(
    ("found", "probe", "installed", "tag"),
    [
        ({"svalinn": "0.1.0", "svalinn-probe": "0.1.1"}, "0.1.0", "0.1.0", None),
        ({"svalinn": "0.1.0", "svalinn-probe": "0.1.0"}, "0.0.9", "0.1.0", None),
        ({"svalinn": "0.1.0", "svalinn-probe": "0.1.0"}, "0.1.0", "0.0.0", None),
        ({"svalinn": "0.1.0", "svalinn-probe": "0.1.0"}, "0.1.0", "0.1.0", "v0.1.1"),
    ],
)
def test_a_version_disagreement_is_reported(
    found: dict[str, str], probe: str, installed: str, tag: str | None
) -> None:
    assert rd.version_problems(found, probe_module=probe, installed=installed, tag=tag)


def test_agreeing_versions_and_a_matching_tag_pass() -> None:
    found = {"svalinn": "0.1.0", "svalinn-probe": "0.1.0"}
    assert rd.version_problems(found, probe_module="0.1.0", installed="0.1.0", tag="v0.1.0") == []


def test_a_good_wheel_has_no_problems(tmp_path: Path) -> None:
    assert problems(wheel(tmp_path, "svalinn-1-py3-none-any.whl", GOOD_WHEEL), "svalinn") == []


@pytest.mark.control("release_dryrun.artifact_problems", disabled=lambda *a, **k: [])
def test_a_wheel_without_notice_or_license_is_reported(tmp_path: Path) -> None:
    files = {k: v for k, v in GOOD_WHEEL.items() if not k.endswith(("NOTICE", "LICENSE"))}
    found = problems(wheel(tmp_path, "svalinn-1-py3-none-any.whl", files), "svalinn")
    assert any("NOTICE" in p for p in found)
    assert any("LICENSE" in p for p in found)


@pytest.mark.control("release_dryrun.artifact_problems", disabled=lambda *a, **k: [])
def test_register_data_without_its_cc_by_sa_licence_is_reported(tmp_path: Path) -> None:
    files = {**GOOD_WHEEL, "svalinn/data/register/register.yaml": "risks: []\n"}
    found = problems(wheel(tmp_path, "svalinn-1-py3-none-any.whl", files), "svalinn")
    assert any("CC BY-SA" in p for p in found), found


def test_register_data_with_its_licence_passes(tmp_path: Path) -> None:
    files = {
        **GOOD_WHEEL,
        "svalinn/data/register/register.yaml": "risks: []\n",
        "svalinn/data/register/LICENSE": CC,
    }
    assert problems(wheel(tmp_path, "svalinn-1-py3-none-any.whl", files), "svalinn") == []


@pytest.mark.control("release_dryrun.artifact_problems", disabled=lambda *a, **k: [])
def test_the_probe_wheel_must_not_ship_svalinn_and_needs_its_licence(tmp_path: Path) -> None:
    files = {"svalinn_probe/__init__.py": "", "svalinn/cli.py": "x = 1\n"}
    found = problems(wheel(tmp_path, "svalinn_probe-1-py3-none-any.whl", files), "svalinn-probe")
    assert any("must not ship the svalinn package" in p for p in found)
    assert any("LICENSE" in p for p in found)


@pytest.mark.control("release_dryrun.artifact_problems", disabled=lambda *a, **k: [])
@pytest.mark.parametrize(
    "stray", [".env", ".venv/lib/x.py", ".svalinn/evidence/run/raw.json", ".git/config"]
)
def test_stray_files_are_reported(tmp_path: Path, stray: str) -> None:
    files = {**GOOD_WHEEL, f"svalinn-1/{stray}": "x"}
    found = problems(
        sdist(
            tmp_path,
            "svalinn-1.tar.gz",
            {**files, "svalinn-1/LICENSE": "a", "svalinn-1/NOTICE": "n"},
        ),
        "svalinn",
    )
    assert any("stray file" in p for p in found), found


def test_an_sdist_with_a_wrong_register_licence_is_reported(tmp_path: Path) -> None:
    files = {"svalinn-1/LICENSE": "a", "svalinn-1/NOTICE": "n", "svalinn-1/register/LICENSE": "MIT"}
    found = problems(sdist(tmp_path, "svalinn-1.tar.gz", files), "svalinn")
    assert any("CC BY-SA" in p for p in found)


# ---- nothing publishes --------------------------------------------------------------------------

PUBLISHING = re.compile(
    r"twine\s+upload|docker\s+push|pypi-publish|gh\s+release|git\s+tag|git\s+push|"
    r"PYPI_API_TOKEN|--password|create_release|npm\s+publish",
)


def test_no_script_makefile_or_ci_workflow_can_publish() -> None:
    files = [
        ROOT / "Makefile",
        ROOT / "action.yml",
        ROOT / ".github" / "workflows" / "ci.yml",
        ROOT / ".github" / "workflows" / "facts-docker.yml",
        *sorted((ROOT / "scripts").glob("*.py")),
        *sorted((ROOT / "action").rglob("*.py")),
    ]
    here = Path(__file__).name
    offenders = []
    for path in files:
        if path.name in (here, "release_dryrun.py", "workflow_check.py"):
            continue  # these name the publishing commands in order to forbid them
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if PUBLISHING.search(line) and not line.lstrip().startswith("#"):
                offenders.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()[:80]}")
    assert offenders == []


def test_the_dry_run_script_has_no_upload_code() -> None:
    text = (ROOT / "scripts" / "release_dryrun.py").read_text(encoding="utf-8")
    code = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith(("#", '"""'))
    )
    for needle in ("upload", "push", "publish"):
        body = code.split('"""', 2)[-1]
        assert not re.search(rf"\b{needle}\b\s*\(", body), needle


# ---- the pinned actionlint ----------------------------------------------------------------------


def targz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.control("install_actionlint.verify", disabled=lambda data, expected: None)
def test_a_changed_actionlint_archive_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ia, "DEST", tmp_path / "bin")
    caught: BaseException | None = None
    try:
        ia.install(targz({"actionlint": b"#!/bin/sh\necho evil\n"}))
    except SystemExit as exc:
        caught = exc
    assert caught is not None
    assert "checksum mismatch" in str(caught)
    assert not (tmp_path / "bin" / "actionlint").exists()


def test_every_supported_platform_has_a_pinned_checksum() -> None:
    assert set(ia.SHA256) == {
        ("linux", "amd64"),
        ("linux", "arm64"),
        ("darwin", "amd64"),
        ("darwin", "arm64"),
    }
    assert all(re.fullmatch(r"[0-9a-f]{64}", v) for v in ia.SHA256.values())
    assert re.fullmatch(r"\d+\.\d+\.\d+", ia.VERSION)


@pytest.mark.control("release_dryrun.artifact_problems", disabled=lambda *a, **k: [])
@pytest.mark.parametrize(
    "leak", ["eval/scans/x.json", "docs/peakskill/PLAN.md", "scripts/facts/f.py"]
)
def test_an_sdist_carrying_repository_content_is_reported(tmp_path: Path, leak: str) -> None:
    files = {
        "svalinn-1/LICENSE": "a",
        "svalinn-1/NOTICE": "n",
        "svalinn-1/src/svalinn/__init__.py": "",
        f"svalinn-1/{leak}": "x",
    }
    found = problems(sdist(tmp_path, "svalinn-1.tar.gz", files), "svalinn")
    assert any("unexpected top-level" in p for p in found), found


def test_the_real_sdist_configuration_is_an_allow_list() -> None:
    import tomllib

    for where in (ROOT / "pyproject.toml", ROOT / "probe" / "pyproject.toml"):
        sdist_cfg = tomllib.loads(where.read_text(encoding="utf-8"))["tool"]["hatch"]["build"][
            "targets"
        ]["sdist"]
        assert "include" in sdist_cfg, where
        assert "exclude" not in sdist_cfg, where


@pytest.mark.control("release_dryrun.artifact_problems", disabled=lambda *a, **k: [])
def test_a_wheel_that_still_ships_the_retired_stub_register_is_reported(tmp_path: Path) -> None:
    files = {
        **GOOD_WHEEL,
        "svalinn/data/stub-register.yaml": "schema: x\n",
        "svalinn/data/register-LICENSE": CC,
    }
    found = problems(wheel(tmp_path, "svalinn-1-py3-none-any.whl", files), "svalinn")
    assert any("retired stub register" in p for p in found), found


def test_the_shipped_register_travels_with_its_licence(tmp_path: Path) -> None:
    files = {
        **GOOD_WHEEL,
        "svalinn/data/register.yaml": "schema: x\n",
        "svalinn/data/register-LICENSE": CC,
    }
    assert problems(wheel(tmp_path, "svalinn-1-py3-none-any.whl", files), "svalinn") == []
    without = {k: v for k, v in files.items() if not k.endswith("register-LICENSE")}
    found = problems(wheel(tmp_path, "svalinn-2-py3-none-any.whl", without), "svalinn")
    assert any("without its CC BY-SA" in p for p in found), found
