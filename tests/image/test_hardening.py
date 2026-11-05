"""M3-B step 6 / F1 (T11): what ``docker inspect`` and the inside of a *running* scan container
say. The container is started with the exact argument list ``svalinn scan`` builds
(``container.run_args``); only the command differs (it waits, so there is something to inspect).
Needs Docker and the locally built image (``make image``); run by ``make image-test``."""

from __future__ import annotations

import json
import subprocess
import time
import uuid
from pathlib import Path

import pytest
from docker_support import (
    detached_args,
    docker_ready,
    image_id,
    run_user_for,
    unhardened_args,
    write_git_repo,
)

from svalinn import container

pytestmark = pytest.mark.skipif(not docker_ready(), reason="needs Docker and `make image`")

PROBE = r"""
import errno, json, os, socket
out = {"uid": os.getuid(), "gid": os.getgid()}
for path in ("/repo/new.txt", "/x", "/usr/x", "/opt/x"):
    try:
        open(path, "w").close()
        out[path] = "writable"
    except OSError as exc:
        out[path] = errno.errorcode[exc.errno]
for path in ("/out/ok.txt", "/tmp/ok.txt"):
    try:
        open(path, "w").close()
        out[path] = "writable"
    except OSError as exc:
        out[path] = errno.errorcode[exc.errno]
try:
    s = socket.socket()
    s.settimeout(3)
    s.connect(("1.1.1.1", 53))
    out["net"] = "connected"
except OSError as exc:
    out["net"] = errno.errorcode.get(exc.errno, str(exc))
status = dict(line.split(":\t", 1) for line in open("/proc/self/status").read().splitlines() if ":\t" in line)
out["CapEff"] = status["CapEff"].strip()
out["CapBnd"] = status["CapBnd"].strip()
out["NoNewPrivs"] = status["NoNewPrivs"].strip()
out["Seccomp"] = status["Seccomp"].strip()
out["ifaces"] = sorted(os.listdir("/sys/class/net"))
print(json.dumps(out))
"""


@pytest.fixture
def running(tmp_path: Path):  # type: ignore[no-untyped-def]
    repo = write_git_repo(tmp_path, {"a.py": "x = 1\n"})
    out = tmp_path / "out"
    out.mkdir()
    ident = image_id()
    spec = container.RunSpec(
        image_id=ident,
        repo=repo,
        out_dir=container.check_path(out, "out"),
        name=f"svalinn-scan-test-{uuid.uuid4().hex[:8]}",
        user=run_user_for(out),
    )
    args = detached_args(
        container.run_args(spec),
        ident,
        [
            "-c",
            PROBE.replace(
                "print(json.dumps(out))",
                "print(json.dumps(out), flush=True)\nimport time; time.sleep(120)",
            ),
        ],
    )
    started = subprocess.run(args, capture_output=True, text=True, check=False)
    assert started.returncode == 0, started.stderr
    try:
        yield spec
    finally:
        subprocess.run(["docker", "rm", "-f", spec.name], capture_output=True, check=False)


def inspect(name: str) -> dict:  # type: ignore[type-arg]
    out = subprocess.run(["docker", "inspect", name], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)[0]  # type: ignore[no-any-return]


def probe_output(name: str) -> dict:  # type: ignore[type-arg]
    for _ in range(60):
        logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True, check=False)
        for line in logs.stdout.splitlines():
            if line.startswith("{"):
                return json.loads(line)  # type: ignore[no-any-return]
        time.sleep(0.5)
    raise AssertionError("the probe command printed nothing")


@pytest.mark.control("svalinn.container.run_args", disabled=unhardened_args)
def test_docker_inspect_of_a_running_scan(running: container.RunSpec) -> None:
    info = inspect(running.name)
    host = info["HostConfig"]
    assert info["Config"]["User"] == running.user  # non-root: the invoking user, or 65532 for root
    assert not info["Config"]["User"].startswith("0")
    assert host["ReadonlyRootfs"] is True
    assert host["NetworkMode"] == "none"
    assert host["CapDrop"] == ["ALL"]
    assert not host["CapAdd"]
    assert host["Privileged"] is False
    assert "no-new-privileges" in " ".join(host["SecurityOpt"])
    assert host["PidsLimit"] == container.PIDS_LIMIT
    memory = running.limits.memory_mib * 1024 * 1024
    assert host["Memory"] == memory
    assert host["MemorySwap"] == memory  # equal: no swap
    assert f"size={running.limits.tmpfs_mib}m" in host["Tmpfs"]["/tmp"]
    mounts = {m["Destination"]: m for m in info["Mounts"]}
    assert set(mounts) == {"/repo", "/out"}  # nothing else from the host
    assert mounts["/repo"]["RW"] is False
    assert mounts["/repo"]["Source"] == str(running.repo)
    assert mounts["/out"]["RW"] is True
    assert mounts["/out"]["Source"] == str(running.out_dir)
    assert info["Image"] == running.image_id  # run by image ID, not by a tag
    assert not host.get("PortBindings")
    assert not host["Binds"] or all(b.endswith(":ro") or "/out" in b for b in host["Binds"])


@pytest.mark.control("svalinn.container.run_args", disabled=unhardened_args)
def test_inside_a_running_scan_container(running: container.RunSpec) -> None:
    seen = probe_output(running.name)
    assert f"{seen['uid']}:{seen['gid']}" == running.user  # the invoking user (65532 for root)
    assert seen["uid"] != 0
    assert seen["/repo/new.txt"] == "EROFS"  # the repository mount is read-only
    assert seen["/x"] == "EROFS"
    assert seen["/usr/x"] == "EROFS"
    assert seen["/opt/x"] == "EROFS"
    assert seen["/out/ok.txt"] == "writable"  # the one writable mount
    assert seen["/tmp/ok.txt"] == "writable"  # the size-limited tmpfs
    assert seen["net"] in ("ENETUNREACH", "EADDRNOTAVAIL")  # no network
    assert seen["ifaces"] == ["lo"]
    assert seen["CapEff"] == "0" * 16
    assert seen["CapBnd"] == "0" * 16
    assert seen["NoNewPrivs"] == "1"
    assert seen["Seccomp"] == "2"  # filter mode: the default profile is applied


def test_the_image_is_pinned_by_digest_and_hash() -> None:
    """Static: every FROM is a digest, every install uses --require-hashes (supply chain)."""
    import re

    root = Path(__file__).resolve().parents[2] / "docker"
    text = (root / "scanner.Dockerfile").read_text()
    args = dict(re.findall(r"^ARG (\w+)=(\S+)$", text, re.MULTILINE))
    assert args["BUILD_BASE"].count("@sha256:") == 1
    assert args["RUNTIME_BASE"].count("@sha256:") == 1
    assert re.search(r"^FROM \$\{BUILD_BASE\}", text, re.MULTILINE)
    assert re.search(r"^FROM \$\{RUNTIME_BASE\}", text, re.MULTILINE)
    installs = [line for line in text.splitlines() if "pip install" in line and "--no-deps" in line]
    assert installs, "no pip install lines found"
    for line in installs:
        assert "--require-hashes" in line or "--no-build-isolation" in line, line
