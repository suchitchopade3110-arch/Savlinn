"""Test support for the container runner: a fake ``docker`` executable (every failure shape
without a daemon) and helpers to detect a real daemon and the locally built scanner image."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

FAKE_ID = "sha256:" + "ab" * 32
OTHER_ID = "sha256:" + "cd" * 32

FAKE = '''#!{python}
"""A fake docker CLI for tests. Behaviour comes from environment variables:
FAKE_MODE (see below), FAKE_LOG (file the argv of every call is appended to), FAKE_ID,
FAKE_EVIDENCE (a file to copy to <out>/evidence.json in mode "ok")."""
import json, os, shutil, sys, time

args = sys.argv[1:]
log = os.environ.get("FAKE_LOG")
if log:
    with open(log, "a") as handle:
        handle.write(json.dumps(args) + "\\n")
mode = os.environ.get("FAKE_MODE", "ok")
image_id = os.environ.get("FAKE_ID", "{fake_id}")
cmd = args[0] if args else ""
if cmd == "version":
    if mode == "daemon_down":
        sys.stderr.write("Cannot connect to the Docker daemon\\n")
        sys.exit(1)
    print("29.0.0")
    sys.exit(0)
if cmd == "image":
    if mode == "no_image":
        sys.exit(1)
    print(json.dumps({{"Id": image_id, "RepoDigests": json.loads(os.environ.get("FAKE_REPO_DIGESTS", "[]"))}}))
    sys.exit(0)
if cmd in ("kill", "rm"):
    sys.exit(0)
if cmd != "run":
    sys.exit(0)
out = None
for i, a in enumerate(args):
    if a == "--mount" and ",target=/out" in args[i + 1]:
        out = args[i + 1].split("source=", 1)[1].split(",", 1)[0]
if mode == "oom":
    sys.exit(137)
if mode == "crash":
    sys.stderr.write("Traceback: boom \\x1b[31mred\\x1b[0m\\n")
    sys.exit(1)
if mode == "cannot_start":
    sys.stderr.write("docker: Error response from daemon\\n")
    sys.exit(125)
if mode == "bigdir":
    os.mkdir(os.path.join(out, "d"))
    time.sleep(8)
    sys.exit(0)
if mode == "bigout":
    with open(os.path.join(out, "junk.bin"), "wb") as handle:
        handle.write(b"x" * 5000)
    time.sleep(8)
    sys.exit(0)
if mode == "hang":
    time.sleep(60)
    sys.exit(0)
if mode == "flood":
    chunk = b"x" * 65536
    for _ in range(400):
        sys.stdout.buffer.write(chunk)
        sys.stderr.buffer.write(chunk)
    sys.stdout.flush()
if mode in ("ok", "flood"):
    shutil.copyfile(os.environ["FAKE_EVIDENCE"], os.path.join(out, "evidence.json"))
elif mode == "garbage":
    open(os.path.join(out, "evidence.json"), "w").write("{{not json")
elif mode == "wrong_schema":
    open(os.path.join(out, "evidence.json"), "w").write(json.dumps({{"schema": "x", "records": []}}))
elif mode == "symlink":
    os.symlink(os.environ["FAKE_SECRET"], os.path.join(out, "evidence.json"))
elif mode == "directory":
    os.mkdir(os.path.join(out, "evidence.json"))
elif mode == "oversize":
    with open(os.path.join(out, "evidence.json"), "wb") as handle:
        handle.truncate(17 * 1024 * 1024)
elif mode == "extra_files":
    shutil.copyfile(os.environ["FAKE_EVIDENCE"], os.path.join(out, "evidence.json"))
    open(os.path.join(out, "other.json"), "w").write("{{}}")
    os.symlink("/etc", os.path.join(out, "etc-link"))
# mode "no_output": write nothing
sys.exit(0)
'''


def install_fake_docker(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / "docker"
    script.write_text(FAKE.format(python=sys.executable, fake_id=FAKE_ID), encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


def calls(log: Path) -> list[list[str]]:
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()]


def docker_ready() -> bool:
    """A real daemon answers and the locally built scanner image exists."""
    if shutil.which("docker") is None:
        return False
    try:
        out = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", "svalinn-scanner:dev"],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0


def image_id() -> str:
    out = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", "svalinn-scanner:dev"],
        capture_output=True,
        timeout=30,
        check=True,
    )
    return out.stdout.decode().strip()


def write_git_repo(root: Path, files: dict[str, str]) -> Path:
    """A real git checkout (the engine finds the commit by reading .git, never by running git)."""
    repo = root / "repo"
    repo.mkdir(parents=True)
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
    }  # fmt: skip
    for cmd in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "init"]):
        subprocess.run(["git", *cmd], cwd=repo, env=env, check=True, capture_output=True)
    # world-readable so the container's uid can read it through a read-only bind mount
    for path in [repo, *repo.rglob("*")]:
        path.chmod(path.stat().st_mode | 0o044 | (0o011 if path.is_dir() else 0))
    return repo


# ---- a container started the way `svalinn scan` starts it, but kept alive for inspection ------


def detached_args(
    spec_args: list[str], image: str, command: list[str], *, network: str | None = None
) -> list[str]:
    """Take the exact ``docker run`` list the CLI builds, make it detached with a different
    command in place of the engine (same image, same hardening flags). ``network`` replaces
    ``--network none`` when a test needs networking *enabled* (the egress trace)."""
    cut = spec_args.index(image)
    head = list(spec_args[:cut])
    head[head.index("--rm") + 1 : head.index("--rm") + 1] = ["-d"]
    if "--log-driver" in head:  # the inspection tests read the probe's output with `docker logs`
        head[head.index("--log-driver") + 1] = "local"
    if network is not None and "--network" in head:
        head[head.index("--network") + 1] = network
    return [*head, "--entrypoint", "/usr/bin/python3.11", image, *command]


def unhardened_args(spec: object, docker: str = "docker") -> list[str]:
    """What ``container.run_args`` would return with its hardening removed: the stand-in the
    meta-tests install, so a test that reads a running container goes red without the flags."""
    return [
        docker, "run", "--rm", "--name", spec.name,  # type: ignore[attr-defined]
        "--mount", f"type=bind,source={spec.repo},target=/repo,readonly",  # type: ignore[attr-defined]
        "--mount", f"type=bind,source={spec.out_dir},target=/out",  # type: ignore[attr-defined]
        spec.image_id, "--image-digest", spec.image_id,  # type: ignore[attr-defined]
    ]  # fmt: skip


def run_user_for(out_dir: object) -> str:
    """The user ``svalinn scan`` would run the container as, with ``out_dir`` made writable for it
    the way ``scan_in_container`` does (mode 0777 only when the host user is root)."""
    import os

    from svalinn import container

    user = container.container_user()
    if int(user.split(":")[0]) != os.stat(out_dir).st_uid:  # type: ignore[call-overload]
        os.chmod(out_dir, 0o777)  # type: ignore[call-overload]  # noqa: S103 - root host only
    return user
