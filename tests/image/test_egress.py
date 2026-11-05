"""M3-B step 6 / F3 (T22): a full scan inside the image makes no network connection attempt.

The production run uses ``--network none``. This test runs the **same image with the same
hardening flags but networking enabled** and traces every ``connect`` and ``execve`` of the
container's process tree with ``strace -f`` attached from the host (the image has no strace and
needs none). It asserts zero AF_INET / AF_INET6 connects while the whole scan ran (Semgrep and
Bandit included). A positive control makes the tracer prove it can see an egress attempt, so a
silent tracer can't read as "zero". Needs Docker, the image, ``strace`` and root (or passwordless
sudo); skipped otherwise, and a failure in CI where ``SVALINN_REQUIRE_DOCKER`` is set.

Why not the ``monkeypatch`` meta-test? The property lives in the image (``clean_env``, Semgrep's
flags), which is code the test can't patch from outside; the positive control is this test's proof
that it goes red when egress happens.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest
from docker_support import detached_args, docker_ready, image_id, run_user_for, write_git_repo

from svalinn import container
from svalinn.core.evidence import EvidenceFile

STRACE = shutil.which("strace")
pytestmark = pytest.mark.skipif(
    not (docker_ready() and STRACE), reason="needs Docker, `make image` and strace"
)

WAIT_THEN = (
    "import os, sys, time\n"
    "for _ in range(1200):\n"
    "    if os.path.exists('/out/go'):\n"
    "        break\n"
    "    time.sleep(0.1)\n"
)
SCAN = WAIT_THEN + (
    "os.execv('/usr/bin/python3.11', ['python3.11', '-m', 'svalinn.engine', 'scan', '/repo',"
    " '--out', '/out/evidence.json', '--image-digest', sys.argv[1]])\n"
)
KNOCK = WAIT_THEN + (
    "import socket\n"
    "s = socket.socket()\n"
    "s.settimeout(1)\n"
    "try:\n"
    "    s.connect(('192.0.2.1', 9))\n"
    "except OSError:\n"
    "    pass\n"
)

REPO = {
    "app.py": """\
        import pickle, subprocess
        from langchain_core.tools import tool
        from transformers import AutoModel

        m = AutoModel.from_pretrained("x", trust_remote_code=True)


        @tool
        def run(cmd: str) -> str:
            return subprocess.check_output(cmd, shell=True)


        def load(p):
            return pickle.loads(p)
        """,
}


def _sudo() -> list[str]:
    return [] if os.geteuid() == 0 else ["sudo", "-n"]


def traced(tmp_path: Path, code: str) -> tuple[list[str], Path]:
    """Run ``code`` in the scan container with networking on, under strace; return the trace."""
    repo = write_git_repo(tmp_path, REPO)
    out = tmp_path / "out"
    out.mkdir()
    ident = image_id()
    spec = container.RunSpec(
        image_id=ident,
        repo=repo,
        out_dir=container.check_path(out, "out"),
        name=f"svalinn-egress-{uuid.uuid4().hex[:8]}",
        user=run_user_for(out),
    )
    args = detached_args(container.run_args(spec), ident, ["-c", code, ident], network="bridge")
    started = subprocess.run(args, capture_output=True, text=True, check=False)
    assert started.returncode == 0, started.stderr
    try:
        pid = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Pid}}", spec.name],
            capture_output=True, text=True, check=True,
        ).stdout.strip()  # fmt: skip
        log = tmp_path / "strace.log"
        tracer = subprocess.Popen(
            [*_sudo(), STRACE or "strace", "-f", "-qq", "-e", "trace=connect,execve",
             "-o", str(log), "-p", pid],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )  # fmt: skip
        for _ in range(100):  # wait until the tracer is attached
            if log.exists() and tracer.poll() is None:
                break
            time.sleep(0.1)
        time.sleep(1.0)
        assert tracer.poll() is None, tracer.stderr.read() if tracer.stderr else "strace exited"
        (out / "go").touch()
        subprocess.run(
            ["docker", "wait", spec.name], capture_output=True, text=True, timeout=600, check=True
        )
        tracer.wait(timeout=60)
        return log.read_text(errors="replace").splitlines(), out
    finally:
        subprocess.run(["docker", "rm", "-f", spec.name], capture_output=True, check=False)


def inet_connects(lines: list[str]) -> list[str]:
    return [
        line for line in lines if "connect(" in line and re.search(r"sa_family=AF_INET6?\b", line)
    ]


def test_the_tracer_sees_an_egress_attempt(tmp_path: Path) -> None:
    """Positive control: a deliberate connect to a documentation address is in the trace."""
    lines, _ = traced(tmp_path, KNOCK)
    found = inet_connects(lines)
    assert any("192.0.2.1" in line for line in found), lines[-10:]


def test_a_full_scan_makes_no_inet_connect_with_networking_enabled(tmp_path: Path) -> None:
    lines, out = traced(tmp_path, SCAN)
    # the trace covered the whole run: the engine's tools were really started under it
    executed = " ".join(line for line in lines if "execve(" in line)
    assert "semgrep-core" in executed, "the trace did not follow Semgrep"
    assert "bandit" in executed, "the trace did not follow Bandit"
    assert inet_connects(lines) == []  # zero AF_INET / AF_INET6 connect attempts
    # and the scan itself completed with real findings, so "zero" is not an empty run
    evidence = EvidenceFile.model_validate_json((out / "evidence.json").read_text())
    assert {r.tool.rule_id for r in evidence.records} >= {"S2", "S4", "B301"}
    assert evidence.incomplete == ()
