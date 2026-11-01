"""F6: Docker memory limit, tmpfs size and network isolation (T8, T11, T22, M3.7).

Stdlib only, so the `facts-docker` CI job can run it with a plain Python. Without a Docker
daemon every check is "Could not check" and the evidence comes from that CI job's log.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any

from common import CONFIRMED, DIFFERENT, NOT_CHECKED, Fact, main

PLANNED = [
    ("F6.1", "`--network none`: only loopback; no outbound TCP or DNS"),
    ("F6.2", "`--read-only`: the root filesystem rejects writes"),
    ("F6.3", "`--tmpfs ...,size=N`: writes beyond N fail with ENOSPC"),
    ("F6.4", "`--memory` (swap off): exceeding it gets the container OOM-killed, exit 137"),
    ("F6.5", "tmpfs pages count against `--memory`"),
    ("F6.6", "with tmpfs size < memory cap, the tmpfs limit triggers first on a disk fill"),
]
# Pinned by the digest the first CI run pulled for the 3.12-slim tag (run 41315999131).
# Docker Hub is not reachable from the builder sandbox, so the digest came from that log.
IMAGE = "python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159"
MB = 1024 * 1024

PROBE = r"""
import errno, json, os, socket, sys
step = sys.argv[1]
out = {}
def mem():
    try:
        return int(open("/sys/fs/cgroup/memory.current").read())
    except OSError:
        return None
def fill(path, limit_mb):
    written = 0
    try:
        with open(path, "wb") as fh:
            while written < limit_mb:
                fh.write(b"\1" * (1024 * 1024)); fh.flush(); os.fsync(fh.fileno())
                written += 1
                print(f"tmpfs {written} MB", flush=True)
        return written, None
    except OSError as e:
        return written, errno.errorcode.get(e.errno, str(e.errno))
if step == "isolation":
    out["interfaces"] = sorted(os.listdir("/sys/class/net"))
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect(("1.1.1.1", 53)); out["tcp_1.1.1.1:53"] = "connected"
    except OSError as e:
        out["tcp_1.1.1.1:53"] = errno.errorcode.get(e.errno, str(e))
    try:
        socket.getaddrinfo("github.com", 443); out["dns_github.com"] = "resolved"
    except OSError as e:
        out["dns_github.com"] = type(e).__name__ + ": " + str(e)
    try:
        open("/etc/svalinn-write-test", "w").write("x"); out["write_root"] = "ok"
    except OSError as e:
        out["write_root"] = errno.errorcode.get(e.errno, str(e))
    out["memory.max"] = open("/sys/fs/cgroup/memory.max").read().strip()
    out["mem_before"] = mem()
    out["tmpfs_written_mb"], out["tmpfs_error"] = fill("/scratch/fill", 200)
    out["mem_after_tmpfs"] = mem()
elif step == "anon":
    chunks = []
    for i in range(1, 64):
        chunks.append(bytearray(16 * 1024 * 1024)); print(f"anon {16 * i} MB", flush=True)
elif step == "tmpfs-over-memory":
    out["tmpfs_written_mb"], out["tmpfs_error"] = fill("/scratch/fill", 200)
elif step == "tmpfs-then-anon":
    out["tmpfs_written_mb"], out["tmpfs_error"] = fill("/scratch/fill", 200)
    print("RESULT " + json.dumps(out), flush=True)
    chunks = []
    for i in range(1, 64):
        chunks.append(bytearray(16 * 1024 * 1024)); print(f"anon {16 * i} MB", flush=True)
print("RESULT " + json.dumps(out), flush=True)
"""


def body(f: Fact) -> None:
    info = subprocess.run(
        ["docker", "info", "--format", "{{json .}}"], capture_output=True, text=True, check=False
    )
    if info.returncode != 0:
        for cid, _ in PLANNED:
            f.check(
                cid,
                NOT_CHECKED,
                "no Docker daemon here; evidence comes from the "
                "`facts-docker` GitHub Actions job (.github/workflows/facts-docker.yml)",
            )
        return
    d = json.loads(info.stdout)
    f.note(
        f"docker server {d.get('ServerVersion')}, cgroup v{d.get('CgroupVersion')} "
        f"driver {d.get('CgroupDriver')}, kernel {d.get('KernelVersion')}, "
        f"OS {d.get('OperatingSystem')}\n"
    )
    f.run(["docker", "pull", "-q", IMAGE], label=f"pull {IMAGE}")
    digest = f.run(
        ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", IMAGE],
        label="image digest actually used",
    )
    f.note(f"image digest: {digest.stdout.strip()}\n")

    def container(name: str, step: str, *opts: str) -> tuple[int, bool, dict[str, Any], str]:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        cmd = [
            "docker",
            "run",
            "--name",
            name,
            "--network",
            "none",
            "--read-only",
            "--memory-swap",
            opts[opts.index("--memory") + 1],
            *opts,
            IMAGE,
            "python",
            "-c",
            PROBE,
            step,
        ]
        proc = f.run(cmd, label=f"container: {step}", max_lines=12)
        state = subprocess.run(
            ["docker", "inspect", "--format", "{{json .State}}", name],
            capture_output=True,
            text=True,
            check=False,
        )
        st = json.loads(state.stdout) if state.returncode == 0 else {}
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
        results = [ln[7:] for ln in proc.stdout.splitlines() if ln.startswith("RESULT ")]
        data = json.loads(results[-1]) if results else {}
        last = (proc.stdout.strip().splitlines() or [""])[-1]
        f.note(
            f"exit {proc.returncode}; State.OOMKilled={st.get('OOMKilled')}; "
            f"result {data}; last line {last!r}\n"
        )
        return proc.returncode, bool(st.get("OOMKilled")), data, last

    # 1: isolation + tmpfs 64m under a roomy 256m memory cap.
    rc1, _, iso, _ = container(
        "facts-iso", "isolation", "--memory", "256m", "--tmpfs", "/scratch:rw,size=64m"
    )
    no_net = (
        iso.get("interfaces") == ["lo"]
        and iso.get("tcp_1.1.1.1:53") != "connected"
        and iso.get("dns_github.com") != "resolved"
    )
    f.expect(
        "F6.1",
        no_net,
        f"interfaces {iso.get('interfaces')}; TCP 1.1.1.1:53 → {iso.get('tcp_1.1.1.1:53')}; "
        f"DNS → {iso.get('dns_github.com')}",
        f"network reachable: {iso}",
    )
    f.expect(
        "F6.2",
        iso.get("write_root") == "EROFS",
        "write to /etc → EROFS",
        f"write to /etc → {iso.get('write_root')}",
    )
    written = int(iso.get("tmpfs_written_mb") or 0)
    f.expect(
        "F6.3",
        iso.get("tmpfs_error") == "ENOSPC" and 60 <= written <= 64,
        f"stopped after {iso.get('tmpfs_written_mb')} MB with {iso.get('tmpfs_error')}; "
        f"container exit {rc1}",
        f"wrote {iso.get('tmpfs_written_mb')} MB, error {iso.get('tmpfs_error')}",
    )
    before, after = iso.get("mem_before"), iso.get("mem_after_tmpfs")
    charged = (after - before) // MB if isinstance(before, int) and isinstance(after, int) else None

    # 2: anonymous memory over a 128m cap.
    rc2, oom2, _, last2 = container(
        "facts-anon", "anon", "--memory", "128m", "--tmpfs", "/scratch:rw,size=16m"
    )
    f.expect(
        "F6.4",
        rc2 == 137 and oom2,
        f"exit {rc2}, OOMKilled={oom2}, last progress {last2!r}",
        f"exit {rc2}, OOMKilled={oom2}, last {last2!r}",
    )

    # 3: tmpfs (256m) larger than memory (96m), fill 200 MB.
    rc3, oom3, d3, last3 = container(
        "facts-tmpfs-mem",
        "tmpfs-over-memory",
        "--memory",
        "96m",
        "--tmpfs",
        "/scratch:rw,size=256m",
    )
    counted = charged is not None and charged >= 50
    f.check(
        "F6.5",
        CONFIRMED if counted else DIFFERENT,
        f"memory.current rose by {charged} MB after writing {iso.get('tmpfs_written_mb')} MB "
        f"to tmpfs; with tmpfs 256m > memory 96m, filling the tmpfs ended with exit {rc3}, "
        f"OOMKilled={oom3}, tmpfs result {d3 or last3!r}",
    )

    # 4: tmpfs 64m < memory 128m: fill tmpfs, then allocate anonymous memory.
    rc4, oom4, d4, last4 = container(
        "facts-order", "tmpfs-then-anon", "--memory", "128m", "--tmpfs", "/scratch:rw,size=64m"
    )
    f.expect(
        "F6.6",
        d4.get("tmpfs_error") == "ENOSPC",
        f"tmpfs hit {d4.get('tmpfs_error')} after {d4.get('tmpfs_written_mb')} MB first; "
        f"anonymous allocation then ended with exit {rc4}, OOMKilled={oom4} at {last4!r} "
        "(tmpfs + heap share the one memory cap)",
        f"tmpfs result {d4}, exit {rc4}, OOMKilled={oom4}, last {last4!r}",
    )


if __name__ == "__main__":
    main(Fact("F6", "Docker --network none, --read-only, tmpfs size, --memory", PLANNED), body)
