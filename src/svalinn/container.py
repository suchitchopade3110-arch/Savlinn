"""Run the static engine in the hardened scanner image (M3-B, M5.1 pulled forward; T6, T9, T11,
T22, T26-adjacent digest handling).

``svalinn scan`` never scans in its own process: the repository is untrusted input (T6), so the
engine runs in a container with no network, a read-only root file system, no capabilities, a
process limit, a memory limit that includes its tmpfs, the repository mounted read-only and only
an output directory writable. This module builds that ``docker run`` command exactly, resolves
the image to the digest that is actually run, runs it with timeouts and bounded output, checks
what came back and maps **every** failure shape to INCOMPLETE. No Docker, or a daemon that does
not answer, is a clear message and exit 3, never an in-process fallback.

Trust: the container protects the host from the repository. It does not make the evidence
authentic: whatever is in ``evidence.json`` was produced by code running next to hostile input,
so it is only accepted after the same schema validation any evidence gets, and the report is
unsigned (S1).
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from svalinn.core.errors import IncompleteError, UsageError
from svalinn.core.evidence import MAX_EVIDENCE_FILE_BYTES, EvidenceFile, IncompleteReason

#: The one place the default scanner image is named. Until M5 publishes an image this is a
#: locally built tag (``make image``); the CLI resolves it to an image ID before every run and
#: records that ID, never the tag.
DEFAULT_IMAGE_REF = "svalinn-scanner:dev"
#: The user the image defaults to (distroless ``nonroot``) and the fallback when the host user is
#: root. Otherwise the container runs as the *invoking user's* uid:gid (see ``container_user``).
FALLBACK_USER = "65532:65532"
CONTAINER_USER = FALLBACK_USER  # kept for callers that name the fallback
SHA256_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_SAFE_PATH = re.compile(r"^[^\x00-\x1f\x7f,\"']+$")

#: Caps. ``MEMORY_MIB`` is the tmpfs size plus the engine's working set (a 16 MiB Python budget
#: is ~4 GiB of AST at worst; Semgrep and the rest fit in the remainder). tmpfs is charged to
#: ``--memory`` (M0.4 F6.5), which is why ``--memory-swap`` is the same value: the container
#: can't spill into swap. Raise them only with a benchmark behind it (M3-B step 8).
TMPFS_MIB = 256
WORKING_SET_MIB = 4096
PIDS_LIMIT = 512
#: The engine's own deadline is 1800 s (``engine.Budgets``); the host waits a little longer.
RUN_TIMEOUT_S = 2100
DOCKER_PROBE_TIMEOUT_S = 30
MAX_CAPTURE_BYTES = 64 * 1024
STOP_GRACE_S = 10
#: The engine may write at most this much into /out (it needs ~16 MiB at the very most).
MAX_OUT_BYTES = 64 * 1024 * 1024


class DockerUnavailable(IncompleteError):
    """Docker is not installed or its daemon does not answer (exit 3, no fallback)."""


def container_user() -> str:
    """``uid:gid`` the scan container runs as: the invoking user's, never root.

    The repository checkout and the scratch output directory belong to the invoking user, so a
    fixed uid could neither read a private (0700) checkout nor have its output read back. Every
    other hardening flag still applies (no capabilities, read-only root, no network). A root host
    user falls back to 65532 (uid 0 is never used)."""
    uid, gid = os.getuid(), os.getgid()
    if uid == 0:
        return FALLBACK_USER
    return f"{uid}:{gid or uid}"


@dataclass(frozen=True)
class Limits:
    tmpfs_mib: int = TMPFS_MIB
    working_set_mib: int = WORKING_SET_MIB
    pids: int = PIDS_LIMIT
    timeout_s: float = RUN_TIMEOUT_S

    @property
    def memory_mib(self) -> int:
        return self.tmpfs_mib + self.working_set_mib


@dataclass(frozen=True)
class RunSpec:
    image_id: str  # sha256:<64 hex>: the image that is run (not a tag)
    repo: Path  # absolute, resolved
    out_dir: Path  # absolute: the only writable mount
    name: str
    commit: str | None = None
    limits: Limits = field(default_factory=Limits)
    source_date_epoch: str | None = None  # reproducible timestamps, forwarded when set
    user: str = FALLBACK_USER  # uid:gid the container runs as (``container_user()``)


def run_args(spec: RunSpec, docker: str = "docker") -> list[str]:
    """The exact ``docker run`` argument list (F1). Pure, so the hardening flags are testable
    without Docker; ``image-test`` checks the same properties on a running container."""
    limits = spec.limits
    memory = f"{limits.memory_mib}m"
    args = [
        docker, "run", "--rm", "--pull", "never", "--name", spec.name,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--log-driver", "none",  # the daemon must not keep (unbounded) copies of the output
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(limits.pids),
        "--memory", memory,
        "--memory-swap", memory,
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={limits.tmpfs_mib}m",  # noqa: S108
        "--user", spec.user,
        "--mount", f"type=bind,source={spec.repo},target=/repo,readonly",
        "--mount", f"type=bind,source={spec.out_dir},target=/out",
        spec.image_id,
        "--image-digest", spec.image_id,
    ]  # fmt: skip
    if spec.commit is not None:
        args += ["--commit", spec.commit]
    if spec.source_date_epoch is not None:
        # an option of the docker run command, so it goes before the image: insert there
        args[args.index(spec.image_id) : args.index(spec.image_id)] = [
            "--env",
            f"SOURCE_DATE_EPOCH={spec.source_date_epoch}",
        ]
    return args


def check_path(path: Path, what: str) -> Path:
    """An absolute, resolved directory whose name can't break the ``--mount`` syntax."""
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        raise UsageError(f"{what} does not exist") from None
    if not resolved.is_dir():
        raise UsageError(f"{what} is not a directory")
    if not _SAFE_PATH.fullmatch(str(resolved)):
        raise UsageError(
            f"{what} has a comma, quote or control character in its path, which `docker --mount` "
            "can't take safely; move it or use a symlink-free path without them"
        )
    return resolved


# ---- talking to docker ----------------------------------------------------------------------


@dataclass(frozen=True)
class Docker:
    binary: str

    def run(self, args: list[str], timeout: float) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(  # noqa: S603 - fixed argv, no shell
                [self.binary, *args], capture_output=True, timeout=timeout, check=False
            )
        except subprocess.TimeoutExpired:
            raise DockerUnavailable(
                f"`docker {args[0]}` did not answer within {int(timeout)} s"
            ) from None
        except OSError as exc:
            raise DockerUnavailable(f"docker could not be started ({exc.strerror})") from None


def find_docker() -> Docker:
    binary = shutil.which("docker")
    if binary is None:
        raise DockerUnavailable(
            "Docker was not found on PATH. `svalinn scan` runs the scanner in a hardened "
            "container and never scans in its own process (a repository is untrusted input). "
            "Install Docker, start it, and run again."
        )
    docker = Docker(binary)
    probe = docker.run(["version", "--format", "{{.Server.Version}}"], DOCKER_PROBE_TIMEOUT_S)
    if probe.returncode != 0 or not probe.stdout.strip():
        raise DockerUnavailable(
            "The Docker daemon is not reachable (`docker version` could not reach the server). "
            "Start Docker and run again. `svalinn scan` never falls back to an in-process scan."
        )
    return docker


def resolve_image(docker: Docker, ref: str) -> str:
    """The image ID (``sha256:...``) that ``ref`` names *now*. The container is started from
    this ID, not from the tag, so the tag can't be moved between the check and the run. A
    reference given with a digest (``name@sha256:...``) must be one of the image's repo digests.
    Never pulls: the user decides what comes onto the machine."""
    if not ref or ref.startswith("-") or any(c in ref for c in " \t\r\n\x00"):
        raise UsageError("--image is not a valid image reference")
    out = docker.run(["image", "inspect", "--format", "{{json .}}", ref], DOCKER_PROBE_TIMEOUT_S)
    if out.returncode != 0:
        hint = (
            "run `make image` to build it" if ref == DEFAULT_IMAGE_REF else "docker pull it first"
        )
        raise IncompleteError(
            f"scanner image {ref!r} is not available locally ({hint}); nothing was scanned"
        )
    try:
        info = json.loads(out.stdout)
        image_id = info["Id"]
        repo_digests = [str(d) for d in info.get("RepoDigests") or []]
    except (ValueError, KeyError, TypeError):
        raise IncompleteError("docker image inspect returned something unreadable") from None
    if not isinstance(image_id, str) or not SHA256_ID.fullmatch(image_id):
        raise IncompleteError("docker did not report a sha256 image ID for the scanner image")
    if "@sha256:" in ref:
        wanted = ref.rsplit("@", 1)[1]
        if wanted != image_id and not any(d.endswith("@" + wanted) for d in repo_digests):
            raise IncompleteError(
                f"image {ref!r} does not have the digest it was requested by; refusing to run it"
            )
    return image_id


# ---- running --------------------------------------------------------------------------------


class _Capture(threading.Thread):
    """Drains a pipe forever but keeps only the first ``MAX_CAPTURE_BYTES``: a hostile engine
    can't make the host run out of memory by printing."""

    def __init__(self, stream: object) -> None:
        super().__init__(daemon=True)
        self._stream = stream
        self.data = bytearray()
        self.truncated = False

    def run(self) -> None:
        read = self._stream.read1 if hasattr(self._stream, "read1") else self._stream.read  # type: ignore[attr-defined]
        while True:
            try:
                chunk = read(65536)
            except (OSError, ValueError):
                return
            if not chunk:
                return
            room = MAX_CAPTURE_BYTES - len(self.data)
            if room > 0:
                self.data += chunk[:room]
            if len(chunk) > room:
                self.truncated = True


@dataclass(frozen=True)
class RunOutcome:
    returncode: int | None  # None: we killed it (timeout)
    timed_out: bool
    stderr: str
    stdout: str


def run_container(docker: Docker, spec: RunSpec) -> RunOutcome:
    argv = run_args(spec, docker.binary)
    try:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
    except OSError as exc:
        raise DockerUnavailable(f"docker could not be started ({exc.strerror})") from None
    assert proc.stdout is not None  # noqa: S101 - PIPE was requested
    assert proc.stderr is not None  # noqa: S101
    out_t, err_t = _Capture(proc.stdout), _Capture(proc.stderr)
    out_t.start()
    err_t.start()
    timed_out = False
    over = threading.Event()
    watch = threading.Thread(target=_watch_out, args=(spec, docker, proc, over), daemon=True)
    watch.start()
    try:
        proc.wait(timeout=spec.limits.timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _stop(docker, spec.name)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=STOP_GRACE_S)
        with contextlib.suppress(OSError):
            proc.kill()
        proc.wait()
    except BaseException:
        _stop(docker, spec.name)  # an interrupt must not leave the scan running
        with contextlib.suppress(OSError):
            proc.kill()
        raise
    out_t.join(5)
    err_t.join(5)
    over.set()
    if _out_bytes(spec.out_dir) > MAX_OUT_BYTES:
        return RunOutcome(-2, False, "the engine wrote more than the output limit", "")
    return RunOutcome(
        None if timed_out else proc.returncode,
        timed_out,
        bytes(err_t.data).decode("utf-8", "replace"),
        bytes(out_t.data).decode("utf-8", "replace"),
    )


def _out_bytes(out_dir: Path) -> int:
    """Bytes the engine has put in /out, counting any subdirectory as over the limit: the engine
    writes one file there and never a directory, and one it created as another uid can't be
    measured from here. No symlink is followed."""
    total = 0
    try:
        with os.scandir(out_dir) as entries:
            for entry in entries:
                with contextlib.suppress(OSError):
                    if entry.is_dir(follow_symlinks=False):
                        return MAX_OUT_BYTES + 1
                    total += entry.stat(follow_symlinks=False).st_size
    except OSError:
        return 0
    return total


def _watch_out(
    spec: RunSpec, docker: Docker, proc: subprocess.Popen[bytes], done: threading.Event
) -> None:
    """Kill a scan whose output directory grows past ``MAX_OUT_BYTES``: /out is a bind mount, so
    the tmpfs cap does not apply to it."""
    while not done.wait(1.0):
        if proc.poll() is not None:
            return
        if _out_bytes(spec.out_dir) > MAX_OUT_BYTES:
            _stop(docker, spec.name)
            return


def _stop(docker: Docker, name: str) -> None:
    with contextlib.suppress(DockerUnavailable):
        docker.run(["kill", name], 30)
    with contextlib.suppress(DockerUnavailable):
        docker.run(["rm", "-f", name], 30)


# ---- reading what came back -----------------------------------------------------------------


def read_evidence(out_dir: Path) -> bytes:
    """The bytes of ``evidence.json`` after every check that doesn't need the schema: a regular
    file opened without following a symlink, within the size cap, and nothing in ``/out`` but
    that name is ever read. The caller validates the schema."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(out_dir / "evidence.json", flags)
    except OSError:
        raise IncompleteError("the scanner wrote no evidence.json") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise IncompleteError("evidence.json is not a regular file")
        if info.st_size > MAX_EVIDENCE_FILE_BYTES:
            raise IncompleteError(f"evidence.json is larger than {MAX_EVIDENCE_FILE_BYTES} bytes")
        data = os.read(fd, MAX_EVIDENCE_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_EVIDENCE_FILE_BYTES:
        raise IncompleteError(f"evidence.json is larger than {MAX_EVIDENCE_FILE_BYTES} bytes")
    return data


def validate_evidence(data: bytes, image_id: str) -> EvidenceFile:
    """Schema-validate the evidence and check it is about the image that was run: every record
    that names an image digest must name ``image_id`` (a different one means the engine, or a
    swapped image, is not what we started), and static evidence must say it was scanned."""
    from svalinn.core.canonical import strict_loads

    try:
        parsed = EvidenceFile.model_validate(strict_loads(data))
    except IncompleteError:
        raise
    except Exception:
        raise IncompleteError("evidence.json is not valid svalinn.evidence-file/v1") from None
    if not parsed.records and not parsed.incomplete:
        raise IncompleteError("evidence.json holds no records and no markers")
    for record in parsed.records:
        if record.subject.image_digest != image_id:
            raise IncompleteError(
                "evidence.json names a different image digest than the one that was run"
            )
        if record.subject.sha_source.value != "scanned":
            raise IncompleteError("evidence.json has a record that was not produced by a scan")
    return parsed


def incomplete_evidence(reason: IncompleteReason, detail: str) -> EvidenceFile:
    """An evidence file that says only "the scan did not complete" (so a report can be written
    that is INCOMPLETE for a named reason instead of a bare error)."""
    return EvidenceFile.model_validate(
        {
            "schema": "svalinn.evidence-file/v1",
            "producer": {"tool": "svalinn-container", "version": _version()},
            "records": [],
            "incomplete": [
                {"reason": reason.value, "tool": "svalinn-container", "detail": detail[:600]}
            ],
        }
    )


def _version() -> str:
    from svalinn import __version__

    return __version__


# ---- the whole run --------------------------------------------------------------------------


@dataclass(frozen=True)
class ScanOutcome:
    evidence: EvidenceFile | None
    evidence_bytes: bytes | None
    image_id: str
    failure: str | None = None  # why it is INCOMPLETE, naming the cap, when evidence is a marker
    stderr_tail: str = ""
    summary: str = ""  # the engine's one-line summary (counts, budget use, peak memory)


def _failure(outcome: RunOutcome, limits: Limits) -> tuple[IncompleteReason, str] | None:
    """Map a finished container to an INCOMPLETE reason, or None if it exited 0."""
    if outcome.timed_out:
        return (
            IncompleteReason.TIMEOUT,
            f"the scan container ran longer than its {int(limits.timeout_s)} s limit "
            "and was killed",
        )
    code = outcome.returncode
    if code == 0:
        return None
    if code == 137:
        return (
            IncompleteReason.CAP_EXCEEDED,
            f"the scan container was killed (exit 137): it most likely reached its memory limit "
            f"of {limits.memory_mib} MiB (--memory = --memory-swap; {limits.tmpfs_mib} MiB of it "
            "is the /tmp tmpfs), or something stopped it",
        )
    if code == -2:
        return (
            IncompleteReason.CAP_EXCEEDED,
            f"the scan container wrote more than {MAX_OUT_BYTES} bytes into its output directory "
            "and was stopped",
        )
    if code in (125, 126, 127):
        return (
            IncompleteReason.TOOL_ERROR,
            f"docker could not start the scan container (exit {code})",
        )
    return (IncompleteReason.TOOL_ERROR, f"the scan engine exited with code {code}")


def scan_in_container(
    repo: Path,
    *,
    image: str | None = None,
    commit: str | None = None,
    limits: Limits | None = None,
    docker: Docker | None = None,
) -> ScanOutcome:
    """Scan ``repo`` in the hardened container. Raises ``DockerUnavailable`` / ``UsageError`` for
    problems before any scan starts; every failure after that is an INCOMPLETE ``ScanOutcome``."""
    limits = limits or Limits()
    repo_path = check_path(repo, "the repository path")
    docker = docker or find_docker()
    image_id = resolve_image(docker, image or DEFAULT_IMAGE_REF)
    epoch = _source_date_epoch()  # validated before anything is created
    outer = Path(tempfile.mkdtemp(prefix="svalinn-scan-"))  # 0700: only this user can enter
    previous = _install_term_handler()
    try:
        out_dir = outer / "out"
        out_dir.mkdir()
        user = container_user()
        if int(user.split(":")[0]) != os.stat(out_dir).st_uid:
            # Only when the host user is root (the fallback uid is another user): the engine must
            # be able to create its file here. The 0700 parent keeps every other local user out.
            out_dir.chmod(0o777)
        spec = RunSpec(
            image_id=image_id,
            repo=repo_path,
            out_dir=check_path(out_dir, "the scratch output directory"),
            name=f"svalinn-scan-{uuid.uuid4().hex[:16]}",
            commit=commit,
            limits=limits,
            source_date_epoch=epoch,
            user=user,
        )
        started = time.monotonic()
        outcome = run_container(docker, spec)
        failed = _failure(outcome, limits)
        tail = _tail(outcome.stderr or outcome.stdout)
        summary = _tail(outcome.stdout, 600)
        if failed is not None and outcome.returncode == 3:
            # The engine's own INCOMPLETE: it wrote evidence whose markers name what was hit
            # (a cap, a tool failure) next to whatever it did find. Use that if it is valid.
            with contextlib.suppress(IncompleteError):
                evidence = validate_evidence(read_evidence(out_dir), image_id)
                marker = evidence.incomplete[0].detail if evidence.incomplete else "no detail"
                return ScanOutcome(
                    evidence,
                    read_evidence(out_dir),
                    image_id,
                    f"the engine reported an incomplete scan: {marker}",
                    tail,
                    summary,
                )
        if failed is not None:
            reason, detail = failed
            if reason is IncompleteReason.TOOL_ERROR and tail:
                detail += f": {tail}"
            return ScanOutcome(incomplete_evidence(reason, detail), None, image_id, detail, tail)
        try:
            data = read_evidence(out_dir)
            evidence = validate_evidence(data, image_id)
        except IncompleteError as exc:
            detail = f"{exc} (after {int(time.monotonic() - started)} s)"
            return ScanOutcome(
                incomplete_evidence(IncompleteReason.TOOL_ERROR, detail),
                None,
                image_id,
                detail,
                tail,
            )
        return ScanOutcome(evidence, data, image_id, None, tail, summary)
    finally:
        _restore_term_handler(previous)
        _cleanup(outer)


_NO_HANDLER = object()  # signal.signal() itself returns None for a handler set from C


def _install_term_handler() -> object:
    """SIGTERM (a CI cancel, ``kill``) must stop the container and remove the scratch directory
    like Ctrl-C does: turn it into KeyboardInterrupt while a scan runs."""
    import signal

    if threading.current_thread() is not threading.main_thread():
        return _NO_HANDLER

    def handler(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    return signal.signal(signal.SIGTERM, handler)


def _restore_term_handler(previous: object) -> None:
    import signal

    if previous is not _NO_HANDLER and threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, previous if previous is not None else signal.SIG_DFL)  # type: ignore[arg-type]


def _source_date_epoch() -> str | None:
    value = os.environ.get("SOURCE_DATE_EPOCH")
    if value is None:
        return None
    if not re.fullmatch(r"[0-9]{1,12}", value):
        raise UsageError("SOURCE_DATE_EPOCH must be an integer Unix time")
    return value


def _tail(text: str, limit: int = 300) -> str:
    """The last few characters of the engine's stderr, one line, no control characters."""
    from svalinn.core.escape import strip_controls

    one = " ".join(strip_controls(text).split())
    return one[-limit:]


def _make_enterable(name: str, parent_fd: int) -> None:
    """chmod 0700 the *directory* ``name`` under ``parent_fd``, never through a symlink. A mode-000
    directory can't be opened for reading, so it is opened with ``O_PATH`` (no permission needed;
    ``O_NOFOLLOW|O_DIRECTORY`` refuse a symlink) and changed through ``/proc/self/fd``, which names
    that very inode: there is no window between a check and the change. Without ``O_PATH``
    (not Linux) the cleanup is best-effort and checks first."""
    o_path = getattr(os, "O_PATH", None)
    if o_path is None:
        if stat.S_ISDIR(os.stat(name, dir_fd=parent_fd, follow_symlinks=False).st_mode):
            os.chmod(name, 0o700, dir_fd=parent_fd)
        return
    child = os.open(name, o_path | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=parent_fd)
    try:
        os.chmod(f"/proc/self/fd/{child}", 0o700)
    finally:
        os.close(child)


def _cleanup(outer: Path) -> None:
    """Remove the scratch directory. The engine runs as the invoking user, so it can leave
    directories this user can't enter (mode 000): make every directory enterable first, walking by
    file descriptor so no symlink is followed, then remove the tree. A failure leaves the
    directory behind under a 0700 parent."""
    with contextlib.suppress(OSError, NotImplementedError):
        for _root, dirs, _files, fd in os.fwalk(outer, follow_symlinks=False):
            for name in dirs:
                with contextlib.suppress(OSError):
                    _make_enterable(name, fd)
    shutil.rmtree(outer, ignore_errors=True)
