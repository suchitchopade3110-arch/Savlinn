"""Finding and running the pinned external tools (Semgrep, Bandit), safely (M0.4 F1, F2).

Tools live in their own virtual environment (dependency group ``engine-tools``; the M3-B image
installs the same pins). They are looked up in ``SVALINN_TOOLS_BIN``, then ``<repo>/.tools/bin``,
then ``PATH``. A tool whose version is not the pinned one is not used: INCOMPLETE.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

PINNED = {"semgrep": "1.185.0", "bandit": "1.9.4"}
MAX_OUTPUT_BYTES = 64 * 1024 * 1024


class ToolFailure(Exception):
    """A tool is missing, has the wrong version, timed out, exited non-zero or printed garbage.
    The caller turns this into an INCOMPLETE marker; it is never a pass."""

    def __init__(self, tool: str, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.tool = tool
        self.reason = reason  # TOOL_ERROR | TIMEOUT | CAP_EXCEEDED
        self.detail = detail
        #: Findings found before the failure: a confirmed finding is never thrown away because
        #: a later batch failed (resolver v5 keeps it next to the INCOMPLETE marker).
        self.partial: list[object] = []


def find_tool(name: str) -> str:
    """``SVALINN_TOOLS_BIN`` wins and is exclusive; otherwise ``<repo>/.tools/bin``, then PATH."""
    env_bin = os.environ.get("SVALINN_TOOLS_BIN")
    found: str | None
    if env_bin:
        found = shutil.which(name, path=env_bin)
    else:
        candidates: list[str] = []
        for parent in Path(__file__).resolve().parents:
            if (parent / ".tools" / "bin").is_dir():
                candidates.append(str(parent / ".tools" / "bin"))
                break
        found = shutil.which(name, path=os.pathsep.join(candidates)) if candidates else None
        found = found or shutil.which(name)
    if found is None:
        raise ToolFailure(
            name, "TOOL_ERROR", f"{name} is not installed (dependency group engine-tools)"
        )
    return found


@dataclass(frozen=True)
class Run:
    returncode: int
    stdout: bytes


def clean_env(home: str) -> dict[str, str]:
    """A minimal environment: no proxy variables, no tokens, a throwaway HOME."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": home,
        "LANG": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SEMGREP_VERSION_CHECK_URL": "",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
    }
    # Semgrep's OCaml core looks for a certificate file when it starts and, if SSL_CERT_FILE is
    # unset, runs `uname -s` to find one: on a minimal image with no `uname` it dies at startup
    # (found building the M3-B image). The path is not a secret and nothing is fetched.
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    return env


def run_tool(
    tool: str, argv: list[str], cwd: str, timeout_s: int, env_extra: dict[str, str] | None = None
) -> Run:
    with tempfile.TemporaryDirectory(prefix="svalinn-tool-") as home:
        env = clean_env(home)
        env.update(env_extra or {})
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
                argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True,
            )  # fmt: skip
        except OSError as exc:
            raise ToolFailure(
                tool, "TOOL_ERROR", f"{tool} could not start ({exc.strerror})"
            ) from None
        try:
            stdout, _stderr = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)  # the tool and everything it started
            proc.communicate()
            raise ToolFailure(tool, "TIMEOUT", f"{tool} exceeded {timeout_s}s") from None
    if len(stdout) > MAX_OUTPUT_BYTES:
        raise ToolFailure(
            tool, "CAP_EXCEEDED", f"{tool} printed more than {MAX_OUTPUT_BYTES} bytes"
        )
    return Run(proc.returncode, stdout)


def check_version(tool: str, binary: str) -> str:
    out = run_tool(tool, [binary, "--version"], cwd="/", timeout_s=60)
    text = out.stdout.decode("utf-8", "replace")
    if PINNED[tool] not in text.split():
        shown = " ".join(text.split())[:60]
        raise ToolFailure(
            tool, "TOOL_ERROR", f"{tool} version {shown!r} is not the pinned {PINNED[tool]}"
        )
    return PINNED[tool]


def safe_arg(path: str) -> str:
    """A repository-relative path that can never be read as an option."""
    return "./" + path
