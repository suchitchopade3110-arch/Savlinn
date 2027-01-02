"""Finding and running the pinned external tools (Semgrep, Bandit), safely (M0.4 F1, F2).

Tools live in their own virtual environment (dependency group ``engine-tools``; the M3-B image
installs the same pins). They are looked up in ``SVALINN_TOOLS_BIN``, then ``<repo>/.tools/bin``,
then ``PATH``. A tool whose version is not the pinned one is not used: INCOMPLETE.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from svalinn.core.redact import redact
from svalinn.walker.walk import escape

PINNED = {"semgrep": "1.185.0", "bandit": "1.9.4"}
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
#: stderr is only read for the excerpt: its tail is kept, and its size never changes a result.
MAX_STDERR_BYTES = 64 * 1024
MAX_EXCERPT = 1024
_EXCERPT_LINES = 8
_MAX_MESSAGE = 64 * 1024
_HOME_DIR = re.compile(
    r"(?:(?<![\w.~])|(?<=-[ILo]))/(?:home|Users)/(?:[^/:'\"\s]+(?: [^/:'\"\s]+)?(?=/)|[^/\s:'\"]+)"
)
#: ``-I``, ``-L`` and ``-o`` glue a path to a letter; ``<dir>/`` and ``<home>/`` are our own marks.
_ABSOLUTE_DIR = re.compile(r"(?:(?<![\w.~/-])|(?<=-[ILo]))(?<!<dir>)(?<!<home>)/(?:[\w.+@~-]+/)+")
_TEMP_NAME = re.compile(r"svalinn-(?:tool|aux)-\w+|(?<=/)tmp[a-z0-9_]{8}\b")
#: Text that follows the clock or the host: elapsed-time prefixes and CPU or worker counts.
_ELAPSED = re.compile(r"\[\d+\.\d+\]")
_HOST_COUNT = re.compile(r"\b\d+(?= (?:(?:OCaml|available) )?(?:domain|CPU|core|worker|job)s?\b)")
_JOBS_FLAG = re.compile(r"(?<![\w-])(-j )\d+\b")
_PEM_HEAD = re.compile(r"(?s)\A.*-----END [A-Z ]*PRIVATE KEY-----")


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
    stderr: bytes = b""


def _stable(text: str) -> str:
    """``text`` with elapsed times and host counts replaced, so a failure reads the same twice."""
    text = _HOST_COUNT.sub("N", _ELAPSED.sub("[N.N]", text))
    return _JOBS_FLAG.sub(r"\1N", text)


def _masked(text: str) -> str:
    """Secrets redacted, then host details masked. Never the other way round: masking a number
    can shorten a secret until no pattern matches it."""
    return _stable(redact(text))


def _readable(text: str, root: str) -> str:
    """Tool text with secrets redacted and paths made repository-relative. Redaction runs first:
    a path rewrite or a line cut could otherwise split a secret the patterns would miss."""
    text = _masked(text)
    # the end of a private key whose first line was cut off matches no pattern
    text = _PEM_HEAD.sub("[REDACTED:private-key]", text)
    text = text.replace("file://", "")
    for prefix in (os.path.realpath(root), root):
        if prefix != "/":
            found = rf"(?<![\w.~/-]){re.escape(prefix)}"
            text = re.sub(found + "/", "", text)
            text = re.sub(found + r"(?![\w.~-])", ".", text)
    text = _HOME_DIR.sub("<home>", text)
    text = _TEMP_NAME.sub("svalinn-tmp", _ABSOLUTE_DIR.sub("<dir>/", text))
    return text


def _drop_cut_head(text: str) -> str:
    """``text`` whose start was cut off, without its first line (or, if nothing else would be
    left, its first word): that may be half a secret, which no pattern would match."""
    _, newline, rest = text.partition("\n")
    if newline and rest.strip():
        return rest
    return "".join(re.split(r"(\s)", text, maxsplit=1)[2:])


def _bounded(text: str) -> str:
    """The end of ``text``, at most ``_MAX_MESSAGE`` long."""
    if len(text) <= _MAX_MESSAGE:
        return text
    return _drop_cut_head(text[-_MAX_MESSAGE:])


def _keep_end(text: str, cap: int) -> str:
    """``text`` within ``cap``, cut at the start: the last words usually name the cause."""
    return text if len(text) <= cap else "…" + text[1 - cap :]


def _one_line(lines: list[str]) -> str:
    return " / ".join(line.strip() for line in lines if line.strip())


def _last_lines(text: str, root: str) -> str:
    return _one_line(_readable(text, root).strip().splitlines()[-_EXCERPT_LINES:])


def error_type(entry: dict[str, object], root: str) -> str:
    """A JSON error's type for display. Semgrep sometimes gives ``[name, spans]``."""
    kind = entry.get("type", "error")
    if isinstance(kind, list):
        kind = next((k for k in kind if isinstance(k, str)), "error")
    return escape(_one_line(_readable(_bounded(str(kind)), root).splitlines()), 40)


def settle(text: str, cap: int) -> str:
    """``text`` within ``cap`` and unchanged by redaction. The evidence model redacts ``detail``
    again after checking its length, and escaping can create new matches; a detail that grew
    there would make the whole evidence file invalid."""
    for _ in range(4):
        text = redact(text)
        if len(text) <= cap and redact(text) == text:
            return text
        text = text[:cap]
    return "tool output withheld: redaction did not settle"


def _in_order(said: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """JSON errors in one order, whatever order the tool's workers reported them in."""

    def key(entry: tuple[str, str]) -> tuple[str, str]:
        return entry[0], _TEMP_NAME.sub("svalinn-tmp", _stable(entry[1]))

    return sorted(said, key=key)


def excerpt(stderr: bytes, errors: object, root: str) -> str:
    """What a failed tool said, for the person reading the report: each JSON error's type and
    message, then the last lines of stderr. At most ``MAX_EXCERPT`` characters, control
    characters escaped. No status, exit code or gate decision may depend on it."""
    parts: list[str] = []
    entries = [e for e in errors if isinstance(e, dict)] if isinstance(errors, list) else []
    said = [(error_type(e, root), _bounded(str(e.get("message", "")))) for e in entries]
    said = _in_order(said)[:_EXCERPT_LINES]
    text = stderr.decode("utf-8", "replace")
    if len(stderr) > MAX_STDERR_BYTES:
        text = _drop_cut_head(text)
    last = _last_lines(text, root)
    # the two share the cap, so a long JSON message can't push stderr out of it
    share = MAX_EXCERPT // 2 - 16 if said and last else MAX_EXCERPT - 16
    if said:
        each = max(80, (share - 2 * (len(said) - 1)) // len(said))
        shown = []
        for kind, message in said:
            end = escape(_last_lines(message, root), MAX_STDERR_BYTES * 8)
            shown.append(f"{kind}: {_keep_end(end, each - len(kind) - 2)}")
        joined = "; ".join(shown)  # both halves are escaped already
        parts.append("errors: " + (joined if len(joined) <= share else joined[: share - 1] + "…"))
    if last:
        parts.append("stderr: " + _keep_end(escape(last, MAX_STDERR_BYTES * 8), share))
    return " | ".join(parts)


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
            stdout, stderr = proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)  # the tool and everything it started
            proc.communicate()
            raise ToolFailure(tool, "TIMEOUT", f"{tool} exceeded {timeout_s}s") from None
    if len(stdout) > MAX_OUTPUT_BYTES:
        raise ToolFailure(
            tool, "CAP_EXCEEDED", f"{tool} printed more than {MAX_OUTPUT_BYTES} bytes"
        )
    return Run(
        proc.returncode, stdout, stderr[-MAX_STDERR_BYTES - 1 :]
    )  # one over: shows it was cut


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
