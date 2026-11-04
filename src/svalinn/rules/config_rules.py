"""Rules that read configuration: S1a / S1b (MCP launch specs) and SX (Svalinn test mode in a
production configuration)."""

from __future__ import annotations

import ipaddress
import re
import shlex
from typing import Any
from urllib.parse import urlsplit

from svalinn.rules.common import Finding
from svalinn.rules.corpus import MAX_LINE_CHARS, Config, Corpus
from svalinn.rules.python_rules import python_mcp_specs

MCP_KEYS = frozenset({"mcpservers", "mcp_servers", "servers", "mcp"})
EXACT = re.compile(r"^\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.-]+)?$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
DOCKER_VALUE_FLAGS = frozenset(
    {"-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "-w", "--workdir",
     "-u", "--user", "--env-file", "--mount", "--entrypoint", "--platform", "--add-host", "-l", "--label",
     "-m", "--memory", "--cpus", "--pull", "--restart", "--hostname", "-h", "--cap-add", "--cap-drop",
     "--device", "--dns", "--gpus", "--ipc", "--pid", "--shm-size", "--tmpfs", "--ulimit", "--group-add"}
)  # fmt: skip
MAX_DEPTH = 12


def _walk_specs(node: Any, depth: int = 0) -> list[tuple[str, dict[str, Any]]]:
    """``(name, spec)`` for every dict under an MCP-looking key."""
    out: list[tuple[str, dict[str, Any]]] = []
    if depth > MAX_DEPTH or not isinstance(node, (dict, list)):
        return out
    if isinstance(node, list):
        for item in node[:200]:
            out.extend(_walk_specs(item, depth + 1))
        return out
    for key, value in node.items():
        if isinstance(key, str) and key.lower() in MCP_KEYS:
            if isinstance(value, dict):
                for name, spec in value.items():
                    if isinstance(spec, dict) and any(
                        k in spec for k in ("command", "url", "serverUrl")
                    ):
                        out.append((str(name), spec))
            elif isinstance(value, list):  # list-form servers (Continue style)
                for index, spec in enumerate(value[:200]):
                    if isinstance(spec, dict) and any(
                        k in spec for k in ("command", "url", "serverUrl")
                    ):
                        out.append((str(spec.get("name", f"#{index}")), spec))
        out.extend(_walk_specs(value, depth + 1))
    return out


def _npm_unpinned(args: list[str]) -> str | None:
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in ("-p", "--package", "--registry", "-c", "--call"):
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        spec = arg[1:] if arg.startswith("@") else arg
        if "@" not in spec:
            return f"{arg} has no version"
        version = spec.rsplit("@", 1)[1]
        if not EXACT.match(version):
            return f"{arg} is not pinned to an exact version"
        return None
    return None


def _py_unpinned(args: list[str]) -> str | None:
    tokens = list(args)
    for index, arg in enumerate(tokens):
        if arg == "--from" and index + 1 < len(tokens):
            spec = tokens[index + 1]
            return None if re.search(r"==\d", spec) else f"{spec} is not pinned with =="
    for arg in tokens:
        if arg.startswith("-"):
            continue
        return None if re.search(r"==\d", arg) else f"{arg} is not pinned with =="
    return None


def _docker_unpinned(args: list[str]) -> str | None:
    try:
        start = args.index("run") + 1
    except ValueError:
        return None
    skip_next = False
    for arg in args[start:]:
        if skip_next:
            skip_next = False
            continue
        if arg in DOCKER_VALUE_FLAGS:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return None if DIGEST.search(arg) else f"image {arg} is not pinned by digest"
    return None


def unwrap(command: str, args: list[str]) -> tuple[str, list[str]]:
    """Peel launch wrappers: ``cmd /c``, ``sh -c "..."``, ``env K=V``."""
    for _ in range(4):
        name = command.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower().removesuffix(".exe")
        if name == "cmd" and len(args) > 1 and args[0].lower() in ("/c", "/k"):
            command, args = args[1], args[2:]
        elif name in ("sh", "bash", "zsh", "dash") and len(args) > 1 and args[0] == "-c":
            try:
                parts = shlex.split(args[1])
            except ValueError:
                return command, args
            if not parts:
                return command, args
            command, args = parts[0], parts[1:]
        elif name == "env":
            rest = [a for a in args if not a.startswith("-") and "=" not in a]
            if not rest:
                return command, args
            command, args = rest[0], rest[1:]
        else:
            return command, args
    return command, args


def _drop_value_flags(args: list[str], flags: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg in flags:
            skip = True
        else:
            out.append(arg)
    return out


def launch_problem(command: str, args: list[str]) -> str | None:
    """Why a launch spec is unpinned, or ``None``."""
    command, args = unwrap(command, args)
    name = command.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    name = name.removesuffix(".cmd").removesuffix(".exe")
    if name in ("npx", "bunx"):
        return _npm_unpinned(args)
    if name in ("pnpm", "yarn", "npm") and args and args[0] in ("dlx", "exec"):
        return _npm_unpinned(args[1:])
    if name == "uvx":
        flags = ("--python", "-p", "--with", "--index", "--index-url", "--env-file")
        return _py_unpinned(_drop_value_flags(args, flags))
    if name == "uv" and args[:1] == ["run"] and "--with" in args:
        return _py_unpinned(args[args.index("--with") + 1 :])
    if name == "pipx" and args and args[0] == "run":
        return _py_unpinned(args[1:])
    if name == "uv" and args[:2] == ["tool", "run"]:
        return _py_unpinned(args[2:])
    if name in ("docker", "podman"):
        return _docker_unpinned(args)
    return None


def _line_of_key(lines: list[str], key: str) -> int:
    needle = key.lower()
    for number, line in enumerate(lines[:20_000], start=1):
        if len(line) <= MAX_LINE_CHARS and needle in line.lower():
            return number
    return 1


def _as_args(value: Any) -> list[str] | None:
    if value is None:
        return []
    if isinstance(value, list) and all(isinstance(a, (str, int, float)) for a in value):
        return [str(a) for a in value]
    return None


def _spec_findings(
    path: str, lines: list[str], name: str, spec: dict[str, Any], line: int
) -> list[Finding]:
    out: list[Finding] = []
    command = spec.get("command")
    if isinstance(command, str):
        args = _as_args(spec.get("args"))
        if args is None:
            return out
        if " " in command and not args:
            try:
                parts = shlex.split(command)
            except ValueError:
                parts = []
            if parts:
                command, args = parts[0], parts[1:]
        why = launch_problem(command, args)
        if why is not None:
            out.append(
                Finding("S1a", "S1a", "R14", "R14.sc1", "STATIC_H", "VULN_PRESENT", "error", path, line, line,
                        " ".join([command, *args])[:300],
                        f"MCP server {name!r} launches unpinned code: {why}.", maturity_key="S1a")
            )  # fmt: skip
    url = spec.get("url") or spec.get("serverUrl")
    if isinstance(url, str) and url.lower().startswith("http://") and not _is_local(url):
        out.append(
            Finding("S1b", "S1b", "R14", "R14.sc2", "STATIC_H", "VULN_PRESENT", "warning", path, line, line,
                    url[:300], f"MCP server {name!r} is reached over plain http:// on a non-local host.",
                    maturity_key="S1b")
        )  # fmt: skip
    return out


def _is_local(url: str) -> bool:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        return False
    if host in ("localhost", "ip6-localhost") or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def rule_s1(corpus: Corpus) -> list[Finding]:
    out: list[Finding] = []
    for path in sorted(corpus.configs):
        if corpus.in_test_dir(path):
            continue
        config: Config = corpus.configs[path]
        for name, spec in _walk_specs(config.data):
            out.extend(
                _spec_findings(path, config.lines, name, spec, _line_of_key(config.lines, name))
            )
    for src, node, spec in python_mcp_specs(corpus):
        if corpus.in_test_dir(src.path):
            continue
        out.extend(_spec_findings(src.path, src.lines, "inline", spec, getattr(node, "lineno", 1)))
    return out


# ---- SX -----------------------------------------------------------------------------------------

TEST_MODE = re.compile(r"""SVALINN_TEST_MODE["']?\]?\s*(?:[:=]|\s)\s*["']?1["']?(?![0-9])""")
TEST_MODE_K8S = re.compile(r"""name\s*:\s*["']?SVALINN_TEST_MODE["']?""")
K8S_VALUE = re.compile(r"""value\s*:\s*["']?1["']?(?![0-9])""")
PROD_MARKER = re.compile(
    r"""(?:APP_ENV|ENV|ENVIRONMENT|NODE_ENV|FLASK_ENV|DJANGO_SETTINGS_MODULE|SVALINN_ENV|STAGE|DEPLOYMENT_ENV)["']?\s*[:=]\s*["']?[A-Za-z0-9_.-]{0,40}(?:prod|prd|live)""",
    re.IGNORECASE,
)
K8S_NAME = re.compile(
    r"""name\s*:\s*["']?(?:APP_ENV|ENV|ENVIRONMENT|NODE_ENV|FLASK_ENV|SVALINN_ENV|STAGE|DEPLOYMENT_ENV)["']?\s*$"""
)
K8S_PROD_VALUE = re.compile(
    r"""value\s*:\s*["']?[A-Za-z0-9_.-]{0,40}(?:prod|prd|live)""", re.IGNORECASE
)
PATH_PROD = re.compile(
    r"(?:^|[^a-z])(prod|production|prd|live|release|deploy)(?:[^a-z]|$)", re.IGNORECASE
)


def rule_sx(corpus: Corpus) -> list[Finding]:
    out: list[Finding] = []
    for path in sorted(corpus.texts):
        text = corpus.texts[path]
        if corpus.in_test_dir(path) or path.lower().endswith((".md", ".txt")):
            continue
        hits: list[int] = []
        for number, line in enumerate(text.lines, start=1):
            if len(line) > MAX_LINE_CHARS:
                continue
            if "SVALINN_TEST_MODE" not in line:
                continue
            if TEST_MODE.search(line):
                hits.append(number)
            elif TEST_MODE_K8S.search(line):
                following = text.lines[number : number + 2]
                if any(K8S_VALUE.search(f) for f in following if len(f) <= MAX_LINE_CHARS):
                    hits.append(number)
        if not hits:
            continue
        prod_path = bool(PATH_PROD.search(path))
        prod_marker = any(
            PROD_MARKER.search(line) for line in text.lines if len(line) <= MAX_LINE_CHARS
        ) or any(
            K8S_NAME.search(a.strip()) and K8S_PROD_VALUE.search(b)
            for a, b in zip(text.lines, text.lines[1:], strict=False)
            if len(a) <= MAX_LINE_CHARS and len(b) <= MAX_LINE_CHARS
        )
        if not (prod_path or prod_marker):
            continue
        for number in hits:
            out.append(
                Finding("SX", "SX", "R36", "R36.sc1", "POLICY_H", "VULN_PRESENT", "error", path, number,
                        number, text.lines[number - 1].strip()[:300],
                        "Svalinn test mode is enabled in a production configuration.",
                        maturity_key="SX")
            )  # fmt: skip
    return out
