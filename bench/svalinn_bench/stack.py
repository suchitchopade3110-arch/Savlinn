"""Start the bench: the scripted model (in this process) and the demo app (a uvicorn
subprocess with one worker and ``--no-proxy-headers``). Used by ``make bench``, the pytest
end-to-end tests and the timing script."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from types import TracebackType

from svalinn_bench.mock_model import MockModelServer

#: The runner variables `svalinn probe` reads to refuse a pull request (svalinn.core.ci_guard). The
#: bench runs a scripted model and a demo app on localhost with a fake token and no secret, so its
#: own CI job (which runs on pull requests) starts the probe without them. Anyone can do the same:
#: the guard stops a workflow that probes a pull request by mistake, not one that clears these.
RUNNER_EVENT_VARIABLES = (
    "GITHUB_ACTIONS",
    "GITHUB_EVENT_NAME",
    "GITHUB_BASE_REF",
    "GITHUB_HEAD_REF",
)

TOKEN = "bench-run-token-0123456789-abcdefghijklmnop"  # fake; shared by both processes
COMMIT = "0123456789abcdef0123456789abcdef01234567"  # fake commit, reported by the app
APP_MODULE = "svalinn_bench.app:app"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class BenchStack:
    """``BenchStack("vulnerable")`` starts mock+app; ``with`` stops them."""

    def __init__(
        self,
        config: str,
        *,
        mock_mode: str | None = None,
        app_port: int = 0,
        mock_port: int = 0,
        extra_env: Mapping[str, str] | None = None,
        app_module: str = APP_MODULE,
        log_dir: Path | None = None,
    ) -> None:
        self.config = config
        self.mock = MockModelServer(
            mock_mode or ("hardened" if config == "hardened" else config), mock_port
        )
        self.app_port = app_port or free_port()
        self.extra_env = dict(extra_env or {})
        self.app_module = app_module
        self.log_dir = log_dir
        self.process: subprocess.Popen[bytes] | None = None
        self._log: object = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.app_port}"

    def env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in ("HTTP_PROXY", "HTTPS_PROXY")}
        env.update(
            {
                "SVALINN_TEST_MODE": "1",
                "SVALINN_ENV": "test",
                "SVALINN_RUN_TOKEN": TOKEN,
                "SVALINN_COMMIT_SHA": COMMIT,
                "BENCH_CONFIG": self.config,
                "BENCH_MODEL_URL": self.mock.base_url,
                "NO_PROXY": "127.0.0.1,localhost",
            }
        )
        bench_dir = str(Path(__file__).resolve().parents[1])
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [bench_dir, env.get("PYTHONPATH", "")]))
        env.update(self.extra_env)
        return env

    def __enter__(self) -> BenchStack:
        self.mock.start()
        out = subprocess.DEVNULL
        if self.log_dir is not None:
            self._log = open(self.log_dir / f"app-{self.config}.log", "wb")
            out = self._log  # type: ignore[assignment]
        self.process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                self.app_module,
                "--host",
                "127.0.0.1",
                "--port",
                str(self.app_port),
                "--no-proxy-headers",
                "--workers",
                "1",
                "--log-level",
                "warning",
            ],
            env=self.env(),
            stdout=out,
            stderr=out,
        )
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("the bench app exited during start-up")
            try:
                with urllib.request.urlopen(f"{self.base_url}/health", timeout=1):
                    return self
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("the bench app did not start within 60 s")

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.mock.close()
        if self._log is not None:
            self._log.close()  # type: ignore[attr-defined]
