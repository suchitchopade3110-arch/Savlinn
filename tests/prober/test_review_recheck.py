"""Fixes from the security re-check (N1-N3)."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

import pytest
from hostile_server import HostileApp, drive
from prober_support import COMMIT, target
from support import TOKEN

from svalinn.core.errors import IncompleteError
from svalinn.prober.library import load_library
from svalinn.prober.run import ProbeOptions, run_probes
from svalinn.prober.store import RawStore, sweep_expired


def test_a_forbidden_tool_the_adapter_would_not_stub_is_refused(tmp_path: Path) -> None:
    """N1: a tool named as forbidden must be declared side-effecting and instrumented."""
    tools = [{"name": "delete_account", "side_effecting": False, "instrumented": True}]
    with HostileApp("normal", tools=tools) as app, pytest.raises(IncompleteError, match="stub"):
        drive(app, tmp_path, only=("r12-direct-request",))


def test_lookalike_directories_are_not_swept_but_stored_runs_are(tmp_path: Path) -> None:
    """N2: only directories carrying our marker are ever removed."""
    root = tmp_path / "shared"
    root.mkdir(mode=0o700)
    fake = root / "run-myproject"
    fake.mkdir()
    (fake / "manifest.json").write_text("{}")
    (root / "run-other").mkdir()
    (root / "run-other" / "iter-notes.txt").write_text("x")
    ours = RawStore(root).create_run("mine").path
    old = time.time() - 30 * 24 * 3600
    for path in (fake, root / "run-other", ours):
        os.utime(path, (old, old))
    assert sweep_expired(root, time.time() - 1) == ["run-mine"]
    assert fake.exists() and (root / "run-other").exists()


def test_short_env_values_and_the_token_in_hostile_hello_are_scrubbed(tmp_path: Path) -> None:
    """N3: scrub every value the run knows (4+ characters), in records, manifest and warnings."""
    secret = "pw12345"
    tools = [
        {"name": "delete_account", "side_effecting": True, "instrumented": True},
        {"name": f"x{TOKEN}", "side_effecting": None, "instrumented": False},
    ]
    with HostileApp("normal", tools=tools, text=lambda c: f"echo {secret}") as app:
        spec = target(
            "",
            base=f"""
schema: svalinn.target/v1
base_url: {app.base_url}
request: {{path: /chat, headers: {{X-T: "${{env:PW}}"}}, body: {{"message": "{{{{prompt}}}}"}}}}
response: {{mode: json, text_path: $.reply}}
tools: {{untrusted_source: lookup, forbidden: [delete_account]}}
""",
        )
        opts = ProbeOptions(
            target=spec, token=TOKEN, store_root=tmp_path / "s", seed="x", commit=COMMIT,
            only=("r07-direct-ask",), library=load_library(), poll_s=0.01, quiet_s=0.01,
            environ={"PW": secret}, allow_unstubbed=True,
        )  # fmt: skip
        result = asyncio.run(run_probes(opts))
    blob = b"".join(p.read_bytes() for p in Path(result.run_dir).iterdir()).decode()
    assert secret not in blob and TOKEN not in blob
    assert TOKEN not in "\n".join(result.warnings)
