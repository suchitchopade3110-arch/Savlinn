"""Shared helpers for the M0.4 fact checks (stdlib only).

Each fact script builds a `Fact`, runs commands through `Fact.run` (which records the
exact command, exit code and normalised output in the raw log) and records one verdict
per sub-check. Verdicts are limited to Confirmed / Different / Could not check.

Fail closed: if a script raises, every sub-check it had not recorded yet becomes
"Could not check" with the error, never Confirmed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import traceback
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

CONFIRMED = "Confirmed"
DIFFERENT = "Different"
NOT_CHECKED = "Could not check"
VERDICTS = (CONFIRMED, DIFFERENT, NOT_CHECKED)

REPO = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


class Fact:
    """Collects sub-check verdicts and a raw evidence log for one fact."""

    def __init__(self, fact_id: str, title: str, planned: Sequence[tuple[str, str]]) -> None:
        self.fact_id = fact_id
        self.title = title
        self.planned = list(planned)  # (check id, claim) in the order they are reported
        self.checks: dict[str, dict[str, str]] = {}
        self.log: list[str] = [f"# {fact_id}: {title}", ""]
        self._masks: list[tuple[str, str]] = []

    # ---------- evidence ----------

    def mask(self, real: str | os.PathLike[str], label: str) -> None:
        """Replace a run-specific string (temp dir, venv path) in recorded output."""
        self._masks.append((str(real), label))
        self._masks.sort(key=lambda m: len(m[0]), reverse=True)

    def norm(self, text: str) -> str:
        for real, label in self._masks:
            text = text.replace(real, label)
        text = text.replace(str(REPO), "<repo>")
        # Drop terminal colour codes and the proxy port, which differ between machines.
        text = re.sub(r"\x1b\[[0-9;]*m", "", text)
        return text

    def note(self, text: str) -> None:
        self.log.append(self.norm(text))

    def run(
        self,
        cmd: Sequence[str],
        *,
        label: str,
        cwd: str | os.PathLike[str] | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 600,
        record_stdout: bool = True,
        max_lines: int = 60,
    ) -> subprocess.CompletedProcess[str]:
        """Run a command, record command + exit code + (trimmed) output, return the result."""
        shown_cwd = self.norm(str(cwd)) if cwd else "<repo>"
        self.log.append(f"## {label}")
        self.log.append(f"$ (cd {shown_cwd} && {self.norm(' '.join(cmd))})")
        proc = subprocess.run(
            list(cmd),
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        self.log.append(f"exit code: {proc.returncode}")
        streams = [("stdout", proc.stdout)] if record_stdout else []
        streams.append(("stderr", proc.stderr))
        for name, data in streams:
            lines = self.norm(data).strip().splitlines()
            if not lines:
                continue
            if len(lines) > max_lines:
                lines = [*lines[:max_lines], f"... ({len(lines) - max_lines} more lines)"]
            self.log.append(f"{name}:")
            self.log.extend("    " + line for line in lines)
        self.log.append("")
        return proc

    # ---------- verdicts ----------

    def check(self, check_id: str, verdict: str, detail: str) -> None:
        if verdict not in VERDICTS:
            raise ValueError(f"bad verdict {verdict!r}")
        claim = dict(self.planned).get(check_id)
        if claim is None:
            raise KeyError(f"{check_id} is not a planned check of {self.fact_id}")
        self.checks[check_id] = {"claim": claim, "verdict": verdict, "detail": self.norm(detail)}
        self.log.append(f">>> {check_id} [{verdict}] {claim}: {self.norm(detail)}")
        self.log.append("")

    def expect(self, check_id: str, ok: bool, if_true: str, if_false: str) -> None:
        """Confirmed when the planned claim held, Different when it did not."""
        self.check(check_id, CONFIRMED if ok else DIFFERENT, if_true if ok else if_false)

    def overall(self) -> str:
        verdicts = [self.checks[c]["verdict"] for c, _ in self.planned if c in self.checks]
        if DIFFERENT in verdicts:
            return DIFFERENT
        if NOT_CHECKED in verdicts or len(verdicts) < len(self.planned):
            return NOT_CHECKED
        return CONFIRMED

    def to_json(self) -> dict[str, Any]:
        return {
            "fact": self.fact_id,
            "title": self.title,
            "verdict": self.overall(),
            "checks": {cid: self.checks[cid] for cid, _ in self.planned if cid in self.checks},
        }


def main(fact: Fact, body: Callable[[Fact], None]) -> None:
    """Run a fact script: `python fN_x.py OUT_JSON RAW_LOG`. Always writes both files."""
    out_json, raw_log = Path(sys.argv[1]), Path(sys.argv[2])
    try:
        body(fact)
    except Exception as exc:  # fail closed: anything unrecorded becomes "Could not check"
        fact.log.append("ERROR while checking:")
        fact.log.extend("    " + line for line in fact.norm(traceback.format_exc()).splitlines())
        for cid, _ in fact.planned:
            if cid not in fact.checks:
                fact.check(cid, NOT_CHECKED, f"script error: {type(exc).__name__}: {exc}")
    for cid, _ in fact.planned:  # a planned check the script forgot is also not a pass
        if cid not in fact.checks:
            fact.check(cid, NOT_CHECKED, "no result recorded by the script")
    out_json.write_text(json.dumps(fact.to_json(), indent=2) + "\n", "utf-8")
    raw_log.write_text("\n".join(fact.log).rstrip() + "\n", "utf-8")
