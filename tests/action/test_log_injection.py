"""H6 / T15: untrusted text never becomes a workflow command, an annotation or a raw control
character in the Actions log, the job summary or the step outputs.

GitHub runs any log line that starts with ``::`` as a workflow command: ``::error::`` makes an
annotation, ``::set-output``, ``::add-mask::`` and ``::stop-commands::`` change the run. A file
named ``::error::pwn`` ends up in a finding's path, so the paths reach the log. The tests below
read the log the way the runner does (``executed_commands``) and require that nothing from
untrusted text is ever executed.
"""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import Any

import pytest
from action_support import GATING, fake_scanner, pull_request, push_to_default
from engine_support import scan_files
from factories import HOSTILE, build_report_from, record_dict

from svalinn_ci import logsafe, pipeline, runner

HOSTILE_LINES = [
    "::error::pwn",
    "  ::warning file=x::pwn",
    "text\r::error::after-a-carriage-return",
    "line one\n::set-output name=gate::ok",
    "\x1b[31m::error::coloured\x1b[0m",
    "\x1b]0;title\x07::notice::osc",
    "::add-mask::secret-value",
    "::stop-commands::forged",
    ":​:error::zero-width-split",
    "‮::error::bidi",
    "::debug::x\x00::error::nul",
    "::error file=a.py,line=1::annotation on a file",
    "a" * 5000 + "\n::error::after-a-long-line",
    HOSTILE,
]
CONTROL = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
)


def executed_commands(
    log: str, *, honour_stop_commands: bool = True, token: str = "tok" * 8
) -> list[str]:
    """What the runner would execute: lines starting with ``::``, minus the span between our
    ``::stop-commands::<token>`` and ``::<token>::`` (when honoured). A ``::stop-commands::``
    with any other token is reported as a command (it would silence the rest of the run). Lines
    are split on every line break the runner's reader splits on."""
    commands: list[str] = []
    paused = False
    for line in log.splitlines():
        text = line.strip()
        if paused:
            paused = text != f"::{token}::"
            continue
        if not text.startswith("::"):
            continue
        if honour_stop_commands and text == f"::stop-commands::{token}":
            paused = True
            continue
        commands.append(text)
    return commands


def logged(*blocks: str, token: str = "tok" * 8) -> str:
    sink = io.StringIO()
    log = logsafe.Log(stream=sink, token=token)
    for text in blocks:
        log.untrusted("svalinn scan (stdout)", text)
    return sink.getvalue()


TOKEN = "tok" * 8


def raw_lines(text: str, token: str = "") -> list[str]:
    """The line layer removed: untrusted lines pass through untouched."""
    return text.splitlines()


def foreign(commands: list[str]) -> list[str]:
    """Commands other than our own stop-commands bracket (our token only: a forged
    ``::stop-commands::`` of the attacker's is foreign)."""
    ours = (f"::{TOKEN}::", f"::stop-commands::{TOKEN}")
    return [c for c in commands if c not in ours]


@pytest.mark.control(
    "svalinn_ci.logsafe.render_untrusted", disabled=lambda heading, text, token: text.splitlines()
)
@pytest.mark.parametrize("payload", HOSTILE_LINES)
def test_hostile_text_executes_no_workflow_command(payload: str) -> None:
    out = logged(payload)
    assert executed_commands(out) == []
    assert CONTROL.search(out) is None


@pytest.mark.control("svalinn_ci.logsafe.inert_lines", disabled=raw_lines)
@pytest.mark.parametrize("payload", HOSTILE_LINES)
def test_even_if_the_runner_ignored_stop_commands_no_line_is_a_command(payload: str) -> None:
    # layers 2 and 3 on their own: controls removed and every untrusted line prefixed
    out = logged(payload, token=TOKEN)
    assert foreign(executed_commands(out, honour_stop_commands=False)) == []
    assert CONTROL.search(out) is None


@pytest.mark.control("svalinn_ci.logsafe.bracket", disabled=lambda token, lines: lines)
def test_untrusted_blocks_are_wrapped_in_stop_commands_with_the_random_token() -> None:
    out = logged("::error::pwn", token="a1" * 16).splitlines()
    assert out[0] == f"::stop-commands::{'a1' * 16}"
    assert out[-1] == f"::{'a1' * 16}::"
    assert all(line.startswith("| ") for line in out[1:-1])


@pytest.mark.control("svalinn_ci.logsafe.clean_line")
def test_the_resume_token_cannot_be_forged_from_inside_the_text() -> None:
    token = "deadbeef" * 4
    out = logged(f"before\n::{token}::\n::error::pwn", token=token)
    assert executed_commands(out, token=token) == []
    assert out.count(f"::{token}::") == 1  # only our own resume line


@pytest.mark.control("svalinn_ci.logsafe.clean_line")
def test_no_raw_control_character_reaches_the_log() -> None:
    out = logged(*HOSTILE_LINES)
    assert CONTROL.search(out) is None
    assert "\r" not in out
    assert "\x1b" not in out


def test_the_random_token_differs_between_runs() -> None:
    assert logsafe.Log().token != logsafe.Log().token
    assert len(logsafe.Log().token) == 32


def test_fixed_text_that_starts_with_colons_is_still_inert() -> None:
    sink = io.StringIO()
    logsafe.Log(stream=sink).text("::error::from a bug in fixed text")
    assert executed_commands(sink.getvalue()) == []


@pytest.mark.control("svalinn_ci.logsafe.sanitize_summary")
def test_the_summary_backstop_removes_control_characters_and_ansi(tmp_path: Path) -> None:
    summary = tmp_path / "summary.md"
    logsafe.write_summary(summary, "ok\x1b[31m red\x1b[0m\r\nnext\x00line‮ end\n")
    text = summary.read_text(encoding="utf-8")
    assert CONTROL.search(text) is None
    assert "\x1b" not in text
    assert "\r" not in text


@pytest.mark.control("svalinn_ci.logsafe._OUTPUT_VALUE_RE", disabled=re.compile(r"(?s).*"))
def test_a_step_output_value_with_a_newline_cannot_forge_a_second_output(tmp_path: Path) -> None:
    out = tmp_path / "output"
    out.touch()
    caught: Exception | None = None
    try:
        logsafe.set_output(out, "gate", "ok\nupload-sarif=true")
    except Exception as exc:
        caught = exc
    assert caught is not None
    assert out.read_text() == ""


# ---- end to end: a repository with hostile file names ------------------------------------------

# Paths as they can reach a finding. (The evidence model itself rejects a first path component
# with ':' as its second character, so a bare `::error::pwn.py` makes the engine INCOMPLETE and
# never reaches a sink; names with a directory, a newline, a CR or an ESC are the ones that can.)
NAMES = ["d/::error::pwn.py", "a\n::error::x.py", "\x1b[31mred.py", "b\r::notice::y.py"]
ENGINE_NAMES = [*NAMES, "::error::pwn.py", "x::error::q.py", "\n::error::start.py", "plain.py"]


def hostile_report() -> Any:
    records = [
        record_dict(
            "STATIC_H",
            "VULN_PRESENT",
            "R05",
            "R05.sc1",
            severity="error",
            location={"path": name, "line": 3, "snippet": HOSTILE},
            message=HOSTILE,
        )
        for name in NAMES
    ]
    return build_report_from(*records)


def run_pipeline(sc: Any, records: Any, scan_stdout: str) -> tuple[str, Path]:
    inner = fake_scanner(*records)

    def scanner(
        path: Path, out: Path, config: Any, image: str, commit: Any, env: Any
    ) -> runner.CliResult:
        done = inner(path, out, config, image, commit, env)
        return runner.CliResult(done.returncode, scan_stdout, scan_stdout)

    sink = io.StringIO()
    options = pipeline.ScanOptions(
        path=sc.repo, workdir=Path(sc.environ["RUNNER_TEMP"]) / "svalinn-scan"
    )
    log = logsafe.Log(stream=sink, token=TOKEN)
    pipeline.run_scan_job(sc.environ, options, log, scanner=scanner)
    return sink.getvalue(), Path(sc.environ["GITHUB_STEP_SUMMARY"])


@pytest.mark.control(
    "svalinn_ci.logsafe.render_untrusted", disabled=lambda h, t, token: t.splitlines()
)
def test_the_whole_job_with_hostile_cli_output_and_hostile_findings(tmp_path: Path) -> None:
    sc = pull_request(tmp_path, {}, {})
    hostile_records = [
        record_dict(
            "STATIC_H",
            "VULN_PRESENT",
            "R05",
            "R05.sc1",
            severity="error",
            location={"path": name, "line": 3, "snippet": "x"},
        )
        for name in NAMES
    ]
    table = "\n".join(f"{name}  FAILURE_OBSERVED  {HOSTILE}" for name in NAMES)
    log, summary = run_pipeline(sc, hostile_records, table)
    assert executed_commands(log) == []
    assert CONTROL.search(log) is None
    text = summary.read_text(encoding="utf-8")
    assert CONTROL.search(text) is None
    assert not [ln for ln in text.splitlines() if ln.lstrip().startswith("::")]
    out = Path(sc.environ["GITHUB_OUTPUT"]).read_text().splitlines()
    assert all(re.fullmatch(r"[a-z][a-z0-9\-]*=[A-Za-z0-9_./:@=+,\-]*", ln) for ln in out), out


def test_the_job_summary_renderer_escapes_hostile_paths_and_messages() -> None:
    from svalinn.core.outputs import summary

    text = summary.render(hostile_report())
    assert not [ln for ln in text.splitlines() if ln.lstrip().startswith("::")]
    assert CONTROL.search(text.replace("\n", "")) is None
    assert executed_commands(text) == []


@pytest.mark.parametrize("name", ENGINE_NAMES)
def test_real_hostile_file_names_through_the_engine_to_every_sink(
    tmp_path: Path, name: str
) -> None:
    from factories import STUB_REGISTER

    from svalinn.core.errors import IncompleteError
    from svalinn.core.outputs import sarif, summary, terminal
    from svalinn.core.register import load_register
    from svalinn.core.report import build_report

    body = (
        "from transformers import AutoModel\n"
        'AutoModel.from_pretrained("m", trust_remote_code=True)\n'
    )
    try:
        result = scan_files(tmp_path, {name: body, "plain.py": body})
    except IncompleteError:
        return  # fail closed: the engine refused the tree, nothing reaches any sink
    report = build_report(load_register(STUB_REGISTER), [result.evidence])
    rendered = [
        summary.render(report),
        terminal.render(report, show_all=True, color=False),
        sarif.render(report),
    ]
    for text in rendered:
        assert executed_commands(text) == []
        assert CONTROL.search(text.replace("\n", "")) is None
    assert executed_commands(logged(rendered[1])) == []


@pytest.mark.control(
    "svalinn_ci.logsafe.render_untrusted", disabled=lambda h, t, token: t.splitlines()
)
def test_a_push_run_with_hostile_text_also_stays_inert(tmp_path: Path) -> None:
    sc = push_to_default(tmp_path, {})
    log, _ = run_pipeline(sc, [GATING], "::error::pwn\n::add-mask::x\n")
    assert executed_commands(log) == []
