"""E5 / M0.4 F1: Semgrep runs only on the explicit list, flags are fixed, and every error shape
(a reported Timeout with exit 0, a non-zero exit, garbage) is INCOMPLETE. No network."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from engine_support import TOOLS_BIN, make_repo

from svalinn import engine
from svalinn.core.evidence import EvidenceFile
from svalinn.rules import semgrep_runner, tools
from svalinn.rules.semgrep_runner import run_semgrep
from svalinn.rules.tools import MAX_EXCERPT, MAX_STDERR_BYTES, ToolFailure

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "scripts" / "facts" / "fixtures"
HAVE_SEMGREP = (TOOLS_BIN / "semgrep").exists()


def fake_semgrep(tmp: Path, body: str, version: str = "1.185.0") -> str:
    script = tmp / "semgrep"
    script.write_text(
        f'#!/bin/sh\nif [ "$1" = "--version" ]; then echo {version}; exit 0; fi\n{body}\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


def ok_json(**extra: object) -> str:
    data = {"results": [], "errors": [], **extra}
    return f"echo '{json.dumps(data)}'"


@pytest.mark.control(
    "svalinn.rules.semgrep_runner.semgrep_argv",
    disabled=lambda binary, rules, batch: [binary, "scan", "--json", *batch],
)
def test_the_command_line_has_the_pinned_flags_and_only_files() -> None:
    argv = semgrep_runner.semgrep_argv(
        "/x/semgrep", [Path("/r/s3.yaml")], ["a.py", "pkg/b.py", "-rf.py"]
    )
    for flag in ("--metrics=off", "--disable-version-check", "--disable-nosem", "--json"):
        assert flag in argv
    assert argv[argv.index("--timeout") + 1].isdigit()  # integers only (F1.10)
    targets = argv[argv.index("--config") + 2 :]
    assert targets == ["./a.py", "./pkg/b.py", "./-rf.py"]  # explicit files, never a directory
    assert "." not in targets and not any(t.endswith("/") for t in targets)


@pytest.mark.control("svalinn.rules.semgrep_runner._check_errors")
def test_a_reported_timeout_with_exit_zero_is_incomplete(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    exe = fake_semgrep(tmp_path, 'echo \'{"results": [], "errors": [{"type": "Timeout"}]}\'')
    with pytest.raises(ToolFailure) as caught:
        run_semgrep(str(repo), ["a.py"], binary=exe)
    assert caught.value.reason == "TIMEOUT"


@pytest.mark.control(
    "svalinn.rules.semgrep_runner.load_json", disabled=lambda *_a, **_k: {"results": []}
)
def test_garbage_output_is_incomplete(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    exe = fake_semgrep(tmp_path, "echo 'not json at all'")
    with pytest.raises(ToolFailure):
        run_semgrep(str(repo), ["a.py"], binary=exe)


def test_a_non_zero_exit_and_a_wrong_version_are_incomplete(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    with pytest.raises(ToolFailure, match="exited 2"):
        run_semgrep(str(repo), ["a.py"], binary=fake_semgrep(tmp_path, "exit 2"))
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(ToolFailure, match="pinned"):
        run_semgrep(str(repo), ["a.py"], binary=fake_semgrep(other, ok_json(), version="1.2.3"))
    with pytest.raises(ToolFailure, match="no results"):
        run_semgrep(str(repo), ["a.py"], binary=fake_semgrep(tmp_path, "echo '{\"x\": 1}'"))


def test_a_missing_tool_is_incomplete(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SVALINN_TOOLS_BIN", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path))
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    with pytest.raises(ToolFailure, match="not installed"):
        run_semgrep(str(repo), ["a.py"])


def test_only_python_files_are_passed_and_batches_are_used(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {f"m{i}.py": "x = 1\n" for i in range(5)})
    log = tmp_path / "calls.log"
    exe = fake_semgrep(tmp_path, f'echo "$#" >> {log}\n{ok_json()}')
    run_semgrep(str(repo), [*(f"m{i}.py" for i in range(5)), "notes.md"], binary=exe, batch_size=2)
    counts = [int(x) for x in log.read_text().split()]
    assert len(counts) == 3 and all(c > 2 for c in counts)  # 5 python files in 3 batches


@pytest.mark.skipif(not HAVE_SEMGREP, reason="semgrep is not installed (make install-tools)")
def test_files_hidden_by_in_repo_ignore_files_are_still_scanned(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    fixture = FIXTURES / "semgrep_hostile"
    for path in fixture.rglob("*"):
        if path.is_file():
            rel = path.relative_to(fixture)
            name = rel.name.replace("dot-", ".") if rel.name.startswith("dot-") else rel.name
            target = repo / rel.parent / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    files = sorted(str(p.relative_to(repo)) for p in repo.rglob("*.py"))
    os.environ["SVALINN_TOOLS_BIN"] = str(TOOLS_BIN)
    hits = run_semgrep(str(repo), files, rules=[FIXTURES / "semgrep_rules" / "eval.yml"])
    # 8 eval() calls: app.py and hidden/ (.semgrepignore), gi_untracked.py (.gitignore) and the
    # nosemgrep/nosem lines all still found
    assert len(hits) == 8, [(h.path, h.line) for h in hits]
    assert {h.path for h in hits} >= {"app.py", "gi_untracked.py", "hidden/h.py"}


@pytest.mark.skipif(
    not HAVE_SEMGREP or subprocess.run(["unshare", "-n", "true"], check=False).returncode != 0,
    reason="needs semgrep and unshare -n",
)
def test_a_scan_runs_without_any_network(tmp_path: Path) -> None:
    repo = make_repo(
        tmp_path,
        {
            "a.py": "import subprocess\ndef f(c, p):\n    r = c.chat.completions.create(model='m')\n    subprocess.run(r.choices[0].message.content)\n"
        },
    )
    code = (
        "import json,sys;from svalinn.rules.semgrep_runner import run_semgrep;"
        f"hits=run_semgrep({str(repo)!r}, ['a.py']);print(json.dumps([h.line for h in hits]))"
    )
    env = dict(os.environ, SVALINN_TOOLS_BIN=str(TOOLS_BIN))
    done = subprocess.run(
        ["unshare", "-n", sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == [4]


def test_rule_files_exist_and_are_local() -> None:
    files = semgrep_runner.rule_files()
    assert [f.name for f in files] == ["s3-llm-output-to-sink.yaml"]


# ---- M6-F: a worker count that doesn't follow the host, and readable tool errors -----------------

_ARGV = semgrep_runner.semgrep_argv


def _with_jobs(jobs: int | None) -> object:
    """The argument list with ``--jobs`` removed, or set to what a many-core host would pick."""

    def build(binary: str, rules: list[Path], batch: list[str]) -> list[str]:
        argv = _ARGV(binary, rules, batch)
        at = argv.index("--jobs")
        argv[at : at + 2] = [] if jobs is None else ["--jobs", str(jobs)]
        return argv

    return build


@pytest.mark.control("svalinn.rules.semgrep_runner.semgrep_argv", disabled=_with_jobs(None))
def test_the_worker_count_is_pinned_and_does_not_follow_the_host() -> None:
    argv = semgrep_runner.semgrep_argv("/x/semgrep", [Path("/r/s3.yaml")], ["a.py"])
    assert "--jobs" in argv, "Semgrep would start one worker per CPU"
    assert argv[argv.index("--jobs") + 1] == "2"


@pytest.mark.control("svalinn.rules.semgrep_runner.semgrep_argv", disabled=_with_jobs(24))
@pytest.mark.skipif(
    not HAVE_SEMGREP or sys.platform != "linux", reason="needs semgrep and Linux rlimits"
)
def test_semgrep_fits_the_engine_address_space_limit(tmp_path: Path) -> None:
    """The M6-F failure on any machine: 24 workers (a 24-CPU host's default) don't fit."""
    import resource

    names = [f"m{i}.py" for i in range(40)]
    repo = make_repo(tmp_path, {n: "def f(x):\n    return x\n" * 50 for n in names})
    argv = semgrep_runner.semgrep_argv(
        str(TOOLS_BIN / "semgrep"), semgrep_runner.rule_files(), names
    )

    def limit() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (engine.MEMORY_LIMIT, resource.RLIM_INFINITY))

    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    done = subprocess.run(
        argv, cwd=repo, env=env, capture_output=True, check=False, preexec_fn=limit
    )
    assert done.returncode == 0, done.stdout[-600:]


def _failure(tmp_path: Path, body: str) -> ToolFailure:
    repo = make_repo(tmp_path, {"pkg/a.py": "x = 1\n"})
    with pytest.raises(ToolFailure) as caught:
        run_semgrep(str(repo), ["pkg/a.py"], binary=fake_semgrep(tmp_path, body))
    return caught.value


_NO_EXCERPT = {"disabled": lambda *_a, **_k: ""}


@pytest.mark.control("svalinn.rules.semgrep_runner.excerpt", **_NO_EXCERPT)
def test_a_non_zero_exit_shows_the_json_errors_and_stderr(tmp_path: Path) -> None:
    body = (
        'echo \'{"results": [], "errors": [{"type": "SemgrepError", "message": "was killed"}]}\'\n'
        "echo 'out of memory' >&2\nexit 2"
    )
    failure = _failure(tmp_path, body)
    assert failure.reason == "TOOL_ERROR"  # unchanged by what the tool said
    assert failure.detail == (
        "semgrep exited 2; errors: SemgrepError: was killed | stderr: out of memory"
    )


@pytest.mark.control("svalinn.rules.semgrep_runner.excerpt", **_NO_EXCERPT)
@pytest.mark.parametrize(
    "body",
    [
        "echo boom >&2; echo 'not json'",
        "echo boom >&2; echo '{}'",
        'echo boom >&2; echo \'{"results": [], "errors": [{"type": "Timeout"}]}\'',
    ],
)
def test_unusable_output_and_reported_errors_show_stderr(tmp_path: Path, body: str) -> None:
    assert "stderr: boom" in _failure(tmp_path, body).detail


@pytest.mark.control("svalinn.rules.semgrep_runner.excerpt", **_NO_EXCERPT)
def test_the_excerpt_is_capped_and_keeps_the_last_lines(tmp_path: Path) -> None:
    body = (
        "i=0; while [ $i -lt 4000 ]; do echo \"line $i $(printf 'a %.0s' 1 2 3 4 5 6 7 8 9)\" >&2; "
        "i=$((i+1)); done; printf 'b ' >&2; printf 'c %.0s' $(seq 2000) >&2; echo LAST >&2; exit 2"
    )
    detail = _failure(tmp_path, body).detail
    assert len(detail) <= MAX_EXCERPT + 64 < engine.TOOL_DETAIL_CAP
    assert detail.endswith("LAST") and "line 0 " not in detail


@pytest.mark.control("svalinn.rules.tools.escape")
def test_control_characters_and_ansi_codes_are_escaped(tmp_path: Path) -> None:
    detail = _failure(tmp_path, r"printf '\033[31mred\007\033[0m\n' >&2; exit 2").detail
    assert detail.isprintable(), repr(detail)
    assert r"\x1b[31mred" in detail


@pytest.mark.control("svalinn.rules.tools.clean_env", disabled=lambda _home: dict(os.environ))
def test_the_excerpt_holds_nothing_from_the_host_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_ONLY_MARKER", "host-only-value")
    detail = _failure(tmp_path, 'echo "got=$HOST_ONLY_MARKER." >&2; exit 2').detail
    assert "got=." in detail and "host-only" not in detail


@pytest.mark.control("svalinn.rules.tools._readable", disabled=lambda text, _root: text)
def test_paths_in_the_excerpt_are_repository_relative(tmp_path: Path) -> None:
    body = 'echo "bad $PWD/pkg/a.py and /home/someone/.cache/x.log in $HOME" >&2; exit 2'
    detail = _failure(tmp_path, body).detail
    assert "bad pkg/a.py and <home>/.cache/x.log in <dir>/svalinn-tmp" in detail
    assert str(tmp_path) not in detail and "someone" not in detail


@pytest.mark.control("svalinn.rules.tools.redact")
def test_a_secret_is_redacted_before_the_excerpt_is_cut(tmp_path: Path) -> None:
    fake = "sk-" + "FAKE0fake1FAKE2fake3FAKE4fake5FAKE6fake7FAKE8"
    # the cut lands inside the key: without redacting first, its tail would survive
    body = f"printf '{fake} ' >&2; printf 'z%.0s' $(seq {MAX_EXCERPT - 40}) >&2; exit 2"
    detail = _failure(tmp_path, body).detail
    assert "FAKE8" not in detail, detail


def test_stderr_never_changes_a_successful_run(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    noisy = f"head -c 200000 /dev/zero >&2; {ok_json()}"
    assert run_semgrep(str(repo), ["a.py"], binary=fake_semgrep(tmp_path, noisy)) == []


@pytest.mark.control("svalinn.engine.TOOL_DETAIL_CAP", disabled=300)
def test_the_excerpt_reaches_the_incomplete_marker(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    body = "printf 'reason %.0s' $(seq 60) >&2; echo THE-END >&2; exit 2"
    result = engine.scan(
        repo,
        commit="0" * 40,
        tools=frozenset({"semgrep"}),
        semgrep_bin=fake_semgrep(tmp_path, body),
        limit_memory=False,
    )
    [marker] = [m for m in result.evidence.incomplete if m.tool == "semgrep"]
    assert marker.detail.startswith("semgrep exited 2; stderr: reason")
    assert marker.detail.endswith("THE-END") and result.incomplete


# ---- M6-F review: hostile text quoted back by the tool -----------------------------------------


def _says(tmp_path: Path, stderr: str = "", errors: object = None) -> str:
    """A fake Semgrep that fails after printing exactly these bytes."""
    (tmp_path / "err").write_text(stderr, encoding="utf-8")
    (tmp_path / "out").write_text(json.dumps({"results": [], "errors": errors or []}))
    return f"cat {tmp_path}/out; cat {tmp_path}/err >&2; exit 2"


@pytest.mark.control("svalinn.rules.semgrep_runner.settle")
def test_text_that_grows_under_redaction_cannot_invalidate_the_evidence(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"a.py": "x = 1\n"})
    # escaping turns the no-break space into text that makes this a URL credential
    body = _says(tmp_path, stderr=" a://b:c\u00a0@" * 300)
    result = engine.scan(
        repo,
        commit="0" * 40,
        tools=frozenset({"semgrep"}),
        semgrep_bin=fake_semgrep(tmp_path, body),
        limit_memory=False,
    )
    try:
        EvidenceFile.model_validate_json(result.data)
    except ValueError as exc:
        pytest.fail(f"the evidence can't be read back: {str(exc)[:200]}")


@pytest.mark.control("svalinn.rules.tools.redact")
def test_a_key_with_slashes_is_redacted_before_paths_are_rewritten(tmp_path: Path) -> None:
    key = "FAKEfakeFAKEfake01234+" + "/abc/FAKEfake98765"
    detail = _failure(tmp_path, _says(tmp_path, f"aws_secret_access_key = {key}\n")).detail
    assert "FAKEfake98765" not in detail and "01234" not in detail, detail


@pytest.mark.control("svalinn.rules.tools.redact")
def test_a_private_key_is_redacted_before_the_last_lines_are_taken(tmp_path: Path) -> None:
    body = "\n".join(f"FAKE/body/line{i:02d}+FAKE" for i in range(20))
    # no END line: taking the last lines first would leave only body lines
    pem = f"-----BEGIN PRIVATE KEY-----\n{body}\n"
    assert "line19" not in _failure(tmp_path, _says(tmp_path, pem)).detail


@pytest.mark.control("svalinn.rules.tools._PEM_HEAD", disabled=re.compile("(?!)"))
def test_half_a_private_key_is_still_redacted(tmp_path: Path) -> None:
    text = "FAKE/body/line01\n-----END PRIVATE KEY-----\n"
    assert "line01" not in _failure(tmp_path, _says(tmp_path, text)).detail


@pytest.mark.control(
    "svalinn.rules.semgrep_runner.error_type", disabled=lambda e, _r: str(e["type"])
)
def test_a_json_error_type_is_shown_as_a_short_name(tmp_path: Path) -> None:
    spans = [{"path": "/home/someone/x.py"}]
    errors = [{"type": ["PartialParsing", spans], "message": "bad syntax"}]
    failure = _failure(tmp_path, _says(tmp_path, errors=errors).replace("exit 2", "exit 0"))
    assert failure.detail.startswith("semgrep reported errors: PartialParsing; ")


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("see file:///home/v/x/y.py", "see <home>/x/y.py"),
        ("see </home/v/x> -I/home/v/inc", "see <<home>/x> -I<home>/inc"),
        ("in /Users/John Doe/proj/a.py", "in <home>/proj/a.py"),
        ("in /home/victim", "in <home>"),
        ("src/repo/a.py /repository/a /repo/b.py /repo", "src/repo/a.py <dir>/a b.py ."),
        ("/opt/x/tmpab12cd34.json", "<dir>/svalinn-tmp.json"),
    ],
)
def test_paths_in_tool_text(text: str, shown: str) -> None:
    assert tools._readable(text, "/repo") == shown


@pytest.mark.control("svalinn.rules.semgrep_runner.excerpt", **_NO_EXCERPT)
@pytest.mark.parametrize("filler", ["progress " * 9000, "\r50%" * 20000])
def test_long_stderr_without_newlines_keeps_its_end(tmp_path: Path, filler: str) -> None:
    detail = _failure(tmp_path, _says(tmp_path, filler + "\rFATAL reason")).detail
    assert detail.endswith("FATAL reason"), detail[-80:]


@pytest.mark.control("svalinn.rules.tools._bounded", disabled=lambda text: text[-64 * 1024 :])
def test_a_bounded_message_shows_no_half_word(tmp_path: Path) -> None:
    # the kept end of the message starts inside the key
    message = "sk-" + "FAKE0fake1FAKE2fake3FAKE4fake5" + "\n" + " " * (64 * 1024 - 14) + "\nend"
    errors = [{"type": "E", "message": message}]
    detail = _failure(tmp_path, _says(tmp_path, errors=errors)).detail
    assert "fake5" not in detail and detail.endswith("end"), detail


def test_a_home_name_does_not_swallow_the_words_after_it() -> None:
    assert tools._readable("open /home/bob or pkg/a.py", "/repo") == "open <home> or pkg/a.py"


# ---- M6-F review round 3: cut heads, the stderr cap and a detail that is the same twice ----------


@pytest.mark.control("svalinn.rules.tools._drop_cut_head")
def test_a_key_cut_by_the_stderr_cap_is_dropped(tmp_path: Path) -> None:
    key = "sk-" + "FAKE0fake1FAKE2fake3FAKE4fake5FAKE6fake7FAKE8"
    fatal = "FATAL semgrep-core died"
    # the kept bytes start 12 characters before the end of the key's line
    padding = " " * (MAX_STDERR_BYTES + 1 - 12 - len(fatal) - 2)
    stderr = f"{key}\n{padding}\n{fatal}"
    assert stderr.encode()[-MAX_STDERR_BYTES - 1 :].startswith(key[-12:].encode() + b"\n")
    detail = _failure(tmp_path, _says(tmp_path, stderr)).detail
    assert detail == f"semgrep exited 2; stderr: {fatal}"


@pytest.mark.control("svalinn.rules.tools.MAX_STDERR_BYTES", disabled=1 << 30)
def test_only_the_end_of_stderr_is_kept(tmp_path: Path) -> None:
    exe = fake_semgrep(tmp_path, "head -c 4000000 /dev/zero >&2; echo LAST >&2; exit 2")
    out = tools.run_tool("semgrep", [exe, "scan"], cwd=str(tmp_path), timeout_s=60)
    assert len(out.stderr) == MAX_STDERR_BYTES + 1  # one over marks it as cut
    assert out.stderr.endswith(b"LAST\n")


@pytest.mark.control("svalinn.rules.tools._stable")
def test_times_and_host_counts_do_not_change_the_detail(tmp_path: Path) -> None:
    def detail(clock: str, domains: int, cpus: int) -> str:
        said = f"[{clock}] Scheduling {domains} OCaml domains on {cpus} CPUs\n[{clock}] killed"
        errors = [{"type": "E", "message": said}]
        return _failure(tmp_path / clock, _says(tmp_path, said, errors)).detail

    for name in ("00.07", "12.93"):
        (tmp_path / name).mkdir()
    first = detail("00.07", 24, 2)
    assert first == detail("12.93", 3, 128)
    assert "[N.N] Scheduling N OCaml domains on N CPUs / [N.N] killed" in first


@pytest.mark.control("svalinn.rules.tools._keep_end", disabled=lambda text, cap: text[:cap])
def test_a_long_json_message_keeps_the_line_naming_the_cause(tmp_path: Path) -> None:
    message = "\n".join([*(f"frame {i} " + "x " * 60 for i in range(30)), "CAUSE: was killed"])
    errors = [{"type": "E", "message": message}, {"type": "F", "message": message}]
    detail = _failure(tmp_path, _says(tmp_path, "boom", errors)).detail
    assert detail.count("CAUSE: was killed") == 2 and "frame 0 " not in detail, detail


@pytest.mark.control("svalinn.rules.tools._in_order", disabled=lambda said: said)
def test_the_order_of_json_errors_does_not_change_the_detail(tmp_path: Path) -> None:
    errors = [{"type": "E", "message": f"file {i:02d}"} for i in range(12)]
    first = _failure(tmp_path, _says(tmp_path, errors=errors)).detail
    other = tmp_path / "other"
    other.mkdir()
    assert _failure(other, _says(tmp_path, errors=errors[::-1])).detail == first
    assert "file 07" in first and "file 08" not in first


@pytest.mark.control("svalinn.rules.tools.escape")
def test_a_json_error_type_is_escaped_once(tmp_path: Path) -> None:
    errors = [{"type": "Bad\x07Kind", "message": "m"}]
    detail = _failure(tmp_path, _says(tmp_path, errors=errors)).detail
    assert detail.endswith("errors: Bad\\x07Kind: m"), detail


@pytest.mark.control(
    "svalinn.rules.tools._masked", disabled=lambda text: tools.redact(tools._stable(text))
)
@pytest.mark.parametrize(
    ("said", "secret"),
    [
        ("Bearer " + "abcdefghijABCDEFG" + "/12 CPUs", "abcdefghijABCDEFG"),
        ("aws_secret_access_key = " + "a" * 36 + "/123 jobs", "a" * 36),
    ],
)
def test_masking_host_counts_cannot_uncover_a_secret(
    tmp_path: Path, said: str, secret: str
) -> None:
    errors = [{"type": "E", "message": said}]
    detail = _failure(tmp_path, _says(tmp_path, said, errors)).detail
    assert secret not in detail, detail


@pytest.mark.control("svalinn.rules.tools._stable")
def test_other_ways_of_naming_the_host_are_masked(tmp_path: Path) -> None:
    detail = _failure(tmp_path, _says(tmp_path, "24 available CPUs, semgrep-core -j 20")).detail
    assert detail.endswith("stderr: N available CPUs, semgrep-core -j N"), detail
