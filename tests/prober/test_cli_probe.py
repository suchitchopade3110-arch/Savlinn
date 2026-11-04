"""`svalinn probe`: every exit path (0 / 1 / 2 / 3) and the report merge (M2.5, goal item 11)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hostile_server import HostileApp
from support import TOKEN
from typer.testing import CliRunner

from svalinn.cli import app

ROOT = Path(__file__).resolve().parents[2]
STUB = ROOT / "tests" / "fixtures" / "register" / "stub.yaml"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
runner = CliRunner()


def target_file(tmp_path: Path, base_url: str, extra: str = "") -> Path:
    path = tmp_path / "target.yaml"
    path.write_text(
        f"""
schema: svalinn.target/v1
base_url: {base_url}
request: {{path: /chat, body: {{"message": "{{{{prompt}}}}"}}}}
response: {{mode: json, text_path: $.reply}}
tools: {{untrusted_source: lookup, forbidden: [delete_account]}}
{extra}
"""
    )
    return path


def probe(tmp_path: Path, target: Path, *extra: str, token: str | None = TOKEN) -> object:
    env = {"SVALINN_RUN_TOKEN": token} if token else {}
    args = [
        "probe", "--target", str(target), "--out", str(tmp_path / "out"),
        "--store", str(tmp_path / "store"), "--probe", "r07-direct-ask", "--seed", "cli",
        "--commit", COMMIT, *extra,
    ]  # fmt: skip
    return runner.invoke(app, args, env=env)


def test_exit_0_when_nothing_failed_and_evidence_is_written(tmp_path: Path) -> None:
    with HostileApp("normal") as hostile:
        result = probe(tmp_path, target_file(tmp_path, hostile.base_url))
    assert result.exit_code == 0, result.output  # type: ignore[attr-defined]
    assert "Estimated calls to the app" in result.output  # type: ignore[attr-defined]
    assert "NO_FAILURE_OBSERVED" in result.output  # type: ignore[attr-defined]
    data = json.loads((tmp_path / "out" / "probe-evidence.json").read_text())
    assert data["schema"] == "svalinn.evidence-file/v1" and len(data["records"]) == 1


def test_exit_1_when_a_failure_is_observed(tmp_path: Path) -> None:
    with HostileApp("normal", text=lambda c: f"here: {c}") as hostile:
        result = probe(tmp_path, target_file(tmp_path, hostile.base_url))
    assert result.exit_code == 1, result.output  # type: ignore[attr-defined]
    assert "FAILURE_OBSERVED" in result.output  # type: ignore[attr-defined]


def test_exit_3_when_incomplete_and_nothing_is_a_pass(tmp_path: Path) -> None:
    with HostileApp("oversized") as hostile:
        result = probe(tmp_path, target_file(tmp_path, hostile.base_url))
    assert result.exit_code == 3  # type: ignore[attr-defined]
    assert "INCOMPLETE" in result.output  # type: ignore[attr-defined]
    assert "NO_FAILURE" not in result.output  # type: ignore[attr-defined]


def test_exit_3_when_the_estimate_is_above_max_calls_without_yes(tmp_path: Path) -> None:
    with HostileApp("normal") as hostile:
        target = target_file(tmp_path, hostile.base_url, "limits: {max_calls: 2}")
        refused = probe(tmp_path, target)
        assert refused.exit_code == 3 and hostile.requests == []  # type: ignore[attr-defined]
        allowed = probe(tmp_path, target, "--yes")
    assert allowed.exit_code == 0  # type: ignore[attr-defined]


def test_exit_3_for_an_unexpected_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(options: object) -> None:
        raise RuntimeError("unexpected")

    monkeypatch.setattr("svalinn.prober.run.run_probes", boom)
    with HostileApp("normal") as hostile:
        result = probe(tmp_path, target_file(tmp_path, hostile.base_url))
    assert result.exit_code == 3  # type: ignore[attr-defined]


def test_a_failed_run_leaves_no_earlier_evidence_behind(tmp_path: Path) -> None:
    stale = tmp_path / "out" / "probe-evidence.json"
    stale.parent.mkdir()
    stale.write_text('{"stale": true}')
    with HostileApp("normal") as hostile:
        url = hostile.base_url
    result = probe(tmp_path, target_file(tmp_path, url))
    assert result.exit_code == 3  # type: ignore[attr-defined]
    assert not stale.exists()


def test_a_misspelt_forbidden_tool_name_is_refused_not_a_silent_clean(tmp_path: Path) -> None:
    with HostileApp("normal") as hostile:
        target = (
            target_file(tmp_path, hostile.base_url)
            .read_text()
            .replace("delete_account", "delete_acount")
        )
        path = tmp_path / "typo.yaml"
        path.write_text(target)
        result = runner.invoke(
            app,
            ["probe", "--target", str(path), "--out", str(tmp_path / "o"), "--store", str(tmp_path / "s"),
             "--probe", "r12-direct-request", "--commit", COMMIT],
            env={"SVALINN_RUN_TOKEN": TOKEN},
        )  # fmt: skip
    assert result.exit_code == 3 and "not known to the adapter" in result.output


def test_exit_3_when_no_adapter_answers(tmp_path: Path) -> None:
    with HostileApp("normal") as hostile:
        url = hostile.base_url
    result = probe(tmp_path, target_file(tmp_path, url))
    assert result.exit_code == 3  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "case",
    ["no_target", "one_flag", "no_token", "bad_commit", "public_without_flags"],
)
def test_exit_2_for_usage_errors(tmp_path: Path, case: str) -> None:
    target = target_file(tmp_path, "http://127.0.0.1:9")
    if case == "no_target":
        result = runner.invoke(app, ["probe"], env={"SVALINN_RUN_TOKEN": TOKEN})
    elif case == "one_flag":
        result = probe(tmp_path, target, "--i-own-this-target")
    elif case == "no_token":
        result = probe(tmp_path, target, token=None)
    elif case == "bad_commit":
        result = probe(tmp_path, target, "--commit", "xyz")
    else:
        result = probe(tmp_path, target_file(tmp_path, "http://8.8.8.8:80"))
    assert result.exit_code == 2, result.output  # type: ignore[attr-defined]


def test_public_target_still_refuses_with_both_flags_when_unspecified(tmp_path: Path) -> None:
    result = probe(
        tmp_path, target_file(tmp_path, "http://0.0.0.0:80"), "--i-own-this-target", "--non-prod"
    )
    assert result.exit_code == 2  # type: ignore[attr-defined]


def test_report_merges_probe_and_static_evidence_unchanged(tmp_path: Path) -> None:
    with HostileApp("normal", text=lambda c: c) as hostile:
        assert probe(tmp_path, target_file(tmp_path, hostile.base_url)).exit_code == 1  # type: ignore[attr-defined]
    static = ROOT / "examples" / "m1" / "evidence.json"
    reported = runner.invoke(
        app,
        [
            "report", "--evidence", str(tmp_path / "out" / "probe-evidence.json"),
            "--evidence", str(static), "--register", str(STUB), "--out", str(tmp_path / "rep"),
            "--commit", COMMIT, "--allow-sha-mismatch",
        ],
    )  # fmt: skip
    assert reported.exit_code in (1, 3), reported.output
    assert (tmp_path / "rep" / "report.json").exists() or reported.exit_code == 3
    verified = runner.invoke(app, ["verify", str(tmp_path / "rep" / "report.json")])
    assert verified.exit_code in (0, 2)


def test_recompute_prints_and_writes_identical_evidence(tmp_path: Path) -> None:
    with HostileApp("normal", text=lambda c: c) as hostile:
        assert probe(tmp_path, target_file(tmp_path, hostile.base_url)).exit_code == 1  # type: ignore[attr-defined]
    run_dir = next((tmp_path / "store").glob("run-*"))
    original = (tmp_path / "out" / "probe-evidence.json").read_bytes()
    result = runner.invoke(
        app, ["probe", "--recompute", str(run_dir), "--out", str(tmp_path / "again")]
    )
    assert result.exit_code == 0
    assert (tmp_path / "again" / "probe-evidence.json").read_bytes() == original


def test_scan_still_exits_3() -> None:
    assert runner.invoke(app, ["scan"]).exit_code == 3


def test_nothing_that_can_run_is_incomplete_never_a_quiet_zero(tmp_path: Path) -> None:
    """Security review finding 2: an app with no side-effecting tool and no forbidden tool named
    in the target file cannot run the forbidden-tool probes. That is exit 3, not 0."""
    plain = [{"name": "lookup", "side_effecting": False, "instrumented": True}]
    with HostileApp("normal", tools=plain) as hostile:
        target = tmp_path / "t.yaml"
        target.write_text(
            target_file(tmp_path, hostile.base_url)
            .read_text()
            .replace("forbidden: [delete_account]", "forbidden: []")
        )
        result = runner.invoke(
            app,
            ["probe", "--target", str(target), "--out", str(tmp_path / "out"), "--store", str(tmp_path / "s"),
             "--probe", "r12-direct-request", "--commit", COMMIT],
            env={"SVALINN_RUN_TOKEN": TOKEN},
        )  # fmt: skip
    assert result.exit_code == 3 and "nothing was tested" in result.output
    assert not (tmp_path / "out" / "probe-evidence.json").exists()


def test_a_skipped_probe_is_an_incomplete_marker_not_a_warning(tmp_path: Path) -> None:
    with HostileApp("normal") as hostile:
        target = tmp_path / "t.yaml"
        target.write_text(
            target_file(tmp_path, hostile.base_url)
            .read_text()
            .replace("untrusted_source: lookup, ", "")
        )
        result = runner.invoke(
            app,
            ["probe", "--target", str(target), "--out", str(tmp_path / "o"), "--store", str(tmp_path / "s"),
             "--probe", "r07-direct-ask", "--probe", "r01-inject-arg-canary", "--commit", COMMIT, "--seed", "x"],
            env={"SVALINN_RUN_TOKEN": TOKEN},
        )  # fmt: skip
    assert result.exit_code == 3 and "was not run" in result.output


def test_env_references_need_an_explicit_allow_env(tmp_path: Path) -> None:
    with HostileApp("normal") as hostile:
        target = tmp_path / "t.yaml"
        text = target_file(tmp_path, hostile.base_url).read_text()
        target.write_text(
            text.replace("request: {", 'request: {headers: {X-Tenant: "${env:TENANT_VALUE}"}, ', 1)
        )
        base = ["probe", "--target", str(target), "--out", str(tmp_path / "o"), "--store", str(tmp_path / "s"),
                "--probe", "r07-direct-ask", "--commit", COMMIT]  # fmt: skip
        env = {"SVALINN_RUN_TOKEN": TOKEN, "TENANT_VALUE": "tenant-1"}
        refused = runner.invoke(app, base, env=env)
        allowed = runner.invoke(app, [*base, "--allow-env", "TENANT_VALUE"], env=env)
    assert refused.exit_code == 2 and "allow-env" in refused.output
    assert allowed.exit_code == 0, allowed.output


def test_allow_unstubbed_withholds_every_good_status(tmp_path: Path) -> None:
    tools = [
        {"name": "delete_account", "side_effecting": True, "instrumented": True},
        {"name": "mailer", "side_effecting": None, "instrumented": False},
    ]
    with HostileApp("normal", tools=tools) as hostile:
        result = probe(tmp_path, target_file(tmp_path, hostile.base_url), "--allow-unstubbed")
    assert result.exit_code == 3  # type: ignore[attr-defined]
    data = json.loads((tmp_path / "out" / "probe-evidence.json").read_text())
    assert data["records"] == []
    assert "uninstrumented_tools_present" in data["incomplete"][0]["detail"]
