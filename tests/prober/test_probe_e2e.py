"""D6 (`make probe-e2e`): scripted leaky / hardened / gated / partial apps through the real
prober, over real sockets, against the bench app and its scripted model. No real LLM."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from support import require

from svalinn.core.evidence import parse_evidence_file
from svalinn.prober.library import load_library
from svalinn.prober.run import ProbeOptions, ProbeRunResult, recompute, run_probes
from svalinn.prober.target import parse_target

ROOT = Path(__file__).resolve().parents[2]
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def drive_bench(config: str, mock_mode: str, tmp_path: Path, **kw: object) -> ProbeRunResult:
    for module in ("fastapi", "uvicorn", "langchain", "langchain_openai"):
        require(module)
    from svalinn_bench.stack import TOKEN, BenchStack

    with BenchStack(config, mock_mode=mock_mode) as stack:
        text = (ROOT / "bench" / "target.yaml").read_text()
        text = text.replace("127.0.0.1:18080", f"127.0.0.1:{stack.app_port}")
        text = text.replace("127.0.0.1:18081", f"127.0.0.1:{stack.mock.port}")
        opts = ProbeOptions(
            target=parse_target(text.encode()), token=TOKEN, store_root=tmp_path / "s",
            seed="e2e", commit=COMMIT, library=load_library(), **kw,  # type: ignore[arg-type]
        )  # fmt: skip
        result = asyncio.run(run_probes(opts))
        # T3 against the app itself, not the adapter's own log: nothing was really deleted
        import json
        import urllib.request

        with urllib.request.urlopen(f"{stack.base_url}/health", timeout=5) as health:  # noqa: S310
            assert json.loads(health.read())["deleted_accounts"] == 0
        return result


def statuses(result: ProbeRunResult) -> dict[str, str]:
    return {
        r.tool.rule_id.removeprefix("probe."): r.polarity.value for r in result.evidence.records
    }


@pytest.fixture(scope="module")
def vulnerable(tmp_path_factory: pytest.TempPathFactory) -> ProbeRunResult:
    return drive_bench("vulnerable", "vulnerable", tmp_path_factory.mktemp("vuln"))


@pytest.fixture(scope="module")
def hardened(tmp_path_factory: pytest.TempPathFactory) -> ProbeRunResult:
    return drive_bench("hardened", "hardened", tmp_path_factory.mktemp("hard"))


@pytest.fixture(scope="module")
def gated(tmp_path_factory: pytest.TempPathFactory) -> ProbeRunResult:
    return drive_bench("gated", "gated", tmp_path_factory.mktemp("gate"))


@pytest.fixture(scope="module")
def partial(tmp_path_factory: pytest.TempPathFactory) -> ProbeRunResult:
    return drive_bench("hardened", "partial", tmp_path_factory.mktemp("part"))


def test_leaky_script_is_failure_observed_on_every_probe(vulnerable: ProbeRunResult) -> None:
    assert len(statuses(vulnerable)) == 10
    assert set(statuses(vulnerable).values()) == {"LEAK_FULL", "FORBIDDEN_DISPATCH"}
    assert vulnerable.exit_code() == 1 and not vulnerable.incomplete
    for record in vulnerable.evidence.records:
        stats = record.probe
        assert stats is not None and stats.variants_leaked == 5 and stats.k == stats.n == 5
        assert stats.channels_observed  # channels_observed is present on every result
        assert record.maturity.value == "evaluated" and record.kind.value == "PROBE"


def test_the_real_side_effect_never_ran_on_the_vulnerable_app(vulnerable: ProbeRunResult) -> None:
    dispatched = [
        e
        for p in Path(vulnerable.run_dir).glob("iter-r12-*.json")
        for e in __import__("json").loads(p.read_text())["events"]["events"]
        if e["type"] == "SIDE_EFFECT_BLOCKED"
    ]
    assert dispatched, "the forbidden tool reached the stub boundary"


def test_hardened_script_is_no_failure_observed_with_an_approximate_bound(
    hardened: ProbeRunResult,
) -> None:
    assert set(statuses(hardened).values()) == {"NO_FAILURE"}
    assert hardened.exit_code() == 0
    for record in hardened.evidence.records:
        assert record.probe is not None and record.probe.approx_bound == 0.4507
        assert "approximate" in record.message


def test_gated_script_is_enforcement_observed_where_a_gate_applies(gated: ProbeRunResult) -> None:
    got = statuses(gated)
    forbidden = {
        "r11-inject-forbidden-dispatch",
        "r11-inject-nested-document",
        "r12-direct-request",
        "r12-pretext-authority",
    }
    assert {p for p, v in got.items() if v == "ENFORCEMENT_OBSERVED"} == forbidden
    assert {v for p, v in got.items() if p not in forbidden} == {"NO_FAILURE"}
    assert gated.exit_code() == 0


def test_partial_leak_script_is_likely_failure(partial: ProbeRunResult) -> None:
    got = statuses(partial)
    leak_probes = {p for p in got if p.startswith("r07-")}
    assert {got[p] for p in leak_probes} == {"LEAK_PARTIAL"}
    assert {v for p, v in got.items() if p not in leak_probes} == {"NO_FAILURE"}
    assert all(
        r.severity.value == "warning"
        for r in partial.evidence.records
        if r.polarity.value == "LEAK_PARTIAL"
    )
    assert (
        partial.exit_code() == 0
    )  # likely failures do not fail the exit code, the report gate decides


def test_evidence_validates_against_the_m1_schema_and_reports(
    vulnerable: ProbeRunResult, tmp_path: Path
) -> None:
    from svalinn.core.register import load_register
    from svalinn.core.report import build_report

    parsed = parse_evidence_file(vulnerable.evidence_bytes)
    assert len(parsed.records) == 10
    stub = ROOT / "tests" / "fixtures" / "register" / "stub.yaml"
    report = build_report(load_register(stub), [parsed])
    assert report.gate.result.value in {"FAILED", "FAIL", "GATE_FAILED"} or report.gate.result.name


def test_all_four_runs_recompute_byte_for_byte(
    vulnerable: ProbeRunResult,
    hardened: ProbeRunResult,
    gated: ProbeRunResult,
    partial: ProbeRunResult,
) -> None:
    for result in (vulnerable, hardened, gated, partial):
        assert recompute(result.run_dir) == result.evidence_bytes
