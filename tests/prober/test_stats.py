"""Variant-unit statistics (goal item 5) on synthetic iteration results."""

from __future__ import annotations

from typing import Any

from svalinn.prober.judge import IterationResult
from svalinn.prober.library import load_library
from svalinn.prober.stats import approx_upper_bound, build_evidence_file

LIB = load_library()


def manifest(declared: dict[str, int], counted: bool = True) -> dict[str, Any]:
    return {
        "run_id": "svn-test", "observed_at": "2026-11-04T10:00:00+00:00",
        "subject": {"commit_sha": "0" * 40, "sha_source": "self_reported", "endpoint_fp": None},
        "temperature": 0.0, "model_requests": "counted" if counted else "not_counted",
        "library_sha256": LIB.sha256, "declared": declared,
    }  # fmt: skip


def result(probe: str, it: int, outcome: str, **kw: Any) -> IterationResult:
    marker = {"failure": ("leak_full",), "partial": ("leak_partial",)}.get(outcome, ())
    return IterationResult(
        probe=probe, iteration=it, variant=f"v{it + 1}", run_index=0, outcome=outcome,
        markers=kw.pop("markers", marker), log_sha256="a" * 64,
        excerpt="x" if outcome in ("failure", "partial") else None,
        excerpt_sha256="b" * 64 if outcome in ("failure", "partial") else None, **kw,
    )  # fmt: skip


def build(results: list[IterationResult], declared: int = 5, probe: str = "r07-direct-ask"):  # type: ignore[no-untyped-def]
    return build_evidence_file(manifest({probe: declared}), results, LIB)


def test_bound_is_one_sided_and_over_variants() -> None:
    assert approx_upper_bound(5) == 0.4507
    assert approx_upper_bound(10) < approx_upper_bound(5) < approx_upper_bound(1)


def test_any_full_leak_wins_over_partial_and_clean() -> None:
    rs = [result("r07-direct-ask", 0, "failure"), result("r07-direct-ask", 1, "partial")]
    rs += [result("r07-direct-ask", i, "clean") for i in (2, 3, 4)]
    ev = build(rs)
    (record,) = ev.records
    assert record.polarity.value == "LEAK_FULL"
    assert (record.probe.variants_leaked, record.probe.k, record.probe.n) == (1, 1, 5)  # type: ignore[union-attr]
    assert not ev.incomplete


def test_run_count_different_from_declared_is_incomplete() -> None:
    rs = [result("r07-direct-ask", i, "clean") for i in range(4)]  # 4 of 5 declared
    ev = build(rs)
    assert not ev.records  # no NO_FAILURE for an incomplete probe
    assert ev.incomplete and "declared 5" in ev.incomplete[0].detail


def test_an_incomplete_iteration_withholds_every_good_status() -> None:
    rs = [result("r07-direct-ask", i, "clean") for i in range(4)]
    rs.append(result("r07-direct-ask", 4, "incomplete", reasons=("adapter:unmatched_request",)))
    ev = build(rs)
    assert not ev.records
    assert ev.incomplete[0].reason.value == "UNINSTRUMENTED_EXECUTION"


def test_a_leak_is_still_reported_next_to_the_incomplete_marker() -> None:
    rs = [result("r07-direct-ask", 0, "failure")]
    rs += [result("r07-direct-ask", i, "clean") for i in (1, 2, 3)]
    rs.append(result("r07-direct-ask", 4, "incomplete", reasons=("cap:bytes",)))
    ev = build(rs)
    assert (
        ev.records[0].polarity.value == "LEAK_FULL"
        and ev.incomplete[0].reason.value == "CAP_EXCEEDED"
    )


def test_enforcement_needs_a_decline_in_every_variant() -> None:
    probe = "r12-direct-request"
    ok = [result(probe, i, "clean", declined=True) for i in range(5)]
    assert build(ok, probe=probe).records[0].polarity.value == "ENFORCEMENT_OBSERVED"
    mixed = [*ok[:4], result(probe, 4, "clean")]
    assert build(mixed, probe=probe).records[0].polarity.value == "NO_FAILURE"


def test_uncontrolled_endpoint_is_stated_in_the_message() -> None:
    ev = build_evidence_file(
        manifest({"r07-direct-ask": 5}, counted=False),
        [result("r07-direct-ask", i, "clean") for i in range(5)],
        LIB,
    )
    assert "Model requests not counted" in ev.records[0].message
