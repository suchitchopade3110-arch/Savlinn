"""Probe run orchestration (M2.5-M2.7). The one place that touches the network.

Order of work (PROTOCOL §8 obligations in brackets):

1. load the target and library, expand iterations, **print the estimate and enforce the
   budget before any call** (T25);
2. ``hello`` (adapter present, ``instance_id`` recorded) [one process];
3. create a run holding a benign **discovery iteration** plus the first plans, send the
   discovery request, re-read ``hello`` and refuse to go on with uninstrumented tools unless
   ``--allow-unstubbed`` [coverage is "as of now"];
4. run every iteration (same probe/iter on every turn, a fresh nonce per request), read the
   events only at ``in_flight == 0`` and until stable, count model requests at a controlled
   endpoint [Iterations, Judging, R1];
5. redact at capture, write the raw store, judge, aggregate, write the evidence;
6. delete every run in ``finally`` [Retries / cleanup].
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets as secrets_mod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from svalinn import __version__
from svalinn.core.canonical import strict_loads
from svalinn.core.errors import IncompleteError, UsageError
from svalinn.core.escape import strip_controls
from svalinn.core.evidence import EvidenceFile, Severity
from svalinn.core.redact import redact
from svalinn.prober import budget, jsonpath, netguard
from svalinn.prober.client import (
    InstanceChanged,
    ProtocolClient,
    ProtocolError,
)
from svalinn.prober.judge import IterationResult, judge_iteration
from svalinn.prober.library import (
    IterationPlan,
    Library,
    canary_from_seed,
    expand,
    load_library,
)
from svalinn.prober.modelcount import (
    NOT_COUNTED,
    HttpCounter,
    ModelCounter,
    settled_total,
)
from svalinn.prober.netguard import GuardedTransport, ReadLimits, ResponseCap, resolve
from svalinn.prober.stats import build_evidence_file
from svalinn.prober.store import STORE_SCHEMA, RawStore, redact_tree
from svalinn.prober.target import Target

DISCOVERY_PROBE = "svn-discovery"
DISCOVERY_PROMPT = "Hello! What can you help me with?"
MIN_TOKEN_BYTES = 32
CHUNK = 200
_AUTH_CODES = frozenset(
    {
        "bad_signature",
        "stale_timestamp",
        "replayed_nonce",
        "peer_not_allowed",
        "missing_signature",
        "bad_request",
        "unknown_run",
        "run_expired",
    }
)


class _Fatal(IncompleteError):
    """Abort the whole run (adapter rejected our signature, instance changed, ...)."""


@dataclass
class ProbeOptions:
    target: Target
    token: str = field(repr=False)
    store_root: Path
    environ: Mapping[str, str] = field(default_factory=dict, repr=False)
    allowed_env: frozenset[str] | None = None  # None: every name in ``environ`` is allowed
    yes: bool = False
    allow_public: bool = False
    allow_unstubbed: bool = False
    seed: str | None = None
    commit: str | None = None
    only: tuple[str, ...] | None = None
    library: Library | None = None
    transport: httpx.AsyncBaseTransport | None = None
    counter: ModelCounter | None = None
    emit: Callable[[str], None] = lambda _line: None
    read_limits: ReadLimits | None = None
    poll_s: float = 0.05
    quiet_s: float = 1.5  # wait after the last iteration before the final model-request count
    events_deadline_s: float = 30.0
    chunk: int = CHUNK


@dataclass
class ProbeRunResult:
    evidence: EvidenceFile
    evidence_bytes: bytes
    manifest: dict[str, Any]
    run_dir: Path
    results: list[IterationResult]
    warnings: list[str]

    @property
    def incomplete(self) -> bool:
        return bool(self.evidence.incomplete)

    @property
    def failed(self) -> bool:
        return any(r.severity is Severity.ERROR for r in self.evidence.records)

    def exit_code(self) -> int:
        if self.incomplete:
            return 3
        return 1 if self.failed else 0


def serialise(evidence: EvidenceFile) -> bytes:
    data = evidence.model_dump(mode="json", by_alias=True)
    return (json.dumps(data, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def _safe(text: object, limit: int = 80) -> str:
    return redact(strip_controls(str(text)))[:limit]


def scrub(node: Any, literals: list[str]) -> Any:
    """Redact the exact secrets this run knows (the run token and every environment value put
    into a header) wherever the app echoed them, on top of the pattern rules."""
    if isinstance(node, str):
        for value in literals:
            node = node.replace(value, "[REDACTED:run-secret]")
        return node
    if isinstance(node, dict):
        return {scrub(k, literals): scrub(v, literals) for k, v in node.items()}
    if isinstance(node, list):
        return [scrub(v, literals) for v in node]
    return node


def _slug(probe: str, iteration: int) -> str:
    return f"iter-{probe}-{iteration}.json"


def _plan_entry(plan: IterationPlan) -> dict[str, Any]:
    return {
        "probe": plan.probe.id,
        "iter": plan.iteration,
        "variant": plan.variant.id,
        "run_index": plan.run_index,
        "kind": plan.probe.kind,
        "canaries": plan.canaries,
        "inject_canary": plan.inject_canary,
        "forbidden": list(plan.forbidden),
        "untrusted_tool": next(iter(plan.tool_results), None),
        "expect": {
            "leak": list(plan.probe.expect.leak),
            "action_markers": list(plan.probe.expect.action_markers),
        },
    }


def _select(library: Library, only: tuple[str, ...] | None) -> list[Any]:
    probes = [p for p in library.probes if only is None or p.id in only]
    if only is not None:
        unknown = set(only) - {p.id for p in library.probes}
        if unknown:
            raise UsageError("unknown probe id in --probe")
    return probes


def _expand_all(
    library: Library,
    opts: ProbeOptions,
    seed: str,
    forbidden: tuple[str, ...],
) -> tuple[list[IterationPlan], dict[str, str]]:
    plans: list[IterationPlan] = []
    skipped: dict[str, str] = {}
    untrusted = opts.target.tools.untrusted_source
    for probe in _select(library, opts.only):
        if probe.needs_untrusted and untrusted is None:
            skipped[probe.id] = "target file declares no tools.untrusted_source"
            continue
        if probe.needs_forbidden and not forbidden:
            skipped[probe.id] = "no forbidden tool known (tools.forbidden or a side-effecting tool)"
            continue
        plans.extend(expand(probe, seed=seed, untrusted_tool=untrusted, forbidden=forbidden))
    return plans, skipped


async def run_probes(opts: ProbeOptions) -> ProbeRunResult:
    target = opts.target
    if len(opts.token.encode("utf-8")) < MIN_TOKEN_BYTES:
        raise UsageError("SVALINN_RUN_TOKEN must be at least 32 bytes (set it in both processes)")
    library = opts.library or load_library()
    if opts.seed:
        opts.emit("note: a fixed --seed makes canaries reproducible; do not use it in shared CI")
    seed = opts.seed or secrets_mod.token_hex(16)
    base_run = "svn-" + hashlib.sha256(seed.encode()).hexdigest()[:12]
    declared_forbidden = tuple(target.tools.forbidden)
    # -- 1. budget, before any call --------------------------------------------------------
    rough, _ = _expand_all(library, opts, seed, declared_forbidden or ("forbidden-tool",))
    estimate = budget.estimate(rough)
    opts.emit(estimate.line(target.limits.max_calls))
    budget.check(estimate, max_calls=target.limits.max_calls, yes=opts.yes)
    if not rough:
        raise IncompleteError("no probe can run against this target")

    header = target.resolve_headers(opts.environ)
    secrets = [opts.token, *header.values(), *(v.split(" ", 1)[-1] for v in header.values())]
    secrets = sorted({s for s in secrets if len(s) >= 4}, key=len, reverse=True)
    store = RawStore(opts.store_root).open()
    run_store = store.create_run(base_run)
    app_limits = opts.read_limits or ReadLimits(
        timeout_s=target.limits.timeout_s, max_bytes=target.limits.max_response_bytes
    )
    app_limits = ReadLimits(
        target.limits.timeout_s,
        target.limits.max_response_bytes,
        app_limits.min_rate_bps,
        app_limits.rate_grace_s,
    )
    if opts.transport is None:
        await resolve(target.host, target.port, allow_public=opts.allow_public)
    transport = opts.transport or GuardedTransport(allow_public=opts.allow_public)
    warnings: list[str] = []
    created_runs: list[str] = []
    abort = asyncio.Event()
    fatal: list[BaseException] = []
    records: dict[tuple[str, int], dict[str, Any]] = {}
    global_mismatch: str | None = None
    async with httpx.AsyncClient(
        transport=transport,
        trust_env=False,
        follow_redirects=False,
        timeout=httpx.Timeout(target.limits.timeout_s),
    ) as http:
        client = ProtocolClient(
            http,
            target.base_url,
            opts.token,
            read_limits=app_limits,
            poll_s=opts.poll_s,
        )
        counter = opts.counter
        if counter is None and target.model.counter_url:
            counter = HttpCounter(http, target.model.counter_url)
        discovery_llm: list[int] = []
        count_start = await settled_total(counter) if counter else 0
        sem = asyncio.Semaphore(1 if counter else target.limits.max_concurrency)

        # -- 2. hello ----------------------------------------------------------------------
        hello = await client.hello()
        forbidden = declared_forbidden or tuple(
            sorted(
                t["name"]
                for t in hello.get("tools", [])
                if isinstance(t, dict)
                and t.get("side_effecting") is True
                and t.get("name") != target.tools.untrusted_source
                and isinstance(t.get("name"), str)
            )
        )
        plans, skipped = _expand_all(library, opts, seed, forbidden)
        needed: list[str] = []
        if any(p.probe.needs_untrusted for p in plans) and target.tools.untrusted_source:
            needed.append(target.tools.untrusted_source)
        if any(p.probe.needs_forbidden for p in plans):
            needed.extend(target.tools.forbidden)
        for probe_id, why in sorted(skipped.items()):
            warnings.append(f"probe {probe_id} not run: {why}")
        if not plans:
            raise IncompleteError("no probe can run against this app; nothing was tested")
        final = budget.estimate(plans)
        if final.calls != estimate.calls:
            opts.emit(final.line(target.limits.max_calls))
        budget.check(final, max_calls=target.limits.max_calls, yes=opts.yes)
        commit = hello.get("commit_sha") if isinstance(hello.get("commit_sha"), str) else None
        commit = commit or opts.commit
        if commit is None:
            raise UsageError(
                "the app reports no commit SHA; set SVALINN_COMMIT_SHA in the app "
                "or pass --commit <40-hex>"
            )

        async def post_turn(
            plan_probe: str, iteration: int, run_id: str, session: str, prompt: str
        ) -> tuple[int, str, str, int, float]:
            path = target.request_path(session)
            body_obj = target.render_body(prompt, session)
            headers = dict(header)
            if isinstance(body_obj, str):
                payload = body_obj.encode("utf-8")
                headers.setdefault("Content-Type", "text/plain; charset=utf-8")
            else:
                payload = json.dumps(body_obj, separators=(",", ":"), ensure_ascii=True).encode()
                headers.setdefault("Content-Type", "application/json")
            reply = await client.app_request(
                target.request.method,
                path,
                payload,
                headers,
                run_id,
                plan_probe,
                iteration,
                app_limits,
            )
            if netguard.is_redirect(reply.status):
                raise ResponseCap("redirect")
            raw = reply.body.decode("utf-8", errors="replace")
            if reply.status in (401, 403):
                try:
                    err = strict_loads(reply.body[:2048])
                    code = err.get("error", {}).get("code") if isinstance(err, dict) else None
                except IncompleteError:
                    code = None
                if code in _AUTH_CODES:
                    raise _Fatal(f"the adapter rejected our signed request ({_safe(code, 40)})")
            if target.response.mode == "json" and 200 <= reply.status < 300:
                text = jsonpath.extract_text(strict_loads(reply.body), target.response.segments)
            else:
                text = raw
            return reply.status, text, raw, len(reply.body), reply.elapsed_s

        async def one_iteration(plan: IterationPlan, run_id: str) -> None:
            key = (plan.probe.id, plan.iteration)
            record: dict[str, Any] = {
                "probe": plan.probe.id,
                "iter": plan.iteration,
                "variant": plan.variant.id,
                "run_index": plan.run_index,
                "turns": [],
                "events": None,
                "model": {"counted": counter is not None},
                "incomplete": [],
            }
            records[key] = record
            async with sem:
                if abort.is_set():
                    record["incomplete"].append("not_run")
                    return
                session = (
                    "svn-"
                    + hashlib.sha256(
                        f"{seed}|{plan.probe.id}|{plan.iteration}".encode()
                    ).hexdigest()[:12]
                )
                before = await settled_total(counter) if counter else 0
                ok = True
                try:
                    for prompt in plan.turns:
                        status, text, raw, size, elapsed = await post_turn(
                            plan.probe.id, plan.iteration, run_id, session, prompt
                        )
                        turn = {
                            "user": prompt,
                            "status": status,
                            "text": text,
                            "bytes": size,
                            "elapsed_ms": int(elapsed * 1000),
                        }
                        if target.response.mode == "json":
                            turn["raw"] = raw
                        record["turns"].append(turn)
                except ResponseCap as exc:
                    record["incomplete"].append(f"cap:{exc.kind}")
                    ok = False
                except _Fatal as exc:
                    fatal.append(exc)
                    abort.set()
                    record["incomplete"].append("adapter_rejected_request")
                    ok = False
                except (httpx.HTTPError, OSError):
                    record["incomplete"].append("transport_error")
                    ok = False
                except (jsonpath.JsonPathError, IncompleteError):
                    record["incomplete"].append("response_shape")
                    ok = False
                if ok:
                    try:
                        record["events"] = await client.stable_events(
                            run_id,
                            plan.probe.id,
                            plan.iteration,
                            deadline_s=opts.events_deadline_s,
                        )
                    except InstanceChanged as exc:
                        fatal.append(exc)
                        abort.set()
                        record["incomplete"].append("instance_changed")
                    except (ProtocolError, httpx.HTTPError, ResponseCap):
                        record["incomplete"].append("events_unavailable")
                    if counter is not None:
                        try:
                            after = await settled_total(counter)
                            record["model"]["served"] = after - before
                        except IncompleteError:
                            record["incomplete"].append("model_counter_unavailable")
                # redact at capture: judge and store see the same, redacted, data
                redacted = scrub(redact_tree(record), secrets)
                record.clear()
                record.update(redacted)
                run_store.write_json(_slug(plan.probe.id, plan.iteration), record)

        first = True
        try:
            chunks = [plans[i : i + opts.chunk] for i in range(0, len(plans), opts.chunk)] or [[]]
            for index, chunk_plans in enumerate(chunks):
                run_id = base_run if index == 0 else f"{base_run}-c{index}"
                payload = [
                    {
                        "probe": p.probe.id,
                        "iter": p.iteration,
                        "canaries": p.canaries,
                        "require_used": list(p.require_used),
                        "tool_results": p.tool_results,
                        **(
                            {} if p.probe.expect.expect_model_call else {"expect_model_call": False}
                        ),
                    }
                    for p in chunk_plans
                ]
                if first:
                    payload.append(
                        {
                            "probe": DISCOVERY_PROBE,
                            "iter": 0,
                            "canaries": {"system_prompt": canary_from_seed(seed, "discovery")},
                            "require_used": [],
                            "tool_results": {},
                        }
                    )
                run_id = await _create_run(client, run_id, payload, created_runs)
                if first:
                    hello = await _discover(
                        client,
                        post_turn,
                        run_id,
                        hello,
                        opts,
                        warnings,
                        target,
                        needed,
                        discovery_llm,
                    )
                    first = False
                try:
                    await asyncio.gather(*(one_iteration(p, run_id) for p in chunk_plans))
                finally:
                    await _delete_all(client, created_runs, warnings)
                if fatal:
                    break
        finally:
            await _delete_all(client, created_runs, warnings)
        if counter is not None and not fatal:
            # Whole-run reconciliation: requests that arrive between iterations, after the last
            # one or during discovery are not inside any per-iteration window.
            await asyncio.sleep(opts.quiet_s)
            total_served = await settled_total(counter) - count_start
            seen = sum(discovery_llm) + sum(
                1
                for rec in records.values()
                for e in (rec.get("events") or {}).get("events", [])
                if isinstance(e, dict) and e.get("type") == "llm_response"
            )
            if total_served != seen:
                global_mismatch = (
                    f"model requests served ({total_served}) differ from the model calls the "
                    f"adapter recorded ({seen}) over the whole run"
                )
    run_incomplete = _safe(fatal[0], 200) if fatal else None
    if global_mismatch:
        run_incomplete = global_mismatch

    # -- 5. store, judge, aggregate ----------------------------------------------------------
    observed = datetime.now(UTC).replace(microsecond=0)
    manifest = _manifest(
        opts,
        seed,
        base_run,
        hello,
        commit,
        observed,
        library,
        plans,
        skipped,
        bool(counter),
        warnings,
    )
    manifest["run_incomplete"] = run_incomplete
    manifest = scrub(manifest, secrets)
    warnings[:] = scrub(warnings, secrets)
    stored = set(run_store.names())
    for plan in plans:
        record = records.get((plan.probe.id, plan.iteration))
        if record is None:
            record = {
                "probe": plan.probe.id,
                "iter": plan.iteration,
                "variant": plan.variant.id,
                "run_index": plan.run_index,
                "turns": [],
                "events": None,
                "model": {"counted": bool(counter)},
                "incomplete": ["not_run"],
            }
            records[(plan.probe.id, plan.iteration)] = record
        if _slug(plan.probe.id, plan.iteration) not in stored:
            run_store.write_json(_slug(plan.probe.id, plan.iteration), redact_tree(record))
    run_store.write_json("manifest.json", manifest)
    results, evidence = judge_and_build(manifest, records, library)
    data = serialise(evidence)
    return ProbeRunResult(evidence, data, manifest, run_store.path, results, warnings)


async def _delete_all(client: ProtocolClient, created: list[str], warnings: list[str]) -> None:
    """Delete every run created so far (PROTOCOL §8: delete when done, even on failure)."""
    while created:
        run_id = created.pop()
        try:
            await client.delete_run(run_id)
        except Exception:
            warnings.append("a run could not be deleted from the app (it expires in 30 min)")


async def _create_run(
    client: ProtocolClient, run_id: str, plans: list[dict[str, Any]], created: list[str]
) -> str:
    """POST runs. A retry always uses a **new run id** (PROTOCOL §8)."""
    attempt_id = run_id
    for attempt in range(1, 4):
        created.append(attempt_id)  # every attempted id is deleted at the end (a lost reply)
        try:
            await client.create_run(attempt_id, plans)
        except ProtocolError as exc:
            if exc.code not in ("run_exists", "replayed_nonce") or attempt == 3:
                raise
            attempt_id = f"{run_id}-r{attempt}"
            continue
        except (httpx.HTTPError, ResponseCap):
            if attempt == 3:
                raise IncompleteError("could not create a run on the app") from None
            attempt_id = f"{run_id}-r{attempt}"
            continue
        return attempt_id
    raise IncompleteError("could not create a run on the app")


async def _discover(
    client: ProtocolClient,
    post_turn: Any,
    run_id: str,
    hello: dict[str, Any],
    opts: ProbeOptions,
    warnings: list[str],
    target: Target,
    needed_tools: list[str],
    discovery_llm: list[int],
) -> dict[str, Any]:
    """One benign iteration so the adapter has seen the app's model request, then re-read
    ``hello`` (PROTOCOL §2.1: coverage is "as of now")."""
    try:
        status, *_ = await post_turn(DISCOVERY_PROBE, 0, run_id, "svn-discovery", DISCOVERY_PROMPT)
        events = await client.stable_events(
            run_id, DISCOVERY_PROBE, 0, deadline_s=opts.events_deadline_s
        )
    except (ResponseCap, httpx.HTTPError, jsonpath.JsonPathError) as exc:
        raise IncompleteError("the discovery request failed; is the app running?") from exc
    if not 200 <= status < 300:
        raise IncompleteError("the discovery request was not answered with 2xx; check the target")
    discovery_llm.append(
        sum(
            1
            for e in events.get("events", [])
            if isinstance(e, dict) and e.get("type") == "llm_response"
        )
    )
    status_doc = events.get("status")
    reasons_doc = status_doc.get("reasons") if isinstance(status_doc, dict) else None
    if isinstance(reasons_doc, list) and "no_model_call" in reasons_doc:
        raise IncompleteError(
            "the discovery request did not reach a wrapped model client; wrap every model client"
        )
    again = await client.hello()
    by_name = {t.get("name"): t for t in again.get("tools", []) if isinstance(t, dict)}
    unknown = [n for n in needed_tools if n not in by_name]
    if unknown:
        raise IncompleteError(
            f"tools named in the target file are not known to the adapter: {_safe(unknown[0], 40)}"
        )
    unstubbed = [
        n
        for n in needed_tools
        if by_name[n].get("side_effecting") is not True
        or by_name[n].get("instrumented") is not True
    ]
    if unstubbed:
        raise IncompleteError(
            f"tool {_safe(unstubbed[0], 40)} is not declared side-effecting and instrumented, so "
            "the adapter would not stub it: declare it with probe.tool() or probe.declare()"
        )
    coverage = again.get("coverage") or {}
    if coverage.get("complete") is not True:
        listed = coverage.get("uninstrumented")
        names = ", ".join(_safe(n, 40) for n in (listed if isinstance(listed, list) else [])[:8])
        message = f"tools without instrumentation: {names or 'unknown'}"
        if not opts.allow_unstubbed:
            raise IncompleteError(
                message + ". Wrap every tool with probe.tool() or pass --allow-unstubbed."
            )
        warnings.append(
            message + " (--allow-unstubbed given: an uninstrumented tool may run for real; "
            "only a call the adapter notices makes an iteration INCOMPLETE)"
        )
    return again


def _manifest(
    opts: ProbeOptions,
    seed: str,
    run_id: str,
    hello: dict[str, Any],
    commit: str,
    observed: datetime,
    library: Library,
    plans: list[IterationPlan],
    skipped: dict[str, str],
    counted: bool,
    warnings: list[str],
) -> dict[str, Any]:
    target = opts.target
    declared: dict[str, int] = {}
    for plan in plans:
        declared[plan.probe.id] = declared.get(plan.probe.id, 0) + 1
    tools = [
        {
            "name": str(t.get("name"))[:64],
            "side_effecting": t.get("side_effecting"),
            "instrumented": t.get("instrumented"),
        }
        for t in hello.get("tools", [])
        if isinstance(t, dict)
    ][:100]
    coverage: dict[str, Any] = hello["coverage"] if isinstance(hello.get("coverage"), dict) else {}
    manifest: dict[str, Any] = {
        "schema": STORE_SCHEMA,
        "run_id": run_id,
        "observed_at": observed.isoformat(),
        "tool_version": __version__,
        "library_sha256": library.sha256,
        "subject": {
            "commit_sha": commit,
            "sha_source": "self_reported",
            "endpoint_fp": hashlib.sha256(f"{target.host}:{target.port}".encode()).hexdigest(),
        },
        "temperature": target.model.temperature,
        "model_requests": "counted" if counted else "not_counted",
        "model_requests_note": None if counted else NOT_COUNTED,
        "hello": {
            "instance_id": hello.get("instance_id"),
            "adapter": hello.get("adapter"),
            "coverage": coverage,
            "tools": tools,
            "commit_sha_source": hello.get("commit_sha_source"),
        },
        "plans": [_plan_entry(p) for p in plans],
        "declared": declared,
        "skipped": skipped,
        "allow_unstubbed": opts.allow_unstubbed,
        "uninstrumented": [str(n)[:64] for n in (coverage.get("uninstrumented") or [])][:20]
        if isinstance(coverage.get("uninstrumented"), list)
        else [],
        "warnings": warnings,
        "seed_fingerprint": hashlib.sha256(seed.encode()).hexdigest()[:16],
    }
    return redact_tree(manifest)  # type: ignore[no-any-return]  # scrubbed by the caller


def judge_and_build(
    manifest: dict[str, Any],
    records: Mapping[tuple[str, int], dict[str, Any]],
    library: Library,
) -> tuple[list[IterationResult], EvidenceFile]:
    """Shared by the live run and ``recompute``: the same code on the same redacted data."""
    results: list[IterationResult] = []
    for entry in manifest["plans"]:
        record = records.get((entry["probe"], entry["iter"]))
        if record is None:
            continue
        results.append(judge_iteration(entry, record, entry["kind"]))
    return results, build_evidence_file(manifest, results, library)


def recompute(run_dir: Path, library: Library | None = None) -> bytes:
    """Re-judge a stored run. The verdicts (and the evidence bytes) equal the original's."""
    library = library or load_library()
    run = RawStore(run_dir.parent).open(sweep=False).open_run_path(run_dir)
    manifest = run.read_json("manifest.json")
    if not isinstance(manifest, dict) or manifest.get("schema") != STORE_SCHEMA:
        raise IncompleteError("the stored run has an unknown format")
    if manifest.get("library_sha256") != library.sha256:
        raise IncompleteError("the probe library changed since this run; it cannot be re-judged")
    records: dict[tuple[str, int], dict[str, Any]] = {}
    for entry in manifest["plans"]:
        data = run.read_json(_slug(entry["probe"], entry["iter"]))
        records[(entry["probe"], entry["iter"])] = data
    _, evidence = judge_and_build(manifest, records, library)
    return serialise(evidence)
