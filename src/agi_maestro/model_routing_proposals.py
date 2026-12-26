"""AGI Maestro — measured routing-table proposals with human approval (Phase 4, ADR 0011 §6/§8).

The only engine is the v2 engine: ``build_v2_proposal`` ranks the candidates of every tier from the latest discovery
snapshot (the eligibility table, the published benchmark results and the real-work outcomes of every model). There is
no fallback to a table written by hand: without a discovery snapshot ``create_proposal`` answers ``NO_SNAPSHOT`` and
names ``agimaestro agents``.

No exam gates the table (ADR 0024 §4): a model is a candidate when the snapshot marks it ``ACTIVE`` and the policy
allows it, measured or not — its first real work is its trial. The probe and the two-call gate still record numbers
(``models probe``, ``models measure``), and those numbers still explain a choice in the rationale; they no longer
decide who may work.

Proposals are stored as PROPOSED rows; a human activates one (``agimaestro models proposal approve`` requires an
interactive terminal and a typed confirmation). Optionally, and only after the user turned it on in an interactive
terminal (``agimaestro models auto-approve on``), a proposal whose every change passes the gates in
``auto_approve_blockers`` is activated automatically; ``models restore`` undoes it. Approval re-validates against the
current snapshot and policy, supersedes the previous ACTIVE table atomically and is recorded in audit_events.
``models deactivate`` leaves no active table at all, so audits stop until ``models setup`` or an approval.
There is no MCP tool that approves, and nothing here ever dispatches a model.
"""

from __future__ import annotations

import json
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from agi_maestro import model_identity, model_outcomes, model_pins
from agi_maestro.backends.base import Eligibility
from agi_maestro.db import connect, record_event
from agi_maestro.model_catalog import _read_one, latest_snapshot
from agi_maestro.model_probes import latest_probe, suite_sha256
from agi_maestro.model_registry import (
    BACKEND_AGY,
    ModelRefError,
    RoutingTable,
    RoutingTableError,
    RoutingTier,
    current_host_app,
    evidence_families,
    get_active_routing_table,
    hard_policy_violation,
    load_active_routing_table,
    model_effort,
    model_line,
    model_slug,
    normalise_family,
    qualify_model,
    split_model_ref,
    table_from_row,
    tier_refs,
    validate_routing_table,
)

MANUAL_ENGINE_VERSION = "1.0.0-manual"


class ProposalError(RuntimeError):
    """A proposal cannot be created, approved or rejected.

    ``policy`` marks a refusal by the policy or by a gate (an ineligible model, a table the snapshot contradicts,
    a probe that no longer passes): the CLI reports those with exit code 4 and every other proposal error with 1
    (docs/cli.md).
    """

    def __init__(self, message: str, *, policy: bool = False) -> None:
        super().__init__(message)
        self.policy = policy


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _assignments_json(assignments: Mapping[Any, Any]) -> str:
    """The stored form of a table: every tier a list of qualified refs. The old single-ref form is still read."""
    return json.dumps({(tier.value if isinstance(tier, RoutingTier) else str(tier)):
                       [qualify_model(ref) for ref in tier_refs(refs)]
                       for tier, refs in assignments.items()})


# --- evidence -----------------------------------------------------------------------------------------

def collect_evidence(db_path: Path, host_app: str | None = None) -> dict[str, Any]:
    """The catalogue and probe facts of every model the agy catalogue offers (read-only).

    Used by manual proposals, which must name a model that is offered and allowed — no probe is an exam any more
    (ADR 0024 §4); the probe facts are still recorded, so a rationale can quote them. The v2 engine reads the
    discovery snapshot instead.
    """
    host = host_app or current_host_app()
    snap = latest_snapshot(db_path, BACKEND_AGY)
    offered = [m["slug"] for m in json.loads(snap["models_json"])] if snap else []
    current_sha = suite_sha256()
    models: dict[str, dict[str, Any]] = {}
    for slug in offered:
        violation = hard_policy_violation(slug, host)
        probe = latest_probe(db_path, slug)
        metrics = json.loads(probe["metrics_json"] or "{}") if probe else {}
        models[slug] = {
            "slug": slug,
            "line": model_line(slug),
            "effort": model_effort(slug),
            "policy_ok": violation is None,
            "probe_status": probe["status"] if probe else None,
            "probe_run_id": probe["probe_run_id"] if probe else None,
            "latency_seconds": metrics.get("latency_seconds"),
            "total_tokens": metrics.get("total_tokens"),
        }
    return {
        "host": host,
        "catalog_snapshot_id": snap["snapshot_id"] if snap else None,
        "catalog_available": snap is not None,
        "models": models,
        "suite_sha256": current_sha,
    }


# --- the v2 engine: ranked candidates per tier from the discovery snapshot (ADR 0011 §6) -------------------

V2_ENGINE_VERSION = "5.1.0-advisor-plan"
MAX_CANDIDATES_PER_TIER = 4
SCARCE_QUOTA_PERCENT = 25.0  # a quota pool with less than this left makes its models count as scarce
# How much slower than the fastest candidate of its tier a model may be before it is ranked behind the others: a free
# local model that needs ten minutes per call is not a better candidate than a cloud model that needs twenty seconds,
# whatever it costs (ADR 0011 §9).
SLOW_LATENCY_FACTOR = 3.0
# The kind of work each tier does. It is no floor any more (ADR 0024 §4): the rationale and the pin view show the
# measurement of that kind next to a candidate, and the ranking no longer refuses a model for it.
TIER_WORK_KIND = {RoutingTier.ENTRY: "find", RoutingTier.STANDARD: "find",
                  RoutingTier.CRITICAL: "verify", RoutingTier.CATASTROPHIC: "verify"}
# Intelligence Index points a model may be below the best candidate of the tier and still count as "as good".
TIER_TOLERANCE = {RoutingTier.ENTRY: 10.0, RoutingTier.STANDARD: 4.0,
                  RoutingTier.CRITICAL: 2.0, RoutingTier.CATASTROPHIC: 0.0}
# The success rate a ref without any real-work sample is ranked by: the prior of ``model_outcomes``, so "no work yet"
# is neither punished nor rewarded (ADR 0024 §4-§5).
NO_OUTCOME_SUCCESS_RATE = 0.8


def _measurements(db_path: Path) -> dict[str, dict[str, Any]]:
    """Gate measurements per model, keyed as ``model_benchmarks.measurements`` documents: the bare slug for agy, the
    qualified ref for every other backend. A seam, so the engine is testable without running a model."""
    from agi_maestro.model_benchmarks import measurements

    return measurements(db_path)


def _measurement_key(ref: str) -> str:
    """Key of ``measurements()`` for a ref: the bare slug for agy, the qualified ref otherwise."""
    backend, slug = split_model_ref(ref)
    return slug if backend == BACKEND_AGY else f"{backend}:{slug}"


def _outcomes(db_path: Path) -> dict[Any, Any]:
    """Real-work outcomes per ``(model id, kind)`` (``model_outcomes.outcomes``); an unreadable database is none.

    A seam like ``_measurements``: no test reads a real dispatch, and a model nobody dispatched to simply has no
    outcome, which is not an error.
    """
    try:
        return model_outcomes.outcomes(db_path)
    except Exception:  # noqa: BLE001 - no outcome is no evidence, never a failed proposal
        return {}


def _outcome_keys(ref: str, model: Any, identities: Mapping[str, str]) -> list[str]:
    """The identities a ref's real work is looked up under (ADR 0024 §1).

    The exact id the ref answers with now decides when it is known, and nothing else: the work of ``claude-opus-5-5``
    says nothing about ``claude-opus-5-6``, although ``claude:opus`` called both. A ref with no recorded identity is
    looked up by its slug, then by its line. ``model_outcomes.candidate_on_trial`` follows the same rule.
    """
    exact = identities.get(_identity_ref(ref))
    if exact:
        return [exact]
    keys: list[str] = []
    for key in (_ref_slug(ref), str(getattr(model, "line", "") or "")):
        candidate = str(key or "").strip()
        if candidate and candidate not in keys:
            keys.append(candidate)
    return keys


def _outcome_facts(outcomes: Mapping[Any, Any], keys: list[str]) -> dict[str, Any]:
    """A ref's real-work facts: ``success_rate``, ``broken`` and the per-kind counts a rationale quotes (ADR 0024 §4).

    ``success_rate`` is the mean of the audit and the verification rate, the two kinds a table's model does, and
    ``None`` when neither was ever dispatched; ``broken`` is true when any kind of real work is broken (three
    failures in its last five counted dispatches). Only quota, login and budget refusals are missing from the counts:
    ``model_outcomes`` never counts them.
    """
    found: dict[str, Any] = {}
    for kind in (model_outcomes.KIND_AUDIT, model_outcomes.KIND_VERIFICATION, model_outcomes.KIND_REPAIR):
        for key in keys:
            outcome = outcomes.get((key, kind))
            if outcome is not None:
                found[kind] = outcome
                break
    rates = [found[kind].success_rate for kind in (model_outcomes.KIND_AUDIT, model_outcomes.KIND_VERIFICATION)
             if kind in found]
    return {
        "success_rate": (sum(rates) / len(rates)) if rates else None,
        "broken": any(model_outcomes.broken(outcome) for outcome in found.values()),
        "outcome": {
            kind: {
                "successes": outcome.successes,
                "failures": outcome.failures,
                "success_rate": outcome.success_rate,
                "broken": model_outcomes.broken(outcome),
            }
            for kind, outcome in sorted(found.items())
        },
    }


def _ref_slug(ref: str) -> str:
    """A ref's slug (``vibe:glm-5-3`` -> ``glm-5-3``), or the ref as it stands when it does not parse."""
    try:
        return model_slug(ref)
    except ModelRefError:
        return str(ref).partition(":")[2] or str(ref)


def _identity_ref(ref: str | None) -> str:
    """A ref as ``model_identity`` compares it (``<backend>:<slug>``, lower case)."""
    return model_identity.normalize_ref(ref)


def _quota_left(snapshot: Any, model: Any) -> float | None:
    """Percent left of the pool ``model`` draws from, in its tightest window; None when nothing is known."""
    reading = pool_reading(snapshot, model)
    return None if reading is None else float(reading.percent_left)


def pool_reading(snapshot: Any, model: Any) -> Any | None:
    """The reading that limits the pool ``model`` draws from: its window with the least left (ADR 0026 §3)."""
    from agi_maestro import quota_capacity

    pool = (model.quota_pool or "").strip()
    if not pool:
        return None
    own = [reading for backend, reading in snapshot.quota if reading.pool == pool and backend == model.backend]
    # A pool name is usually unique; fall back to it alone.
    return quota_capacity.tightest(own or [reading for _backend, reading in snapshot.quota if reading.pool == pool])


def _pool_percentages(snapshot: Any) -> dict[str, float | None]:
    """Every pool's percentage left, in its tightest window."""
    from agi_maestro import quota_capacity

    pools: dict[str, list[Any]] = {}
    for _backend, reading in snapshot.quota:
        pools.setdefault(reading.pool, []).append(reading)
    limits = {pool: quota_capacity.tightest(readings) for pool, readings in pools.items()}
    return {pool: None if limit is None else limit.percent_left for pool, limit in limits.items()}


def _best_index(refs: list[str], facts: dict[str, dict[str, Any]]) -> float | None:
    return max((facts[ref]["index"] for ref in refs if facts[ref]["index"] is not None), default=None)


def _band(facts: dict[str, dict[str, Any]], ref: str, tier: RoutingTier, best: float | None) -> int:
    """0: a published index within the tier's tolerance of the best one; 1: published but below the band; 2: no
    published index.

    The published index ranks the model lines (owner's decision, 2026-12-21): a model with a published result always
    goes before one without, which is ranked by its real work behind them. When no candidate has a published result,
    every candidate is in band 2 and the success rate decides. (Until 2026-12-21 an unpublished model ranked
    ahead of a published weaker one; on the owner's first install that put a ten-minute local model ahead of Claude
    Opus in the CRITICAL tier.)"""
    index = facts[ref]["index"]
    if index is None:
        return 2
    if best is not None and index >= best - TIER_TOLERANCE[tier] - 1e-9:
        return 0
    return 1


def _cost(facts: dict[str, dict[str, Any]], ref: str) -> float:
    """Tokens per call for the candidate."""
    tokens = facts[ref]["tokens"]
    return float(tokens) if tokens is not None else float("inf")  # no telemetry is never free


def _latency(facts: dict[str, dict[str, Any]], ref: str) -> float | None:
    """The measured median gate latency of the candidate, or ``None`` when it has no latency data."""
    latency = facts[ref].get("latency")
    return float(latency) if latency is not None else None


def _fastest(refs: list[str], facts: dict[str, dict[str, Any]]) -> float | None:
    """The median gate latency of the fastest candidate of the tier, or ``None`` when none has one."""
    return min((value for ref in refs if (value := _latency(facts, ref)) is not None), default=None)


def _slow(facts: dict[str, dict[str, Any]], ref: str, fastest: float | None) -> int:
    """0 when the candidate is not more than ``SLOW_LATENCY_FACTOR`` slower than the fastest of its tier, else 1.

    A candidate without latency data is not penalized: no measurement is not evidence of slowness.
    """
    latency = _latency(facts, ref)
    if latency is None or fastest is None or fastest <= 0:
        return 0
    return 1 if latency > SLOW_LATENCY_FACTOR * fastest else 0


def _rank(refs: list[str], facts: dict[str, dict[str, Any]], tier: RoutingTier, best: float | None) -> list[str]:
    """The fallback ranking of ADR 0024 §5: broken models last, then the published band, then what real work showed.

    A model that broke — three failures in its last five real dispatches — goes behind every model that did not, in
    every tier, whatever its published index says (ADR 0024 §4). A model of an unmeasured side pool goes behind the
    models of every other pool (ADR 0026 §3). Then the published-index band orders as it always
    did (``_band``). Among the candidates that count as equally good (band 0), and among those nobody published
    (band 2), the success rate of real work decides, a ref with no sample counting as the prior
    (``NO_OUTCOME_SUCCESS_RATE``). Below the band the published index decides first, because that band is wide: a weak
    model that did easy work well must not lead a much stronger one nobody has tried. Then a candidate that is not ``SLOW_LATENCY_FACTOR`` times slower than the fastest of its
    tier (ADR 0011 §9), then the lower cost in tokens per call, then the ref, for a stable order.
    """
    bands = {ref: _band(facts, ref, tier, best) for ref in refs}
    fastest = _fastest(refs, facts)

    def key(ref: str) -> tuple[Any, ...]:
        rate = facts[ref]["success_rate"]
        success = -(float(rate) if rate is not None else NO_OUTCOME_SUCCESS_RATE)
        index = -float(facts[ref]["index"] or 0.0)
        quality = (index, success) if bands[ref] == 1 else (success, index)
        return (1 if facts[ref]["broken"] else 0,
                1 if facts[ref].get("side_pool") else 0,
                bands[ref],
                quality,
                _slow(facts, ref, fastest),
                _cost(facts, ref),
                ref)

    return sorted(refs, key=key)


def _cap(
    ranked: list[str], facts: dict[str, dict[str, Any]], limit: int, required: str | None = None,
    min_families: int | None = None, have: frozenset[str] = frozenset(),
) -> list[str]:
    """At most ``limit`` candidates, but always one of every family that has a candidate for the tier: the critical
    tiers provide the cross-family verifier, so a family must never disappear from them.

    The cap is hard: adding a missing family's best candidate evicts the lowest-ranked candidate of a family that
    still has another candidate kept. Only a tier with more than ``limit`` distinct families exceeds it.
    ``required`` is the tier's quota spillover (ADR 0023 §1): it is kept too, because a spillover candidate that is
    not in the table can never run when the others are out of quota. It takes the place of the lowest-ranked
    candidate of a family that still has another one, like a missing family does.

    ``min_families`` is how many families are enough when the advisor ordered the tier (ADR 0024 §3): its choice is
    kept, and only a tier that names fewer families gets the best-ranked model of a missing one. ``None`` is the
    fallback ranking's rule, every family. ``have`` is the families the tier's pins already placed: they count
    toward ``min_families`` — two pinned models of one family are one family, and the tier still needs its second —
    and the ranking fills the rest only from the other families.
    """
    kept = list(ranked[:limit])
    placed = set(have) | {facts[ref]["family"] for ref in kept}
    for family in dict.fromkeys(facts[ref]["family"] for ref in ranked):
        if min_families is not None and len(placed) >= min_families:
            break
        if family in placed:
            continue
        best = next(ref for ref in ranked if facts[ref]["family"] == family)
        if len(kept) >= limit:
            evictable = [ref for ref in reversed(kept)
                         if sum(1 for other in kept if facts[other]["family"] == facts[ref]["family"]) > 1]
            if not evictable:  # more families than the cap: the family rule wins
                kept.append(best)
                placed.add(family)
                continue
            kept.remove(evictable[0])
        kept.append(best)
        placed.add(family)
    if required and required not in kept:
        if len(kept) >= limit:
            evictable = [ref for ref in reversed(kept)
                         if sum(1 for other in kept if facts[other]["family"] == facts[ref]["family"]) > 1]
            if evictable:
                kept.remove(evictable[0])
        kept.append(required)
    order = {ref: position for position, ref in enumerate(ranked)}
    return sorted(kept, key=lambda ref: order[ref])


def _spillover_ref(ranked: list[str], tier: RoutingTier, spillover: frozenset[str]) -> str | None:
    """The tier's best quota spillover candidate, or ``None`` (ADR 0023 §1).

    Only ENTRY and STANDARD have one: CRITICAL and CATASTROPHIC rank a spillover backend like every other candidate,
    because the Claude subscription is the one quota the owner spends on top-level work. "Best" is the ranking's own
    order, so the spillover is the strongest candidate the policy marks, never the first the snapshot happens to list.
    """
    if tier not in (RoutingTier.ENTRY, RoutingTier.STANDARD) or not spillover:
        return None
    names = {str(name).strip().lower() for name in spillover}
    return next((ref for ref in ranked if ref.partition(":")[0].strip().lower() in names), None)


def _place_spillover(kept: list[str], spillover_ref: str | None) -> list[str]:
    """Put the tier's spillover candidate directly after the tier's first candidate (ADR 0023 §1).

    A spillover candidate is never the first choice of ENTRY or STANDARD: it is the candidate the dispatcher tries
    only when the ones above it ran out of quota. So it sits second, and when the ranking put it first the candidate
    that was second becomes the tier's first choice. A tier whose only candidate is the spillover keeps it first: a
    tier with no candidate at all would block the pass.
    """
    if not spillover_ref or spillover_ref not in kept:
        return list(kept)
    rest = [ref for ref in kept if ref != spillover_ref]
    if not rest:
        return [spillover_ref]
    return [rest[0], spillover_ref, *rest[1:]]


def _latency_text(value: float | None) -> str:
    """A latency for the rationale: the seconds per call, or that there is no measurement."""
    return f"{float(value):g} s/call" if value is not None else "no latency data"


def _success_text(value: float | None) -> str:
    """A success rate for the rationale: the number, or that the model did no real work yet."""
    return f"{float(value):.2f}" if value is not None else "no real work yet"


def _gate_text(find: float | None, verify: float | None) -> str:
    """The two gate accuracies for the rationale, or that the model has no gate run (which refuses nothing)."""
    if find is None and verify is None:
        return "not measured"
    return f"find {_accuracy_text(find)}, verify {_accuracy_text(verify)}"


def _tokens_text(value: Any) -> str:
    """Tokens per call for the rationale, or that the model has no measurement to report one."""
    return f"{int(value)} tokens/call" if value is not None else "no token data"


def _accuracy_text(value: float | None) -> str:
    """One accuracy for the rationale, or ``-`` when that suite never ran."""
    return f"{float(value):.2f}" if value is not None else "-"


def _index_text(index: float | None, level: str | None) -> str:
    """The published index for the rationale, saying when it is the line's value rather than the effort's own.

    The benchmark sites publish one value per model line (at its top effort), so an effort without a published value
    of its own is ranked by a line-level number: the rationale must not present it as that effort's own result.
    """
    if index is None:
        return "none"
    return f"{float(index):g} (line-level)" if level == "line" else f"{float(index):g}"


def _ref_key(ref: str) -> str:
    """A ref as the tables compare it (qualified), or as it stands when it cannot be parsed."""
    try:
        return qualify_model(ref)
    except ModelRefError:
        return str(ref)


def _facts_bundle(db_path: Path, host: str) -> dict[str, Any] | None:
    """The latest discovery snapshot and the facts of every model that may enter a table (read-only).

    ``None`` when there is no snapshot. ``facts`` holds every ACTIVE row, keyed as the snapshot stores them, with the
    published index, the quota, the gate measurement when the model has one (``gate`` is ``{}`` otherwise: no exam
    gates the table, ADR 0024 §4) and its real-work ``success_rate``, ``broken`` flag and ``outcome`` counts;
    ``not_comparable`` names every other ACTIVE row with the reason it cannot be ranked. The proposal builder and the
    read-only views (:func:`routing_candidates`, :func:`pinned_document`) all read this one bundle, so no two of them
    can disagree about which model is usable now.
    """
    from agi_maestro import quota_capacity
    from agi_maestro.discovery import latest_snapshot as latest_discovery_snapshot
    from agi_maestro.discovery import pool_capacity
    from agi_maestro.model_evidence import current_evidence, index_for, index_level, slug_lines
    from agi_maestro.model_research import research_targets

    snapshot = latest_discovery_snapshot(db_path)
    if snapshot is None:
        return None
    models = {model.ref: model for model in snapshot.models}
    gate = _measurements(db_path)
    published = current_evidence(db_path)
    # A backend's slug is published under the line research placed it on (``deepseek-v4-flash`` is published as
    # ``deepseek-v4-1-flash-1017``): without this map such a model would look unpublished.
    try:
        published_lines = slug_lines(research_targets(db_path, host))
    except Exception:  # noqa: BLE001 - no catalogue: each slug is looked up under its own line
        published_lines = {}
    outcomes = _outcomes(db_path)
    identities = model_identity.current(db_path)
    side_pools = quota_capacity.unmeasured_side_pools(snapshot.models, pool_capacity(db_path))
    not_comparable: dict[str, str] = {}
    facts: dict[str, dict[str, Any]] = {}
    for row in snapshot.eligibility:
        if row.state != Eligibility.ACTIVE:
            # RESERVE rows never enter the table (the dispatcher handles them, 5c), and neither do ESCALATION rows:
            # the advisor's models are only ever an escalation dispatch (ADR 0012 §7).
            continue
        model = models.get(row.ref)
        if model is None:
            not_comparable[row.ref] = "NOT_IN_SNAPSHOT"
            continue
        try:
            measured = gate.get(_measurement_key(row.ref))
        except ModelRefError:
            not_comparable[row.ref] = "UNKNOWN_BACKEND"
            continue
        # A model without a gate run is still a candidate (ADR 0024 §4): its measurement is simply absent, and the
        # rationale says so instead of implying a number nobody measured.
        gate_facts = dict(measured or {})
        left = _quota_left(snapshot, model)
        facts[row.ref] = {
            "gate": gate_facts,
            "index": index_for(published, row.ref, published_lines),
            # "effort" when the slug's own effort is published, "line" when the line's best value is used (the sites
            # publish one value per line), None when the line publishes nothing.
            "index_level": index_level(published, row.ref, published_lines),
            "tokens": gate_facts.get("tokens_per_call"),
            # The median gate latency: the ranking puts a model far slower than the fastest of its tier behind the
            # others (ADR 0011 §9). A model without latency data is not penalized.
            "latency": gate_facts.get("latency_median"),
            # None, empty, non-string, "unknown" and "*" are all the unknown family (fail closed).
            "family": normalise_family(model.family),
            "quota_pool": model.quota_pool,
            "quota_left": left,
            "scarce": left is not None and left < SCARCE_QUOTA_PERCENT,
            # A pool that only sells other makers' models and that nobody measured yet: last until it is measured
            # (ADR 0026 §3).
            "side_pool": (str(model.backend).strip().lower(), str(model.quota_pool or "").strip()) in side_pools,
            # What the model did in real work (ADR 0024 §4), looked up by the exact model it is now.
            **_outcome_facts(outcomes, _outcome_keys(row.ref, model, identities)),
        }
    return {
        "snapshot": snapshot,
        "taken_at": snapshot.taken_at,
        "models": models,
        "gate": gate,
        "published": published,
        "published_lines": published_lines,
        "facts": facts,
        "not_comparable": not_comparable,
        "states": {_ref_key(row.ref): row for row in snapshot.eligibility},
    }


def _pin_reason(bundle: Mapping[str, Any], ref: str) -> tuple[str, str] | None:
    """Why a pinned ref cannot be used now, or ``None`` when it can.

    The answer is ``(code, detail)``, read from the same facts the proposal ranks: the eligibility row's own state
    and reason (``HARD_POLICY``, ``USER_POLICY``, ``QUOTA_TOO_SMALL``, an old snapshot's ``UNMEASURED``...) and the
    reason a row could not enter the ranking (``NOT_IN_SNAPSHOT``, ``UNKNOWN_BACKEND``). A ref the snapshot does not
    know at all is ``NOT_IN_SNAPSHOT``.
    """
    key = _ref_key(ref)
    facts = {_ref_key(one): fact for one, fact in bundle["facts"].items()}
    not_comparable = {_ref_key(one): reason for one, reason in bundle["not_comparable"].items()}
    row = bundle["states"].get(key)
    if row is not None and row.state != Eligibility.ACTIVE:
        reason = row.reason.value if row.reason is not None else str(row.state.value)
        detail = str(row.detail or "").strip()
        return reason, detail or f"the eligibility table marks it {row.state.value}"
    if key in facts:
        return None
    code = not_comparable.get(key) or "NOT_IN_SNAPSHOT"
    detail = {
        "NOT_IN_SNAPSHOT": "it is not in the latest discovery snapshot",
        "UNKNOWN_BACKEND": "its backend is not a known backend",
    }.get(code, "it cannot be ranked now")
    return code, detail


def pin_state(bundle: Mapping[str, Any], pins: Mapping[str, Any]) -> dict[str, Any]:
    """Which pinned refs a tier may use now, and why the others may not.

    ``placed`` is the tier's usable pins in the order the owner wrote them; ``held`` is every pin the tier has (a
    pin the snapshot cannot use now stays in the table and is only skipped for this proposal); ``unavailable`` is
    one entry per skipped pin, with the reason and a sentence a reader can act on.
    """
    placed: dict[str, list[str]] = {}
    held: dict[str, list[str]] = {}
    unavailable: list[dict[str, Any]] = []
    for tier in RoutingTier:
        refs = [qualify_model(one) for one in (pins.get(tier.value) or ())]
        held[tier.value] = refs
        placed[tier.value] = []
        for ref in refs:
            reason = _pin_reason(bundle, ref)
            if reason is None:
                placed[tier.value].append(ref)
                continue
            code, detail = reason
            unavailable.append({"tier": tier.value, "ref": ref, "reason": code, "detail": detail})
    return {"placed": placed, "held": held, "unavailable": unavailable}


def pinned_unavailable(
    db_path: Path, host_app: str | None = None, *, pins: Mapping[str, Any] | None = None
) -> list[dict[str, Any]]:
    """Read-only: every pin that cannot be used now, with the reason (the ``pinned_model_unavailable`` alert).

    ``pins`` is the table the caller already read (``model_pins.load_pins``); without it the program's own
    ``config.toml`` is read. A pins table the program cannot read answers one entry whose reason is
    ``CONFIG_ERROR``, so a hand-edited file that no longer parses is reported instead of being silently ignored.
    Nothing is run and nothing is written.
    """
    host = host_app or current_host_app()
    if pins is None:
        try:
            pins = model_pins.load_pins()
        except model_pins.PinError as exc:
            return [{"tier": "", "ref": "", "reason": "CONFIG_ERROR", "detail": str(exc)}]
    if not any(pins.values()):
        return []
    bundle = _facts_bundle(db_path, host)
    if bundle is None:
        return [
            {"tier": tier.value, "ref": qualify_model(ref), "reason": "NOT_IN_SNAPSHOT",
             "detail": "there is no discovery snapshot yet (run `agimaestro agents`)"}
            for tier in RoutingTier
            for ref in (pins.get(tier.value) or ())
        ]
    return pin_state(bundle, pins)["unavailable"]


def routing_candidates(db_path: Path, host_app: str | None = None) -> dict[str, Any]:
    """Read-only: the models the Models screen's edit mode offers, with the facts it shows next to each.

    A model is offered when it is ACTIVE in the latest discovery snapshot and the policy lets it run — the same facts
    the proposal builder ranks, measured or not (ADR 0024 §4) — so the screen can never offer a candidate the
    proposal would refuse. Each entry carries its family, published index (and whether that index is the line's),
    the two gate accuracies when it has a gate run, measured latency, tokens per call, quota pool and the pool's
    percent left. ``pins`` is the owner's table, in the order written, so the screen shows which candidates are
    pinned.
    """
    host = host_app or current_host_app()
    document: dict[str, Any] = {"snapshot_taken_at": None, "candidates": [], "pins": {}, "error": None}
    try:
        document["pins"] = model_pins.as_table(model_pins.load_pins())
    except model_pins.PinError as exc:
        document["error"] = str(exc)
    bundle = _facts_bundle(db_path, host)
    if bundle is None:
        return document
    document["snapshot_taken_at"] = bundle["taken_at"]
    models = bundle["models"]
    for ref, fact in sorted(bundle["facts"].items()):
        model = models.get(ref)
        document["candidates"].append({
            "ref": qualify_model(ref),
            "family": fact["family"],
            "index": fact["index"],
            "index_level": fact["index_level"],
            "latency_seconds": fact["latency"],
            "tokens_per_call": fact["tokens"],
            "quota_pool": fact["quota_pool"],
            "quota_percent_left": fact["quota_left"],
            "find_accuracy": fact["gate"].get("find_accuracy"),
            "verify_accuracy": fact["gate"].get("verify_accuracy"),
            "line": model.line if model is not None else None,
            "effort": model.effort if model is not None else None,
        })
    return document


def pinned_document(db_path: Path | None, host_app: str | None = None) -> dict[str, Any]:
    """Read-only: the pins of config.toml, which of them can be used now and why not (``agimaestro models pins``).

    It reads the same facts the proposal and the alert read, so the terminal, the GUI and the alert list always
    describe the same pins. A pins table that cannot be read answers ``error`` with the message and no tiers.
    """
    from agi_maestro import paths

    document: dict[str, Any] = {"pins": {}, "tiers": [], "unavailable": [], "path": str(paths.config_path())}
    try:
        pins = model_pins.load_pins()
    except model_pins.PinError as exc:
        document["error"] = str(exc)
        return document
    document["pins"] = model_pins.as_table(pins)
    bundle = _facts_bundle(Path(db_path), host_app or current_host_app()) if db_path is not None else None
    state = pin_state(bundle, pins) if bundle is not None else None
    facts = {_ref_key(one): fact for one, fact in (bundle["facts"].items() if bundle else ())}
    unavailable = {(_ref_key(entry["ref"])): entry for entry in (state["unavailable"] if state else [])}
    for tier in RoutingTier:
        for ref in pins.get(tier.value) or ():
            key = _ref_key(ref)
            reason = unavailable.get(key)
            fact = facts.get(key)
            document["tiers"].append({
                "tier": tier.value,
                "ref": qualify_model(ref),
                "available": reason is None and bundle is not None,
                "reason": reason["reason"] if reason else (None if bundle is not None else "NOT_IN_SNAPSHOT"),
                "detail": reason["detail"] if reason else (
                    None if bundle is not None else "there is no discovery snapshot yet"),
                "family": fact["family"] if fact else None,
                "index": fact["index"] if fact else None,
                "index_level": fact["index_level"] if fact else None,
                "latency_seconds": fact["latency"] if fact else None,
                "quota_pool": fact["quota_pool"] if fact else None,
                "quota_percent_left": fact["quota_left"] if fact else None,
                "gate_accuracy": (
                    fact["gate"].get(f"{TIER_WORK_KIND[tier]}_accuracy") if fact else None
                ),
            })
    # One list of what cannot be used now, read from the same rows the screen shows: the terminal's text view, the
    # JSON and the alert therefore never disagree about a pin.
    document["unavailable"] = [
        {"tier": row["tier"], "ref": row["ref"], "reason": row["reason"], "detail": row["detail"]}
        for row in document["tiers"] if not row["available"]
    ]
    return document


def _apply_plan_order(
    fallback_ranked: list[str],
    facts: Mapping[str, Mapping[str, Any]],
    tier: RoutingTier,
    plan: Any,
) -> list[str]:
    """Reorder a tier's fallback ranking with the advisor's accepted plan (ADR 0024 §2-§3).

    Order: the plan's models for this tier in its order, then unlisted models in fallback order.
    A model in ``leave_out`` is used only when the tier would otherwise be empty.
    A ``broken`` model always stays last, even when the plan names it first, and a model of an unmeasured side pool
    stays behind the others: the advisor cannot know what nobody measured (ADR 0026 §3).
    Without a plan, ``fallback_ranked`` is returned unchanged.
    """
    if plan is None:
        return fallback_ranked
    leave_out = {_ref_key(ref) for ref in plan.leave_out}
    plan_refs = [_ref_key(ref) for ref in plan.models_for(tier)]
    by_key = {_ref_key(ref): ref for ref in fallback_ranked}
    non_broken_kept: list[str] = []
    seen: set[str] = set()
    for key in plan_refs:
        if key in by_key and key not in seen and key not in leave_out and not facts[by_key[key]]["broken"]:
            non_broken_kept.append(by_key[key])
            seen.add(key)
    for ref in fallback_ranked:
        key = _ref_key(ref)
        if key not in seen and key not in leave_out and not facts[ref]["broken"]:
            non_broken_kept.append(ref)
            seen.add(key)
    broken_kept = [ref for ref in fallback_ranked if _ref_key(ref) not in leave_out and facts[ref]["broken"]]
    non_broken_kept.sort(key=lambda ref: 1 if facts[ref].get("side_pool") else 0)  # stable: the order stays otherwise
    result = non_broken_kept + broken_kept
    if result:
        return result
    return list(fallback_ranked)


def _tier_rationale(tier: RoutingTier, kept: list[str], ranked: list[str], facts: dict[str, dict[str, Any]],
                    active: RoutingTable, best: float | None, excluded: list[dict[str, Any]],
                    spillover: str | None = None, pinned: list[str] | None = None,
                    pins_held: list[str] | None = None,
                    pins_unavailable: list[dict[str, Any]] | None = None,
                    plan: Any = None) -> dict[str, Any]:
    """One tier's entry: every candidate with its band, index, measurement, real-work record, tokens and latency per
    call, family and pool — which candidates the owner pinned, and which candidate is the tier's quota spillover
    (ADR 0023 §1).

    The spillover is marked per candidate (``spillover: true``) and per tier (``spillover``: the ref), so a stored
    rationale says which candidate runs only when the ones above it ran out of quota, without rebuilding the proposal.
    A pinned candidate is marked ``pinned: true``, and a pin the tier cannot use now is named in the reason and in
    ``pins_unavailable``, so a stored rationale says which pin was skipped and why (the pin itself stays). The
    measurement and the real-work counts explain a choice; neither refuses a candidate (ADR 0024 §4).
    """
    pinned_keys = {_ref_key(ref) for ref in (pinned or ())}
    before = [qualify_model(ref) for ref in active.candidates_for(tier)] if tier in active.assignments else []
    after = [qualify_model(ref) for ref in kept]
    candidates = [{
        "ref": qualify_model(ref),
        "band": _band(facts, ref, tier, best),
        "index": facts[ref]["index"],
        "index_level": facts[ref]["index_level"],
        "gate_accuracy": facts[ref]["gate"].get(f"{TIER_WORK_KIND[tier]}_accuracy"),
        "find_accuracy": facts[ref]["gate"].get("find_accuracy"),
        "verify_accuracy": facts[ref]["gate"].get("verify_accuracy"),
        "success_rate": facts[ref]["success_rate"],
        "broken": facts[ref]["broken"],
        "outcome": dict(facts[ref]["outcome"]),
        "tokens_per_call": facts[ref]["tokens"],
        "latency_seconds": facts[ref]["latency"],
        "family": facts[ref]["family"],
        "quota_pool": facts[ref]["quota_pool"],
        "quota_percent_left": facts[ref]["quota_left"],
        "scarce": facts[ref]["scarce"],
        # `null` when nobody measured it: JSON has no infinity, and a reader that is strict about it refuses the row.
        "cost": facts[ref]["tokens"],
        "spillover": spillover is not None and _ref_key(ref) == _ref_key(spillover),
        "pinned": _ref_key(ref) in pinned_keys,
        **({"advisor_reason": advisor_reason}
           if plan is not None and (advisor_reason := plan.reason_for(tier, qualify_model(ref))) is not None
           else {}),
    } for ref in kept]
    if candidates:
        first = candidates[0]
        reason = (f"{len(kept)} of {len(ranked) + len(pins_held or ())} candidate(s) kept; first {first['ref']} "
                  f"(band {first['band']}, "
                  f"index {_index_text(first['index'], first['index_level'])}, "
                  f"success rate {_success_text(first['success_rate'])}, "
                  f"gate {_gate_text(first['find_accuracy'], first['verify_accuracy'])}, "
                  f"{_tokens_text(first['tokens_per_call'])}, {_latency_text(first['latency_seconds'])}, "
                  f"family {first['family']}, pool {first['quota_pool']}).")
        if first["broken"]:
            reason += (f" {first['ref']} broke in its last real dispatches: it is ranked behind every model that "
                       "did not, and the table asks for a review.")
        if pinned:
            reason = (f"Pinned first, in this order: {', '.join(qualify_model(ref) for ref in pinned)}. "
                      + reason)
        if spillover is not None:
            reason += (f" {qualify_model(spillover)} is the quota spillover: it runs only when the candidate(s) "
                       "ranked above it ran out of quota.")
    else:
        reason = ("No model is ACTIVE in the latest discovery snapshot for this tier: run `agimaestro agents`, then "
                  "`agimaestro models propose`.")
    if pins_unavailable:
        skipped = "; ".join(
            f"{entry['ref']} ({entry['reason']}: {entry['detail']})" for entry in pins_unavailable
        )
        reason += f" Pin(s) skipped for now, and kept: {skipped}."
    return {
        "tier": tier.value,
        "from": before,
        "to": after,
        # The rationale's own answer to "did this tier move", compared the way the table is compared: the ordered
        # candidates, not just their set and their first one.
        "changed": after != before,
        "reason": reason,
        "spillover": None if spillover is None else qualify_model(spillover),
        "pinned": [qualify_model(ref) for ref in (pins_held or ())],
        "pins_unavailable": list(pins_unavailable or ()),
        "candidates": candidates,
        "excluded": excluded,
    }


def build_v2_proposal(db_path: Path, host_app: str | None = None) -> dict[str, Any] | None:
    """Ranked candidates per tier from the latest discovery snapshot (ADR 0011 §6, ADR 0024 §5).

    Returns None when there is no snapshot, otherwise a result with status PROPOSAL, NO_CHANGE or UNRESOLVED. The
    first table of an installation (no ACTIVE table yet) is built from the snapshot alone; an ACTIVE table that no
    longer validates is an error, never a base to build on. A table that fails ``validate_routing_table`` is never
    returned.

    Every ACTIVE model of the snapshot is a candidate: no accuracy floor refuses one (ADR 0024 §4), and the ranking
    orders them (``_rank``) — broken last, then the published band, then the real-work success rate, the published
    index, speed, cost and the ref.
    """
    host = host_app or current_host_app()
    try:
        active = load_active_routing_table(host, db_path)
    except RoutingTableError as exc:
        return {"status": "UNRESOLVED", "host": host, "detail": str(exc)}
    if active is None:  # first install: there is no table to compare with
        active = RoutingTable(host=host, version="", source="NONE", assignments=MappingProxyType({}))
    bundle = _facts_bundle(db_path, host)
    if bundle is None:
        return None
    snapshot = bundle["snapshot"]
    facts = bundle["facts"]
    not_comparable = bundle["not_comparable"]
    # The owner's pins ([routing.pins], ADR 0011 §11) go first in their tier, in the order written, and the ranking
    # fills the rest. A pins table the program cannot read is a clear refusal, never a silently empty table.
    try:
        pins = model_pins.load_pins()
    except model_pins.PinError as exc:
        return {"status": "UNRESOLVED", "host": host,
                "detail": f"the routing pins cannot be read: {exc}"}
    pinned = pin_state(bundle, pins)

    tier_candidates: dict[RoutingTier, list[str]] = {}
    tier_spillovers: dict[RoutingTier, str] = {}
    rationale: list[dict[str, Any]] = []
    # The backends that work as top-tier candidates and spill over on quota ([policy] spillover_backends, ADR 0023
    # §1): CRITICAL and CATASTROPHIC rank them like any other candidate, ENTRY and STANDARD put their best one
    # directly after the tier's first candidate, where the dispatcher only spends it when the ones above ran out.
    from agi_maestro import model_review
    from agi_maestro.eligibility import spillover_backends

    spillover = spillover_backends()
    plan = model_review.current_plan(db_path)
    for tier in RoutingTier:
        # Every ACTIVE model of the snapshot is a candidate of every tier (ADR 0024 §4): a model is refused by the
        # eligibility table and the policy alone, never by a measurement. ``excluded`` stays in the stored rationale,
        # empty, so a reader of an older row and a newer one finds the same keys.
        eligible: list[str] = list(facts)
        excluded: list[dict[str, Any]] = []
        best = _best_index(eligible, facts)
        fallback_ranked = _rank(eligible, facts, tier, best)
        ranked = _apply_plan_order(fallback_ranked, facts, tier, plan)
        # The owner's pins come first, in the order written, and are never evicted (ADR 0011 §11): the cap and the
        # family rule apply to the places that are left, and the spillover is chosen among the automatic candidates
        # alone, so a model the owner pins first is used first (ADR 0023 §1).
        pinned_refs = list(pinned["placed"].get(tier.value) or [])
        pinned_keys = {_ref_key(ref) for ref in pinned_refs}
        rest_pool = [ref for ref in ranked if _ref_key(ref) not in pinned_keys]
        remaining = max(0, MAX_CANDIDATES_PER_TIER - len(pinned_refs))
        spillover_ref = _spillover_ref(rest_pool, tier, spillover)
        families_needed = None
        if plan is not None and plan.models_for(tier):
            # The pins are counted where they are placed (`have`): the critical tiers need two distinct families in
            # all, and a pin of one family never stands for the second one.
            families_needed = 2 if tier in (RoutingTier.CRITICAL, RoutingTier.CATASTROPHIC) else 1
        rest = _cap(rest_pool, facts, remaining, required=spillover_ref,
                    min_families=families_needed,
                    have=frozenset(facts[ref]["family"] for ref in pinned_refs)) if remaining else []
        if spillover_ref is not None and spillover_ref in rest:
            rest = _place_spillover(rest, spillover_ref)
            tier_spillovers[tier] = spillover_ref
        kept = pinned_refs + rest
        tier_candidates[tier] = kept
        rationale.append(
            _tier_rationale(tier, kept, ranked, facts, active, best, excluded, spillover=spillover_ref,
                            pinned=pinned_refs, pins_held=list(pinned["held"].get(tier.value) or []),
                            pins_unavailable=[entry for entry in pinned["unavailable"]
                                              if entry["tier"] == tier.value],
                            plan=plan)
        )

    # Qualified refs, so the incumbent comparison below never sees a bare slug or another casing.
    assignments = {tier: tuple(qualify_model(ref) for ref in tier_candidates[tier]) for tier in RoutingTier}
    evidence = {
        "engine": "v2",
        "engine_version": V2_ENGINE_VERSION,
        "discovery_snapshot_taken_at": snapshot.taken_at,
        "catalog_snapshot_id": None,
        "suite_sha256": suite_sha256(),
        "base_version": active.version,
        "not_comparable": not_comparable,
        **({"review_id": plan.review_id} if plan is not None else {}),
        # Which candidate of which tier is the quota spillover (ADR 0023 §1), so a stored proposal can say it
        # without rebuilding anything.
        "spillover": {tier.value: qualify_model(ref) for tier, ref in sorted(
            tier_spillovers.items(), key=lambda item: list(RoutingTier).index(item[0]))},
        # The owner's pins the table was built from, in the order they were placed, and the pins this proposal could
        # not use (ADR 0011 §11): a stored proposal can then say what it pinned without reading config.toml again.
        "pins": {tier.value: list(pinned["held"].get(tier.value) or []) for tier in RoutingTier
                 if pinned["held"].get(tier.value)},
        "pins_unavailable": list(pinned["unavailable"]),
        "candidates": {qualify_model(ref): {
            "index": fact["index"], "index_level": fact["index_level"],
            "tokens_per_call": fact["tokens"], "latency_seconds": fact["latency"],
            "find_accuracy": fact["gate"].get("find_accuracy"),
            "verify_accuracy": fact["gate"].get("verify_accuracy"),
            "success_rate": fact["success_rate"], "broken": fact["broken"],
            "outcome": dict(fact["outcome"]),
            "family": fact["family"], "quota_pool": fact["quota_pool"],
            "quota_percent_left": fact["quota_left"], "scarce": fact["scarce"],
        } for ref, fact in sorted(facts.items())},
        "quota": _pool_percentages(snapshot),
    }
    if not all(assignments.values()):
        return {"status": "UNRESOLVED", "host": host, "rationale": rationale, "evidence": evidence,
                "detail": "At least one tier has no candidate: no model is ACTIVE in the latest discovery snapshot."}
    families = {qualify_model(ref): fact["family"] for ref, fact in facts.items()}
    table = RoutingTable(host=host, version="proposal", source="PROPOSED", assignments=MappingProxyType(assignments),
                         families=MappingProxyType(families))
    try:
        validate_routing_table(table, families)
    except RoutingTableError as exc:
        return {"status": "UNRESOLVED", "host": host, "rationale": rationale, "evidence": evidence,
                "detail": str(exc)}
    # The order is the table (ADR 0024 §2): a dispatch falls back to the next candidate, so ``[A, B, C]`` and
    # ``[A, C, B]`` are two different tables although they hold the same models. Comparing the sets and the first
    # candidate alone read the owner's #2 pin, a broken fallback demoted to last and a spillover slot as NO_CHANGE, so
    # the active table kept routing to the model that had just broken. Only the exact ordered tuple is the same table.
    same = all(
        tier in active.assignments
        and tuple(assignments[tier]) == tuple(qualify_model(ref) for ref in active.candidates_for(tier))
        for tier in RoutingTier
    )
    return {
        "status": "PROPOSAL" if not same else "NO_CHANGE",
        "host": host,
        "assignments": {tier.value: [qualify_model(ref) for ref in assignments[tier]] for tier in RoutingTier},
        "rationale": rationale,
        "evidence": evidence,
    }


def create_proposal(db_path: Path, host_app: str | None = None) -> dict[str, Any]:
    """Store a PROPOSED table when the measured facts warrant a change; withdraws any older pending proposal.

    The v2 engine is the only engine (ADR 0011 §8): without a discovery snapshot nothing is proposed, and the answer
    names ``agimaestro agents``.
    """
    result = build_v2_proposal(db_path, host_app)
    if result is None:
        return {"status": "NO_SNAPSHOT", "host": host_app or current_host_app(),
                "detail": "No discovery snapshot: run `agimaestro agents`, then `agimaestro models setup`."}
    if result["status"] != "PROPOSAL":
        return result
    version_id = f"RT-{result['host']}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    now = _utc_now()
    with closing(connect(db_path)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "UPDATE routing_table_versions SET status='WITHDRAWN', decided_at=?, decision_note=? "
                "WHERE host=? AND status='PROPOSED'",
                (now, f"Superseded by newer proposal {version_id}.", result["host"]),
            )
            conn.execute(
                """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, rationale_json,
                       evidence_json, base_version, created_at)
                   VALUES(?, ?, 'PROPOSED', ?, ?, ?, ?, ?)""",
                (version_id, result["host"], _assignments_json(result["assignments"]), json.dumps(result["rationale"]),
                 json.dumps(result["evidence"]), result["evidence"]["base_version"], now),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return {**result, "version_id": version_id}


def _manual_ref_eligible(db_path: Path, host: str, evidence_facts: Mapping[str, Any],
                         bundle: Mapping[str, Any] | None, ref: str) -> bool:
    """Whether a manual proposal may name this model: offered and allowed, measured or not.

    The latest discovery snapshot decides — ``ACTIVE`` in the eligibility table, the same facts the proposal builder
    ranks and activation checks — so the Models screen's manual edit can name a ``vibe``, ``codex`` or ``claude``
    candidate as well, and never one that activation would refuse. Without a snapshot the agy catalogue's own
    evidence (``collect_evidence``: offered and hard-policy allowed) is what there is. A measurement is no condition (ADR 0024 §4):
    the model's first real work is its trial. Everything else is refused with the command's own message.
    """
    if bundle is not None:
        return _pin_reason(bundle, ref) is None
    info = evidence_facts.get(model_slug(ref))
    return info is not None and bool(info.get("policy_ok"))


def _manual_proposal_plan(db_path: Path, changes: Mapping[str, Any], *, note: str,
                          host_app: str | None = None) -> dict[str, Any]:
    """The table a manual proposal would store, validated, without writing it (``create_manual_proposal``'s work).

    ``changes`` maps a tier to the model it should hold — one ref, or an **ordered list** of refs, which is what a
    tier then holds: the first is the tier's own model and the rest are its fallbacks (ADR 0011 §6). The terminal
    builds that list by repeating ``--set TIER=REF`` for one tier, and the Models screen by editing the tier's
    candidates in order. Every new model must be offered and allowed (``_manual_ref_eligible``) — no probe and no
    gate run is an exam it must pass (ADR 0024 §4) — and the table must validate. Nothing is written: the caller
    either stores the plan or refuses it.
    """
    note = str(note or "").strip()[:500]
    if not note:
        raise ProposalError("A manual proposal needs a note (the evidence for the change).")
    if not changes:
        raise ProposalError("No tier changes given.")
    ev = collect_evidence(db_path, host_app)
    host = ev["host"]
    bundle = _facts_bundle(db_path, host)
    try:
        active = get_active_routing_table(host, db_path)
    except RoutingTableError as exc:
        raise ProposalError(f"Cannot build a manual proposal: {exc}") from exc
    assignments: dict[RoutingTier, tuple[str, ...]] = dict(active.assignments)
    for tier_name, value in changes.items():
        try:
            tier = RoutingTier[str(tier_name).strip().upper()]
        except KeyError as exc:
            raise ProposalError(f"Unknown tier '{tier_name}'.") from exc
        wanted = [str(value)] if isinstance(value, str) else [str(one) for one in value]
        refs: list[str] = []
        for item in wanted:
            try:
                qualified = qualify_model(item.strip())
            except ModelRefError as exc:
                raise ProposalError(f"'{item}' is not a model ref: {exc}") from exc
            if qualified in refs:
                raise ProposalError(f"{tier.value} names {qualified} twice.")
            if not _manual_ref_eligible(db_path, host, ev["models"], bundle, qualified):
                raise ProposalError(
                    f"{qualified} is not eligible (not offered by its backend, denied by the policy, or not ACTIVE "
                    "in the latest discovery snapshot).",
                    policy=True,
                )
            refs.append(qualified)
        if not refs:
            raise ProposalError(f"{tier.value} names no model.")
        assignments[tier] = tuple(refs)
    rationale: list[dict[str, Any]] = []
    for tier in RoutingTier:
        before = [qualify_model(one) for one in active.candidates_for(tier)] if tier in active.assignments else []
        after = [qualify_model(one) for one in tier_refs(assignments[tier])]
        rationale.append({
            "tier": tier.value, "from": before, "to": after,
            "changed": before != after,
            "reason": f"Manual proposal: {note}" if before != after else "Incumbent kept.",
            "probe_run_id": ev["models"].get(model_slug(after[0]), {}).get("probe_run_id") if after else None,
            "research_tier_for_line": None, "research_self_assessed": False,
        })
    if not any(r["changed"] for r in rationale):
        raise ProposalError("The requested table equals the active table.")
    # The families the active table recorded travel with the new table: a manual change to one tier must not make an
    # untouched Vibe alias unreadable (its slug prefix says nothing about its family).
    refs = {qualify_model(ref) for refs in assignments.values() for ref in tier_refs(refs)}
    families = {ref: family for ref, family in active.families.items() if ref in refs}
    # A candidate the active table does not carry yet takes the family the discovery snapshot resolved (the backend
    # knows it, the alias does not); without one the slug-prefix guess applies, exactly as before.
    if bundle is not None:
        for ref in refs:
            if ref in families:
                continue
            fact = bundle["facts"].get(ref)
            if fact is not None:
                families[ref] = fact["family"]
    table = RoutingTable(host=host, version="proposal", source="PROPOSED", assignments=MappingProxyType(assignments),
                         families=MappingProxyType(families))
    try:
        validate_routing_table(table, families)
    except RoutingTableError as exc:
        raise ProposalError(str(exc), policy=True) from exc
    return {
        "host": host, "active": active, "note": note, "assignments": assignments, "rationale": rationale,
        "families": families, "table": table, "catalog_snapshot_id": ev["catalog_snapshot_id"],
        "suite_sha256": ev["suite_sha256"], "probe_run_ids": {
            qualify_model(ref): ev["models"].get(model_slug(ref), {}).get("probe_run_id")
            for tier in RoutingTier for ref in tier_refs(assignments.get(tier, ()))
        },
    }


def manual_proposal_preview(db_path: Path, changes: Mapping[str, Any], *, note: str,
                            host_app: str | None = None) -> dict[str, Any]:
    """What a manual proposal would contain, without writing anything (the GUI's preview and a dry run).

    Every reason the creation would refuse it is a ``ProposalError``, so a preview built on this never promises a
    tier the commit refuses. The answer names the base version and, per tier, the ordered candidates it would hold.
    """
    plan = _manual_proposal_plan(db_path, changes, note=note, host_app=host_app)
    return {
        "base_version": plan["active"].version,
        "host": plan["host"],
        "tiers": {tier.value: list(plan["assignments"].get(tier, ())) for tier in RoutingTier},
        "changes": [{key: entry[key] for key in ("tier", "from", "to")}
                    for entry in plan["rationale"] if entry["changed"]],
    }


def create_manual_proposal(db_path: Path, changes: Mapping[str, Any], *, note: str,
                           host_app: str | None = None) -> dict[str, Any]:
    """Store a PROPOSED table that changes the given tiers of the active table (e.g. after a benchmark).

    The checks are :func:`_manual_proposal_plan`'s, so what the preview shows is what a creation stores. Activation
    still needs ``models proposal approve``: automatic approval never applies to a manual proposal, and the next
    automatic proposal may replace it unless its candidates are pinned.
    """
    plan = _manual_proposal_plan(db_path, changes, note=note, host_app=host_app)
    host, active, note = plan["host"], plan["active"], plan["note"]
    assignments, rationale, families = plan["assignments"], plan["rationale"], plan["families"]
    version_id = f"RT-{host}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    now = _utc_now()
    evidence = {"manual": True, "note": note, "catalog_snapshot_id": plan["catalog_snapshot_id"],
                "suite_sha256": plan["suite_sha256"], "engine_version": MANUAL_ENGINE_VERSION,
                "base_version": active.version,
                "candidates": {ref: {"family": family} for ref, family in sorted(families.items())}}
    with closing(connect(db_path)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "UPDATE routing_table_versions SET status='WITHDRAWN', decided_at=?, decision_note=? "
                "WHERE host=? AND status='PROPOSED'",
                (now, f"Superseded by manual proposal {version_id}.", host),
            )
            conn.execute(
                """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, rationale_json,
                       evidence_json, base_version, created_at)
                   VALUES(?, ?, 'PROPOSED', ?, ?, ?, ?, ?)""",
                (version_id, host, _assignments_json(assignments), json.dumps(rationale),
                 json.dumps(evidence), active.version, now),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return {"status": "PROPOSAL", "version_id": version_id, "host": host,
            "assignments": {t.value: [qualify_model(ref) for ref in tier_refs(m)] for t, m in assignments.items()},
            "changes": [{k: r[k] for k in ("tier", "from", "to")} for r in rationale if r["changed"]]}



# --- decisions ----------------------------------------------------------------------------------------

def _app_home(db_path: Path) -> Path:
    """Install root for JSONL audit logs (database lives in <home>/database/auditor.db)."""
    return Path(db_path).resolve().parent.parent


def _get_version(conn: Any, version_id: str) -> Any:
    row = conn.execute("SELECT * FROM routing_table_versions WHERE version_id=?", (version_id,)).fetchone()
    if row is None:
        raise ProposalError(f"Unknown routing-table version '{version_id}'.")
    return row


def _offered_refs(conn: Any) -> set[str] | None:
    """Qualified refs the backends currently offer: the agy catalogue snapshot and the latest discovery snapshot.

    None when neither exists, so approval fails closed instead of accepting an unverifiable table. Only used when
    there is no discovery snapshot: with one, the eligibility table of the latest snapshot decides.
    """
    offered: set[str] = set()
    snap = conn.execute(
        "SELECT models_json FROM model_catalog_snapshots WHERE backend=? ORDER BY rowid DESC LIMIT 1", (BACKEND_AGY,)
    ).fetchone()
    if snap is not None:
        offered |= {qualify_model(str(m["slug"])) for m in json.loads(snap["models_json"])}
    discovery = conn.execute("SELECT id FROM discovery_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    if discovery is not None:
        offered |= {str(row["ref"]) for row in conn.execute(
            "SELECT ref FROM discovery_models WHERE snapshot_id=?", (discovery["id"],))}
    return offered or None


def _latest_snapshot_id(conn: Any) -> int | None:
    row = conn.execute("SELECT id FROM discovery_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    return int(row["id"]) if row is not None else None


def _active_refs(conn: Any, snapshot_id: int) -> set[str]:
    """Qualified refs the latest discovery snapshot marks ACTIVE (RESERVE and EXCLUDED never enter the table).

    A ref that does not parse (an unknown backend) is skipped: it can never be a candidate of a valid table, and one
    such row must not crash the approval.
    """
    refs: set[str] = set()
    for row in conn.execute("SELECT ref FROM model_eligibility WHERE snapshot_id=? AND state=?",
                            (snapshot_id, Eligibility.ACTIVE.value)):
        try:
            refs.add(qualify_model(str(row["ref"])))
        except ModelRefError:
            continue
    return refs


def _snapshot_families(conn: Any, snapshot_id: int) -> dict[str, str]:
    """Qualified ref -> family the latest discovery snapshot resolved (the backend knows, the alias does not).

    A ref that does not parse is skipped, like in ``_active_refs``.
    """
    families: dict[str, str] = {}
    for row in conn.execute("SELECT ref, family FROM discovery_models WHERE snapshot_id=?", (snapshot_id,)):
        try:
            families[qualify_model(str(row["ref"]))] = normalise_family(row["family"])
        except ModelRefError:
            continue
    return families


def _check_dispatchable_now(conn: Any, table: RoutingTable, current_active: RoutingTable | None) -> None:
    """Re-validate at approval time, inside the approval transaction: hard policy + table rules and every candidate
    still dispatchable.

    No probe and no gate run is asked for (ADR 0024 §4): a model that arrived after a table was approved may be
    activated without an exam; its first real work is its trial.

    With a discovery snapshot the latest snapshot decides: every candidate must still be listed there and ACTIVE, and
    the families the snapshot resolved are what the hard policy and the cross-family rule see (the families stored in
    ``evidence_json`` are stale by definition). A candidate the snapshot no longer lists, or whose family the snapshot
    resolves differently than the stored table, blocks the approval with a clear reason: the stored families are what
    ``get_active_routing_table`` validates the activated table with later, so a table the snapshot contradicts must be
    rebuilt, never activated. A stale catalogue entry is never a fallback (a model that became RESERVE or EXCLUDED
    cannot be activated). Without a snapshot, the agy catalogue snapshot is the only evidence there is.
    """
    try:
        refs = sorted({qualify_model(ref) for candidates in table.assignments.values() for ref in candidates})
    except ModelRefError as exc:
        raise ProposalError(f"The table holds a malformed model reference: {exc}") from exc
    snapshot_id = _latest_snapshot_id(conn)
    if snapshot_id is not None:
        discovered = _snapshot_families(conn, snapshot_id)
        unlisted = [ref for ref in refs if ref not in discovered]
        if unlisted:
            raise ProposalError(f"Models missing from the latest discovery snapshot: {unlisted}", policy=True)
        conflicts: list[str] = []
        for ref in refs:
            stored = table.family_of(ref)
            if stored != discovered[ref]:
                conflicts.append(f"{ref} (stored {stored}, snapshot {discovered[ref]})")
        if conflicts:
            raise ProposalError("The latest discovery snapshot resolves other families than the stored table: "
                                + ", ".join(conflicts), policy=True)
        validate_routing_table(table, {**dict(table.families), **discovered})
        active = _active_refs(conn, snapshot_id)
        missing = [ref for ref in refs if ref not in active]
        if missing:
            raise ProposalError(f"Models not ACTIVE in the latest discovery snapshot: {missing}", policy=True)
    else:
        validate_routing_table(table, table.families)
        offered = _offered_refs(conn)
        if offered is None:
            raise ProposalError("No catalogue snapshot; cannot verify the proposal's models are offered.",
                                policy=True)
        missing = [ref for ref in refs if ref not in offered]
        if missing:
            raise ProposalError(f"Models no longer offered by the backend: {missing}", policy=True)


def _require_decider(decided_by: str | None) -> str:
    if not decided_by or not str(decided_by).strip():
        raise ProposalError("decided_by is required.")
    return str(decided_by).strip()[:128]


def approve_proposal(db_path: Path, version_id: str, *, decided_by: str, note: str | None = None) -> dict[str, Any]:
    """Activate a PROPOSED table after re-validating it against current policy and catalogue."""
    decided_by = _require_decider(decided_by)
    now = _utc_now()
    with closing(connect(db_path)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = _get_version(conn, version_id)
            if row["status"] != "PROPOSED":
                raise ProposalError(f"Version {version_id} is {row['status']}, not PROPOSED.")
            active_row = conn.execute(
                "SELECT * FROM routing_table_versions WHERE host=? AND status='ACTIVE'", (row["host"],)
            ).fetchone()
            try:
                table = table_from_row({**dict(row), "status": "ACTIVE", "decided_by": decided_by, "decided_at": now})
                current_active = table_from_row(active_row) if active_row else None
                _check_dispatchable_now(conn, table, current_active)
            except RoutingTableError as exc:
                raise ProposalError(str(exc), policy=True) from exc  # a hard-policy refusal: exit 4
            previous = conn.execute(
                "SELECT version_id FROM routing_table_versions WHERE host=? AND status='ACTIVE'", (row["host"],)
            ).fetchone()
            conn.execute(
                "UPDATE routing_table_versions SET status='SUPERSEDED', decision_note=? WHERE host=? AND status='ACTIVE'",
                (f"Superseded by {version_id}.", row["host"]),
            )
            conn.execute(
                "UPDATE routing_table_versions SET status='ACTIVE', decided_at=?, decided_by=?, decision_note=? WHERE version_id=?",
                (now, decided_by.strip()[:128], (note or "")[:500], version_id),
            )
            record_event(conn, app_home=_app_home(db_path), event_type="ROUTING_TABLE_APPROVED", details={
                "version_id": version_id, "host": row["host"], "decided_by": decided_by.strip()[:128],
                "previous_active": previous["version_id"] if previous else None,
                "assignments": json.loads(row["assignments_json"]),
            })
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return {"version_id": version_id, "status": "ACTIVE",
            "previous_active": previous["version_id"] if previous else None}


def reject_proposal(db_path: Path, version_id: str, *, decided_by: str, note: str | None = None) -> dict[str, Any]:
    decided_by = _require_decider(decided_by)
    now = _utc_now()
    with closing(connect(db_path)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = _get_version(conn, version_id)
            if row["status"] != "PROPOSED":
                raise ProposalError(f"Version {version_id} is {row['status']}, not PROPOSED.")
            conn.execute(
                "UPDATE routing_table_versions SET status='REJECTED', decided_at=?, decided_by=?, decision_note=? WHERE version_id=?",
                (now, decided_by.strip()[:128], (note or "")[:500], version_id),
            )
            record_event(conn, app_home=_app_home(db_path), event_type="ROUTING_TABLE_PROPOSAL_REJECTED", details={"version_id": version_id, "decided_by": decided_by.strip()[:128]})
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return {"version_id": version_id, "status": "REJECTED"}


def deactivate_table(db_path: Path, *, decided_by: str, host_app: str | None = None) -> dict[str, Any]:
    """Leave no active table: audits then stop until ``models setup`` or an approval (ADR 0011 §8).

    The deactivated row stays SUPERSEDED with its decision recorded, so ``models restore <version_id>`` can bring it
    back. There is no built-in table to fall back to.
    """
    decided_by = _require_decider(decided_by)
    host = host_app or current_host_app()
    now = _utc_now()
    with closing(connect(db_path)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute("SELECT version_id FROM routing_table_versions WHERE host=? AND status='ACTIVE'", (host,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return {"status": "ALREADY_INACTIVE", "host": host}
            conn.execute(
                "UPDATE routing_table_versions SET status='SUPERSEDED', decided_at=?, decision_note=? WHERE version_id=?",
                (now, f"Deactivated by {decided_by.strip()[:128]}.", row["version_id"]),
            )
            record_event(conn, app_home=_app_home(db_path), event_type="ROUTING_TABLE_DEACTIVATED", details={
                "previous_active": row["version_id"], "decided_by": decided_by.strip()[:128],
                "note": "No active table: audits stop until `agimaestro models setup` or an approval.",
            })
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return {"status": "DEACTIVATED", "host": host, "previous_active": row["version_id"]}


# --- opt-in automatic approval ------------------------------------------------------------------------
#
# The user turns it on in an interactive terminal (`agimaestro models auto-approve on`); it is on by default. When
# on, a proposal stored by `models sync --propose` / `models propose` is activated without a typed confirmation only
# if every changed tier passes all gates in ``auto_approve_blockers`` (the v2 engine still proposes the same table,
# every candidate is ACTIVE in the latest discovery snapshot with the family the snapshot resolves, and the table
# validates). No probe and no gate run is asked for (ADR 0024 §4). Anything else stays PROPOSED for the user.
# ``restore_version`` undoes an approval in one interactive command.

AUTO_APPROVE_FILE = "model_auto_approve.json"
# The value is kept as stored: rows approved before the v2 engine carry it, and the summary reads it back.
AUTO_APPROVER = "auto:probe+research"


def _auto_approve_path(db_path: Path) -> Path:
    return _app_home(db_path) / "config" / AUTO_APPROVE_FILE


def auto_approve_enabled(db_path: Path | None) -> bool:
    """On by default (the user decided the table should follow the measurements by itself); an explicit
    ``models auto-approve off`` turns it off. An unreadable setting file counts as off (fail closed)."""
    if db_path is None:
        return False
    path = _auto_approve_path(Path(db_path))
    if not path.exists():
        return True
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and data.get("enabled") is True


def set_auto_approve(db_path: Path, enabled: bool, *, decided_by: str) -> dict[str, Any]:
    """Turn automatic approval on or off (the CLI calls this only after an interactive confirmation)."""
    decided_by = _require_decider(decided_by)
    path = _auto_approve_path(Path(db_path))
    path.parent.mkdir(parents=True, exist_ok=True)
    state = {"enabled": bool(enabled), "updated_at": _utc_now(), "updated_by": decided_by}
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp.replace(path)
    with closing(connect(db_path)) as conn:
        record_event(conn, app_home=_app_home(db_path),
                     event_type="MODEL_AUTO_APPROVE_ENABLED" if enabled else "MODEL_AUTO_APPROVE_DISABLED",
                     details={"decided_by": decided_by})
        conn.commit()
    return state


def _table_from_assignments(host: str, assignments: Mapping[str, Any]) -> RoutingTable:
    """A RoutingTable from a proposal's ``{tier: [refs]}`` mapping (both stored forms are accepted)."""
    return RoutingTable(host=host, version="proposal", source="PROPOSED", assignments=MappingProxyType(
        {RoutingTier[str(tier)]: tier_refs(refs) for tier, refs in assignments.items()}))


def _v2_blockers(db_path: Path, proposal: dict[str, Any], evidence: dict[str, Any]) -> list[str]:
    """Gates of a v2 proposal: the engine still proposes exactly this table, the active table it was built from is
    still valid, every candidate is ACTIVE in the latest discovery snapshot, the snapshot resolves the families the
    stored evidence recorded, and the table validates.

    No probe and no gate run is a gate any more (ADR 0024 §4): the exam that kept the best published model out is
    gone, and the eligibility table plus the policy are what decide. Everything is read from the fresh proposal,
    never from the stored one: a stored rationale or evidence cannot widen what automatic approval accepts.
    """
    from agi_maestro.discovery import latest_snapshot as latest_discovery_snapshot

    fresh = build_v2_proposal(db_path, proposal.get("host"))
    if fresh is None:
        return ["No discovery snapshot; the proposal's candidates cannot be verified."]
    if fresh.get("status") != "PROPOSAL" or fresh.get("assignments") != proposal.get("assignments"):
        return ["The discovery snapshot or the gate runs changed since the proposal was built."]
    blockers: list[str] = []
    if evidence.get("engine_version") != V2_ENGINE_VERSION:
        blockers.append("The proposal was built by another engine version.")
    if not any(entry.get("changed") for entry in fresh.get("rationale") or []):
        blockers.append("The proposal changes no tier.")
    snapshot = latest_discovery_snapshot(db_path)
    if snapshot is None:
        return blockers + ["No discovery snapshot; the proposal's candidates cannot be verified."]
    active: set[str] = set()
    for row in snapshot.eligibility:
        if row.state != Eligibility.ACTIVE:
            continue
        try:
            active.add(qualify_model(row.ref))
        except ModelRefError:
            continue
    # The stored evidence records the families of the snapshot the proposal was built from. A newer snapshot that
    # resolves another family for a candidate makes the stored table stale: approval rejects it, so automatic
    # approval must not accept it either.
    stored_table = RoutingTable(host=proposal.get("host") or current_host_app(), version="proposal",
                                source="PROPOSED", families=evidence_families(evidence))
    snapshot_families: dict[str, str] = {}
    for model in snapshot.models:
        try:
            snapshot_families[qualify_model(model.ref)] = normalise_family(model.family)
        except ModelRefError:
            continue
    for refs in (proposal.get("assignments") or {}).values():
        for ref in refs:
            try:
                qualified = qualify_model(ref)
            except ModelRefError:
                continue
            stored_family = stored_table.family_of(qualified)
            if snapshot_families.get(qualified) != stored_family:
                blockers.append(f"{qualified}: the latest discovery snapshot resolves family "
                                f"{snapshot_families.get(qualified) or 'unknown'}, the proposal recorded "
                                f"{stored_family}.")
    for entry in fresh.get("rationale") or []:
        for candidate in entry.get("candidates") or []:
            ref = qualify_model(candidate["ref"])
            if ref not in active:
                blockers.append(f"{entry['tier']}: {ref} is not ACTIVE in the latest discovery snapshot.")
    # The families of the fresh evidence: the stored evidence may be older than the snapshot the table came from.
    families = evidence_families(fresh.get("evidence"))
    try:
        validate_routing_table(_table_from_assignments(proposal.get("host") or current_host_app(),
                                                       proposal.get("assignments") or {}), families)
    except (RoutingTableError, KeyError, TypeError, ValueError) as exc:
        blockers.append(f"The proposal does not validate: {exc}")
    return blockers


def auto_approve_blockers(db_path: Path, proposal: dict[str, Any]) -> list[str]:
    """Reasons a stored proposal must wait for the user. Empty means every gate passed.

    Only the v2 engine's proposals can be activated automatically (ADR 0011 §8): a proposal of another engine, or a
    manual one, always needs the user.
    """
    if proposal.get("status") != "PROPOSAL" or not proposal.get("version_id"):
        return ["No stored proposal."]
    evidence = proposal.get("evidence") or {}
    if evidence.get("engine") != "v2":
        return ["The proposal was not built by the v2 engine; approve it by hand."]
    return _v2_blockers(db_path, proposal, evidence)


def maybe_auto_approve(db_path: Path, proposal: dict[str, Any]) -> dict[str, Any] | None:
    """Activate a freshly stored proposal when automatic approval is on and every gate passes. Never raises
    for a gate or re-validation failure: the proposal then simply stays PROPOSED for the user."""
    if proposal.get("status") != "PROPOSAL" or not proposal.get("version_id"):
        return None
    if not auto_approve_enabled(db_path):
        return {"status": "OFF"}
    version_id = proposal["version_id"]
    blockers = auto_approve_blockers(db_path, proposal)
    if not blockers:
        try:
            out = approve_proposal(db_path, version_id, decided_by=AUTO_APPROVER,
                                   note="Automatic approval: every change passed the snapshot, policy and evidence "
                                        "checks.")
        except ProposalError as exc:
            blockers = [str(exc)]
        else:
            return {**out, "status": "APPROVED"}
    with closing(connect(db_path)) as conn:
        record_event(conn, app_home=_app_home(db_path), event_type="ROUTING_TABLE_AUTO_APPROVE_SKIPPED",
                     details={"version_id": version_id, "reasons": blockers[:10]})
        conn.commit()
    return {"status": "LEFT_FOR_USER", "version_id": version_id, "reasons": blockers}


def restore_version(db_path: Path, version_id: str, *, decided_by: str) -> dict[str, Any]:
    """Make an earlier (SUPERSEDED) table active again as a new version, e.g. to undo an automatic approval.

    Its models were approved before, so no new probe is required; catalogue and hard policy are re-checked. Only a
    table that was really approved (``decided_at`` set) can be restored, and the restored row keeps the evidence of
    the table it restores (including the families), so later validation and restores still see them. The new row
    belongs to the installation (``current_host_app()``), never to the host the old row happened to carry.
    """
    decided_by = _require_decider(decided_by)
    now = _utc_now()
    with closing(connect(db_path)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = _get_version(conn, version_id)
            if row["status"] != "SUPERSEDED":
                raise ProposalError(f"Version {version_id} is {row['status']}; only a SUPERSEDED table can be restored.")
            if row["decided_at"] is None:
                raise ProposalError(f"Version {version_id} was never approved; only an approved table can be restored.")
            host = current_host_app()
            new_id = f"RT-{host}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
            try:
                table = table_from_row({**dict(row), "version_id": new_id, "host": host, "status": "ACTIVE",
                                        "decided_by": decided_by, "decided_at": now})
                _check_dispatchable_now(conn, table, table)
            except RoutingTableError as exc:
                raise ProposalError(str(exc), policy=True) from exc  # a hard-policy refusal: exit 4
            previous = conn.execute(
                "SELECT version_id FROM routing_table_versions WHERE host=? AND status='ACTIVE'", (host,)
            ).fetchone()
            conn.execute(
                "UPDATE routing_table_versions SET status='WITHDRAWN', decided_at=?, decision_note=? "
                "WHERE host=? AND status='PROPOSED'", (now, f"Withdrawn: {version_id} restored.", host),
            )
            conn.execute(
                "UPDATE routing_table_versions SET status='SUPERSEDED', decision_note=? WHERE host=? AND status='ACTIVE'",
                (f"Superseded by {new_id} (restore of {version_id}).", host),
            )
            conn.execute(
                """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, rationale_json,
                       evidence_json, base_version, created_at, decided_at, decided_by, decision_note)
                   VALUES(?, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?, ?, ?)""",
                (new_id, host, row["assignments_json"], json.dumps([{"restored_from": version_id}]),
                 row["evidence_json"], previous["version_id"] if previous else None, now, now, decided_by,
                 f"Restore of {version_id}."),
            )
            record_event(conn, app_home=_app_home(db_path), event_type="ROUTING_TABLE_RESTORED", details={
                "version_id": new_id, "restored_from": version_id, "host": host, "decided_by": decided_by,
                "previous_active": previous["version_id"] if previous else None,
            })
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    return {"version_id": new_id, "status": "ACTIVE", "restored_from": version_id,
            "previous_active": previous["version_id"] if previous else None}


def auto_approval_summary(db_path: Path | None, host_app: str | None = None) -> dict[str, Any]:
    """Read-only: whether automatic approval is on, and the most recent automatic approval with how to undo it."""
    host = host_app or current_host_app()
    row = _read_one(db_path, "SELECT version_id, status, rationale_json, base_version, decided_at "
                    "FROM routing_table_versions WHERE host=? AND decided_by=? ORDER BY rowid DESC LIMIT 1",
                    (host, AUTO_APPROVER))
    last = None
    if row:
        try:
            rationale = json.loads(row["rationale_json"] or "[]")
        except ValueError:
            rationale = []
        base = row["base_version"]
        restorable = bool(base) and _read_one(
            db_path, "SELECT 1 AS ok FROM routing_table_versions WHERE version_id=?", (base,)) is not None
        last = {
            "version_id": row["version_id"],
            "still_active": row["status"] == "ACTIVE",
            "decided_at": row["decided_at"],
            "changes": [{k: r.get(k) for k in ("tier", "from", "to")} for r in rationale if r.get("changed")],
            "undo_command": (f"agimaestro models restore {base}" if restorable
                             else "agimaestro models deactivate"),
        }
    return {"enabled": auto_approve_enabled(db_path), "last_auto_approval": last}


# --- read-only views ----------------------------------------------------------------------------------

def _stored_assignments(raw: Any) -> Any:
    """The stored assignments in the one shape the views show: ``{tier: [qualified refs]}``.

    A row written in the old single-ref form (``{"ENTRY": "agy:x"}``) reads as a list too, so a view never changes
    shape with the age of the row. A row that is not an object, or a tier whose value does not parse, is returned as
    stored: the table loader is what rejects it, with a clear error.
    """
    if not isinstance(raw, Mapping):
        return raw
    out: dict[str, Any] = {}
    for tier, refs in raw.items():
        try:
            out[str(tier)] = [qualify_model(ref) for ref in tier_refs(refs)]
        except (TypeError, ModelRefError):
            out[str(tier)] = refs
    return out


def pending_proposal(db_path: Path | None, host_app: str | None = None) -> dict[str, Any] | None:
    host = host_app or current_host_app()
    row = _read_one(db_path, "SELECT * FROM routing_table_versions WHERE host=? AND status='PROPOSED' ORDER BY rowid DESC LIMIT 1", (host,))
    if not row:
        return None
    rationale = json.loads(row["rationale_json"] or "[]")
    return {
        "version_id": row["version_id"],
        "created_at": row["created_at"],
        "base_version": row["base_version"],
        "assignments": _stored_assignments(json.loads(row["assignments_json"] or "{}")),
        "changes": [{k: r.get(k) for k in ("tier", "from", "to")} for r in rationale if r.get("changed")],
        "approval": "Human: `agimaestro models proposal approve <version_id>` in an interactive terminal.",
    }


def version_row(db_path: Path, version_id: str) -> dict[str, Any]:
    """One stored routing-table version, read-only, or a ``ProposalError`` naming it.

    The GUI's routing families read the row the terminal's decision reads, so a confirmation names the same table
    and the same changes; nothing is written.
    """
    with closing(connect(db_path)) as conn:
        return dict(_get_version(conn, version_id))


def active_version(db_path: Path | None, host_app: str | None = None) -> dict[str, Any] | None:
    """The installation's ACTIVE table, read-only, or ``None`` when there is none."""
    host = host_app or current_host_app()
    return _read_one(
        db_path, "SELECT * FROM routing_table_versions WHERE host=? AND status='ACTIVE'", (host,)
    )


def version_assignments(row: Mapping[str, Any] | None) -> dict[str, Any]:
    """A stored version's assignments in the one shape the views show: ``{tier: [qualified refs]}``."""
    if not row:
        return {}
    try:
        raw = json.loads(str(row.get("assignments_json") or "{}"))
    except ValueError:
        return {}
    stored = _stored_assignments(raw)
    return stored if isinstance(stored, dict) else {}


def stored_changes(row: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The tier changes a stored version records, as `models proposal show` lists them.

    A row whose rationale cannot be read has no change to show: the approval re-validates the table itself, so an
    unreadable rationale never widens what a decision accepts.
    """
    try:
        rationale = json.loads(str(row.get("rationale_json") or "[]"))
    except ValueError:
        return []
    if not isinstance(rationale, list):
        return []
    return [
        {key: entry.get(key) for key in ("tier", "from", "to")}
        for entry in rationale
        if isinstance(entry, Mapping) and entry.get("changed")
    ]


def table_changes(row: Mapping[str, Any], active: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """The tier changes between a stored version and the active table, for a row whose rationale records none."""
    after = version_assignments(row)
    before = version_assignments(active)
    return [
        {"tier": tier, "from": before.get(tier), "to": refs}
        for tier, refs in after.items()
        if before.get(tier) != refs
    ]


def table_history(db_path: Path | None, host_app: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
    host = host_app or current_host_app()
    path = Path(db_path) if db_path else None
    if path is None or not path.is_file():
        return []
    import sqlite3

    try:
        with closing(sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT version_id, status, assignments_json, created_at, decided_at, decided_by, decision_note "
                "FROM routing_table_versions WHERE host=? ORDER BY rowid DESC LIMIT ?",
                (host, limit),
            ).fetchall()
    except sqlite3.OperationalError:
        return []
    return [{**dict(r), "assignments": json.loads(r["assignments_json"])} for r in rows]
