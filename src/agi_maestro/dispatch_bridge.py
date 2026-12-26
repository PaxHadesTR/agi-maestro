"""Adapters between the pipeline's database rows and the backend-agnostic dispatcher (ADR 0011 §7).

The dispatcher knows nothing about SQLite: it takes ranked :class:`~agi_maestro.dispatcher.Candidate` objects, a
quota map and a recorder. This module builds those from the routing decision and the latest discovery snapshot, and
writes the attempts back as ``model_dispatches`` rows. ``dispatch_structured`` runs one read-only structured task
through the dispatcher for any pipeline step (primary audit, remediation replanning); ``dispatch_write`` does the same
for a task that may edit files under its ``cwd`` (ADR 0012 §2), and with ``escalation=True`` for the escalation of
ADR 0012 §7, whose only candidates are the latest snapshot's ``ESCALATION`` rows. ``require_dispatcher`` is the
preflight every pipeline step runs first: no snapshot or no active v2 table stops the step (ADR 0011 §8). Nothing here
decides which model may run: the routing table and the eligibility table keep that authority.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Collection, Mapping, Sequence
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from typing import Any

from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    AttestedModel,
    Backend,
    DispatchResult,
    Eligibility,
    IndependenceLevel,
    ModelInfo,
    QuotaReading,
    WriteMode,
    canonical_line,
)
from agi_maestro.discovery import (
    MAX_SNAPSHOT_AGE,
    DiscoverySettings,
    Snapshot,
    is_stale,
    latest_snapshot,
    take_snapshot,
)
from agi_maestro.dispatcher import Attempt, Candidate, Dispatcher, DispatchOutcome, DispatchTask
from agi_maestro.model_policy import POLICY_VERSION, ModelRoutingDecision, TaskType
from agi_maestro.model_registry import (
    ModelRefError,
    RoutingTable,
    RoutingTableError,
    RoutingTier,
    get_active_routing_table,
    model_family,
    model_line,
    qualify_model,
    split_model_ref,
)

# The two preflight failures of every pipeline step (ADR 0011 §8): the step stops with one of these messages and
# never falls back to the agy adapter.
NO_SNAPSHOT_MESSAGE = "No discovery snapshot: run `agimaestro agents`, then `agimaestro models setup`."
NO_MEASURED_TABLE_MESSAGE = (
    "No measured routing table is active: run `agimaestro models setup` "
    "(or approve the pending proposal with `agimaestro models proposal`)."
)


class DispatcherUnavailable(RuntimeError):
    """A pipeline step cannot dispatch: no discovery snapshot, or no active v2 routing table (ADR 0011 §8)."""


def _qualified_ref(ref: str, backend: str = "") -> str:
    """``"glm-5-3"`` with ``backend="vibe"`` -> ``"vibe:glm-5-3"``; an already qualified ref is kept as it is."""
    raw = (ref or "").strip().lower()
    if not raw:
        return ""
    if ":" in raw:
        return raw
    return f"{backend.strip().lower()}:{raw}" if backend.strip() else qualify_model(raw)


def _info_from_registry(ref: str) -> ModelInfo | None:
    """The model's family and line from ``model_registry`` (the slug prefix), or None when the ref does not parse."""
    try:
        backend, slug = split_model_ref(ref)
    except ModelRefError:
        return None
    return ModelInfo(
        ref=f"{backend}:{slug}",
        provider_model_id=slug,
        family=model_family(slug),
        line=model_line(slug),
    )


def _snapshot_models(snapshot: Snapshot | None) -> dict[str, ModelInfo]:
    """The snapshot's models by qualified ref (lower case)."""
    models: dict[str, ModelInfo] = {}
    for model in (snapshot.models if snapshot is not None else ()):
        models[str(model.ref).strip().lower()] = model
    return models


def _snapshot_eligibility(snapshot: Snapshot | None) -> dict[str, Eligibility]:
    """The snapshot's eligibility table by qualified ref (lower case)."""
    states: dict[str, Eligibility] = {}
    for row in (snapshot.eligibility if snapshot is not None else ()):
        states[str(row.ref).strip().lower()] = Eligibility(row.state)
    return states


# The tiers whose claude (or another spillover backend's) candidate is a quota spillover rather than a first choice
# (ADR 0023 §1): it is tried only when every candidate ranked above it ran out of quota. CRITICAL and CATASTROPHIC
# rank it like every other candidate.
SPILLOVER_TIERS: tuple[RoutingTier, ...] = (RoutingTier.ENTRY, RoutingTier.STANDARD)


def spillover_backends() -> frozenset[str]:
    """The backends ``[policy] spillover_backends`` marks as top-tier workers with a quota spillover (ADR 0023 §1)."""
    from agi_maestro.eligibility import spillover_backends as configured

    return configured()


def is_spillover(ref: str, tier: "RoutingTier | None", backends: Collection[str]) -> bool:
    """Whether a candidate of ``tier`` is the tier's quota spillover: a spillover backend in ENTRY or STANDARD."""
    if tier not in SPILLOVER_TIERS:
        return False
    backend = str(ref or "").partition(":")[0].strip().lower()
    return bool(backend) and backend in {str(name).strip().lower() for name in backends}


def candidates_for_task(db_path: Path | None, decision: ModelRoutingDecision) -> list[Candidate]:
    """The dispatcher's candidates for a routed task (ADR 0011 §6/§7).

    The routed tier's candidates come first (``decision.selected_model``, then ``decision.alternatives``), each with
    the family, line and quota pool of the latest discovery snapshot and its eligibility state from the same
    snapshot; the snapshot's ``RESERVE`` models follow. Without a snapshot the answer is the single ``ACTIVE``
    candidate of the selected model, with its family and line from ``model_registry``: phase 1 behaviour.

    A candidate the snapshot excludes (or does not list at all) is left out: the dispatcher refuses ``EXCLUDED``
    candidates, and an unknown model is not dispatchable (fail closed). An ``ESCALATION`` model is left out too: it is
    never a regular candidate, only the candidate of an escalation dispatch (:func:`escalation_candidates`).

    A candidate of a ``[policy] spillover_backends`` backend in the ENTRY and STANDARD tiers is marked
    ``spillover`` (ADR 0023 §1): the dispatcher then tries it only when every candidate ranked above it ran out of
    quota, so Claude Code is used when the Gemini quota is out and never because another model failed.
    """
    snapshot = latest_snapshot(db_path)
    routed: list[str] = []
    if decision.selected_model is not None:
        routed.append(_qualified_ref(decision.selected_model.value, decision.backend))
    routed.extend(_qualified_ref(ref) for ref in decision.alternatives)
    spillover = spillover_backends()

    if snapshot is None:
        for ref in routed:
            info = _info_from_registry(ref)
            if info is not None:
                return [
                    Candidate(
                        ref=info.ref,
                        info=info,
                        eligibility=Eligibility.ACTIVE,
                        spillover=is_spillover(info.ref, decision.routing_tier, spillover),
                    )
                ]
        return []

    models = _snapshot_models(snapshot)
    states = _snapshot_eligibility(snapshot)
    candidates: list[Candidate] = []
    seen: set[str] = set()

    def add(ref: str, eligibility: Eligibility) -> None:
        if not ref or ref in seen or eligibility in (Eligibility.EXCLUDED, Eligibility.ESCALATION):
            return
        info = models.get(ref) or _info_from_registry(ref)
        if info is None:
            return
        seen.add(ref)
        candidates.append(Candidate(
            ref=info.ref,
            info=info,
            eligibility=eligibility,
            spillover=is_spillover(info.ref, decision.routing_tier, spillover),
        ))

    for ref in routed:
        add(ref, states.get(ref, Eligibility.EXCLUDED))
    for ref, state in states.items():
        if state is Eligibility.RESERVE:
            add(ref, Eligibility.RESERVE)
    return candidates


def escalation_backends(snapshot: Snapshot) -> frozenset[str]:
    """The backends an escalation dispatch may use: the advisor's own, when it can write (ADR 0012 §7).

    The decision is ``eligibility.is_advisor_escalation``'s, the same one the eligibility table uses, so the two can
    never disagree about which backend the escalation belongs to.
    """
    from agi_maestro import paths
    from agi_maestro.advisor_settings import AdvisorSettings
    from agi_maestro.eligibility import is_advisor_escalation

    try:
        advisor = AdvisorSettings.from_config(paths.load_config()).backend
    except Exception:  # noqa: BLE001 - a config that cannot be read keeps the escalation to its ESCALATION rows
        return frozenset()
    modes = {name: caps.write_mode for name, caps in (snapshot.capabilities or {}).items()}
    names = {str(model.backend).strip().lower() for model in snapshot.models}
    return frozenset(name for name in names if is_advisor_escalation(name, advisor, modes))


def escalation_candidates(db_path: Path | None) -> list[Candidate]:
    """The escalation dispatch's candidates: the advisor's models, and nothing else (ADR 0012 §7, ADR 0023 §1).

    That is a snapshot's ``ESCALATION`` rows, and — since ADR 0023 made those models regular ``ACTIVE`` candidates —
    the ``ACTIVE`` rows of the escalation's own backend (the advisor's, when it can write): a fix that escalated must
    still find the advisor's backend, whatever the eligibility table says about regular work.

    They are never ranked with the regular candidates, and they are the only candidates of an escalation dispatch.
    Without a snapshot, or with no row of either kind, the list is empty and nothing can be escalated.
    """
    snapshot = latest_snapshot(db_path)
    if snapshot is None:
        return []
    models = _snapshot_models(snapshot)
    backends = escalation_backends(snapshot)
    candidates: list[Candidate] = []
    seen: set[str] = set()
    for row in snapshot.eligibility:
        state = Eligibility(row.state)
        ref = str(row.ref).strip().lower()
        if state is not Eligibility.ESCALATION:
            if not (state is Eligibility.ACTIVE and ref.partition(":")[0] in backends):
                continue
        if not ref or ref in seen:
            continue
        info = models.get(ref) or _info_from_registry(ref)
        if info is None:
            continue
        seen.add(ref)
        candidates.append(Candidate(ref=info.ref, info=info, eligibility=Eligibility.ESCALATION))
    return candidates


def pinned_escalation_candidates(
    ranked: Sequence[Candidate], decision: ModelRoutingDecision
) -> list[Candidate]:
    """The escalation candidates in the decision's order, from the pinned model onward (ADR 0012 §7).

    The repair loop pins every attempt to one candidate (``repair.pin_decision``), escalated or not, so the snapshot's
    order alone would send every escalation attempt to the first candidate: the candidates ranked before the pinned
    one already used their ``max_attempts`` and are dropped, and the pinned one is first. The decision carries the
    order the loop walks (its selected model, then its alternatives), so a reordered escalation walk — the routing
    measurement of ADR 0016 §5 reorders it — is followed as it is: a candidate that already exhausted its attempts is
    never re-exposed by the snapshot's static order. A decision that names no escalation candidate (a caller that did
    not pin) leaves the snapshot's order as it is.
    """
    if decision.selected_model is None:
        return list(ranked)
    pinned = _qualified_ref(decision.selected_model.value, decision.backend)
    by_ref = {candidate.ref.strip().lower(): candidate for candidate in ranked}
    if pinned not in by_ref:
        return list(ranked)
    order: list[Candidate] = [by_ref[pinned]]
    seen: set[str] = {pinned}
    for raw in decision.alternatives:
        ref = str(raw or "").strip().lower()
        candidate = by_ref.get(ref)
        if candidate is None or ref in seen:
            continue
        seen.add(ref)
        order.append(candidate)
    return order


def quota_by_pool(snapshot: Snapshot | None) -> dict[str, QuotaReading]:
    """The lowest reading of each quota pool: the dispatcher skips a candidate whose pool is nearly empty.

    An unknown reading (``percent_left is None``) is kept only while no known reading of the pool exists, so a
    known low reading always wins over an unknown one.

    A pool the CLI renamed is also reachable under the name the models carry: ``quota_capacity.reconcile_pools`` matches
    the two sides by family hint when one new name can be only that pool, so a candidate whose ``quota_pool`` is
    "Gemini Models" still finds the reading "Google Gemini" and is skipped when that window is out. A rename nobody can
    resolve is the ``quota_pool_unknown`` alert's job, never a silent full-quota reading.
    """
    lowest: dict[str, QuotaReading] = {}
    readings = list(snapshot.quota) if snapshot is not None else []
    for _backend, reading in readings:
        pool = str(reading.pool)
        current = lowest.get(pool)
        if current is None:
            lowest[pool] = reading
        elif reading.is_known and (not current.is_known or reading.percent_left < current.percent_left):
            lowest[pool] = reading
    if snapshot is None or not lowest:
        return lowest
    from agi_maestro import quota_capacity

    models = list(getattr(snapshot, "models", ()) or ())
    for backend in {str(item[0]).strip().lower() for item in readings}:
        own_readings = [reading for name, reading in readings if str(name).strip().lower() == backend]
        own_models = [model for model in models if str(model.backend).strip().lower() == backend]
        names = quota_capacity.reconcile_pools(own_models, own_readings)
        for declared, observed in names.mapped.items():
            reading = lowest.get(observed)
            if reading is not None and declared not in lowest:
                lowest[declared] = reading
    return lowest


def is_v2_table(table: RoutingTable) -> bool:
    """Whether the table is a v2 table (ADR 0011 §6): built by the v2 engine, or ranking a non-``agy`` backend.

    A v2 table may hold one candidate per tier (a single ``vibe:...`` model), so the stored form alone does not tell
    which engine built it: the engine recorded in the table's evidence does, and so does any candidate on another
    backend than ``agy`` (the phase 1 adapter path only knows agy).
    """
    if str(getattr(table, "engine", "") or "").strip().lower() == "v2":
        return True
    for tier in table.assignments:
        refs = table.candidates_for(tier)
        if len(refs) > 1:
            return True
        if any(ref.partition(":")[0].strip().lower() != "agy" for ref in refs):
            return True
    return False


def require_dispatcher(db_path: Path | None) -> tuple[Snapshot, RoutingTable]:
    """The latest discovery snapshot and the active routing table, or ``DispatcherUnavailable`` (ADR 0011 §8).

    Every pipeline step that calls a model asks this first: without a snapshot the families are unknown, and without
    an active v2 table there is nothing measured to route to. An invalid or unreadable active table is an error too,
    never a silent fallback: its own message is part of the error, so a broken table is never hidden.

    A snapshot older than the configured ``[discovery] max_age_hours`` (24 by default) is refreshed first, so a
    withdrawn model is noticed without anyone running ``agimaestro agents``. A failed refresh never blocks the step:
    the old snapshot stays and a warning is recorded. When the snapshot marks a model of the active table
    ``NOT_OFFERED``, the table follows (``model_withdrawal``): once per run, a new proposal is built and the owner
    gets a notice.
    """
    snapshot = latest_snapshot(db_path)
    if snapshot is None:
        raise DispatcherUnavailable(NO_SNAPSHOT_MESSAGE)
    fresh = False
    settings_max_age: Any = MAX_SNAPSHOT_AGE
    try:
        from agi_maestro import paths

        settings = DiscoverySettings.from_config(paths.load_config())
        settings_max_age = timedelta(hours=settings.max_age_hours)
    except Exception as exc:  # noqa: BLE001 - a malformed config is the user's error; the step still gets its warning
        _warn_preflight(db_path, "DISCOVERY_CONFIG_INVALID", {"error": f"{type(exc).__name__}: {exc}"})
    if is_stale(snapshot, settings_max_age):
        try:
            snapshot = take_snapshot(db_path)
            fresh = True
        except Exception as exc:  # noqa: BLE001 - a failed refresh never blocks the step: the old snapshot stays
            _warn_preflight(db_path, "DISCOVERY_REFRESH_FAILED", {"error": f"{type(exc).__name__}: {exc}"})
    try:
        table = get_active_routing_table(db_path=db_path)
    except RoutingTableError as exc:
        raise DispatcherUnavailable(f"{NO_MEASURED_TABLE_MESSAGE} ({exc})") from exc
    if not is_v2_table(table):
        raise DispatcherUnavailable(NO_MEASURED_TABLE_MESSAGE)
    from agi_maestro.model_withdrawal import handle_withdrawn_models, withdrawn_refs

    withdrawn = withdrawn_refs(table, snapshot)
    if withdrawn:
        handle_withdrawn_models(db_path, withdrawn, refreshed=fresh)
    return snapshot, table


def _warn_preflight(db_path: Path | None, event_type: str, details: Mapping[str, Any]) -> None:
    """Record a preflight warning in the database, best effort: it must never stop the step it warns about."""
    if db_path is None:
        return
    try:
        from agi_maestro.db import connect, record_event

        with connect(Path(db_path)) as conn:
            record_event(conn, event_type, details=dict(details), level="WARNING")
            conn.commit()
    except Exception:  # noqa: BLE001 - the step runs on the old snapshot, whatever the database says
        pass


def _family_and_line(db_path: Path | None, model_ref: str) -> tuple[str, str]:
    """The family and line of a model ref: the latest discovery snapshot first, else ``model_registry``."""
    try:
        qualified = qualify_model(model_ref)
    except ModelRefError:
        return UNKNOWN_FAMILY, ""
    snapshot = latest_snapshot(db_path)
    for model in (snapshot.models if snapshot is not None else ()):
        if str(model.ref).strip().lower() == qualified:
            family = str(model.family).strip().lower() or UNKNOWN_FAMILY
            line = str(model.line).strip().lower() or model_line(qualified)
            return family, line
    return model_family(qualified), model_line(qualified)


def primary_attested_model(db_path: Path | None, run_row: Any) -> AttestedModel | None:
    """The model whose work is being verified, as the independence check needs it (ADR 0011 §3).

    ``audit_runs.primary_model`` and ``primary_model_attestation`` are the only sources; the family and line come
    from the latest discovery snapshot, else from ``model_registry``. A missing model gives ``None`` (nothing to be
    independent of), and a missing or unknown attestation level is ``REQUESTED_ONLY`` (fail closed).
    """
    if run_row is None:
        return None
    keys = set(run_row.keys()) if hasattr(run_row, "keys") else set()
    raw_model = str(run_row["primary_model"] or "").strip() if "primary_model" in keys else ""
    if not raw_model:
        return None
    raw_attestation = (
        str(run_row["primary_model_attestation"] or "").strip() if "primary_model_attestation" in keys else ""
    )
    try:
        attestation = AttestationLevel(raw_attestation.upper())
    except ValueError:
        attestation = AttestationLevel.REQUESTED_ONLY
    family, line = _family_and_line(db_path, raw_model)
    return AttestedModel(family=family, line=line, attestation=attestation)


def _row_value(row: Any, key: str) -> Any:
    """One column of a row (``sqlite3.Row`` or a mapping), or ``None`` when the row does not carry it."""
    if row is None:
        return None
    keys = set(row.keys()) if hasattr(row, "keys") else set()
    return row[key] if key in keys else None


def _attestation_level(raw: Any) -> AttestationLevel:
    """An attestation status as a level: a missing or unknown status is ``REQUESTED_ONLY`` (fail closed)."""
    try:
        return AttestationLevel(str(raw or "").strip().upper())
    except ValueError:
        return AttestationLevel.REQUESTED_ONLY


def _verification_run_row(db_path: Path | None, verification_run_id: str) -> Any:
    """The ``audit_verification_runs`` row of one verification run, or ``None`` when it is not stored."""
    if db_path is None or not Path(db_path).is_file():
        return None
    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute(
                "SELECT * FROM audit_verification_runs WHERE verification_run_id=?", (verification_run_id,)
            ).fetchone()
    except sqlite3.Error:  # no verification tables yet
        return None


def verifier_attested_model(db_path: Path | None, vrun_row: Any) -> AttestedModel | None:
    """The verifier of one verification run, as the independence check needs it (ADR 0011 §3).

    ``audit_verification_runs.verifier_model_id`` is the model and ``verifier_attestation_status`` its attestation;
    the family comes from the migration 4 ``verifier_family`` column, and from the latest discovery snapshot (else
    ``model_registry``) when that column is empty. The line is the model ref without its effort. A missing model
    gives ``None``; a missing or unknown attestation level is ``REQUESTED_ONLY`` (fail closed).
    """
    raw_model = str(_row_value(vrun_row, "verifier_model_id") or "").strip()
    if not raw_model:
        return None
    try:
        qualified = _qualified_ref(raw_model, str(_row_value(vrun_row, "verifier_backend") or "").strip()) or raw_model
    except ModelRefError:
        qualified = raw_model
    family = str(_row_value(vrun_row, "verifier_family") or "").strip().lower()
    line = ""
    if not family:
        family, line = _family_and_line(db_path, qualified)
    return AttestedModel(
        family=family or UNKNOWN_FAMILY,
        line=line or canonical_line(qualified),
        attestation=_attestation_level(_row_value(vrun_row, "verifier_attestation_status")),
    )


def author_attested_model(db_path: Path | None, run_row: Any, candidate: Any) -> AttestedModel | None:
    """The model that authored a candidate finding, as the independence check needs it (ADR 0011 §3).

    A primary-origin candidate's author is the run's primary model (:func:`primary_attested_model`). A
    verifier-discovered candidate's author is the verifier of the verification run that discovered it
    (``discovered_in_verification_run_id``): its model, family, line and attestation come from that
    ``audit_verification_runs`` row, never from the run's primary model. ``None`` when the author cannot be
    resolved: there is nothing to be independent of, so every caller fails closed.
    """
    if str(_row_value(candidate, "source_origin") or "").strip().upper() != "VERIFIER_DISCOVERED":
        return primary_attested_model(db_path, run_row)
    discovering_run_id = str(_row_value(candidate, "discovered_in_verification_run_id") or "").strip()
    if not discovering_run_id:
        return None
    return verifier_attested_model(db_path, _verification_run_row(db_path, discovering_run_id))


def primary_pass_authors(db_path: Path | None, run_row: Any) -> list[AttestedModel]:
    """The models of the run's other FINISHED primary passes, with the attestation each recorded (ADR 0015 §3).

    ``audit_runs.primary_model`` names the model of one pass only, but every pass that finished produced candidates,
    so every one of its models is an author of the run's ``PRIMARY`` candidates. A pass row written before the
    attestation was recorded (``attestation_status`` NULL) is left out and the run keeps today's behaviour: the run's
    primary model alone. The list is empty when the run has no such row or the table cannot be read.
    """
    run_id = str(_row_value(run_row, "run_id") or "").strip()
    if not run_id or db_path is None or not Path(db_path).is_file():
        return []
    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT model, attestation_status FROM audit_primary_passes
                    WHERE run_id=? AND status='FINISHED' AND model IS NOT NULL AND TRIM(model) != ''
                      AND attestation_status IS NOT NULL AND TRIM(attestation_status) != ''
                    ORDER BY finished_at ASC, rowid ASC""",
                (run_id,),
            ).fetchall()
    except sqlite3.Error:  # no such table or column: a database from before the attestation was recorded
        return []
    authors: list[AttestedModel] = []
    for row in rows:
        family, line = _family_and_line(db_path, str(row["model"]).strip())
        author = AttestedModel(family=family, line=line, attestation=_attestation_level(row["attestation_status"]))
        if author not in authors:
            authors.append(author)
    return authors


def primary_pass_conversations(db_path: Path | None, run_row: Any) -> list[str]:
    """The agent conversations of the run's FINISHED primary passes, oldest first (migration 54).

    ``audit_runs.agent_conversation_id`` names the conversation of one pass, but a multi-pass run's verifier has to
    be independent of every conversation that produced candidates, not only of the one the row kept. A pass row
    written before the conversation was recorded (``conversation_id`` NULL) is left out, and a run without such rows
    keeps today's behaviour: the run's own conversation alone.
    """
    run_id = str(_row_value(run_row, "run_id") or "").strip()
    if not run_id or db_path is None or not Path(db_path).is_file():
        return []
    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
            rows = conn.execute(
                """SELECT conversation_id FROM audit_primary_passes
                    WHERE run_id=? AND status='FINISHED' AND conversation_id IS NOT NULL
                      AND TRIM(conversation_id) != ''
                    ORDER BY finished_at ASC, rowid ASC""",
                (run_id,),
            ).fetchall()
    except sqlite3.Error:  # no such table or column: a database from before the conversation was recorded
        return []
    return [str(row[0]).strip() for row in rows]


def candidate_author_models(db_path: Path | None, run_row: Any, candidate: Any) -> list[AttestedModel]:
    """Every model that may have authored a candidate finding (ADR 0011 §3), or ``[]`` when one cannot be resolved.

    A verifier-discovered candidate has the one author :func:`author_attested_model` names. A primary-origin
    candidate was produced by one of the run's primary passes, and the candidate does not record which: its authors
    are the run's primary model and the model of every other pass that finished, so a verifier is only independent
    of the candidate when it is independent of all of them (the weakest level counts). A single-pass run, and a run
    whose passes all used one model, has exactly one author, as before.
    """
    author = author_attested_model(db_path, run_row, candidate)
    if author is None:
        return []
    if str(_row_value(candidate, "source_origin") or "").strip().upper() == "VERIFIER_DISCOVERED":
        return [author]
    authors = [author]
    for other in primary_pass_authors(db_path, run_row):
        if other not in authors:
            authors.append(other)
    return authors


def record_attempt(
    db_path: Path,
    *,
    task: DispatchTask,
    candidate: Candidate,
    result: DispatchResult | None,
    attempt: Attempt,
    audit_run_id: str | None = None,
    verification_run_id: str | None = None,
    finding_fingerprint: str | None = None,
    task_risk: str = "NORMAL",
    routing_policy_version: str = POLICY_VERSION,
    decision_reason: str | None = None,
    idempotency_key: str | None = None,
    budget_kind: str | None = None,
    project_key: str | None = None,
) -> str:
    """Record one dispatcher attempt as a ``model_dispatches`` row and return its id.

    ``record_model_dispatch`` keeps the row's conventions (ids, idempotency key, token accounting); the migration 4
    columns ``backend``, ``family``, ``attestation_level`` and ``cost_usd`` are filled here. A skipped attempt has no
    result: its reason goes to ``fallback_reason`` and its status is ``SKIPPED``. The dispatcher leaves
    ``error_message`` empty when it rejects an answer for its schema, so the attempt's validation errors are recorded
    instead of a blank message.

    The row also carries the per-job budget's two columns (ADR 0015 §8, migration 29): ``budget_scope_id`` is the
    Engine job's id or the foreground CLI process's own id, and ``quota_pool`` is the candidate's pool as the router
    and the quota readers name it, else its backend name. That is what the pre-dispatch check counts.
    ``budget_kind`` is the ``[budget.<kind>]`` table the row counts under; a verification row is written under
    ``<scope>:verification``, so the audit's two shares stay independent (ADR 0014 §5).

    ``project_key`` is the project the dispatch was made for (ADR 0016 §2, migration 31): the usage dashboard groups
    by it, and a dispatch that names no project stays unattributed.

    The quota a run reported in its own stream (``DispatchResult.quota_readings``) is stored as ``quota_samples`` here,
    after the row is recorded: it was reported for free, so no reader has to be started for it.
    """
    from agi_maestro import budget
    from agi_maestro.db import connect, record_model_dispatch

    resolved_kind = budget_kind or budget.current_kind()
    attestation = result.attestation if result is not None else None
    error_message = None
    if result is not None:
        error_message = result.error_message or "; ".join(attempt.schema_errors) or None
    with connect(db_path) as conn:
        dispatch_id = record_model_dispatch(
            conn,
            task_type=task.task_type.value,
            task_risk=task_risk,
            requested_model=candidate.ref,
            observed_model=result.observed_model if result is not None else None,
            reasoning_level=candidate.info.effort,
            model_identity_source=attestation.value if attestation is not None else "UNVERIFIED",
            model_attestation_status=(
                attestation.value if attestation is not None else "MODEL_ATTESTATION_INCOMPLETE"
            ),
            routing_policy_version=routing_policy_version,
            audit_run_id=audit_run_id,
            verification_run_id=verification_run_id,
            finding_fingerprint=finding_fingerprint,
            conversation_id=result.session_id if result is not None else None,
            input_tokens=result.input_tokens if result is not None else 0,
            output_tokens=result.output_tokens if result is not None else 0,
            thinking_tokens=result.thinking_tokens if result is not None else 0,
            total_tokens=result.total_tokens if result is not None else 0,
            execution_duration=attempt.duration_seconds,
            fallback_reason=attempt.skipped_reason or None,
            error_code=result.status.value if result is not None and not result.ok else None,
            error_message=error_message,
            dispatch_status=attempt.status.value if attempt.status is not None else "SKIPPED",
            decision_reason=decision_reason,
            idempotency_key=idempotency_key,
            budget_scope_id=budget.scope_for(resolved_kind),
            quota_pool=budget.pool_for_candidate(candidate),
            budget_kind=resolved_kind,
            project_key=project_key,
        )
        conn.execute(
            """UPDATE model_dispatches
               SET backend=?, family=?, attestation_level=?, cost_usd=?
               WHERE dispatch_id=?""",
            (
                candidate.info.backend,
                candidate.info.family,
                attestation.value if attestation is not None else None,
                result.cost_usd if result is not None else None,
                dispatch_id,
            ),
        )
    try:
        from agi_maestro import model_identity

        model_identity.record_from_result(
            db_path,
            candidate.ref,
            result,
            dispatch_status=attempt.status.value if attempt.status is not None else "SKIPPED",
        )
    except Exception:  # noqa: BLE001 - recording the model identity must never fail the dispatch
        pass
    if result is not None and result.quota_readings:
        # The quota the run's own stream reported (claude's rate_limit_event) is a sample like any reader's: it costs
        # nothing, and it is what discovery reads back for a pool that has no reader of its own.
        from agi_maestro import model_quota

        model_quota.record_stream_samples(db_path, result.quota_readings)
    return dispatch_id


def attempt_label(attempt: Attempt) -> str:
    """One attempt as ``ref (reason)``: the skip reason when it was skipped, else its dispatch status."""
    reason = str(attempt.skipped_reason or "")
    if not reason:
        reason = attempt.status.value if attempt.status is not None else "SKIPPED"
    return f"{attempt.ref} ({reason})"


def dispatcher_backends(backends: Mapping[str, Backend] | None) -> dict[str, Backend]:
    """The backends the dispatcher may use, by name (the registry's defaults unless injected)."""
    if backends is not None:
        return dict(backends)
    from agi_maestro.backends.registry import default_backends

    return {backend.name: backend for backend in default_backends()}


def _capability_candidates(
    candidates: Sequence[Candidate],
    backends: Mapping[str, Any],
    *,
    supported: Callable[[Any], bool],
    skip_reason: str,
) -> tuple[list[Candidate], list[tuple[Candidate, Attempt]]]:
    """Split candidates by one backend capability, keeping the dropped ones with their skip attempt.

    A candidate whose backend is not registered is left to the dispatcher, which records ``BACKEND_MISSING`` itself.
    The dropped candidates are returned, not recorded: a skip ranked after the candidate the dispatcher accepts was
    never reached, so the caller records only the skips the walk reached.
    """
    usable: list[Candidate] = []
    dropped: list[tuple[Candidate, Attempt]] = []
    for candidate in candidates:
        backend = backends.get(str(candidate.info.backend))
        if backend is None:
            usable.append(candidate)
            continue
        try:
            ok = bool(supported(backend.capabilities))
        except Exception:  # noqa: BLE001 - an unreadable capability means "cannot"
            ok = False
        if ok:
            usable.append(candidate)
            continue
        dropped.append((candidate, Attempt(ref=candidate.ref, status=None, skipped_reason=skip_reason)))
    return usable, dropped


def read_only_candidates(
    candidates: Sequence[Candidate], backends: Mapping[str, Any]
) -> tuple[list[Candidate], list[tuple[Candidate, Attempt]]]:
    """The candidates whose backend can run a task read-only, and the dropped ones with their attempt.

    Read-only tasks never use a backend that cannot be told not to write (ADR 0011 §7). The check lives here, not in
    the dispatcher: it is a property of the task, not of routing.
    """
    return _capability_candidates(
        candidates,
        backends,
        supported=lambda caps: bool(caps.read_only_mode),
        skip_reason="READ_ONLY_UNSUPPORTED",
    )


def write_candidates(
    candidates: Sequence[Candidate], backends: Mapping[str, Any]
) -> tuple[list[Candidate], list[tuple[Candidate, Attempt]]]:
    """The candidates whose backend can edit files under the request's cwd and nothing else, and the dropped ones.

    A write task never goes to a backend whose ``write_mode`` is not ``FILE_TOOLS`` (ADR 0012 §2): a backend that
    cannot keep an edit to the file tools is never a write candidate. The check lives here, not in the dispatcher,
    for the same reason as the read-only one: it is a property of the task, not of routing.
    """
    return _capability_candidates(
        candidates,
        backends,
        supported=lambda caps: WriteMode(caps.write_mode) is WriteMode.FILE_TOOLS,
        skip_reason="NO_WRITE_MODE",
    )


def _record_skips(
    dropped: Sequence[tuple[Candidate, Attempt]],
    ranked: Sequence[Candidate],
    chosen_ref: str | None,
    task: DispatchTask,
    record: Callable[[DispatchTask, Candidate, DispatchResult | None, Attempt], None],
) -> None:
    """Record the capability skips the dispatcher reached.

    Nothing accepted: every candidate was walked, so every skip is recorded. Otherwise only the skips ranked before
    the accepted candidate are: a skip ranked after it was never reached.
    """
    order = {candidate.ref: index for index, candidate in enumerate(ranked)}
    limit = order.get(chosen_ref) if chosen_ref is not None else None
    for candidate, attempt in dropped:
        if limit is not None and order.get(candidate.ref, 0) > limit:
            continue
        try:
            record(task, candidate, None, attempt)
        except Exception:  # noqa: BLE001 - a failed record never blocks the pass, as in the dispatcher
            pass


def record_read_only_skips(
    dropped: Sequence[tuple[Candidate, Attempt]],
    ranked: Sequence[Candidate],
    chosen_ref: str | None,
    task: DispatchTask,
    record: Callable[[DispatchTask, Candidate, DispatchResult | None, Attempt], None],
) -> None:
    """Record the read-only skips the dispatcher reached (``READ_ONLY_UNSUPPORTED``)."""
    _record_skips(dropped, ranked, chosen_ref, task, record)


def record_write_skips(
    dropped: Sequence[tuple[Candidate, Attempt]],
    ranked: Sequence[Candidate],
    chosen_ref: str | None,
    task: DispatchTask,
    record: Callable[[DispatchTask, Candidate, DispatchResult | None, Attempt], None],
) -> None:
    """Record the write-mode skips the dispatcher reached (``NO_WRITE_MODE``)."""
    _record_skips(dropped, ranked, chosen_ref, task, record)


def _dispatch(
    db_path: Path,
    *,
    task_type: TaskType,
    decision: ModelRoutingDecision,
    prompt: str,
    cwd: Path,
    schema: Mapping[str, Any] | None,
    timeout_seconds: int,
    audit_run_id: str | None,
    snapshot: Snapshot | None,
    backends: Mapping[str, Backend] | None,
    allow_reserve: bool,
    read_only: bool,
    primary: AttestedModel | None,
    required_independence: IndependenceLevel,
    finding_fingerprint: str | None = None,
    escalation: bool = False,
    budget_kind: str | None = None,
    project_key: str | None = None,
) -> DispatchOutcome:
    """Run one structured task through the backend-agnostic dispatcher, read-only or writing.

    Mirrors the primary audit's pass dispatch: builds the ``DispatchTask``, resolves ranked candidates from the
    routing decision and latest snapshot, filters ``RESERVE`` unless ``allow_reserve`` is true, drops backends that
    cannot run the task (recording only the skips reached), runs ``Dispatcher`` with quota readings from
    ``snapshot``, and records every attempt via :func:`record_attempt`.

    ``budget_kind`` is the ``[budget.<kind>]`` table the dispatch counts under (ADR 0015 §8); without it the kind is
    the process's own (the Engine job's kind, else ``cli``). The gate is built here, so every dispatch this module
    makes is checked before it is sent. The same kind is what the reservation for scarce models reads (ADR 0016 §2):
    it travels on the task, so the dispatcher's reserve gate never translates a task type into a kind.

    ``escalation`` replaces the routing decision's candidates with the latest snapshot's ``ESCALATION`` rows
    (:func:`escalation_candidates`) and marks the task as an escalation dispatch (ADR 0012 §7): the regular
    candidates are not offered again, and the dispatcher refuses an ``ESCALATION`` candidate for any other task. The
    decision's pinned model starts the escalation walk (:func:`pinned_escalation_candidates`), so an attempt is pinned
    to one escalation candidate the same way a regular attempt is.
    """
    from agi_maestro import budget, quota_reserve

    resolved_backends = dispatcher_backends(backends)
    resolved_budget_kind = str(budget_kind) if budget_kind else budget.current_kind()
    task = DispatchTask(
        task_type=task_type,
        prompt=prompt,
        cwd=cwd,
        timeout_seconds=timeout_seconds,
        json_schema=schema,
        read_only=read_only,
        primary=primary,
        required_independence=required_independence,
        allow_reserve=allow_reserve,
        allow_escalation=escalation,
        budget_kind=resolved_budget_kind,
    )

    def _record(task_: DispatchTask, candidate: Candidate, result: DispatchResult | None, attempt: Attempt) -> None:
        record_attempt(
            db_path,
            task=task_,
            candidate=candidate,
            result=result,
            attempt=attempt,
            audit_run_id=audit_run_id,
            finding_fingerprint=finding_fingerprint,
            task_risk=decision.task_risk.value,
            routing_policy_version=decision.policy_version,
            decision_reason=decision.decision_reason,
            budget_kind=budget_kind,
            project_key=resolved_project_key,
        )

    # The project the dispatch is made for (ADR 0016 §2): the caller's own key, else the run's. It is resolved
    # before the first recorded attempt, so a skip carries it too.
    resolved_project_key = project_key
    if not resolved_project_key and audit_run_id:
        from agi_maestro.db import project_key_for_run

        resolved_project_key = project_key_for_run(db_path, audit_run_id)

    if escalation:
        # An escalation dispatch offers the advisor's models and nothing else (ADR 0012 §7), from the pinned one on:
        # the candidates before it already used their attempts.
        ranked = pinned_escalation_candidates(escalation_candidates(db_path), decision)
    else:
        ranked = candidates_for_task(db_path, decision)
        if not allow_reserve:
            # A RESERVE model is only a candidate when the project allows reserves (ADR 0011 §5): filtering it
            # here keeps it out of the capability check and out of the recorded skips.
            ranked = [c for c in ranked if Eligibility(c.eligibility) is not Eligibility.RESERVE]
    if read_only:
        candidates, dropped = read_only_candidates(ranked, resolved_backends)
        record_skips = record_read_only_skips
        capability_label = "run read-only"
    else:
        candidates, dropped = write_candidates(ranked, resolved_backends)
        record_skips = record_write_skips
        capability_label = "write"
    if not candidates:
        record_skips(dropped, ranked, None, task, _record)
        if dropped:
            missing = "; ".join(attempt_label(attempt) for _, attempt in dropped)
        elif escalation:
            missing = (
                "the latest discovery snapshot has no ESCALATION model: name the advisor's backend in "
                "[advisor] backend and keep it out of regular work with [policy] never_worker"
            )
        else:
            missing = "the routing table offers no dispatchable model"
        return DispatchOutcome(
            ok=False,
            result=None,
            ref=None,
            independence=None,
            attempts=tuple(attempt for _, attempt in dropped),
            reason=f"No candidate can {capability_label}: {missing}.",
        )
    from agi_maestro import model_outcomes

    dispatcher = Dispatcher(
        resolved_backends,
        quota=quota_by_pool(snapshot),
        recorder=_record,
        budget=budget.gate(db_path, budget_kind, project_key=resolved_project_key),
        # The reservation for scarce models (ADR 0016 §2) is enforced where the quota skips live, with the kind this
        # dispatch counts under: a pool reserved for other kinds skips this candidate with `QUOTA_RESERVED`.
        reserve=quota_reserve.gate(db_path, resolved_budget_kind),
        # Trial fallback (ADR 0024 §4) is only safe for read-only dispatches here: a write dispatch (`dispatch_write`)
        # does not roll back the worktree between candidates inside `Dispatcher.dispatch`, so a second writer would
        # run on top of half-made edits. `repair.py` rolls back the checkpoint only after `dispatch_write` returns.
        on_trial=model_outcomes.trial_checker(db_path) if read_only else None,
    )
    outcome = dispatcher.dispatch(task, candidates)
    record_skips(dropped, ranked, outcome.ref, task, _record)
    from agi_maestro.model_withdrawal import report_model_unavailable

    report_model_unavailable(db_path, outcome)
    # A model that just broke goes last at once, without the advisor (ADR 0024 §4): the attempts' rows are already
    # recorded, so this reads them and asks for the normal proposal when a failed candidate is still ahead of the
    # others in a tier. It does nothing for a candidate that was already broken, is already last, or rebuilt the table
    # in the last day, and every failure of its own is recorded and swallowed.
    model_outcomes.report_broken_attempts(db_path, outcome)
    if outcome.result is None and not outcome.attempts and dropped:
        # Nothing was dispatched at all: the capability skips are the only reason the pass failed.
        return DispatchOutcome(
            ok=False,
            result=None,
            ref=None,
            independence=None,
            attempts=tuple(attempt for _, attempt in dropped),
            reason=(
                f"No candidate could be dispatched: {outcome.reason} ("
                + "; ".join(attempt_label(attempt) for _, attempt in dropped)
                + ")."
            ),
        )
    return outcome


def dispatch_structured(
    db_path: Path,
    *,
    task_type: TaskType,
    decision: ModelRoutingDecision,
    prompt: str,
    cwd: Path,
    schema: Mapping[str, Any] | None,
    timeout_seconds: int,
    audit_run_id: str | None,
    snapshot: Snapshot | None,
    backends: Mapping[str, Backend] | None,
    allow_reserve: bool,
    primary: AttestedModel | None = None,
    required_independence: IndependenceLevel = IndependenceLevel.NONE,
    finding_fingerprint: str | None = None,
    budget_kind: str | None = None,
    project_key: str | None = None,
) -> DispatchOutcome:
    """Run one read-only structured task through the backend-agnostic dispatcher (ADR 0011 §7).

    A read-only task never goes to a backend without read-only mode: those candidates are skipped with
    ``READ_ONLY_UNSUPPORTED`` and recorded when the walk reaches them. ``budget_kind`` is the ``[budget.<kind>]``
    table the dispatch counts under (ADR 0015 §8).
    """
    return _dispatch(
        db_path,
        task_type=task_type,
        decision=decision,
        prompt=prompt,
        cwd=cwd,
        schema=schema,
        timeout_seconds=timeout_seconds,
        audit_run_id=audit_run_id,
        snapshot=snapshot,
        backends=backends,
        allow_reserve=allow_reserve,
        read_only=True,
        primary=primary,
        required_independence=required_independence,
        finding_fingerprint=finding_fingerprint,
        budget_kind=budget_kind,
        project_key=project_key,
    )


def dispatch_write(
    db_path: Path,
    *,
    task_type: TaskType,
    decision: ModelRoutingDecision,
    prompt: str,
    cwd: Path,
    schema: Mapping[str, Any] | None,
    timeout_seconds: int,
    audit_run_id: str | None,
    snapshot: Snapshot | None,
    backends: Mapping[str, Backend] | None,
    allow_reserve: bool,
    primary: AttestedModel | None = None,
    required_independence: IndependenceLevel = IndependenceLevel.NONE,
    finding_fingerprint: str | None = None,
    escalation: bool = False,
    budget_kind: str | None = None,
    project_key: str | None = None,
) -> DispatchOutcome:
    """Run one write task through the backend-agnostic dispatcher (ADR 0012 §2).

    The same shape as :func:`dispatch_structured`, with ``read_only=False``: the agent may read and edit files under
    ``cwd`` and nothing else. A write task never goes to a backend whose ``write_mode`` is not ``FILE_TOOLS``: those
    candidates are skipped with ``NO_WRITE_MODE`` and recorded when the walk reaches them. The repair loop
    (``repair.py``, ADR 0012 §1) is the caller; ``finding_fingerprint`` ties every attempt's ``model_dispatches`` row
    to the finding it was made for.

    ``escalation=True`` builds an escalation dispatch (ADR 0012 §7): the only candidates are the latest snapshot's
    ``ESCALATION`` rows from the decision's pinned model onward, so the regular workers are not offered again and a
    candidate that used its attempts is not either.
    """
    return _dispatch(
        db_path,
        task_type=task_type,
        decision=decision,
        prompt=prompt,
        cwd=cwd,
        schema=schema,
        timeout_seconds=timeout_seconds,
        audit_run_id=audit_run_id,
        snapshot=snapshot,
        backends=backends,
        allow_reserve=allow_reserve,
        read_only=False,
        primary=primary,
        required_independence=required_independence,
        finding_fingerprint=finding_fingerprint,
        escalation=escalation,
        budget_kind=budget_kind,
        project_key=project_key,
    )
