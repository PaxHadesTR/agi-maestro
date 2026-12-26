"""Real-work outcomes and trial status for models (ADR 0024 §4).

Reads ``model_dispatches`` and ``audit_quality_metrics`` without writing or running migrations. Turns real work
(``audit``, ``verification``, ``repair``) into per-``(model_id, kind)`` :class:`Outcome` summaries with exponential
time decay and Bayesian smoothing, plus :func:`broken` (three failures in the last five counted dispatches) and
:func:`on_trial` (no success in any kind of real work yet).
"""

from __future__ import annotations

import sqlite3
import statistics
from collections.abc import Callable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from agi_maestro.db import _parse_timestamp
from agi_maestro.model_registry import KNOWN_BACKENDS, ModelRefError, model_slug

if TYPE_CHECKING:
    from agi_maestro.dispatcher import Candidate

# Exponential half-life in days for weighting real-work samples (ADR 0024 §4).
HALF_LIFE_DAYS: float = 30.0
# Bayesian smoothing prior for the success rate: one failure does not condemn a model, one success does not crown it.
PRIOR_SUCCESS_RATE: float = 0.8
PRIOR_STRENGTH: float = 4.0
# Sliding window and threshold for `broken`: at least 3 failures among the last 5 counted dispatches.
RECENT_WINDOW: int = 5
BROKEN_FAILURE_THRESHOLD: int = 3
# One status more than the window is kept (`Outcome.recent_statuses`), so the window that was in force before the
# newest dispatch is complete and `broke_now` can tell a model that just broke from one that was broken already.
RECENT_KEPT: int = RECENT_WINDOW + 1
# Only recent dispatches can mark a model broken: a failure from last season says nothing about today's CLI.
RECENT_DAYS: float = 30.0

KIND_AUDIT = "audit"
KIND_VERIFICATION = "verification"
KIND_REPAIR = "repair"
REAL_WORK_KINDS: frozenset[str] = frozenset({KIND_AUDIT, KIND_VERIFICATION, KIND_REPAIR})

# Fallback mapping for older `model_dispatches` rows written before `budget_kind` existed.
LEGACY_TASK_TYPE_TO_KIND: dict[str, str] = {
    "PRIMARY_AUDIT": KIND_AUDIT,
    "CRITICAL_VERIFICATION": KIND_VERIFICATION,
    "REPAIR_PLANNING": KIND_REPAIR,
}

# Statuses that reflect the model's work; quota/auth/availability/budget/skip/substitution say nothing about it.
SUCCESS_STATUSES: frozenset[str] = frozenset({"OK", "SUCCESS"})
FAILURE_STATUSES: frozenset[str] = frozenset({"FAILED", "TIMEOUT", "SCHEMA_INVALID", "CLI_EXECUTION_FAILED"})

# The CLI process never started (a missing executable, a bad argument): the machine failed, not the model.
HOST_ERROR_CODES: frozenset[str] = frozenset({"SUBPROCESS_ERROR"})

OutcomeKey = tuple[str, str]


@dataclass(frozen=True)
class Outcome:
    """Real-work summary for one ``(model_id, kind)`` pair."""

    model_id: str
    kind: str
    successes: int
    failures: int
    success_rate: float
    precision: float | None = None
    precision_findings: int | None = None
    median_seconds: float | None = None
    mean_tokens: float | None = None
    last_seen: datetime | None = None
    recent_statuses: tuple[str, ...] = ()


def _normalize_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc)


def _decay_weight(created_at: datetime | None, now_utc: datetime) -> float:
    if created_at is None:
        return 1.0
    age_days = max(0.0, (now_utc - created_at).total_seconds() / 86400.0)
    return 0.5 ** (age_days / HALF_LIFE_DAYS)


def _requested_slug(requested_model: str | None) -> str:
    raw = (requested_model or "").strip()
    if not raw:
        return ""
    try:
        return model_slug(raw)
    except ModelRefError:
        if ":" in raw:
            prefix, _, rest = raw.partition(":")
            if prefix.lower() in KNOWN_BACKENDS and rest.strip():
                return rest.strip()
        return raw


def _resolve_model_id(observed_model: str | None, requested_model: str | None) -> str:
    observed = (observed_model or "").strip()
    if observed:
        return observed
    return _requested_slug(requested_model)


def _resolve_kind(budget_kind: str | None, task_type: str | None) -> str | None:
    bk = (budget_kind or "").strip().lower()
    if bk:
        return bk if bk in REAL_WORK_KINDS else None
    tt = (task_type or "").strip().upper()
    return LEGACY_TASK_TYPE_TO_KIND.get(tt)


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    try:
        rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    except sqlite3.Error:
        return set()
    return {str(row["name"]) for row in rows}


def _read_only_connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def _load_audit_precision(
    conn: sqlite3.Connection,
    now_utc: datetime,
) -> dict[str, tuple[float, int]]:
    """Weighted finding precision and raw evaluated finding count per primary ``observed_model``."""
    cols = _table_columns(conn, "audit_quality_metrics")
    required = {"observed_model", "confirmed_findings", "partially_confirmed_findings", "rejected_findings"}
    if not required.issubset(cols):
        return {}
    created_expr = "created_at" if "created_at" in cols else "NULL AS created_at"
    try:
        rows = conn.execute(
            f"SELECT observed_model, confirmed_findings, partially_confirmed_findings, "
            f"rejected_findings, {created_expr} FROM audit_quality_metrics"
        ).fetchall()
    except sqlite3.Error:
        return {}

    buckets: dict[str, list[float]] = {}
    for row in rows:
        model_id = str(row["observed_model"] or "").strip()
        if not model_id:
            continue
        confirmed = max(0, int(row["confirmed_findings"] or 0))
        partial = max(0, int(row["partially_confirmed_findings"] or 0))
        rejected = max(0, int(row["rejected_findings"] or 0))
        total = confirmed + partial + rejected
        if total <= 0:
            continue
        ts = _parse_timestamp(row["created_at"])
        weight = _decay_weight(ts, now_utc)
        acc = buckets.setdefault(model_id, [0.0, 0.0, 0.0])
        acc[0] += weight * (confirmed + 0.5 * partial)
        acc[1] += weight * total
        acc[2] += total

    result: dict[str, tuple[float, int]] = {}
    for model_id, (w_good, w_total, raw_count) in buckets.items():
        if w_total > 0.0 and raw_count > 0:
            result[model_id] = (w_good / w_total, int(raw_count))
    return result


def outcomes(db_path: Path | str, now: datetime | None = None) -> dict[OutcomeKey, Outcome]:
    """Read real-work model outcomes from ``db_path``, keyed by ``(model_id, kind)``."""
    path = Path(db_path)
    if not path.is_file():
        return {}

    now_utc = _normalize_now(now)
    with closing(_read_only_connect(path)) as conn:
        cols = _table_columns(conn, "model_dispatches")
        if not cols:
            return {}
        budget_kind_expr = "budget_kind" if "budget_kind" in cols else "NULL AS budget_kind"
        cost_expr = "cost_usd" if "cost_usd" in cols else "NULL AS cost_usd"
        try:
            rows = conn.execute(
                f"SELECT rowid, requested_model, observed_model, dispatch_status, task_type, "
                f"{budget_kind_expr}, created_at, execution_duration, total_tokens, {cost_expr}, error_code "
                f"FROM model_dispatches ORDER BY created_at ASC, rowid ASC"
            ).fetchall()
        except sqlite3.Error:
            return {}
        precision_by_model = _load_audit_precision(conn, now_utc)

    # Group counted dispatches by (model_id, kind) while preserving chronological order.
    grouped: dict[OutcomeKey, list[tuple[str, datetime | None, float, float | None, int | None]]] = {}
    for row in rows:
        kind = _resolve_kind(row["budget_kind"], row["task_type"])
        if kind is None:
            continue
        status = str(row["dispatch_status"] or "").strip().upper()
        if status not in SUCCESS_STATUSES and status not in FAILURE_STATUSES:
            continue
        if status in FAILURE_STATUSES and str(row["error_code"] or "").strip().upper() in HOST_ERROR_CODES:
            continue
        model_id = _resolve_model_id(row["observed_model"], row["requested_model"])
        if not model_id:
            continue
        ts = _parse_timestamp(row["created_at"])
        weight = _decay_weight(ts, now_utc)
        raw_dur = row["execution_duration"]
        duration = float(raw_dur) if raw_dur is not None and float(raw_dur) > 0.0 else None
        raw_tok = row["total_tokens"]
        tokens = int(raw_tok) if raw_tok is not None and int(raw_tok) > 0 else None
        grouped.setdefault((model_id, kind), []).append((status, ts, weight, duration, tokens))

    result: dict[OutcomeKey, Outcome] = {}
    for key, samples in grouped.items():
        model_id, kind = key
        successes = 0
        failures = 0
        w_success = 0.0
        w_failure = 0.0
        durations: list[float] = []
        token_counts: list[int] = []
        last_seen: datetime | None = None
        statuses: list[str] = []

        for status, ts, weight, duration, tokens in samples:
            if ts is None or (now_utc - ts).total_seconds() <= RECENT_DAYS * 86400.0:
                statuses.append(status)
            if status in SUCCESS_STATUSES:
                successes += 1
                w_success += weight
            else:
                failures += 1
                w_failure += weight
            if duration is not None:
                durations.append(duration)
            if tokens is not None:
                token_counts.append(tokens)
            if ts is not None and (last_seen is None or ts > last_seen):
                last_seen = ts

        smoothed = (w_success + PRIOR_STRENGTH * PRIOR_SUCCESS_RATE) / (
            w_success + w_failure + PRIOR_STRENGTH
        )
        precision: float | None = None
        precision_findings: int | None = None
        if kind == KIND_AUDIT and model_id in precision_by_model:
            precision, precision_findings = precision_by_model[model_id]

        result[key] = Outcome(
            model_id=model_id,
            kind=kind,
            successes=successes,
            failures=failures,
            success_rate=smoothed,
            precision=precision,
            precision_findings=precision_findings,
            median_seconds=statistics.median(durations) if durations else None,
            mean_tokens=(sum(token_counts) / len(token_counts)) if token_counts else None,
            last_seen=last_seen,
            recent_statuses=tuple(statuses[-RECENT_KEPT:]),
        )
    return result


def broken(outcome: Outcome) -> bool:
    """Whether ``outcome`` has at least three failures among its last five counted dispatches of the last 30 days."""
    recent = outcome.recent_statuses[-RECENT_WINDOW:]
    return sum(1 for status in recent if status in FAILURE_STATUSES) >= BROKEN_FAILURE_THRESHOLD


def broke_now(statuses: Sequence[str]) -> bool:
    """Whether a run of counted statuses just crossed the broken threshold with its newest dispatch.

    ``statuses`` is one ``Outcome.recent_statuses`` (chronological, newest last). A model that was already broken stays
    broken without a new demotion: the table it broke in was rebuilt once, and rebuilding it again for every further
    failure would write a version per dispatch. Three failures in the last five counted dispatches is the threshold
    (``BROKEN_FAILURE_THRESHOLD``), and the newest status is the one that crossed it.

    "Already broken" is the window the newest dispatch pushed along, and it needs one status more than the window:
    :data:`RECENT_KEPT` keeps it, so five statuses plus the one that dropped out are compared, not four.
    """
    history = list(statuses)
    if not history:
        return False
    return _is_broken(history) and not _is_broken(history[:-1])


def _is_broken(statuses: Sequence[str]) -> bool:
    """Whether these counted statuses hold the broken threshold's failures (three in the last five, ADR 0024 §4)."""
    window = list(statuses)[-RECENT_WINDOW:]
    return sum(1 for status in window if status in FAILURE_STATUSES) >= BROKEN_FAILURE_THRESHOLD


def counted_failure(status: Any) -> bool:
    """Whether a dispatch status is one the record counts against the model: a plain failure, a timeout or a bad
    schema. Quota, login, availability, budget and skip statuses say nothing about the model and are not counted."""
    return str(getattr(status, "value", status) or "").strip().upper() in FAILURE_STATUSES


# The record of one automatic demotion per candidate per day: the small table ``maintenance`` keeps, so no migration.
BROKEN_REBUILD_MARKER = "broken-rebuild"
BROKEN_REBUILD_HOURS = 24
BROKEN_DEMOTED_EVENT = "MODEL_BROKEN_DEMOTED"
BROKEN_DEMOTION_FAILED_EVENT = "MODEL_BROKEN_DEMOTION_FAILED"


def report_broken_candidate(
    db_path: Path | str | None,
    ref: str | None,
    *,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """After a failed dispatch: put a model that just broke last in its tiers, through the proposal path.

    ADR 0024 §4 is explicit: "a model that breaks is moved down at once, without the advisor". Before this, nothing
    read :func:`broken` after a dispatch — only a proposal or a review did, and those run on the six-hourly check, at
    most one review a day, or never without an advisor — so a broken #1 candidate kept taking the work and failing
    until the next check, or for as long as a week.

    The reaction is bounded on every side:

    - **after the result is recorded.** The caller runs it once the dispatch's own ``model_dispatches`` row exists, so
      the outcome it reads includes the failure that triggered it.
    - **only when it just broke.** A model that was already broken stays as the table has it; ``broke_now`` reads the
      newest counted dispatch, and the rebuilt table is where the demotion is asked for.
    - **only when the table can still be improved.** A candidate that is already last in every tier it appears in has
      nowhere to go, and one in no tier is not dispatched to.
    - **once per candidate per day** (``BROKEN_REBUILD_HOURS``, one row of ``maintenance_markers``): a failed pass
      that keeps failing does not write a version per attempt.
    - **never a failed run.** Every exception is recorded as an event and swallowed: the dispatch that was already
      failing is the caller's answer, not this reaction's.

    It works without an advisor: the proposal is the fallback ranking's, which puts a broken model behind every model
    that did not break. Returns the reaction's summary, or ``None`` when it did nothing.
    """
    name = str(ref or "").strip()
    if db_path is None or not name:
        return None
    db = Path(db_path)
    moment = _normalize_now(now)
    try:
        keys = _outcome_keys(db, name)
        if not keys:
            return None
        record = outcomes(db, now=moment)
        if not any(broke_now(outcome.recent_statuses) for (model_id, _kind), outcome in record.items()
                   if model_id in keys):
            return None
        if _last_in_its_tiers(db, name):
            return None
        if _demoted_today(db, name, moment):
            return None
    except Exception as exc:  # noqa: BLE001 - a reaction that cannot read its own facts never breaks the run
        _event(db, BROKEN_DEMOTION_FAILED_EVENT, {"ref": name, "error": f"{type(exc).__name__}: {exc}"})
        return None
    summary: dict[str, Any] = {"ref": name, "keys": keys}
    try:
        from agi_maestro import model_ops

        proposal = dict(model_ops.propose_document(db) or {})
        summary["proposal_status"] = proposal.get("status")
        summary["version_id"] = proposal.get("version_id")
        summary["auto_approval"] = (proposal.get("auto_approval") or {}).get("status")
    except Exception as exc:  # noqa: BLE001 - the demotion is best effort, the run keeps going
        summary["error"] = f"{type(exc).__name__}: {exc}"
        _event(db, BROKEN_DEMOTION_FAILED_EVENT, summary)
        return summary
    _mark_demoted(db, name, moment)
    _event(db, BROKEN_DEMOTED_EVENT, summary)
    return summary


def report_broken_attempts(db_path: Path | str | None, outcome: Any) -> list[dict[str, Any]]:
    """After a dispatch: the reaction of :func:`report_broken_candidate` for every counted failure.

    Both dispatch walks call this once their result is recorded: the pipeline's own (``dispatch_bridge._dispatch``)
    and the primary audit's, which builds its candidates itself. A quota, login, availability, budget or skip
    status is not a counted failure and reacts to nothing, and a candidate that appears twice (a schema retry)
    is handled once. Nothing here raises: the reaction records its own failure.
    """
    refs: list[str] = []
    for attempt in getattr(outcome, "attempts", ()) or ():
        ref = str(getattr(attempt, "ref", "") or "").strip()
        if ref and counted_failure(getattr(attempt, "status", None)) and ref not in refs:
            refs.append(ref)
    summaries: list[dict[str, Any]] = []
    for ref in refs:
        summary = report_broken_candidate(db_path, ref)
        if summary is not None:
            summaries.append(summary)
    return summaries


def _outcome_keys(db_path: Path, ref: str) -> list[str]:
    """The identities a ref's real work is recorded under: the exact id it last answered with, else its slug."""
    from agi_maestro import model_identity

    try:
        exact = model_identity.current(db_path).get(_identity_ref(ref))
    except Exception:  # noqa: BLE001 - an identity nobody recorded falls back to the ref itself
        exact = None
    keys: list[str] = []
    for key in (exact, _requested_slug(ref), ref):
        candidate = str(key or "").strip()
        if candidate and candidate not in keys:
            keys.append(candidate)
    return keys


def _last_in_its_tiers(db_path: Path, ref: str) -> bool:
    """Whether the ACTIVE table names ``ref`` and it is already the last candidate of every tier it is in."""
    from agi_maestro import model_registry

    try:
        table = model_registry.load_active_routing_table(db_path=Path(db_path))
    except Exception:  # noqa: BLE001 - a table that cannot be read is no table to improve
        return True
    if table is None:
        return True
    wanted = ref.strip().lower()
    for tier in table.assignments:
        keys = [str(item).strip().lower() for item in table.candidates_for(tier)]
        if wanted in keys and keys[-1] != wanted:
            return False
    # Last in every tier it appears in, or in no tier at all: nothing to improve.
    return True


def _demoted_today(db_path: Path, ref: str, moment: datetime) -> bool:
    """Whether this candidate already rebuilt the table within ``BROKEN_REBUILD_HOURS``."""
    marker = f"{BROKEN_REBUILD_MARKER}:{_identity_ref(ref)}"
    if not Path(db_path).is_file():
        return False
    try:
        with closing(_read_only_connect(Path(db_path))) as conn:
            row = conn.execute(
                "SELECT updated_at FROM maintenance_markers WHERE marker_key=?", (marker,)
            ).fetchone()
    except sqlite3.Error:  # no such table: this candidate never rebuilt one
        return False
    if row is None:
        return False
    stamp = _parse_timestamp(row["updated_at"])
    if stamp is None:
        return False
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return (moment - stamp) < timedelta(hours=BROKEN_REBUILD_HOURS)


def _mark_demoted(db_path: Path, ref: str, moment: datetime) -> None:
    """Record that this candidate rebuilt the table now, so the next failure within a day does not."""
    marker = f"{BROKEN_REBUILD_MARKER}:{_identity_ref(ref)}"
    try:
        from agi_maestro.db import connect

        with connect(Path(db_path)) as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS maintenance_markers (
                       marker_key TEXT PRIMARY KEY,
                       marker_value TEXT NOT NULL,
                       updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"""
            )
            conn.execute(
                """INSERT INTO maintenance_markers(marker_key, marker_value, updated_at) VALUES(?, ?, ?)
                   ON CONFLICT(marker_key) DO UPDATE SET marker_value=excluded.marker_value,
                       updated_at=excluded.updated_at""",
                (marker, "broken", moment.isoformat()),
            )
            conn.commit()
    except Exception:  # noqa: BLE001 - the marker is a bound, not the reaction
        return


def _event(db_path: Path, event_type: str, details: Mapping[str, Any]) -> None:
    """Record one event of the reaction; a record that cannot be written is never raised."""
    try:
        from agi_maestro.db import connect, record_event

        with connect(Path(db_path)) as conn:
            record_event(conn, event_type, details=dict(details), level="WARNING")
            conn.commit()
    except Exception:  # noqa: BLE001 - a record never breaks the reaction it describes
        return


def on_trial(outcomes_map: Mapping[OutcomeKey, Outcome], model_id: str) -> bool:
    """Whether ``model_id`` has no success in any kind of real work yet."""
    target = (model_id or "").strip()
    if not target:
        return True
    for (mid, kind), outcome in outcomes_map.items():
        if mid == target and kind in REAL_WORK_KINDS and outcome.successes > 0:
            return False
    return True


def candidate_on_trial(
    outcomes_map: Mapping[OutcomeKey, Outcome], candidate: Candidate, identities: Mapping[str, str] | None = None
) -> bool:
    """Whether ``candidate`` is on trial.

    The exact id its ref last answered with decides when it is known (``claude:opus`` -> ``claude-opus-5-6``), so an
    alias that moved to a new model is on trial again. Otherwise its ref's slug and its line are looked up.
    """
    exact = (identities or {}).get(_identity_ref(candidate.ref))
    if exact:
        return on_trial(outcomes_map, exact)
    keys: list[str] = []
    ref = (candidate.ref or "").strip()
    if ref:
        keys.append(ref)
    slug = _requested_slug(candidate.ref)
    if slug and slug not in keys:
        keys.append(slug)
    line = (candidate.info.line or "").strip()
    if line and line not in keys:
        keys.append(line)
    if not keys:
        return True
    return all(on_trial(outcomes_map, key) for key in keys)


def _identity_ref(ref: str | None) -> str:
    from agi_maestro.model_identity import normalize_ref

    return normalize_ref(ref)


def trial_checker(db_path: Path | str, *, now: datetime | None = None) -> Callable[[Candidate], bool]:
    """Build a lazy ``Dispatcher(on_trial=...)`` callback backed by ``db_path``."""
    cached: dict[OutcomeKey, Outcome] | None = None
    identities: dict[str, str] = {}

    def _check(candidate: Candidate) -> bool:
        nonlocal cached, identities
        if cached is None:
            from agi_maestro import model_identity

            identities = model_identity.current(db_path)
            cached = outcomes(db_path, now=now)
        return candidate_on_trial(cached, candidate, identities)

    return _check
