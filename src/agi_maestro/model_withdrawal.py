"""A model the provider no longer offers never stays in the active routing table (ADR 0011 §2, §8).

Two triggers, one reaction. A dispatch may answer ``MODEL_UNAVAILABLE`` (the backend no longer knows the requested
model), or a fresh discovery snapshot may mark a model of the active routing table ``NOT_OFFERED``. Either way the
table follows: discovery is refreshed (unless it just was), a new v2 proposal is built
(:func:`agi_maestro.model_routing_proposals.create_proposal`) and auto-approved when every gate passes, and the owner
hears about it through a notice (:mod:`agi_maestro.model_notices`; they read notices in chat only).

The reaction runs once per run (per database, per process), not once per failed call, and it never breaks the run that
triggered it: a failed refresh, proposal or notice is a warning, and the audit keeps running on the remaining
candidates. No model or vendor name appears here; the withdrawn refs and the snapshot facts carry them.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Iterable, Mapping

from agi_maestro.backends.base import DispatchStatus, EligibilityReason
from agi_maestro.discovery import Snapshot, take_snapshot
from agi_maestro.model_registry import ModelRefError, RoutingTable, qualify_model, tier_refs

WITHDRAWN_NOTICE_KIND = "MODEL_WITHDRAWN"

_LOCK = threading.Lock()
# One reaction per withdrawal: the same database and the same withdrawn models within this window are handled once
# (a run calls this after every pass). A long-lived process (the phase 6 service, the Engine) reacts again to a later
# run or to another model, so the record expires instead of growing forever.
HANDLE_WINDOW_SECONDS = 3600
_HANDLED: dict[tuple[str, tuple[str, ...]], float] = {}


def withdrawn_refs(table: RoutingTable, snapshot: Snapshot | None) -> list[str]:
    """The active table's candidates the snapshot marks ``NOT_OFFERED`` (qualified refs, sorted)."""
    if snapshot is None:
        return []
    not_offered = {str(row.ref).strip().lower() for row in snapshot.eligibility
                   if row.reason is EligibilityReason.NOT_OFFERED}
    if not not_offered:
        return []
    out: set[str] = set()
    for refs in getattr(table, "assignments", {}).values():
        for raw in tier_refs(refs):
            try:
                qualified = qualify_model(raw)
            except ModelRefError:
                continue
            if qualified.strip().lower() in not_offered:
                out.add(qualified)
    return sorted(out)


def unavailable_refs(attempts: Iterable[Any]) -> list[str]:
    """The refs whose dispatch attempts answered ``MODEL_UNAVAILABLE`` (sorted, unique)."""
    return sorted({
        str(attempt.ref).strip().lower()
        for attempt in attempts or ()
        if getattr(attempt, "status", None) is DispatchStatus.MODEL_UNAVAILABLE
    })


def report_model_unavailable(db_path: Path | None, outcome: Any) -> None:
    """After a dispatch: follow the withdrawal when a backend answered ``MODEL_UNAVAILABLE``.

    Safe after every dispatch: nothing happens when no attempt reported it, and the once-per-run guard inside
    keeps repeated calls (one per pass) from repeating the reaction.
    """
    refs = unavailable_refs(getattr(outcome, "attempts", ()) or ())
    if refs:
        handle_withdrawn_models(db_path, refs, refreshed=False)


def handle_withdrawn_models(
    db_path: Path | None,
    refs: Iterable[str],
    *,
    refreshed: bool = False,
) -> dict[str, Any] | None:
    """Refresh discovery, propose a new table without the withdrawn models, and record one notice.

    Returns the reaction's summary, or ``None`` when this run already reacted for this database. Never raises:
    every step that can fail is a warning, so the run that triggered the withdrawal keeps going.
    """
    models = sorted({str(ref).strip().lower() for ref in refs if str(ref or "").strip()})
    if not models:
        return None
    key = (str(Path(db_path)) if db_path is not None else "", tuple(models))
    now = time.monotonic()
    with _LOCK:
        for old_key, at in list(_HANDLED.items()):
            if now - at >= HANDLE_WINDOW_SECONDS:
                del _HANDLED[old_key]
        if key in _HANDLED:
            return None
        _HANDLED[key] = now
    summary: dict[str, Any] = {"models": models, "discovery_refreshed": False}
    if not refreshed:
        summary["discovery_refreshed"] = _refresh(db_path, summary)
    table: dict[str, Any] = {}
    try:
        from agi_maestro.model_routing_proposals import create_proposal, maybe_auto_approve

        proposal = create_proposal(Path(db_path)) if db_path is not None else {}
        table["proposal_status"] = proposal.get("status")
        table["version_id"] = proposal.get("version_id")
        auto = maybe_auto_approve(Path(db_path), proposal) if db_path is not None else None
        if auto is not None:
            table["auto_approval"] = auto.get("status")
            if auto.get("status") == "LEFT_FOR_USER" and proposal.get("version_id"):
                table["approve_command"] = f"agimaestro models proposal approve {proposal['version_id']}"
        summary["table"] = table
    except Exception as exc:  # noqa: BLE001 - the table follows, but the audit must not fail because of it
        table["error"] = f"{type(exc).__name__}: {exc}"
        summary["table"] = table
        _warn(db_path, "MODEL_WITHDRAWAL_PROPOSAL_FAILED", summary, exc)
    try:
        from agi_maestro.model_notices import add_notice

        if db_path is not None:
            add_notice(Path(db_path), WITHDRAWN_NOTICE_KIND, {"models": models, "table": table})
        summary["notice"] = WITHDRAWN_NOTICE_KIND
    except Exception as exc:  # noqa: BLE001 - a notice that cannot be stored is a warning, nothing more
        _warn(db_path, "MODEL_WITHDRAWAL_NOTICE_FAILED", summary, exc)
    return summary


def _refresh(db_path: Path | None, summary: Mapping[str, Any]) -> bool:
    """Take one discovery snapshot; a failure is a warning and the old snapshot stays."""
    if db_path is None:
        return False
    try:
        take_snapshot(Path(db_path))
        return True
    except Exception as exc:  # noqa: BLE001 - a failed refresh never blocks the run
        _warn(db_path, "DISCOVERY_REFRESH_FAILED", summary, exc)
        return False


def _warn(db_path: Path | None, event_type: str, details: Mapping[str, Any], exc: Exception) -> None:
    """Record a warning in the database, best effort: a failed warning is never raised."""
    if db_path is None:
        return
    try:
        from agi_maestro.db import connect, record_event

        with connect(Path(db_path)) as conn:
            record_event(conn, event_type, details=dict(details), level="WARNING")
            conn.commit()
    except Exception:  # noqa: BLE001 - a warning must never break the run it warns about
        pass
