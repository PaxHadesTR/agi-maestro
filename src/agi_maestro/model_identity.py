"""AGI Maestro — the exact model id behind each ref (ADR 0024 §1).

A ref such as ``claude:opus`` is only a way to call a model. When the Claude Code CLI updates, ``claude:opus`` can
answer as ``claude-opus-5-5`` one hour and ``claude-opus-5-6`` the next. The exact attested model id is the model's
identity: published results are looked up under it, and a change raises the ``model_identity_changed`` alert.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from agi_maestro.backends.base import AttestationLevel, canonical_line
from agi_maestro.db import connect

IDENTITY_CHANGE_DAYS = 7

_ATTESTED_LEVELS = frozenset({
    AttestationLevel.RUNTIME_ATTESTED.value,
    AttestationLevel.CLI_STREAM.value,
    AttestationLevel.LOCAL.value,
})
_SUCCESS_STATUSES = frozenset({"OK", "SUCCESS"})
# A counted failure says which model answered as well as a success does, and its outcome is looked up under that id
# (`model_outcomes`): recording it only for successes left the failures under the ref's new id, unreadable there.
_COUNTED_FAILURE_STATUSES = frozenset({"FAILED", "TIMEOUT", "SCHEMA_INVALID", "CLI_EXECUTION_FAILED"})
_COUNTED_STATUSES = _SUCCESS_STATUSES | _COUNTED_FAILURE_STATUSES


def normalize_ref(ref: str | None) -> str:
    """Normalize a model ref to ``<backend>:<slug>`` (bare refs belong to ``agy``)."""
    text = str(ref or "").strip().lower()
    if not text:
        return ""
    if ":" not in text:
        return f"agy:{text}"
    return text


def is_attested(attestation: Any) -> bool:
    """True when ``attestation`` proves which model answered (never ``REQUESTED_ONLY`` or unknown)."""
    if isinstance(attestation, AttestationLevel):
        return attestation.counts_for_independence
    raw = str(getattr(attestation, "value", "") or attestation or "").strip().upper()
    return raw in _ATTESTED_LEVELS


def _moment(now: Any = None) -> datetime:
    """Aware UTC datetime from a datetime, stored timestamp string, or current UTC time."""
    from agi_maestro.engine import jobs

    return (jobs.parse_timestamp(now) or jobs.utcnow()).astimezone(timezone.utc)


def _parse_ts(value: Any) -> datetime | None:
    from agi_maestro.engine import jobs

    parsed = jobs.parse_timestamp(value)
    return parsed.astimezone(timezone.utc) if parsed is not None else None


def seed_from_dispatches(conn: sqlite3.Connection) -> int:
    """Seed ``model_identities`` from existing successful ``model_dispatches`` rows.

    Called by migration 52 so an existing installation knows the exact ids of its refs at once. Old rows whose
    ``requested_model`` lacks a ``backend:`` prefix are ``agy`` refs. Explicitly unattested rows
    (``attestation_level = 'REQUESTED_ONLY'``) are skipped. Returns the number of ``(ref, model_id)`` rows written.
    """
    rows = conn.execute(
        """SELECT requested_model, observed_model, created_at
           FROM model_dispatches
           WHERE dispatch_status IN ('OK', 'SUCCESS')
             AND observed_model IS NOT NULL
             AND TRIM(observed_model) != ''
             AND COALESCE(UPPER(attestation_level), '') != 'REQUESTED_ONLY'
           ORDER BY created_at ASC, rowid ASC"""
    ).fetchall()
    grouped: dict[tuple[str, str], tuple[str, str]] = {}
    for row in rows:
        ref = normalize_ref(row["requested_model"])
        model_id = str(row["observed_model"] or "").strip()
        if not ref or not model_id:
            continue
        ts = _moment(row["created_at"]).isoformat()
        key = (ref, model_id)
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = (ts, ts)
        else:
            grouped[key] = (min(existing[0], ts), max(existing[1], ts))
    for (ref, model_id), (first_seen, last_seen) in grouped.items():
        conn.execute(
            """INSERT INTO model_identities(ref, model_id, first_seen, last_seen)
               VALUES(?, ?, ?, ?)
               ON CONFLICT(ref, model_id) DO UPDATE SET
                   first_seen = CASE WHEN excluded.first_seen < first_seen THEN excluded.first_seen ELSE first_seen END,
                   last_seen = CASE WHEN excluded.last_seen > last_seen THEN excluded.last_seen ELSE last_seen END""",
            (ref, model_id, first_seen, last_seen),
        )
    return len(grouped)


def record(
    db_path: Path | str | None,
    ref: str | None,
    model_id: str | None,
    now: Any = None,
) -> dict[str, Any] | None:
    """Record one attested ``(ref, model_id)`` observation.

    Returns ``{"ref", "old_model_id", "new_model_id", "changed_at"}`` once when the newest id of ``ref`` changed,
    and ``None`` on first sighting, on repeat sightings of the same id, or when inputs are empty. Never raises on
    database errors so a failure here can never fail a dispatch.
    """
    norm_ref = normalize_ref(ref)
    clean_id = str(model_id or "").strip()
    if not norm_ref or not clean_id or db_path is None:
        return None
    path = Path(db_path)
    if not path.is_file():
        return None
    at = _moment(now).isoformat()
    try:
        with connect(path) as conn:
            prev_row = conn.execute(
                """SELECT model_id FROM model_identities
                   WHERE ref = ?
                   ORDER BY last_seen DESC, first_seen DESC, rowid DESC
                   LIMIT 1""",
                (norm_ref,),
            ).fetchone()
            previous_id = str(prev_row["model_id"]) if prev_row is not None else None
            conn.execute(
                """INSERT INTO model_identities(ref, model_id, first_seen, last_seen)
                   VALUES(?, ?, ?, ?)
                   ON CONFLICT(ref, model_id) DO UPDATE SET
                       first_seen = CASE WHEN excluded.first_seen < first_seen THEN excluded.first_seen ELSE first_seen END,
                       last_seen = CASE WHEN excluded.last_seen > last_seen THEN excluded.last_seen ELSE last_seen END""",
                (norm_ref, clean_id, at, at),
            )
            cur_row = conn.execute(
                """SELECT model_id FROM model_identities
                   WHERE ref = ?
                   ORDER BY last_seen DESC, first_seen DESC, rowid DESC
                   LIMIT 1""",
                (norm_ref,),
            ).fetchone()
            conn.commit()
    except sqlite3.Error:
        return None
    current_id = str(cur_row["model_id"]) if cur_row is not None else clean_id
    if previous_id is not None and current_id != previous_id:
        return {
            "ref": norm_ref,
            "old_model_id": previous_id,
            "new_model_id": current_id,
            "changed_at": at,
        }
    return None


def record_from_result(
    db_path: Path | str | None,
    ref: str | None,
    result: Any,
    *,
    dispatch_status: str | None = None,
    now: Any = None,
) -> dict[str, Any] | None:
    """Record ``result.observed_model`` when the dispatch counted and was attested. Never raises.

    A counted failure records the id it answered with exactly as a success does: ``claude`` reports the model of the
    stream on a failed run too, and the failure is looked up under that id (``model_outcomes``). A substitution, a
    quota, a login or a skip says nothing about which model answered, and an unattested run names no id at all.
    """
    try:
        if result is None:
            return None
        status_str = str(
            dispatch_status
            if dispatch_status is not None
            else getattr(getattr(result, "status", None), "value", "") or ""
        ).strip().upper()
        if status_str not in _COUNTED_STATUSES:
            return None
        if not is_attested(getattr(result, "attestation", None)):
            return None
        observed = getattr(result, "observed_model", None)
        if not observed or not str(observed).strip():
            return None
        return record(db_path, ref, str(observed), now=now)
    except Exception:  # noqa: BLE001 - a failure here must never fail a dispatch
        return None


def resolve_aliases(
    db_path: Path | str | None,
    *,
    backends: Any = None,
    now: Any = None,
) -> list[dict[str, Any]]:
    """Ask every installed CLI whose refs are aliases which model each of them is now, and record it (ADR 0026 §3).

    ``claude:opus`` has no published result until it is known to be ``claude-opus-5-6``, so a new installation built
    its first table without the best model it had. The CLI names the model before it sends anything
    (``Backend.resolve_model_ids``), so this spends nothing. Only the refs the latest snapshot offers are asked for,
    and only of a CLI that is installed and not logged out. Returns the refs whose model changed, as :func:`record`
    reports them. Never raises: an alias that stays unresolved is what it was before.
    """
    if db_path is None or not Path(db_path).is_file():
        return []
    from agi_maestro import discovery
    from agi_maestro.backends import registry

    try:
        snapshot = discovery.latest_snapshot(Path(db_path))
    except Exception:  # noqa: BLE001 - without a snapshot nothing is offered yet
        return []
    if snapshot is None:
        return []
    ready = {str(item.backend).strip().lower() for item in snapshot.discoveries
             if item.installed and item.logged_in is not False}
    changes: list[dict[str, Any]] = []
    for backend in (backends if backends is not None else registry.default_backends()):
        name = str(getattr(backend, "name", "")).strip().lower()
        if not getattr(backend, "alias_refs", False) or name not in ready:
            continue
        refs = [str(model.ref) for model in snapshot.models if str(model.backend).strip().lower() == name]
        try:
            resolved = backend.resolve_model_ids(refs)
        except Exception:  # noqa: BLE001 - see above
            continue
        for ref, model_id in resolved.items():
            change = record(db_path, ref, model_id, now=now)
            if change is not None:
                changes.append(change)
    return changes


def current(db_path: Path | str | None) -> dict[str, str]:
    """The newest attested model id per ref: ``{ref: model_id}``."""
    if db_path is None:
        return {}
    path = Path(db_path)
    if not path.is_file():
        return {}
    try:
        with connect(path) as conn:
            rows = conn.execute(
                """SELECT ref, model_id FROM model_identities
                   ORDER BY last_seen DESC, first_seen DESC, rowid DESC"""
            ).fetchall()
    except sqlite3.Error:
        return {}
    out: dict[str, str] = {}
    for row in rows:
        out.setdefault(str(row["ref"]), str(row["model_id"]))
    return out


def published_line(
    ref: str,
    info: Any = None,
    current_ids: Mapping[str, str] | None = None,
) -> str:
    """The line to look up in published results for ``ref``.

    When the ref's exact id is known in ``current_ids``: that id without its effort suffix (``claude-opus-5-6``).
    Otherwise today's line from ``info`` (``ModelInfo.line`` or ``info["line"]``), falling back to ``ref``'s own line.
    """
    norm = normalize_ref(ref)
    known = current_ids or {}
    if isinstance(info, Mapping):
        info_line = str(info.get("line") or "").strip()
    else:
        info_line = str(getattr(info, "line", "") or "").strip()
    exact_id = known.get(norm) or known.get(str(ref or "").strip().lower())
    if exact_id:
        line = canonical_line(str(exact_id))
        own = canonical_line(info_line)
        # The same line in another spelling (``gemini-3.8-flash``), or with only a vendor prefix in front
        # (``zai-glm-5-3`` for ``glm-5-3``), keeps the name the sites and the stored research use.
        if line and not (own and (line == own or line.endswith(f"-{own}"))):
            return line
    return info_line or canonical_line(ref)


def recent_changes(
    db_path: Path | str | None,
    days: int = IDENTITY_CHANGE_DAYS,
    *,
    now: Any = None,
) -> list[dict[str, Any]]:
    """Refs whose newest model id replaced an earlier id within the last ``days``, newest first."""
    if db_path is None:
        return []
    path = Path(db_path)
    if not path.is_file():
        return []
    moment = _moment(now)
    cutoff = moment - timedelta(days=max(0, int(days)))
    try:
        with connect(path) as conn:
            rows = conn.execute(
                """SELECT ref, model_id, first_seen, last_seen
                   FROM model_identities
                   ORDER BY ref ASC, last_seen DESC, first_seen DESC, rowid DESC"""
            ).fetchall()
    except sqlite3.Error:
        return []
    by_ref: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        by_ref.setdefault(str(row["ref"]), []).append({
            "model_id": str(row["model_id"]),
            "first_seen": str(row["first_seen"]),
            "last_seen": str(row["last_seen"]),
        })
    changes: list[tuple[datetime, dict[str, Any]]] = []
    for ref, entries in by_ref.items():
        if len(entries) < 2:
            continue
        newest, previous = entries[0], entries[1]
        changed_dt = _parse_ts(newest["first_seen"])
        if changed_dt is None or changed_dt < cutoff:
            continue
        changes.append((
            changed_dt,
            {
                "ref": ref,
                "old_model_id": previous["model_id"],
                "new_model_id": newest["model_id"],
                "changed_at": newest["first_seen"],
            },
        ))
    changes.sort(key=lambda item: (-item[0].timestamp(), item[1]["ref"]))
    return [entry for _, entry in changes]
