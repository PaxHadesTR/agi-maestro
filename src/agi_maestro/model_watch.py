"""AGI Maestro - the backends' model lists, watched by the periodic check (ADR 0016 §2).

The discovery snapshot records the models each backend offers (``discovery_models``), but discovery runs only on the
weekly ``model_sync``, on ``agents --refresh`` and on ``setup``. The owner removed ``qwen4-35b-a3b-uncensored-iq3_s``
from ollama and added ``muse-glimmer-1.5-30b-uncensored:iq2-xxs-rl`` on 2026-12-21; ``agimaestro agents`` still listed
the old model as ACTIVE and the routing table still dispatched to it. The six-hourly check (``cli_versions``) now
reads each installed backend's model list too, so a removal is noticed the same day.

- **Cheap.** :func:`read_model_lists` asks each installed backend for its models with the existing
  ``Backend.list_models()`` (ollama: ``/api/tags``; vibe: its configuration; codex and claude: their static lists;
  agy: the ``agy models`` catalogue path the program already uses - no model call, no quota), each in a worker thread
  with a deadline, exactly as the version read.
- **Compared with the latest snapshot.** :func:`check_model_lists` compares what it read with the models the latest
  discovery snapshot recorded per backend. No difference: nothing happens, and the check only records when the list
  was read (``cli_updates.models_checked_at``, migration 51).
- **One model, two refs.** A backend may list one provider model twice: vibe 3.2.7 lists a model the owner configured
  under its own built-in alias *and* under the owner's ``config.toml`` alias, at the same ``thinking``. The backend
  now lists such a model once, so the built-in ref vanishes while the model does not. That is not a removal
  (:func:`_vanished_duplicates`): the model is still offered under the ref that stayed, so nothing is logged and no
  withdrawal is proposed. The snapshot follows silently, which keeps the stale ref out of the eligibility table and
  out of the next measurement.
- **What a difference does.** It stores a new snapshot from the latest one's own facts
  (``discovery.refresh_models``: the new lists, no CLI run, no quota), writes the Engine log event ``MODELS_CHANGED``
  (backend, added, removed) and records the change (``model_list_changes``), which is what the ``models_changed``
  alert reads. A model a backend no longer lists never stays in the ACTIVE routing table: when one of the removed
  models is in it, the check makes the normal proposal (``model_ops.propose_document``, which recomputes the
  eligibility table first) and - when auto-approval is on - activates the new table at once. The record says which
  happened, so the alert says "a proposal waits" when it does.
- **Added models are not measured here.** Measuring spends quota; the alert says how to measure them
  (``agimaestro models setup --backend <name>``) and the weekly ``model_sync`` picks them up as before.

A backend that answers no models at all is a failed listing, not a removal: every ``list_models`` writes an empty
list when it cannot read its CLI, and reading that as "every model was removed" would empty the routing table over one
bad night. Such a backend is named in the check's errors and compared no further.
"""

from __future__ import annotations

import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import redaction
from agi_maestro.db import connect

# The deadline of one backend's model list: ollama answers its local ``/api/tags`` in milliseconds, vibe reads a file
# and agy runs one catalogue process, so a CLI that hangs is abandoned instead of holding the check.
MODEL_LIST_CHECK_TIMEOUT_SECONDS = 30.0
# How long a change is news: the `models_changed` alert reads it for this long, like the `cli_updated` alert.
MODEL_CHANGE_DAYS = 7

# The reasons a check read nothing. They are facts, not failures.
NO_INSTALLED_BACKEND = "no installed backend in the latest discovery snapshot"
NO_SNAPSHOT = "no discovery snapshot to compare the model lists with"
# A backend whose ``list_models`` answered nothing: the listing failed or the CLI has no models. It is named, and no
# model is treated as removed.
NO_MODELS_READ = "reported no models; a listing that failed is not a removal"

# What a change did about the routing table.
ACTION_ACTIVATED = "ACTIVATED"                  # a new table without the removed models is ACTIVE
ACTION_PROPOSAL_WAITING = "PROPOSAL_WAITING"    # a proposal waits for the owner's approval
ACTION_PROPOSAL_FAILED = "PROPOSAL_FAILED"      # the proposal could not be made; `detail` says why
ACTION_NO_TABLE_CHANGE = "NO_TABLE_CHANGE"      # no removed model was in the ACTIVE table


# --- reading the lists -----------------------------------------------------------------------------------------------

def read_model_lists(
    db_path: Path | str | None,
    *,
    config: Mapping[str, Any] | None = None,
    backends: Sequence[Any] | None = None,
    timeout_seconds: float = MODEL_LIST_CHECK_TIMEOUT_SECONDS,
    now: Any = None,
) -> dict[str, Any]:
    """Read the model list of every installed backend, each in a worker thread with a deadline.

    ``backends`` is the list to read; when it is ``None`` the installed backends of the latest discovery snapshot are
    built from ``config`` (``backends.registry.backend_by_name``). ``now`` is the clock the answer is dated with, so a
    test never depends on the day it runs. The answer is::

        {"at": iso, "models": {backend: [ref]}, "entries": {backend: [ModelInfo]},
         "backends": [{"backend", "count", "error"}], "errors": [text],
         "reason": None | NO_INSTALLED_BACKEND}

    A backend whose reader raises or times out is named in ``errors`` and contributes no list, and so does one that
    answered no models at all (``NO_MODELS_READ``): a list that could not be read is never a removal. Nothing here
    raises.
    """
    moment = _moment(now)
    document: dict[str, Any] = {
        "at": moment.isoformat(),
        "models": {},
        "entries": {},
        "backends": [],
        "errors": [],
        "reason": None,
    }
    chosen = list(backends) if backends is not None else _installed_backends(db_path, config)
    if not chosen:
        document["reason"] = NO_INSTALLED_BACKEND
        return document
    deadline = time.monotonic() + max(0.0, float(timeout_seconds)) * max(1, len(chosen))
    executor = ThreadPoolExecutor(max_workers=max(1, len(chosen)), thread_name_prefix="agi-maestro-models")
    try:
        futures = [(executor.submit(_list, backend), backend) for backend in chosen]
        for future, backend in futures:
            name = str(getattr(backend, "name", "") or "unknown")
            remaining = min(max(0.0, float(timeout_seconds)), max(0.0, deadline - time.monotonic()))
            try:
                found = future.result(timeout=remaining)
            except FutureTimeout:
                note = f"timed out after {float(timeout_seconds):g} s"
                document["errors"].append(f"{name}: {note}")
                document["backends"].append({"backend": name, "count": 0, "error": note})
                continue
            except Exception as exc:  # noqa: BLE001 - a reader that fails names no list
                note = redaction.sanitize_exception(exc)
                document["errors"].append(f"{name}: {note}")
                document["backends"].append({"backend": name, "count": 0, "error": note})
                continue
            if not found:
                document["errors"].append(f"{name}: {NO_MODELS_READ}")
                document["backends"].append({"backend": name, "count": 0, "error": NO_MODELS_READ})
                continue
            key = name.strip().lower()
            document["models"][key] = [model.ref for model in found]
            document["entries"][key] = list(found)
            document["backends"].append({"backend": name, "count": len(found), "error": None})
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return document


def _installed_backends(db_path: Path | str | None, config: Mapping[str, Any] | None) -> list[Any]:
    """The backend objects of the installed backends the latest snapshot names, skipping the ones that fail to build."""
    from agi_maestro.backends.registry import backend_by_name
    from agi_maestro.quota_refresh import installed_backend_names

    built: list[Any] = []
    for name in installed_backend_names(db_path):
        try:
            backend = backend_by_name(name, config)
        except Exception:  # noqa: BLE001 - a backend that cannot be built is one this pass cannot read
            backend = None
        if backend is not None:
            built.append(backend)
    return built


def _list(backend: Any) -> list[Any]:
    """One backend's model list, read the way discovery reads it. Runs in a worker thread; an exception is the
    caller's."""
    reader = getattr(backend, "list_models", None)
    if not callable(reader):
        raise AttributeError(f"{getattr(backend, 'name', 'the backend')} has no model list reader")
    return list(reader() or [])


# --- comparing and acting --------------------------------------------------------------------------------------------

def check_model_lists(
    db_path: Path | str | None,
    *,
    config: Mapping[str, Any] | None = None,
    backends: Sequence[Any] | None = None,
    timeout_seconds: float = MODEL_LIST_CHECK_TIMEOUT_SECONDS,
    now: Any = None,
    log: Callable[..., None] | None = None,
    propose: Callable[[Path], Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read the model lists, compare them with the latest snapshot, and act on a difference.

    A difference stores a new snapshot with the new list (``discovery.refresh_models``: the latest snapshot's own
    facts, so no CLI runs and no quota is spent), writes the Engine log event ``MODELS_CHANGED`` with the backend and
    the models it added and removed, records the change (``model_list_changes``, migration 51) and, when one of the
    removed models is in the ACTIVE routing table, makes the normal proposal through ``propose``
    (``model_ops.propose_document``, which recomputes the eligibility table first) and activates it when auto-approval
    is on. The answer is::

        {"at": iso, "backends": {backend: {"added": [...], "removed": [...], "action": ..., "table_version_id": ...}},
         "changed": [{"backend", "added", "removed", "action", "table_version_id", "change_id"}],
         "merged": {backend: [ref]}, "errors": [text],
         "reason": None | NO_INSTALLED_BACKEND | NO_SNAPSHOT}

    ``backends`` names only the backends whose list moved; a backend whose list is what the snapshot recorded appears
    in neither. ``merged`` names the refs that vanished because the listing settled on another ref of the very same
    model (``_vanished_duplicates``): they are no change - no event, no record, no proposal - but the snapshot follows
    them so a model the backend still offers is not carried as a withdrawn ref nor measured twice. ``log`` is the
    Engine log's ``write`` method and ``propose`` the proposal (both injectable, so a test drives the whole thing with
    fakes). Nothing here raises: a check that cannot be made never stops the Engine.
    """
    moment = _moment(now)
    document: dict[str, Any] = {"at": moment.isoformat(), "backends": {}, "changed": [], "errors": [], "reason": None,
                                "merged": {}}
    read = read_model_lists(db_path, config=config, backends=backends, timeout_seconds=timeout_seconds, now=moment)
    document["errors"] = list(read.get("errors") or [])
    if read.get("reason"):
        document["reason"] = str(read["reason"])
        return document
    db = Path(db_path) if db_path is not None else None
    latest = _latest_snapshot(db)
    if db is None or not db.is_file() or latest is None:
        document["reason"] = NO_SNAPSHOT
        return document
    known = _models_by_backend(latest)
    recorded = _entries_by_backend(latest)
    for entry in read.get("backends") or []:
        backend = str(entry.get("backend") or "").strip().lower()
        if not backend or entry.get("error"):
            # A list that could not be read is not a change, exactly as a version that could not be read is not an
            # update.
            continue
        current = list(read["entries"].get(backend) or [])
        added, removed = _diff(known.get(backend) or [], read["models"].get(backend) or [])
        # A ref that was only the alias of a model the backend still offers did not remove anything (vibe's built-in
        # alias of a model the owner configured): the model is still there under the ref that stayed.
        merged = _vanished_duplicates(removed, recorded.get(backend) or [], current)
        if merged:
            document["merged"][backend] = merged
            removed = [ref for ref in removed if ref not in merged]
        try:
            record_models_checked(db, backend, now=moment)
        except Exception as exc:  # noqa: BLE001 - a record that cannot be written never stops the check
            document["errors"].append(f"{backend}: {redaction.sanitize_exception(exc)}")
        if not added and not removed:
            if merged:
                # Nothing to report, but the snapshot keeps the alias that went: storing the new list keeps it out of
                # the eligibility table (and out of the next measurement) without a withdrawal nobody asked for.
                _refresh_snapshot(document, db, backend, current, config=config, now=moment)
            continue
        _refresh_snapshot(document, db, backend, current, config=config, now=moment)
        _write(log, "MODELS_CHANGED", backend=backend, added=added, removed=removed)
        action, version_id, detail = ACTION_NO_TABLE_CHANGE, None, None
        removed_in_table = sorted(_active_table_refs(db) & {ref.lower() for ref in removed})
        if removed_in_table:
            action, version_id, detail = _propose(db, propose)
        change_id: str | None = None
        try:
            change_id = record_change(
                db, backend, added=added, removed=removed, action=action, table_version_id=version_id,
                detail=detail, now=moment,
            )
        except Exception as exc:  # noqa: BLE001 - the log and the snapshot carry the fact; the row is extra
            document["errors"].append(f"{backend}: the change could not be recorded: {redaction.sanitize_exception(exc)}")
        document["backends"][backend] = {
            "added": added, "removed": removed, "action": action, "table_version_id": version_id,
            "change_id": change_id, "removed_in_table": removed_in_table,
        }
        document["changed"].append({"backend": backend, "added": added, "removed": removed, "action": action,
                                    "table_version_id": version_id, "change_id": change_id})
    return document


def _diff(before: Sequence[str], current: Sequence[str]) -> tuple[list[str], list[str]]:
    """The models ``current`` added and removed against ``before``, as the two lists spell them, sorted.

    Refs are compared case-insensitively (a backend that re-cases an alias is not a change) but reported as the list
    that named them spells them, because that is what the owner reads.
    """
    was = {str(ref).strip().lower(): str(ref) for ref in before}
    now = {str(ref).strip().lower(): str(ref) for ref in current}
    added = sorted(now[ref] for ref in now.keys() - was.keys())
    removed = sorted(was[ref] for ref in was.keys() - now.keys())
    return added, removed


def _vanished_duplicates(
    removed: Sequence[str], before: Sequence[Any], current: Sequence[Any]
) -> list[str]:
    """The removed refs that were only one spelling of a model the backend still offers.

    A backend may list one provider model under several refs: vibe 3.2.7 lists the owner's configured model under its
    own built-in alias and under the owner's ``config.toml`` alias, at the same ``thinking``. ``Backend.list_models``
    now lists such a model once (the user's alias), so the built-in ref is what disappears from the listing while the
    model does not. Reporting it as removed would raise a withdrawal for a model that is still offered, propose a new
    routing table for nothing, and send the owner to measure a model that is already measured.

    ``ModelInfo.identity`` is the comparison - the provider model id and the reasoning effort - so the same provider
    model at another effort (the owner's ``deepseek-v4-flash`` and ``deepseek-v4-flash-max``) is still a removal when
    that effort goes. A ref the previous snapshot does not describe (an older row without a provider id) names no
    identity and is always reported.
    """
    offered = {identity for model in current if (identity := model.identity) is not None}
    if not offered:
        return []
    named = {str(model.ref).strip().lower(): model.identity for model in before}
    return [ref for ref in removed if named.get(str(ref).strip().lower()) in offered]


def _entries_by_backend(snapshot: Any) -> dict[str, list[Any]]:
    """The models the snapshot recorded per backend, whole, so their identity can be compared."""
    out: dict[str, list[Any]] = {}
    for model in getattr(snapshot, "models", ()) or ():
        out.setdefault(str(model.backend).strip().lower(), []).append(model)
    return out


def _refresh_snapshot(
    document: dict[str, Any],
    db_path: Path,
    backend: str,
    entries: Sequence[Any],
    *,
    config: Mapping[str, Any] | None,
    now: Any,
) -> None:
    """Store a new snapshot from the latest one's facts with this backend's list; a failure is named, never raised."""
    try:
        from agi_maestro import discovery

        snapshot = discovery.refresh_models(db_path, {backend: list(entries)}, config=config, now=now)
    except Exception as exc:  # noqa: BLE001 - the change is still reported without a snapshot
        document["errors"].append(f"{backend}: the snapshot could not be stored: {redaction.sanitize_exception(exc)}")
        return
    if snapshot is None:
        document["errors"].append(f"{backend}: the snapshot could not be refreshed (no snapshot)")


def _propose(
    db_path: Path, propose: Callable[[Path], Mapping[str, Any]] | None
) -> tuple[str, str | None, str | None]:
    """Make the normal routing proposal, and say what became of it: the action, its table and its detail."""
    from agi_maestro import model_ops

    make = propose or (lambda path: model_ops.propose_document(path))
    try:
        result = dict(make(db_path) or {})
    except Exception as exc:  # noqa: BLE001 - a proposal that fails is reported, never raised
        return ACTION_PROPOSAL_FAILED, None, redaction.sanitize_exception(exc)
    auto = dict(result.get("auto_approval") or {})
    if auto.get("status") == "APPROVED":
        return ACTION_ACTIVATED, str(auto.get("version_id") or result.get("version_id") or "") or None, None
    if result.get("status") == "PROPOSAL" and result.get("version_id"):
        reasons = "; ".join(str(reason) for reason in auto.get("reasons") or ()) or None
        return ACTION_PROPOSAL_WAITING, str(result["version_id"]), reasons
    detail = str(result.get("detail") or result.get("status") or "").strip() or None
    return ACTION_PROPOSAL_FAILED, None, detail


def _models_by_backend(snapshot: Any) -> dict[str, list[str]]:
    """The models the snapshot recorded per backend, lower-cased names, in its own order."""
    out: dict[str, list[str]] = {}
    for model in getattr(snapshot, "models", ()) or ():
        out.setdefault(str(model.backend).strip().lower(), []).append(str(model.ref))
    return out


def _latest_snapshot(db_path: Path | None) -> Any:
    """The latest discovery snapshot, or ``None`` (no database, no snapshot, unreadable rows)."""
    if db_path is None:
        return None
    from agi_maestro import discovery

    try:
        return discovery.latest_snapshot(db_path)
    except Exception:  # noqa: BLE001 - a snapshot that cannot be read is no comparison
        return None


def _active_table_refs(db_path: Path) -> set[str]:
    """The models the ACTIVE routing table names, qualified and lower case; none when there is no table."""
    from agi_maestro import model_registry

    try:
        table = model_registry.load_active_routing_table(db_path=Path(db_path))
    except Exception:  # noqa: BLE001 - a table that cannot be read names no model
        return set()
    if table is None:
        return set()
    refs: set[str] = set()
    for assigned in table.assignments.values():
        for ref in assigned or ():
            try:
                refs.add(model_registry.qualify_model(ref).lower())
            except model_registry.ModelRefError:
                refs.add(str(ref).strip().lower())
    return refs


# --- the record ------------------------------------------------------------------------------------------------------

def model_state(db_path: Path | str | None) -> dict[str, dict[str, Any]]:
    """Every ``cli_updates`` row's model-list moments, keyed by the lower-cased backend name."""
    if db_path is None or not Path(db_path).is_file():
        return {}
    try:
        with connect(Path(db_path)) as conn:
            rows = conn.execute(
                "SELECT backend, models_checked_at, models_changed_at FROM cli_updates ORDER BY backend"
            ).fetchall()
    except Exception:  # noqa: BLE001 - a database without the columns names no check
        return {}
    return {str(row["backend"]).strip().lower(): dict(row) for row in rows}


def record_models_checked(db_path: Path | str, backend: str, *, now: Any = None) -> None:
    """Record that a backend's model list was read, whether or not it changed.

    The row is the one the version check keeps for the backend (``cli_updates``, migration 50): a backend the version
    check has not seen yet gets a row of its own, and one that has keeps its version columns untouched.
    """
    moment = _moment(now)
    at = moment.isoformat()
    name = str(backend or "").strip().lower()
    if not name:
        raise ValueError("A model-list record needs a backend.")
    with connect(Path(db_path)) as conn:
        conn.execute(
            """INSERT INTO cli_updates(backend, version, checked_at, models_checked_at)
               VALUES(?, NULL, ?, ?)
               ON CONFLICT(backend) DO UPDATE SET models_checked_at=excluded.models_checked_at""",
            (name, at, at),
        )
        conn.commit()


def record_change(
    db_path: Path | str,
    backend: str,
    *,
    added: Sequence[str] = (),
    removed: Sequence[str] = (),
    action: str = ACTION_NO_TABLE_CHANGE,
    table_version_id: str | None = None,
    detail: str | None = None,
    now: Any = None,
) -> str:
    """Store one difference and move the backend's ``models_changed_at``; answers the change's id.

    One row per difference, so the ``models_changed`` alert can say what the backend added and removed and what the
    program did about the routing table (``action``, ``table_version_id``).
    """
    moment = _moment(now)
    at = moment.isoformat()
    name = str(backend or "").strip().lower()
    if not name:
        raise ValueError("A model-list change needs a backend.")
    change_id = f"MLC-{name}-{uuid.uuid4().hex[:12]}"
    with connect(Path(db_path)) as conn:
        conn.execute(
            """INSERT INTO model_list_changes(change_id, backend, added_json, removed_json, noticed_at, action,
                   table_version_id, detail)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
            (change_id, name, json.dumps(list(added), ensure_ascii=False),
             json.dumps(list(removed), ensure_ascii=False), at, str(action or ACTION_NO_TABLE_CHANGE),
             str(table_version_id) if table_version_id else None, detail),
        )
        conn.execute("UPDATE cli_updates SET models_changed_at=? WHERE backend=?", (at, name))
        conn.commit()
    return change_id


def recent_changes(db_path: Path | str | None, *, now: Any = None, days: int = MODEL_CHANGE_DAYS) -> list[dict[str, Any]]:
    """The newest change of every backend noticed in the last ``days``, newest first: what the alert reports."""
    if db_path is None or not Path(db_path).is_file():
        return []
    moment = _moment(now)
    since = (moment - timedelta(days=max(0, int(days)))).isoformat()
    try:
        with connect(Path(db_path)) as conn:
            rows = conn.execute(
                """SELECT * FROM model_list_changes WHERE noticed_at >= ? ORDER BY noticed_at DESC, rowid DESC""",
                (since,),
            ).fetchall()
    except Exception:  # noqa: BLE001 - a database without the table has no news
        return []
    newest: dict[str, dict[str, Any]] = {}
    for row in rows:
        entry = _change_dict(row)
        newest.setdefault(entry["backend"], entry)  # the rows are newest first: the first one wins
    return list(newest.values())


def _change_dict(row: Any) -> dict[str, Any]:
    """One stored change, with its JSON arrays as lists."""
    return {
        "change_id": str(row["change_id"]),
        "backend": str(row["backend"]).strip().lower(),
        "added": _json_list(row["added_json"]),
        "removed": _json_list(row["removed_json"]),
        "noticed_at": row["noticed_at"],
        "action": str(row["action"] or ACTION_NO_TABLE_CHANGE),
        "table_version_id": row["table_version_id"],
        "detail": row["detail"],
    }


def _json_list(raw: Any) -> list[str]:
    try:
        data = json.loads(str(raw or "[]"))
    except ValueError:
        return []
    return [str(item) for item in data] if isinstance(data, list) else []


# --- the clock -------------------------------------------------------------------------------------------------------

def _moment(now: Any = None) -> datetime:
    """The clock: the given instant (a datetime or a stored timestamp), or now, always aware UTC."""
    from agi_maestro.engine import jobs

    return (jobs.parse_timestamp(now) or jobs.utcnow()).astimezone(timezone.utc)


def _write(log: Callable[..., None] | None, event: str, **fields: Any) -> None:
    """One Engine log line, when there is a log: a log that cannot be written never stops the check."""
    if log is None:
        return
    try:
        log(event, **fields)
    except Exception:  # noqa: BLE001 - a log that cannot be written never stops the Engine
        pass
