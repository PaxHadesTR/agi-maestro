"""The Engine's schedules: the table, the sync from their sources, and what is due (ADR 0015 §4).

A schedule is one row of ``engine_schedules`` (migration 27): the ``schedule_id`` (``audit:<project_key>``,
``model_sync`` or ``maintenance``), the kind it enqueues, the project it belongs to, its five-field cron expression in
local time, the payload its job carries, whether it is enabled, whether a missed occurrence is caught up, and its last
and next run.

**The sources.** The sync reads them, never the user's edits:

- every enabled project has an ``audit:<project_key>`` schedule, from ``projects.schedule_cron`` (``0 4 * * 1`` by
  default);
- one global ``model_sync`` schedule, ``30 3 * * 1`` by default, which runs before the audits;
- one global ``maintenance`` schedule, ``15 3 * * *`` by default, the daily retention pass (ADR 0015 §7).

A row the user changed through ``agimaestro schedule set|enable|disable`` is marked ``user_owned``, and the sync then
leaves its cron alone. The ``enabled`` flag is never written by the sync at all, so a schedule the user disabled stays
disabled.

**A project registered a moment ago.** ``cli.register_project`` calls :func:`ensure_project_schedule` for it, so the
row exists at once instead of at the Engine's next pass, and a registration with its schedule switched off writes the
row that way: ``enabled = 0`` and ``user_owned = 1``, which every later sync leaves alone.

**Running what is due.** For each enabled schedule whose ``next_run_at`` is due, one job is enqueued with
``schedule_id`` set, ``trigger: "schedule"`` in the payload and the schedule's dedupe key (:func:`dedupe_key`):
``audit:<project_key>`` for an audit, the key a terminal, chat or GUI request uses too, and ``schedule:<schedule_id>``
for every other kind. Then ``next_run_at`` moves to the next occurrence after now. The dedupe key is what keeps a
schedule from stacking jobs — and what keeps a schedule from starting a second audit of a project whose audit is
already queued: a schedule whose job is still held adds nothing, and the pass says so in the Engine's log.

**``run-now``.** ``run_now`` enqueues the same job outside the schedule's own time, with ``trigger: "manual"``: the
user asked for it now, so the job behaves exactly as ``audit-now`` does (an audit of unchanged code runs, and a report
the user has not acted on is replaced).

**Catch-up.** When the Engine starts, a schedule whose ``next_run_at`` passed while the computer was off runs once,
when ``catch_up`` is on (the default). Several missed occurrences give a single job, because ``next_run_at`` moves
straight to the next future time. A schedule with ``catch_up = 0`` only moves on.

**A disabled project.** Its schedule is left alone (the user may re-enable the project), but a due occurrence is not
enqueued: the audit would only fail with "not registered or disabled". The pass advances the schedule and logs
``SCHEDULE_SKIPPED``. ``run_now`` refuses such a schedule and ``run_all_now`` skips it, for the same reason.

**A deleted project.** Its ``audit:<project_key>`` row is deleted by the sync, which reports it as ``removed``: a
schedule whose project is gone can never run, and leaving it would keep showing it as enabled forever.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from agi_maestro import cli_exit
from agi_maestro.db import connect
from agi_maestro.engine import cron as cron_module
from agi_maestro.engine import jobs
from agi_maestro.engine.audit import AUDIT_KIND

MODEL_SYNC_KIND = "model_sync"
MODEL_SYNC_SCHEDULE_ID = "model_sync"
MAINTENANCE_KIND = "maintenance"
MAINTENANCE_SCHEDULE_ID = "maintenance"
DEFAULT_AUDIT_CRON = "0 4 * * 1"
DEFAULT_MODEL_SYNC_CRON = "30 3 * * 1"
DEFAULT_MAINTENANCE_CRON = "15 3 * * *"
SCHEDULE_TRIGGER = "schedule"
# The trigger `run-now` records: the user asked for the run now, so the job behaves exactly like `audit-now`
# (an audit of unchanged code runs, a waiting report it may replace is replaced).
RUN_NOW_TRIGGER = "manual"

# The events the pass writes to the Engine's log.
SCHEDULE_CREATED = "SCHEDULE_CREATED"
SCHEDULE_UPDATED = "SCHEDULE_UPDATED"
SCHEDULE_REMOVED = "SCHEDULE_REMOVED"
SCHEDULE_FIRED = "SCHEDULE_FIRED"
SCHEDULE_CAUGHT_UP = "SCHEDULE_CAUGHT_UP"
SCHEDULE_DEDUPLICATED = "SCHEDULE_DEDUPLICATED"
SCHEDULE_SKIPPED = "SCHEDULE_SKIPPED"
SCHEDULE_INVALID_CRON = "SCHEDULE_INVALID_CRON"

Log = Callable[..., None]


# --- connections -----------------------------------------------------------------------------------------------------

@contextmanager
def _read(db: Path | str) -> Iterator[sqlite3.Connection]:
    conn = connect(Path(db))
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def _write(db: Path | str) -> Iterator[sqlite3.Connection]:
    """One short write transaction: ``BEGIN IMMEDIATE``, then ``COMMIT`` or ``ROLLBACK``, then close."""
    conn = connect(Path(db))
    try:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()


def _row(conn: sqlite3.Connection, schedule_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM engine_schedules WHERE schedule_id=?", (schedule_id,)).fetchone()
    return dict(row) if row is not None else None


def _json(value: Any) -> str:
    return json.dumps(value if value is not None else {}, ensure_ascii=False, sort_keys=True, default=str)


def _payload(row: Mapping[str, Any]) -> dict[str, Any]:
    """The payload a schedule's job carries, or ``{}`` when the column is missing or not a JSON object."""
    raw = row.get("payload_json")
    if not raw:
        return {}
    try:
        loaded = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _note(log: Log | None, event: str, **fields: Any) -> None:
    """One line of the Engine's log; a log that cannot be written never stops the pass."""
    if log is None:
        return
    try:
        log(event, **fields)
    except Exception:  # noqa: BLE001 - the queue is the record of what happened
        pass


# --- time ------------------------------------------------------------------------------------------------------------

def _now(now: Any = None) -> datetime:
    """The pass's clock: the given instant, or now, always aware UTC."""
    return jobs.parse_timestamp(now) or jobs.utcnow()


def _next_run(cron_text: str, now: datetime) -> str | None:
    """The next occurrence of ``cron_text`` after ``now``, as the queue's UTC stamp.

    The expression is local time, so ``now`` is turned into the machine's local wall clock first: ``next_after`` then
    resolves each candidate through the system's own zone, which is what makes a DST gap skip and a DST overlap run
    once.
    """
    local_wall = now.astimezone().replace(tzinfo=None)
    try:
        upcoming = cron_module.next_after(cron_text, local_wall)
    except cron_module.CronError:
        return None
    return jobs.stamp(upcoming.astimezone(timezone.utc))


def _valid_cron(cron_text: str, fallback: str, *, schedule_id: str = "", log: Log | None = None) -> str:
    """The expression when it parses and can fire, else the source's default.

    A bad ``projects.schedule_cron`` never stops the sync: the project keeps its audit, on the default time, and the
    Engine's log says which expression was replaced. ``parse`` alone is not enough: ``0 0 30 2 *`` parses and never
    fires, so the schedule would sit with ``next_run_at = NULL`` and never run.
    """
    try:
        cron_module.validate(cron_text)
    except cron_module.CronError as exc:
        _note(log, SCHEDULE_INVALID_CRON, schedule_id=schedule_id, cron=cron_text, fallback=fallback,
              error=str(exc))
        return fallback
    return cron_text


# --- reading ---------------------------------------------------------------------------------------------------------

def audit_schedule_id(project_key: str) -> str:
    """``audit:<project_key>``: the schedule id of one project's audit."""
    return f"audit:{project_key}"


def list_schedules(db: Path | str) -> list[dict[str, Any]]:
    """Every schedule, by id."""
    with _read(db) as conn:
        rows = conn.execute("SELECT * FROM engine_schedules ORDER BY schedule_id ASC").fetchall()
    return [dict(row) for row in rows]


def get_schedule(db: Path | str, schedule_id: str) -> dict[str, Any] | None:
    """One schedule row, or ``None``."""
    with _read(db) as conn:
        return _row(conn, str(schedule_id))


def schedule_document(row: Mapping[str, Any], *, last_job: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """One schedule as `schedule list` prints it: its cron with the English text, and the state of its last job.

    ``spec`` is the machine form of the common cases (a time of day on a day or two), so the GUI edits a schedule
    without a cron line: ``cron.spec`` answers ``{"kind": "custom"}`` for everything else.
    """
    cron_text = str(row.get("cron") or "")
    try:
        description = cron_module.describe(cron_text)
        machine = cron_module.spec(cron_text)
    except cron_module.CronError:
        description = "invalid cron expression"
        machine = {"kind": cron_module.SPEC_CUSTOM}
    return {
        "schedule_id": row.get("schedule_id"),
        "kind": row.get("kind"),
        "project_key": row.get("project_key"),
        "cron": cron_text,
        "description": description,
        "spec": machine,
        "enabled": bool(row.get("enabled")),
        "catch_up": bool(row.get("catch_up")),
        "user_owned": bool(row.get("user_owned")),
        "next_run_at": row.get("next_run_at"),
        "last_run_at": row.get("last_run_at"),
        "last_job_id": row.get("last_job_id"),
        "last_job_state": (last_job or {}).get("state"),
    }


def _disabled_projects(db: Path | str) -> set[str]:
    """The keys of the projects that are registered but disabled: no audit of theirs can run."""
    with _read(db) as conn:
        rows = conn.execute("SELECT project_key FROM projects WHERE enabled=0").fetchall()
    return {str(row["project_key"]) for row in rows}


def list_documents(db: Path | str) -> list[dict[str, Any]]:
    """Every schedule as a document, with the state of the job it last enqueued.

    An ``audit`` schedule whose project was disabled reads ``enabled: false`` and no next run, which is what
    ``run_due`` does with it (``SCHEDULE_SKIPPED``, reason ``PROJECT_DISABLED``). The row keeps its own flag: a
    re-enabled project gets its schedule back, and only ``register`` writes that table, so nothing is written here.
    """
    disabled = _disabled_projects(db)
    documents: list[dict[str, Any]] = []
    for row in list_schedules(db):
        last_job_id = row.get("last_job_id")
        last_job = jobs.get_job(db, str(last_job_id)) if last_job_id else None
        document = schedule_document(row, last_job=last_job)
        if str(row.get("kind")) == AUDIT_KIND and str(row.get("project_key") or "") in disabled:
            document["enabled"] = False
            document["next_run_at"] = None
        documents.append(document)
    return documents


def due_schedules(db: Path | str, *, now: Any = None) -> list[dict[str, Any]]:
    """Every enabled schedule whose ``next_run_at`` is due, oldest first."""
    at = jobs.stamp(_now(now))
    with _read(db) as conn:
        rows = conn.execute(
            """SELECT * FROM engine_schedules
                WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at <= ?
                ORDER BY next_run_at ASC, schedule_id ASC""",
            (at,),
        ).fetchall()
    return [dict(row) for row in rows]


# --- the sync --------------------------------------------------------------------------------------------------------

def _sources(
    db: Path | str, *, log: Log | None = None
) -> tuple[list[tuple[str, str, str | None, str, dict[str, Any]]], set[str]]:
    """The schedules their sources say must exist, and every project key the database still has.

    The first value is ``(schedule_id, kind, project_key, cron, payload)`` per schedule; the second is what tells the
    sync which ``audit:<project_key>`` rows are orphans.
    """
    with _read(db) as conn:
        projects = [
            dict(row)
            for row in conn.execute(
                "SELECT project_key, schedule_cron, enabled FROM projects ORDER BY project_key ASC"
            ).fetchall()
        ]
    known = {str(project["project_key"]) for project in projects}
    sources: list[tuple[str, str, str | None, str, dict[str, Any]]] = []
    for project in projects:
        if not int(project.get("enabled") or 0):
            continue
        key = str(project["project_key"])
        schedule_id = audit_schedule_id(key)
        sources.append(
            (
                schedule_id,
                AUDIT_KIND,
                key,
                _valid_cron(
                    str(project.get("schedule_cron") or DEFAULT_AUDIT_CRON),
                    DEFAULT_AUDIT_CRON,
                    schedule_id=schedule_id,
                    log=log,
                ),
                {"project_key": key},
            )
        )
    sources.append((MODEL_SYNC_SCHEDULE_ID, MODEL_SYNC_KIND, None, DEFAULT_MODEL_SYNC_CRON, {}))
    sources.append((MAINTENANCE_SCHEDULE_ID, MAINTENANCE_KIND, None, DEFAULT_MAINTENANCE_CRON, {}))
    return sources, known


def ensure_project_schedule(
    db: Path | str, project_key: str, *, enabled: bool | None = None, now: Any = None, log: Log | None = None
) -> dict[str, Any] | None:
    """Create or refresh one project's audit schedule now, so a project registered a moment ago has one.

    The sync runs on the Engine's clock, so a project registered between two passes had no schedule until the next
    one and its page said "0 schedules". ``cli.register_project`` calls this instead, right after it wrote the project
    row, and gets back the row it made or left alone.

    A new row is enabled, with catch-up on, its cron from ``projects.schedule_cron`` and its next occurrence after
    ``now``. ``enabled=False`` writes the row switched off and ``user_owned``, which is what keeps it off across every
    later sync: the sync never writes the flag, and a user-owned row keeps its own cron too. An existing row keeps the
    cron the user set, its catch-up, its last run and its last job, and with ``enabled=None`` also its switch: the
    owner turned it off, and registering the project again says nothing about that. A project that is missing or
    disabled has no schedule to keep: the answer is ``None`` and nothing is written.
    """
    key = str(project_key or "").strip()
    if not key:
        return None
    moment = _now(now)
    at = jobs.stamp(moment)
    schedule_id = audit_schedule_id(key)
    with _write(db) as conn:
        project = conn.execute(
            "SELECT project_key, schedule_cron, enabled FROM projects WHERE project_key=?", (key,)
        ).fetchone()
        if project is None or not int(project["enabled"] or 0):
            return None
        cron_text = _valid_cron(
            str(project["schedule_cron"] or DEFAULT_AUDIT_CRON),
            DEFAULT_AUDIT_CRON,
            schedule_id=schedule_id,
            log=log,
        )
        existing = _row(conn, schedule_id)
        if existing is None:
            conn.execute(
                """INSERT INTO engine_schedules(
                       schedule_id, kind, project_key, cron, payload_json, enabled, catch_up, user_owned,
                       next_run_at, created_at, updated_at)
                   VALUES(?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                (
                    schedule_id,
                    AUDIT_KIND,
                    key,
                    cron_text,
                    _json({"project_key": key}),
                    0 if enabled is False else 1,
                    1 if enabled is False else 0,
                    _next_run(cron_text, moment),
                    at,
                    at,
                ),
            )
            _note(log, SCHEDULE_CREATED, schedule_id=schedule_id, kind=AUDIT_KIND)
            return _row(conn, schedule_id)
        if enabled is None:
            enabled = bool(int(existing.get("enabled") or 0))
        cron_changed = not int(existing.get("user_owned") or 0) and str(existing.get("cron")) != cron_text
        flag_changed = int(existing.get("enabled") or 0) != (1 if enabled else 0)
        owner_changed = not enabled and not int(existing.get("user_owned") or 0)
        if not (cron_changed or flag_changed or owner_changed):
            return existing
        upcoming = existing.get("next_run_at")
        if cron_changed or (enabled and (not upcoming or str(upcoming) <= at)):
            upcoming = _next_run(cron_text if cron_changed else str(existing.get("cron") or ""), moment)
        conn.execute(
            """UPDATE engine_schedules
                  SET cron=?, enabled=?, next_run_at=?, user_owned=?, updated_at=?
                WHERE schedule_id=?""",
            (
                cron_text if cron_changed else str(existing.get("cron") or ""),
                1 if enabled else 0,
                upcoming,
                1 if (not enabled or existing.get("user_owned")) else 0,
                at,
                schedule_id,
            ),
        )
        _note(log, SCHEDULE_UPDATED, schedule_id=schedule_id, kind=AUDIT_KIND)
        return _row(conn, schedule_id)


def sync_schedules(db: Path | str, *, now: Any = None, log: Log | None = None) -> dict[str, list[str]]:
    """Create or refresh the schedules from their sources (ADR 0015 §4).

    A missing row is created enabled, with catch-up on and its next occurrence after ``now``. An existing row keeps
    its ``enabled`` flag, its ``catch_up``, its last run and its last job; its cron follows the source unless the user
    changed it (``user_owned``). An ``audit:<project_key>`` row whose project is gone is deleted. ``log`` receives
    ``SCHEDULE_INVALID_CRON`` when a project's expression is replaced by the default. Returns
    ``{"created": [...], "updated": [...], "kept": [...], "removed": [...]}``.
    """
    moment = _now(now)
    at = jobs.stamp(moment)
    sources, known_projects = _sources(db, log=log)
    created: list[str] = []
    updated: list[str] = []
    kept: list[str] = []
    removed: list[str] = []
    with _write(db) as conn:
        for schedule_id, kind, project_key, cron_text, payload in sources:
            existing = _row(conn, schedule_id)
            if existing is None:
                conn.execute(
                    """INSERT INTO engine_schedules(
                           schedule_id, kind, project_key, cron, payload_json, enabled, catch_up, user_owned,
                           next_run_at, created_at, updated_at)
                       VALUES(?, ?, ?, ?, ?, 1, 1, 0, ?, ?, ?)""",
                    (schedule_id, kind, project_key, cron_text, _json(payload), _next_run(cron_text, moment), at, at),
                )
                created.append(schedule_id)
                continue
            if existing.get("user_owned"):
                kept.append(schedule_id)
                continue
            same = str(existing.get("cron")) == cron_text and str(existing.get("kind")) == kind
            if same:
                kept.append(schedule_id)
                continue
            conn.execute(
                """UPDATE engine_schedules
                      SET kind=?, cron=?, payload_json=?, next_run_at=?, updated_at=?
                    WHERE schedule_id=?""",
                (kind, cron_text, _json(payload), _next_run(cron_text, moment), at, schedule_id),
            )
            updated.append(schedule_id)
        # An audit schedule whose project is gone can never run: the audit would only fail with "not registered".
        for row in conn.execute(
            "SELECT schedule_id, project_key FROM engine_schedules WHERE kind=? ORDER BY schedule_id ASC",
            (AUDIT_KIND,),
        ).fetchall():
            schedule_id = str(row["schedule_id"])
            if str(row["project_key"] or "") in known_projects:
                continue
            conn.execute("DELETE FROM engine_schedules WHERE schedule_id=?", (schedule_id,))
            removed.append(schedule_id)
    return {"created": created, "updated": updated, "kept": kept, "removed": removed}


# --- the user's edits -------------------------------------------------------------------------------------------------

def set_cron(db: Path | str, schedule_id: str, cron_text: str, *, now: Any = None) -> dict[str, Any]:
    """Change one schedule's cron, mark it user-owned, and keep ``projects.schedule_cron`` in step.

    A bad expression, or one that can never fire, raises :class:`agi_maestro.engine.cron.CronError` before anything
    is written. An unknown ``schedule_id`` raises ``KeyError``.
    """
    cron_module.validate(cron_text)
    moment = _now(now)
    at = jobs.stamp(moment)
    with _write(db) as conn:
        row = _row(conn, str(schedule_id))
        if row is None:
            raise KeyError(schedule_id)
        conn.execute(
            """UPDATE engine_schedules
                  SET cron=?, next_run_at=?, user_owned=1, updated_at=?
                WHERE schedule_id=?""",
            (cron_text, _next_run(cron_text, moment), at, str(schedule_id)),
        )
        if str(row.get("kind")) == AUDIT_KIND and row.get("project_key"):
            conn.execute(
                "UPDATE projects SET schedule_cron=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                (cron_text, str(row["project_key"])),
            )
        return _row(conn, str(schedule_id)) or {}


def set_enabled(db: Path | str, schedule_id: str, enabled: bool, *, now: Any = None) -> dict[str, Any]:
    """Enable or disable one schedule, and mark it user-owned so the sync never undoes it.

    Enabling a schedule whose next run is already in the past moves it to the next occurrence, so it does not fire the
    moment it is enabled. An unknown ``schedule_id`` raises ``KeyError``.
    """
    moment = _now(now)
    at = jobs.stamp(moment)
    with _write(db) as conn:
        row = _row(conn, str(schedule_id))
        if row is None:
            raise KeyError(schedule_id)
        upcoming = row.get("next_run_at")
        if enabled and (not upcoming or str(upcoming) <= at):
            upcoming = _next_run(str(row.get("cron") or ""), moment)
        conn.execute(
            """UPDATE engine_schedules
                  SET enabled=?, next_run_at=?, user_owned=1, updated_at=?
                WHERE schedule_id=?""",
            (1 if enabled else 0, upcoming, at, str(schedule_id)),
        )
        return _row(conn, str(schedule_id)) or {}


# --- running what is due ----------------------------------------------------------------------------------------------

def _advance(
    db: Path | str,
    schedule_id: str,
    next_run_at: str | None,
    at: str,
    *,
    last_run_at: str | None = None,
    last_job_id: str | None = None,
) -> None:
    """Move a schedule to its next occurrence, and record the job it just enqueued when there is one."""
    with _write(db) as conn:
        if last_job_id is None:
            conn.execute(
                "UPDATE engine_schedules SET next_run_at=?, updated_at=? WHERE schedule_id=?",
                (next_run_at, at, schedule_id),
            )
        else:
            conn.execute(
                """UPDATE engine_schedules
                      SET next_run_at=?, last_run_at=?, last_job_id=?, updated_at=?
                    WHERE schedule_id=?""",
                (next_run_at, last_run_at, last_job_id, at, schedule_id),
            )


def _project_enabled(db: Path | str, row: Mapping[str, Any]) -> bool:
    """Whether an audit schedule's project is still registered and enabled."""
    if str(row.get("kind")) != AUDIT_KIND:
        return True
    key = str(row.get("project_key") or "")
    if not key:
        return False
    with _read(db) as conn:
        found = conn.execute(
            "SELECT 1 FROM projects WHERE project_key=? AND enabled=1", (key,)
        ).fetchone()
    return found is not None


def dedupe_key(row: Mapping[str, Any]) -> str:
    """The dedupe key of the job one schedule enqueues (ADR 0015 §4).

    An ``audit`` schedule carries the key the manual audits use, ``audit:<project_key>``
    (``audit_launcher.enqueue_audit_job``): one project's audit is one job, however it was asked for. Without it a
    schedule fires while a terminal, chat or GUI request already queued an audit of the same project, and the second
    job only collides with the first one's run. Every other kind keeps ``schedule:<schedule_id>``, because one
    ``model_sync`` or ``maintenance`` job is one schedule's job.
    """
    kind = str(row.get("kind") or "").strip()
    project_key = str(row.get("project_key") or "").strip()
    if kind == AUDIT_KIND and project_key:
        return f"{AUDIT_KIND}:{project_key}"
    return f"schedule:{row.get('schedule_id')}"


def run_due(
    db: Path | str,
    *,
    now: Any = None,
    enqueue: Callable[..., dict[str, Any]] | None = None,
    log: Log | None = None,
    startup: bool = False,
) -> list[dict[str, Any]]:
    """Enqueue one job for every enabled schedule that is due, then move it to its next occurrence.

    ``startup`` is the catch-up pass of ADR 0015 §4: a schedule with ``catch_up = 0`` only moves on. Returns the jobs
    that were actually created (a deduplicated schedule adds none).
    """
    moment = _now(now)
    at = jobs.stamp(moment)
    enqueue = enqueue or jobs.enqueue
    fired: list[dict[str, Any]] = []
    for row in due_schedules(db, now=moment):
        schedule_id = str(row["schedule_id"])
        cron_text = str(row.get("cron") or "")
        upcoming = _next_run(cron_text, moment)
        if upcoming is None:
            _note(log, SCHEDULE_INVALID_CRON, schedule_id=schedule_id, cron=cron_text)
            continue
        if startup and not int(row.get("catch_up") or 0):
            _advance(db, schedule_id, upcoming, at)
            _note(log, SCHEDULE_SKIPPED, schedule_id=schedule_id, reason="CATCH_UP_OFF")
            continue
        if not _project_enabled(db, row):
            _advance(db, schedule_id, upcoming, at)
            _note(log, SCHEDULE_SKIPPED, schedule_id=schedule_id, reason="PROJECT_DISABLED")
            continue
        job = enqueue(
            db,
            str(row["kind"]),
            project_key=row.get("project_key"),
            payload={**_payload(row), "trigger": SCHEDULE_TRIGGER},
            dedupe_key=dedupe_key(row),
            schedule_id=schedule_id,
        )
        if job.get("deduplicated"):
            # The previous job is still held: the schedule does not stack a second one (ADR 0015 §4).
            _advance(db, schedule_id, upcoming, at)
            _note(log, SCHEDULE_DEDUPLICATED, schedule_id=schedule_id, job_id=str(job.get("job_id")))
            continue
        _advance(db, schedule_id, upcoming, at, last_run_at=at, last_job_id=str(job.get("job_id")))
        _note(
            log,
            SCHEDULE_CAUGHT_UP if startup else SCHEDULE_FIRED,
            schedule_id=schedule_id,
            job_id=str(job.get("job_id")),
            kind=str(row["kind"]),
        )
        fired.append(job)
    return fired


def catch_up(
    db: Path | str,
    *,
    now: Any = None,
    enqueue: Callable[..., dict[str, Any]] | None = None,
    log: Log | None = None,
) -> list[dict[str, Any]]:
    """The Engine's startup pass: a missed occurrence runs once, and several missed ones give a single job."""
    return run_due(db, now=now, enqueue=enqueue, log=log, startup=True)


def run_now(
    db: Path | str,
    schedule_id: str,
    *,
    now: Any = None,
    enqueue: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Enqueue one schedule's job now, without moving its next occurrence.

    The next occurrence is only filled in when the schedule has none, so `run-now` is an extra run and never a way to
    skip the schedule's own time. A schedule whose project is disabled or gone is refused: the audit would only fail
    with "not registered or disabled". An unknown ``schedule_id`` raises ``KeyError``.

    The job carries ``trigger: "manual"`` and not ``"schedule"``: the user asked for this run now, so its audit is the
    manual one (a report the user has not acted on is replaced, and unchanged code is audited anyway).
    """
    row = get_schedule(db, schedule_id)
    if row is None:
        raise KeyError(schedule_id)
    if not _project_enabled(db, row):
        raise cli_exit.CliExit(
            f"Project '{row.get('project_key')}' is not registered or disabled, so its schedule cannot run now."
        )
    moment = _now(now)
    at = jobs.stamp(moment)
    job = (enqueue or jobs.enqueue)(
        db,
        str(row["kind"]),
        project_key=row.get("project_key"),
        payload={**_payload(row), "trigger": RUN_NOW_TRIGGER},
        dedupe_key=dedupe_key(row),
        schedule_id=str(schedule_id),
    )
    upcoming = row.get("next_run_at") or _next_run(str(row.get("cron") or ""), moment)
    if job.get("deduplicated"):
        # The previous job is still held: this call added nothing, so the schedule's last run is not touched.
        _advance(db, str(schedule_id), upcoming, at)
        return job
    _advance(db, str(schedule_id), upcoming, at, last_run_at=at, last_job_id=str(job.get("job_id")))
    return job


def run_now_document(
    db: Path | str,
    home: Path | str,
    schedule_id: str,
    *,
    now: Any = None,
    ensure: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """`agimaestro schedule run-now`: enqueue the schedule's job now and answer what the command prints.

    The document is the command's own — ``STARTED``, the schedule, whether the queue already held the job, the job's
    document, and a ``hint`` when the Engine did not start (the job is queued either way). ``ensure`` is what starts
    the Engine; the API passes its own no-op, because it runs inside one. The one function the command and the GUI's
    ``schedule.run_now`` operation share (ADR 0019 §2.1).
    """
    job = run_now(db, schedule_id, now=now)
    document: dict[str, Any] = {
        "status": "STARTED",
        "schedule_id": str(schedule_id),
        "deduplicated": bool(job.get("deduplicated")),
        "job": jobs.job_document(job, db_path=Path(db), home=Path(home)),
    }
    _ensure_engine_hint(document, Path(home), Path(db), ensure)
    return document


def _ensure_engine_hint(
    document: dict[str, Any], home: Path, db: Path, ensure: Callable[..., Any] | None
) -> None:
    """Start the Engine for a job that was just enqueued; a failure is a hint, never a lost job."""
    from agi_maestro.engine import runner
    from agi_maestro.redaction import sanitize_exception

    try:
        (ensure or runner.ensure_engine)(home, db_path=db)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        document["hint"] = (
            f"The job is queued, but the Engine did not start ({sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )


def run_all_now(
    db: Path | str,
    *,
    now: Any = None,
    enqueue: Callable[..., dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """`agimaestro weekly`: sync the schedules, then enqueue every enabled one now.

    A schedule whose project is disabled or gone is skipped: the audit would only fail with "not registered or
    disabled".
    """
    moment = _now(now)
    sync_schedules(db, now=moment)
    queued: list[dict[str, Any]] = []
    for row in list_schedules(db):
        if not int(row.get("enabled") or 0):
            continue
        if not _project_enabled(db, row):
            continue
        queued.append(run_now(db, str(row["schedule_id"]), now=moment, enqueue=enqueue))
    return queued
