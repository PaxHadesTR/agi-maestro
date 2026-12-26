"""Start a manual audit from the agent chat (MCP ``agimaestro_audit_now``) as an Engine job.

The audit itself is exactly ``agimaestro audit-now`` (read-only primary audit + second-pass verification, no code
change), run by the Engine in the job's own child process (ADR 0015 §2, §5). What this module adds are the guards
that keep an agent from spending the user's model quota by mistake or under the influence of repository text:

* one audit per project at a time (an active run, a launched process that has not created its run yet, or an active
  ``audit`` job); concurrent calls are serialized by an OS lock, so two calls cannot both pass the guards;
* no audit when the code has not changed since the last finished audit, unless ``force``;
* a report still waiting for the user's decisions is replaced only with ``replace_pending_report`` (and never while
  a fix of that report is running or approved);
* at most ``DAILY_CHAT_AUDIT_LIMIT`` chat-started audits per project in 24 h (the terminal command is unlimited).

The module also keeps the audit lock file (``locks/audit-now-<key>.json``) that a foreground ``audit-now`` writes,
and the lost-process recovery that reads it. An Engine-owned run is never failed by that recovery: its job's lease
decides (ADR 0015 §2, §4).
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from agi_maestro.db import (
    ENGINE_HELD_JOB_STATES,
    connect,
    engine_job_states,
    record_event,
)
from agi_maestro.recovery import git_output
from agi_maestro import paths
from agi_maestro import osplatform

DAILY_CHAT_AUDIT_LIMIT = 3
# The event a chat-started audit records: it is what the daily chat limit counts, so only the triggers in
# `LIMITED_TRIGGERS` write it.
LAUNCH_EVENT = "AUDIT_NOW_LAUNCHED_FROM_CHAT"
# The event a terminal or scheduled enqueue records: it is not a chat audit and never counts toward the chat limit.
ENQUEUE_EVENT = "AUDIT_JOB_ENQUEUED"
# The triggers that spend the daily limit: the chat (MCP) and the local HTTP API, which is the same user asking the
# same question through another surface (ADR 0015 §5). A terminal or a schedule is unlimited.
LIMITED_TRIGGERS = ("mcp", "api")
# The trigger the local HTTP API records (ADR 0015 §5).
API_TRIGGER = "api"
RUNNING_STATES = (
    "PREFLIGHT", "PRIMARY_AUDIT_RUNNING", "DISPATCHED", "ANALYZING", "VERIFICATION_PENDING",
    "VERIFICATION_DISPATCHING", "VERIFICATION_RUNNING", "EVIDENCE_VALIDATION",
)
# Only a run whose primary audit process is gone is lost. A run in a verification state may be waiting for a retry
# (its job is queued, nobody holds it), so those states belong to `recover_stale_runs` in db.py, which knows the
# difference between "waiting" and "abandoned".
LOST_PROCESS_STATES = ("PRIMARY_AUDIT_RUNNING",)
WAITING_STATES = ("READY_FOR_REVIEW", "PENDING_APPROVAL")
# The Engine job state in which a job waits for the user: the audit it runs is parked, not running (ADR 0015 §2, §8).
WAITING_FOR_USER_JOB_STATE = "NEEDS_ATTENTION"
# The project-key pattern `cli.slug` produces at registration: lowercase letters, digits, `_` and `-`, at most 48
# characters, and no leading `-`. (A truncation at 48 characters can leave a trailing `-`, so that is allowed.) A key
# outside it is not one this program registered, and it is refused before the launch mutex builds a file path from it
# (ADR 0015 §5).
PROJECT_KEY_PATTERN = re.compile(r"[a-z0-9_][a-z0-9_-]{0,47}")


def _process_start(pid: int) -> int | None:
    """Creation time of a running process (its identity against PID reuse), or None when it is not running."""
    return osplatform.process_start(pid)


def _lock_path(app_home: Path, project_key: str) -> Path:
    return app_home / "locks" / f"audit-now-{project_key}.json"


def _read_lock(lock: Path) -> tuple[bool, dict[str, Any] | None]:
    """Return ``(exists, parsed_info)`` for a project's audit lock file."""
    try:
        raw = lock.read_text(encoding="utf-8")
    except FileNotFoundError:
        return False, None
    except OSError:
        return True, None
    try:
        info = json.loads(raw)
        return True, info if isinstance(info, dict) else None
    except (ValueError, TypeError):
        return True, None


def _lock_state(app_home: Path, project_key: str) -> tuple[bool, bool, dict[str, Any] | None, int | None]:
    """Inspect a project's lock file: ``(exists, alive, info, current_process_start)``."""
    exists, info = _read_lock(_lock_path(app_home, project_key))
    if not exists:
        return False, False, None, None
    try:
        pid = int((info or {}).get("pid") or 0)
        recorded = (info or {}).get("process_start")
        recorded = int(recorded) if recorded is not None else None
    except (ValueError, TypeError, AttributeError):
        return True, False, info, None
    start = _process_start(pid)
    alive = info is not None and start is not None and (recorded in (None, 0) or start in (0, recorded))
    return True, alive, info, start


def _lock_names_a_dead_process(info: dict[str, Any] | None, current_start: int | None) -> bool:
    """Whether the lock names a process that is gone: a positive pid that is not running, or whose creation time
    differs from the recorded one (the pid now belongs to another program).

    A lock without a usable pid proves nothing, so it is not evidence of a lost audit: the timeout-based recovery
    handles that case instead of guessing here.
    """
    try:
        pid = int((info or {}).get("pid") or 0)
        recorded = (info or {}).get("process_start")
        recorded = int(recorded) if recorded is not None else None
    except (ValueError, TypeError, AttributeError):
        return False
    if pid <= 0:
        return False
    if current_start is None:
        return True  # the pid the spawn recorded is not running any more
    return recorded not in (None, 0) and current_start not in (0, recorded)


def _audit_runs_table_exists(db_path: Path) -> bool:
    """Whether the database exists and already has the ``audit_runs`` table.

    The lost-process recovery never creates or migrates the database: a path without a schema (a fresh data
    directory, a test's throw-away path) is not a database this program can recover, so the recovery is a no-op.
    """
    if not Path(db_path).is_file():
        return False
    try:
        with connect(db_path) as conn:
            return conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_runs'"
            ).fetchone() is not None
    except sqlite3.Error:
        return False


def _launched_process(app_home: Path, project_key: str) -> dict[str, Any] | None:
    """The previously launched audit if it is still the same running process; a stale lock file is removed."""
    exists, alive, info, _start = _lock_state(app_home, project_key)
    if not exists:
        return None
    if alive:
        return info
    try:
        _lock_path(app_home, project_key).unlink()
    except OSError:
        pass
    return None


def _fail_lost_runs(
    db_path: Path,
    app_home: Path,
    project_key: str,
    info: dict[str, Any] | None,
    current_start: int | None,
    *,
    jsonl_path: Path | None = None,
    exempt: set[str] | None = None,
) -> list[str]:
    """Fail the project's runs whose primary audit process is gone.

    Only ``LOST_PROCESS_STATES`` are touched: a run that waits for a verification retry keeps its status and its
    queued job, so the parked-verification resume path stays reachable. A run in ``exempt`` belongs to an active
    Engine job, whose lease decides, so it is left alone (ADR 0015 §2, §4).
    """
    q = ",".join("?" for _ in LOST_PROCESS_STATES)
    recovered: list[str] = []
    with connect(db_path) as conn:
        rows = conn.execute(
            f"SELECT run_id, status FROM audit_runs WHERE project_key=? AND status IN ({q})",
            (project_key, *LOST_PROCESS_STATES),
        ).fetchall()
        for row in rows:
            run_id = str(row["run_id"])
            if run_id in (exempt or set()):
                continue
            conn.execute(
                "UPDATE audit_runs SET status='FAILED', finished_at=CURRENT_TIMESTAMP, error=? WHERE run_id=?",
                ("AUDIT_PROCESS_LOST", run_id),
            )
            record_event(
                conn,
                "AUDIT_PROCESS_LOST",
                project_key=project_key,
                run_id=run_id,
                level="WARNING",
                details={
                    "reason": "AUDIT_PROCESS_LOST",
                    "previous_status": str(row["status"]),
                    "pid": (info or {}).get("pid"),
                    "recorded_process_start": (info or {}).get("process_start"),
                    "current_process_start": current_start,
                },
                jsonl_path=jsonl_path,
            )
            recovered.append(run_id)
        conn.commit()
    if recovered:
        try:
            _lock_path(app_home, project_key).unlink()
        except OSError:
            pass
    return recovered


def _fail_orphaned_runs(
    db_path: Path, rows: list[Any], *, states: dict[str, str], jsonl_path: Path | None = None
) -> list[str]:
    """Fail the runs whose Engine job is finished or gone: nothing holds them, so no lock file is needed.

    ``lost_process_projects`` already reports these runs from their job's state; this is the write that makes the
    report true. It is what releases the project for the next audit without waiting for the stale timeout, and it
    needs no lock file: the job row, not the lock, is what owned the run (ADR 0015 §2, §4).
    """
    q = ",".join("?" for _ in LOST_PROCESS_STATES)
    recovered: list[str] = []
    with connect(db_path) as conn:
        for row in rows:
            run_id = str(row["run_id"])
            changed = conn.execute(
                f"""UPDATE audit_runs SET status='FAILED', finished_at=CURRENT_TIMESTAMP, error=?
                     WHERE run_id=? AND status IN ({q})""",
                ("AUDIT_PROCESS_LOST", run_id, *LOST_PROCESS_STATES),
            ).rowcount
            if not changed:
                continue  # another caller recovered it first
            record_event(
                conn,
                "AUDIT_PROCESS_LOST",
                project_key=str(row["project_key"]),
                run_id=run_id,
                level="WARNING",
                details={
                    "reason": "AUDIT_PROCESS_LOST",
                    "previous_status": str(row["status"]),
                    "engine_job_id": row["engine_job_id"],
                    "job_state": states.get(run_id),
                },
                jsonl_path=jsonl_path,
            )
            recovered.append(run_id)
        conn.commit()
    return recovered


def recover_lost_audit_processes(
    db_path: Path,
    app_home: Path,
    *,
    project_key: str | None = None,
    jsonl_path: Path | None = None,
    locked: bool = False,
) -> list[str]:
    """Fail the audit runs whose lock file names a dead or replaced process, and release the lock.

    Only a run in ``LOST_PROCESS_STATES`` (the primary audit is running) is failed: a run that waits for a
    verification retry is left to ``recover_stale_runs`` in db.py, which keeps a run whose job is queued. A live
    process is never touched, a run without a lock file is left to the timeout-based recovery, and a lock that names
    no process at all is not evidence of anything. The database must already have its schema: this recovery never
    creates or migrates it, so it is a no-op on a path without ``audit_runs``.

    A run whose ``engine_job_id`` names a job in ``ENGINE_HELD_JOB_STATES`` is never failed here: the Engine's lease
    decides whether that work is alive (ADR 0015 §2, §4). A run whose job finished (``FAILED``, ``CANCELLED``,
    ``SUCCEEDED``) or whose job row is gone is failed directly, without a lock file: nothing holds it, and the lock
    may already have been removed. A run without a job keeps the behaviour it always had.
    """
    if not _audit_runs_table_exists(db_path):
        return []
    q = ",".join("?" for _ in LOST_PROCESS_STATES)
    query = f"SELECT run_id, project_key, status, engine_job_id FROM audit_runs WHERE status IN ({q})"
    params: list[Any] = list(LOST_PROCESS_STATES)
    if project_key:
        query += " AND project_key=?"
        params.append(project_key)
    with connect(db_path) as conn:
        running_rows = conn.execute(query, params).fetchall()
    if not running_rows:
        return []

    states = engine_job_states(db_path, [row["run_id"] for row in running_rows])
    exempt = {run_id for run_id, state in states.items() if state in ENGINE_HELD_JOB_STATES}
    recovered: list[str] = []
    # A run whose Engine job finished (or whose job row is gone) is lost even when no lock file names a dead
    # process: nothing holds it, and the lock file may already be gone (ADR 0015 §2, §4).
    orphaned = [row for row in running_rows if row["engine_job_id"] and str(row["run_id"]) not in exempt]
    if orphaned:
        recovered.extend(_fail_orphaned_runs(db_path, orphaned, states=states, jsonl_path=jsonl_path))
    project_keys = sorted({str(row["project_key"]) for row in running_rows if not row["engine_job_id"]})
    for pkey in project_keys:
        exists, alive, info, current_start = _lock_state(app_home, pkey)
        if not exists or alive or not _lock_names_a_dead_process(info, current_start):
            continue
        if locked:
            recovered.extend(_fail_lost_runs(db_path, app_home, pkey, info, current_start,
                                             jsonl_path=jsonl_path, exempt=exempt))
            continue
        with _LaunchMutex(app_home / "locks" / f"audit-now-{pkey}.mutex") as acquired:
            if not acquired:
                continue
            exists, alive, info, current_start = _lock_state(app_home, pkey)
            if not exists or alive or not _lock_names_a_dead_process(info, current_start):
                continue
            recovered.extend(_fail_lost_runs(db_path, app_home, pkey, info, current_start,
                                             jsonl_path=jsonl_path, exempt=exempt))
    return recovered


def lost_process_projects(db_path: Path, app_home: Path, *, project_key: str | None = None) -> set[str]:
    """Projects whose primary audit process is gone, reported without changing anything.

    ``agimaestro_get_status`` uses this: it may say that a run lost its process, but the recovery itself belongs to
    the launch path (``start_audit_now`` and the CLI ``audit-now``), which holds the launch mutex. Nothing here
    writes: no event, no status, no lock file.

    An Engine-owned run is reported from its job's state, not from a lock file (ADR 0015 §4): a job that is queued,
    running, waiting or waiting for the user still holds its run, so the run is not lost.
    """
    if not _audit_runs_table_exists(db_path):
        return set()
    q = ",".join("?" for _ in LOST_PROCESS_STATES)
    query = f"SELECT run_id, project_key, engine_job_id FROM audit_runs WHERE status IN ({q})"
    params: list[Any] = list(LOST_PROCESS_STATES)
    if project_key:
        query += " AND project_key=?"
        params.append(project_key)
    try:
        with connect(db_path) as conn:
            rows = conn.execute(query, params).fetchall()
    except sqlite3.Error:
        return set()
    if not rows:
        return set()
    job_states = engine_job_states(db_path, [row["run_id"] for row in rows])
    lost: set[str] = set()
    for row in rows:
        pkey = str(row["project_key"])
        if row["engine_job_id"]:
            # The job decides: a job that still holds the run (a park for the user included) is not a lost process.
            if job_states.get(str(row["run_id"])) in ENGINE_HELD_JOB_STATES:
                continue
            lost.add(pkey)
            continue
        exists, alive, info, current_start = _lock_state(app_home, pkey)
        if exists and not alive and _lock_names_a_dead_process(info, current_start):
            lost.add(pkey)
    return lost


class _LaunchMutex:
    """Exclusive per-project launch lock (OS byte-range lock): concurrent agimaestro_audit_now calls are serialized."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.fh: Any = None

    def __enter__(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.path, "a+b")
        if osplatform.lock_exclusive(self.fh):
            return True
        self.fh.close()
        self.fh = None
        return False

    def __exit__(self, *exc: Any) -> None:
        if self.fh is None:
            return
        try:
            osplatform.unlock(self.fh)
        finally:
            self.fh.close()
            self.fh = None


# --- the guards of a chat-started audit ------------------------------------------------------------------------------

def _require_registered_project(db_path: Path, project_key: str) -> None:
    """Refuse a key that is not a registered project, before anything touches the file system.

    The launch mutex is a file named after the key, so a key with a path separator or ``..`` would create a directory
    and a ``.mutex`` file outside ``locks/``. The key must match the pattern registration produces and name an
    enabled ``projects`` row; an unknown key answers exactly what the guards answer, and no file is created
    (ADR 0015 §5).
    """
    key = str(project_key)
    if not PROJECT_KEY_PATTERN.fullmatch(key):
        raise RuntimeError(f"Project '{key}' is not registered or disabled.")
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM projects WHERE project_key=? AND enabled=1", (key,)
        ).fetchone()
    if row is None:
        raise RuntimeError(f"Project '{key}' is not registered or disabled.")


def audit_waiting_for_user(
    job_id: str, *, run_id: str | None = None, run_status: str | None = None
) -> dict[str, Any]:
    """The answer of every guard when the run's Engine job waits for the user (ADR 0015 §2, §8).

    A job in ``NEEDS_ATTENTION`` is parked, not running: the audit waits for the user to clear the reason the job
    names (a raised budget limit, an answered question) and resume it, or to cancel it. The answer names the job and
    both commands, so no surface reports a parked audit as running.
    """
    return {
        "status": "AUDIT_WAITING_FOR_USER",
        "run_id": run_id,
        "run_status": run_status,
        "job_id": job_id,
        "resume_command": f"agimaestro jobs resume {job_id}",
        "cancel_command": f"agimaestro jobs cancel {job_id}",
        "hint": (
            f"The audit waits for the user: Engine job {job_id} is in NEEDS_ATTENTION. Clear the reason it names, "
            f"then run `agimaestro jobs resume {job_id}`, or drop it with `agimaestro jobs cancel {job_id}`."
        ),
    }


def parked_audit_job(db_path: Path, project_key: str) -> dict[str, Any] | None:
    """The ``audit`` job of the project that waits for the user, or ``None`` (ADR 0015 §2, §8).

    The job is the record of a parked audit, whatever the status of the run it owns: a run in
    ``VERIFICATION_BLOCKED``, or a report a follow-up audit is replacing, is still the parked job's. The dedupe key
    is not used: a scheduled audit and a manual one share ``audit:<project_key>`` (``engine/schedules.py``), but a
    job queued before that key was shared still parks the same way. A database that predates the Engine has no
    ``engine_jobs`` table, and answers ``None``.
    """
    try:
        with connect(db_path) as conn:
            row = conn.execute(
                """SELECT job_id FROM engine_jobs
                    WHERE kind=? AND project_key=? AND state=?
                    ORDER BY created_at DESC, rowid DESC LIMIT 1""",
                ("audit", project_key, WAITING_FOR_USER_JOB_STATE),
            ).fetchone()
    except sqlite3.Error:
        return None
    return dict(row) if row is not None else None


def _job_run(db_path: Path, job_id: str) -> Any:
    """The newest run the job owns, or ``None`` when it owns none (yet)."""
    try:
        with connect(db_path) as conn:
            return conn.execute(
                "SELECT run_id, status FROM audit_runs WHERE engine_job_id=? ORDER BY rowid DESC LIMIT 1",
                (job_id,),
            ).fetchone()
    except sqlite3.Error:
        return None


def audit_now_guards(
    db_path: Path,
    app_home: Path,
    *,
    project_key: str,
    force: bool = False,
    replace_pending_report: bool = False,
    profile: str | None = None,
    checks: str | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """The guards of a chat-started audit, unchanged (ADR 0015 §5).

    Returns the refusal to answer with, or ``{"status": "ALLOWED", ...}`` with what the enqueue needs: the report the
    new audit replaces and the chat audits left today. Nothing is started here, and nothing is written except the
    recovery of a run whose process is gone.
    """
    from agi_maestro.db import recover_stale_runs
    from agi_maestro.verification import compute_clean_working_tree_hash, finalize_submitted_verifications

    with connect(db_path) as conn:
        project_row = conn.execute(
            "SELECT * FROM projects WHERE project_key=? AND enabled=1", (project_key,)
        ).fetchone()
        if project_row is None:
            raise RuntimeError(f"Project '{project_key}' is not registered or disabled.")
    # The choice is validated before anything starts (ADR 0014 §5): the explicit profile, then the project's
    # setting, then `[audit] default_profile`, then `standard`, with the checks spec applied. An unknown profile or
    # a bad spec is an error result, never a run with the default.
    from agi_maestro.audit_catalog import CatalogError, chosen_profile_name, resolve_profile

    project_profile = (
        str(project_row["audit_profile"])
        if "audit_profile" in project_row.keys() and project_row["audit_profile"] else None
    )
    try:
        resolve_profile(chosen_profile_name(profile, project_profile), checks=checks)
    except CatalogError as exc:
        raise ValueError(str(exc)) from None
    # An audit that crashed long ago must not hold the project as "running" forever (same recovery as dispatch);
    # verdicts that were submitted but never finalized are finalized first instead of being thrown away.
    finalize_submitted_verifications(db_path, project_key=project_key, jsonl_path=jsonl_path)
    recover_lost_audit_processes(db_path, app_home, project_key=project_key, jsonl_path=jsonl_path, locked=True)
    recover_stale_runs(db_path, project_key=project_key, jsonl_path=jsonl_path)
    from agi_maestro.auto_delivery import recover_interrupted_deliveries

    # `start_engine=False`: the guards only decide whether an audit may start. Starting the Engine here would spawn
    # a process even when the answer is a refusal (ADR 0015 §5).
    recover_interrupted_deliveries(db_path, app_home, project_key=project_key, jsonl_path=jsonl_path,
                                   start_engine=False)
    with connect(db_path) as conn:
        project = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        q = ",".join("?" for _ in RUNNING_STATES)
        running = conn.execute(
            f"SELECT run_id, status, engine_job_id FROM audit_runs WHERE project_key=? AND status IN ({q}) "
            "ORDER BY rowid DESC LIMIT 1",
            (project_key, *RUNNING_STATES),
        ).fetchone()
        waiting = conn.execute(
            f"""SELECT run_id FROM audit_runs WHERE project_key=? AND status IN ({",".join("?" for _ in WAITING_STATES)})
                ORDER BY rowid DESC LIMIT 1""",
            (project_key, *WAITING_STATES),
        ).fetchone()
        last = conn.execute(
            """SELECT run_id, base_commit, working_tree_hash FROM audit_runs
               WHERE project_key=? AND status IN ('COMPLETED', 'PARTIAL', 'READY_FOR_REVIEW')
               ORDER BY rowid DESC LIMIT 1""",
            (project_key,),
        ).fetchone()
        busy = None
        if waiting is not None:
            busy = conn.execute(
                """SELECT 'a fix of it is running' FROM execution_runs
                     WHERE run_id=? AND status IN ('PREFLIGHT','RUNNING','VERIFYING')
                   UNION ALL
                   SELECT 'an approved fix of it has not been started yet' FROM execution_approvals
                     WHERE run_id=? AND status='AUTHORIZED' AND expires_at > ?""",
                (waiting["run_id"], waiting["run_id"], datetime.now(timezone.utc).isoformat()),
            ).fetchone()
        fixing = conn.execute(
            "SELECT exec_id FROM execution_runs WHERE project_key=? AND status IN ('PREFLIGHT','RUNNING','VERIFYING') "
            "LIMIT 1", (project_key,)).fetchone()
        parked = None
        if running is not None and running["status"] in ("VERIFICATION_PENDING", "VERIFICATION_DISPATCHING"):
            # Its job waits for a retry (quota, transient error). Every audit process (chat, terminal, weekly) holds
            # the project's lock file, so with no live process (`proc` below) nothing is working on it. The
            # lost-process recovery above fails only PRIMARY_AUDIT_RUNNING, so this state survives a dead lock.
            parked = conn.execute(
                """SELECT status, next_attempt_at, last_error_code, attempt_count, max_attempts
                     FROM verification_dispatch_queue WHERE audit_run_id=?
                      AND status IN ('QUEUED', 'RETRYABLE_FAILURE') AND attempt_count < max_attempts
                    ORDER BY rowid DESC LIMIT 1""",
                (running["run_id"],),
            ).fetchone()
        since = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        launched_today = int(conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE project_key=? AND event_type=? AND created_at >= ?",
            (project_key, LAUNCH_EVENT, since),
        ).fetchone()[0])

    proc = _launched_process(app_home, project_key)
    parked_job = parked_audit_job(db_path, project_key)
    if parked_job is not None:
        # The audit is parked, not running: the job waits for the user to clear the reason and resume it, or to
        # cancel it (ADR 0015 §2, §8). The job is the record, whatever the run's status: a run in
        # VERIFICATION_BLOCKED, or a report a follow-up audit is replacing, is still the parked job's. Answering
        # "already running" would hide the command that unblocks it.
        owned = _job_run(db_path, str(parked_job["job_id"]))
        run = owned if owned is not None else running
        return audit_waiting_for_user(
            str(parked_job["job_id"]),
            run_id=str(run["run_id"]) if run is not None else None,
            run_status=str(run["status"]) if run is not None else None,
        )
    resume_parked = False
    if running is not None and parked is not None and proc is None:
        due = not parked["next_attempt_at"] or str(parked["next_attempt_at"]) <= datetime.now(timezone.utc).isoformat()
        if not due:
            return {"status": "VERIFICATION_PARKED", "run_id": running["run_id"], "run_status": running["status"],
                    "hint": f"The audit's second-pass verification waits for a retry "
                            f"({parked['last_error_code'] or parked['status']}, next attempt at "
                            f"{parked['next_attempt_at']}). Ask again after that time to resume it."}
        # due: `audit-now` resumes the parked verification instead of starting a new audit
        resume_parked = True
    elif running is not None:
        return {"status": "ALREADY_RUNNING", "run_id": running["run_id"], "run_status": running["status"],
                "hint": "An audit is in progress; check it with agimaestro_get_status."}
    if proc is not None:
        return {"status": "ALREADY_RUNNING", "pid": proc.get("pid"), "started_at": proc.get("started_at"),
                "hint": "An audit was just started and is preparing; check it with agimaestro_get_status."}
    if fixing is not None:
        return {"status": "FIX_IN_PROGRESS", "hint": f"A fix ({fixing['exec_id']}) is running on this project; "
                "start the audit after it is finalized."}
    if waiting is not None and not replace_pending_report and not resume_parked:
        return {"status": "REPORT_WAITING_FOR_REVIEW", "run_id": waiting["run_id"],
                "hint": "The last report still waits for the user's decisions. Ask the user whether to replace it; "
                        "only if they say so, call again with replace_pending_report=true."}
    if busy is not None:
        return {"status": "REPORT_IN_USE", "run_id": waiting["run_id"],
                "hint": f"The waiting report cannot be replaced: {busy[0]}. Finish (or let expire) that fix first."}
    if waiting is None and last is not None and last["base_commit"] and not force and not resume_parked:
        repo = Path(project["repo_path"])
        try:
            same = (git_output(repo, "rev-parse", "HEAD") == last["base_commit"]
                    and compute_clean_working_tree_hash(repo) == last["working_tree_hash"])
        except Exception:  # noqa: BLE001 - an unreadable repository is reported by the audit itself
            same = False
        if same and str(project["delivery_mode"] or "local") in ("pull_request", "auto_merge"):
            # A fix merged on GitHub is not in the local checkout yet: the audit pulls it first (checkout_sync).
            from agi_maestro.checkout_sync import commits_behind_origin

            same = not commits_behind_origin(repo)
        if same:
            return {"status": "NO_CHANGES", "run_id": last["run_id"],
                    "hint": "The code has not changed since that audit. Ask the user; only if they still want a new "
                            "audit, call again with force=true."}
    if launched_today >= DAILY_CHAT_AUDIT_LIMIT:
        return {"status": "DAILY_LIMIT_REACHED", "limit": DAILY_CHAT_AUDIT_LIMIT,
                "hint": f"{DAILY_CHAT_AUDIT_LIMIT} audits were already started from the chat in 24 h. The user can "
                        f"still run one in a terminal: agimaestro audit-now --project {project_key}"}

    return {
        "status": "ALLOWED",
        "replaces_run_id": waiting["run_id"] if waiting is not None else None,
        "chat_audits_left_today": DAILY_CHAT_AUDIT_LIMIT - launched_today - 1,
        "resume_parked": resume_parked,
    }


# --- the job ---------------------------------------------------------------------------------------------------------

def enqueue_audit_job(
    db_path: Path,
    app_home: Path,
    *,
    project_key: str,
    profile: str | None = None,
    checks: str | None = None,
    force: bool = False,
    replace_pending_report: bool = False,
    trigger: str = "cli",
    jsonl_path: Path | None = None,
    replaces_run_id: str | None = None,
    chat_audits_left_today: int | None = None,
    ensure: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Enqueue one ``audit`` job and make sure the Engine runs it (ADR 0015 §2, §5).

    ``dedupe_key`` is ``audit:<project_key>``, so a second request while a job is active answers ``ALREADY_RUNNING``
    with that job instead of queueing another. ``trigger`` records where the request came from: ``mcp``, ``api``,
    ``cli`` or ``schedule``. Only the triggers in ``LIMITED_TRIGGERS`` (the chat and the local HTTP API) write
    ``AUDIT_NOW_LAUNCHED_FROM_CHAT``, the event the daily limit counts; the other triggers write
    ``AUDIT_JOB_ENQUEUED``, so a terminal or scheduled audit never spends that budget.
    """
    from agi_maestro.engine import jobs
    from agi_maestro.engine.audit import AUDIT_KIND

    with connect(db_path) as conn:
        project = conn.execute(
            "SELECT project_key FROM projects WHERE project_key=? AND enabled=1", (project_key,)
        ).fetchone()
    if project is None:
        raise RuntimeError(f"Project '{project_key}' is not registered or disabled.")

    payload = {
        "project_key": project_key,
        "profile": profile,
        "checks": checks,
        "force": bool(force),
        "replace_pending_report": bool(replace_pending_report),
        "trigger": str(trigger),
    }
    parked = parked_audit_job(db_path, project_key)
    if parked is not None:
        # A parked audit of any trigger (a scheduled one has another dedupe key) waits for the user: a second job
        # would only find its run (ADR 0015 §2, §8).
        with connect(db_path) as conn:
            run = conn.execute(
                "SELECT run_id, status FROM audit_runs WHERE engine_job_id=? ORDER BY rowid DESC LIMIT 1",
                (str(parked["job_id"]),),
            ).fetchone()
        return audit_waiting_for_user(
            str(parked["job_id"]),
            run_id=str(run["run_id"]) if run is not None else None,
            run_status=str(run["status"]) if run is not None else None,
        )
    job = jobs.enqueue(db_path, AUDIT_KIND, project_key=project_key, payload=payload,
                       dedupe_key=f"audit:{project_key}")
    job_id = str(job["job_id"])
    if job.get("deduplicated"):
        if str(job.get("state")) == WAITING_FOR_USER_JOB_STATE:
            # The job that holds the project's dedupe key waits for the user: the audit is parked, not running, and
            # the answer names the commands that resume or cancel it (ADR 0015 §2, §8).
            with connect(db_path) as conn:
                run = conn.execute(
                    "SELECT run_id, status FROM audit_runs WHERE engine_job_id=? ORDER BY rowid DESC LIMIT 1",
                    (job_id,),
                ).fetchone()
            return audit_waiting_for_user(
                job_id,
                run_id=str(run["run_id"]) if run is not None else None,
                run_status=str(run["status"]) if run is not None else None,
            )
        result: dict[str, Any] = {
            "status": "ALREADY_RUNNING",
            "project_key": project_key,
            "job_id": job_id,
            "job": jobs.job_document(job),
            "hint": "An audit job for this project is already queued or running; check agimaestro_get_status.",
        }
        if str(job.get("state")) in (jobs.QUEUED, jobs.WAITING):
            # The job is waiting for an Engine that may not be running (the first enqueue's start may have failed,
            # or the Engine stopped while the job was parked): start it, or the job waits for a manual start.
            failure = _ensure_engine(app_home, db_path, ensure)
            if failure is not None:
                result["hint"] = failure
        return result
    log_path = paths.engine_logs_dir(app_home) / f"job-{job_id}.log"
    with connect(db_path) as conn:
        record_event(conn, LAUNCH_EVENT if str(trigger) in LIMITED_TRIGGERS else ENQUEUE_EVENT,
                     project_key=project_key,
                     details={"job_id": job_id, "log": str(log_path), "force": bool(force),
                              "replace_pending_report": bool(replace_pending_report), "trigger": str(trigger),
                              "profile": profile, "checks": checks},
                     jsonl_path=jsonl_path)
        conn.commit()
    result = {
        "status": "STARTED",
        "project_key": project_key,
        "job_id": job_id,
        "job": jobs.job_document(job),
        "log_path": str(log_path),
        "replaces_run_id": replaces_run_id,
        "chat_audits_left_today": chat_audits_left_today,
        "profile": profile,
        "checks": checks,
        "hint": "The audit runs as an Engine job (usually 5-15 minutes). Tell the user; when they ask, check "
                "agimaestro_get_status. When the newest run is READY_FOR_REVIEW (or COMPLETED), show the report.",
    }
    failure = _ensure_engine(app_home, db_path, ensure)
    if failure is not None:
        result["hint"] = failure
    return result


def _ensure_engine(app_home: Path, db_path: Path, ensure: Callable[..., Any] | None) -> str | None:
    """Start the Engine when it is not running; a failure is reported in the hint, never as a lost job."""
    from agi_maestro.engine import runner

    try:
        (ensure or runner.ensure_engine)(app_home, db_path=db_path)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        from agi_maestro.redaction import sanitize_exception

        return (f"The audit job is queued, but the Engine did not start ({sanitize_exception(exc)}). "
                "It runs as soon as the Engine is running: agimaestro engine start.")
    return None


def start_audit_now(
    db_path: Path,
    app_home: Path,
    *,
    project_key: str,
    force: bool = False,
    replace_pending_report: bool = False,
    profile: str | None = None,
    checks: str | None = None,
    jsonl_path: Path | None = None,
    ensure: Callable[..., Any] | None = None,
    trigger: str = "mcp",
) -> dict[str, Any]:
    """The MCP ``agimaestro_audit_now`` path: the guards first, then one ``audit`` job (ADR 0015 §5).

    The guards are the ones the chat always had: the daily limit, the pending report, no changes, a fix in progress
    and a parked verification. Their answers keep their statuses and fields; ``STARTED`` also carries ``job_id``.
    ``trigger`` is ``mcp`` for the chat tool and ``api`` for the local HTTP API, which goes through exactly these
    guards and counts toward the same daily limit (ADR 0015 §5).

    The project is validated before the launch mutex: the mutex is a file named after the key, so a key that is not
    a registered project never creates a directory or a ``.mutex`` file (ADR 0015 §5).
    """
    _require_registered_project(db_path, project_key)
    with _LaunchMutex(app_home / "locks" / f"audit-now-{project_key}.mutex") as acquired:
        if not acquired:
            return {"status": "ALREADY_RUNNING",
                    "hint": "Another request is starting an audit for this project right now; "
                            "check agimaestro_get_status."}
        decision = audit_now_guards(
            db_path, app_home, project_key=project_key, force=force,
            replace_pending_report=replace_pending_report, profile=profile, checks=checks, jsonl_path=jsonl_path,
        )
        if decision.get("status") != "ALLOWED":
            return decision
        queued = enqueue_audit_job(
            db_path, app_home, project_key=project_key, profile=profile, checks=checks, force=force,
            replace_pending_report=replace_pending_report, trigger=str(trigger), jsonl_path=jsonl_path,
            replaces_run_id=decision.get("replaces_run_id"),
            chat_audits_left_today=decision.get("chat_audits_left_today"),
            ensure=ensure,
        )
    # The MCP output schema lists exactly these fields (ADR 0015 §5): the job document stays with the CLI.
    return {key: value for key, value in queued.items() if key != "job"}
