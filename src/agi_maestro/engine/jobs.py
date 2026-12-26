"""The Engine's job queue: pure database operations on ``engine_jobs`` (ADR 0015 §2).

Every function takes the *database path*, not a connection: a caller cannot accidentally hold one open across a
sleep, a model call or a subprocess. Every write runs in ``BEGIN IMMEDIATE`` on a short-lived connection, so several
writers (the Engine, its children, the CLI and MCP) keep ADR 0005's guarantees.

The state machine:

- ``QUEUED`` -> ``RUNNING`` (``claim``), or ``CANCELLED`` (``request_cancel``);
- ``RUNNING`` -> ``SUCCEEDED`` (``complete``), ``FAILED`` (``fail`` without a retry), ``QUEUED`` (``fail`` with a
  retry, or ``recover_expired`` when the process is gone), ``WAITING`` (``wait``), ``NEEDS_ATTENTION``
  (``needs_attention``), or ``CANCELLED`` (``request_cancel`` with ``force``, used by the runner after it killed the
  process tree);
- ``WAITING`` -> ``RUNNING`` (``claim`` once ``not_before`` is due), or ``CANCELLED``;
- ``NEEDS_ATTENTION`` -> ``SUCCEEDED``/``FAILED`` (the user resolved it), ``QUEUED`` (``requeue``, once the user
  cleared the reason it waited), or ``CANCELLED``;
- ``SUCCEEDED``, ``FAILED`` and ``CANCELLED`` are final: every ending function refuses a job that is already
  finished another way, and repeating the same ending is a no-op that returns the row.

**Fencing by attempt.** A job's ``attempts`` is incremented by ``claim``, so it names the one child that may write the
row. Every write a child makes carries ``expected_attempt``: it applies only while the row is ``RUNNING`` at that
attempt, and otherwise it is a no-op that returns ``{"stale": True}``. A child from an earlier attempt therefore
cannot overwrite the step, the result or the state of the attempt that replaced it, while an adopted child (whose
attempt did not change) keeps working. ``expected_attempt=None`` means "not a child" (the CLI, a test) and is not
fenced. A row that is already finished answers as it always did before the fence is consulted: the row for a repeat
of the same ending, ``None`` for another one.

**A park is not a crash.** ``claim`` of a due ``WAITING`` job increments ``wake_count``, not ``attempts``: a quota
park or a retry backoff is the job doing what it was told, so it must not spend the crash budget. ``wake_count`` is
what bounds the parks (``[engine] max_quota_parks``, applied by the kind's handler), and ``requeue`` puts it back to
zero: a job the user resumed after the cap parks again from the start instead of bouncing straight back.

The reason a job is parked (``WAITING``) or waits for the user (``NEEDS_ATTENTION``) is kept in ``error``, the row's
only free-text column; a ``NEEDS_ATTENTION`` job also keeps the command to run in ``result_json``. That free text is
scrubbed of secrets here, once, whatever wrote it.
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from agi_maestro import redaction
from agi_maestro.db import connect

QUEUED = "QUEUED"
RUNNING = "RUNNING"
WAITING = "WAITING"
SUCCEEDED = "SUCCEEDED"
FAILED = "FAILED"
CANCELLED = "CANCELLED"
NEEDS_ATTENTION = "NEEDS_ATTENTION"

STATES: tuple[str, ...] = (QUEUED, RUNNING, WAITING, SUCCEEDED, FAILED, CANCELLED, NEEDS_ATTENTION)
# A job that still holds its dedupe key: the partial unique index covers exactly these four states.
ACTIVE_STATES: tuple[str, ...] = (QUEUED, RUNNING, WAITING, NEEDS_ATTENTION)
FINISHED_STATES: tuple[str, ...] = (SUCCEEDED, FAILED, CANCELLED)

DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_LEASE_SECONDS = 120
# A retry waits 30 s, then 60 s, then 120 s ... up to 15 minutes.
BACKOFF_BASE_SECONDS = 30
BACKOFF_MAX_SECONDS = 900

LEASE_EXPIRED = "LEASE_EXPIRED"

# The job document's log tail (ADR 0018 §2): at most this many lines, read from at most this many bytes of the end of
# the file, so a long-running job's log is never loaded whole.
LOG_TAIL_LINES = 200
LOG_TAIL_MAX_BYTES = 256 * 1024


# --- time -----------------------------------------------------------------------------------------------------------

def utcnow() -> datetime:
    """The queue's clock: an aware UTC datetime."""
    return datetime.now(timezone.utc)


def parse_timestamp(value: Any) -> datetime | None:
    """A stored timestamp as an aware UTC datetime, or ``None`` when it is missing or unreadable."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def stamp(value: Any) -> str | None:
    """A timestamp in the one format the queue compares: UTC, ISO 8601, microseconds.

    Every timestamp the queue writes goes through here, so ``not_before <= now`` and ``lease_expires_at <= now`` are
    plain string comparisons in SQLite and mean what they say. A value that cannot be parsed is stored as given.
    """
    if value is None:
        return None
    parsed = parse_timestamp(value)
    if parsed is None:
        text = str(value).strip()
        return text or None
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def backoff_seconds(attempts: int) -> int:
    """How long a retry waits after ``attempts`` attempts: 30 s, 60 s, 120 s ... capped at 15 minutes."""
    exponent = max(0, int(attempts) - 1)
    return int(min(BACKOFF_BASE_SECONDS * (2 ** exponent), BACKOFF_MAX_SECONDS))


# --- connections ----------------------------------------------------------------------------------------------------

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


def _row(conn: sqlite3.Connection, job_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM engine_jobs WHERE job_id=?", (job_id,)).fetchone()
    return dict(row) if row is not None else None


def _cancel_now(conn: sqlite3.Connection, job_id: str, at: str) -> dict[str, Any] | None:
    """Mark a job ``CANCELLED``: a cancellation the user asked for is never undone by a handler's result."""
    conn.execute(
        """UPDATE engine_jobs
              SET state=?, cancel_requested=1, finished_at=?,
                  lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                  pid=NULL, process_start=NULL, updated_at=?
            WHERE job_id=?""",
        (CANCELLED, at, at, job_id),
    )
    return _row(conn, job_id)


def _stale() -> dict[str, Any]:
    """What a fenced write returns when the row no longer belongs to the attempt that made it."""
    return {"stale": True}


def _fenced(job: Mapping[str, Any], expected_attempt: int | None) -> bool:
    """Whether a write from the child of ``expected_attempt`` may touch this row.

    ``None`` means the caller is not a child (the CLI, a test) and is not fenced. A child is fenced by its attempt:
    the row must still be ``RUNNING`` at that attempt, so a late child of attempt 1 cannot write the row that attempt
    2 now holds, while an adopted child (whose attempt did not change) keeps working.
    """
    if expected_attempt is None:
        return True
    if str(job.get("state")) != RUNNING:
        return False
    try:
        return int(job.get("attempts") or 0) == int(expected_attempt)
    except (TypeError, ValueError):
        return False


def _scrub(value: Any) -> str:
    """The row's free text, scrubbed of secrets in the one place every writer goes through (ADR 0015 §2)."""
    return redaction.redact_text(str(value or ""))


def _new_job_id(now: datetime) -> str:
    """``JOB-<utc stamp>-<8 hex>``: sortable by creation time and unique without a sequence."""
    return f"JOB-{now.astimezone(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"


def _notify_job(db: Path | str, job: Mapping[str, Any], event: str, severity: str, verb: str) -> None:
    """Tell the user a job ended in a way that needs them (ADR 0015 §6).

    The title is the program's own sentence, never the job's error: the error may quote repository text, and a
    notification carries no code and no evidence. A notification never fails the queue write that raised it. The
    kind travels in the payload too, so the catalogue can write the same sentence in the owner's language (ADR 0008).
    """
    from agi_maestro import notifications

    kind = str(job.get("kind") or "job")
    if kind == "notify":
        # A failing delivery job must not enqueue another delivery job: the outbox already holds the reason.
        return
    try:
        notifications.notify(
            db,
            event=event,
            project_key=str(job.get("project_key") or "_engine"),
            severity=severity,
            title=f"The {kind} job {verb}",
            ids={"job_id": job.get("job_id")},
            link=None,
            payload={"kind": kind},
        )
    except Exception:  # noqa: BLE001 - the queue is the record; a notification is best effort
        return


def _json(value: Any) -> str:
    return json.dumps(value if value is not None else {}, ensure_ascii=False, sort_keys=True, default=str)


def _payload_of(job: Mapping[str, Any]) -> dict[str, Any]:
    """A job row's payload as a mapping, or ``{}`` when it is missing or not a JSON object."""
    raw = job.get("payload_json")
    if not raw:
        return {}
    try:
        loaded = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _kinds_clause(kinds: Sequence[str] | None) -> tuple[str, list[Any]]:
    """The ``kind IN (...)`` filter: no filter for ``None``, and nothing claimable for an empty list."""
    if kinds is None:
        return "", []
    names = [str(kind) for kind in kinds]
    if not names:
        return " AND 0", []
    return f" AND kind IN ({','.join('?' for _ in names)})", names


# --- the queue ------------------------------------------------------------------------------------------------------

def enqueue(
    db: Path | str,
    kind: str,
    *,
    project_key: str | None = None,
    payload: Mapping[str, Any] | None = None,
    dedupe_key: str | None = None,
    priority: int = 0,
    not_before: Any = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    parent_job_id: str | None = None,
    schedule_id: str | None = None,
) -> dict[str, Any]:
    """Add one job to the queue and return its row.

    An active job with the same ``dedupe_key`` is returned instead of a new one, with ``"deduplicated": True``; this
    never raises for a duplicate, so a caller that enqueues on every request cannot flood the queue. A finished job's
    key is free again. ``schedule_id`` names the schedule that enqueued the job, when one did (ADR 0015 §4).
    """
    if not kind or not str(kind).strip():
        raise ValueError("A job needs a kind.")
    now = utcnow()
    at = stamp(now)
    with _write(db) as conn:
        if dedupe_key:
            existing = conn.execute(
                f"""SELECT * FROM engine_jobs
                     WHERE dedupe_key=? AND state IN ({','.join('?' for _ in ACTIVE_STATES)})
                     ORDER BY created_at ASC, rowid ASC LIMIT 1""",
                (str(dedupe_key), *ACTIVE_STATES),
            ).fetchone()
            if existing is not None:
                job = dict(existing)
                job["deduplicated"] = True
                return job
        job_id = _new_job_id(now)
        conn.execute(
            """INSERT INTO engine_jobs(
                   job_id, kind, project_key, payload_json, state, priority, not_before, attempts, max_attempts,
                   dedupe_key, parent_job_id, schedule_id, created_at, updated_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)""",
            (
                job_id,
                str(kind),
                project_key,
                _json(dict(payload or {})),
                QUEUED,
                int(priority),
                stamp(not_before),
                max(1, int(max_attempts)),
                str(dedupe_key) if dedupe_key else None,
                parent_job_id,
                str(schedule_id) if schedule_id else None,
                at,
                at,
            ),
        )
        job = _row(conn, job_id)
        assert job is not None
        job["deduplicated"] = False
        return job


def claim(
    db: Path | str,
    owner: str,
    *,
    kinds: Sequence[str] | None = None,
    now: Any = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> dict[str, Any] | None:
    """Take the highest-priority, oldest due job and make it ``RUNNING`` under ``owner``'s lease.

    A ``QUEUED`` job whose ``not_before`` is in the future (a retry backoff) is not due, and neither is a ``WAITING``
    one; both become claimable when their time comes. ``kinds`` limits the claim to the kinds the caller can run.
    Returns ``None`` when nothing is due.

    A claim of a ``QUEUED`` job counts an attempt; a claim of a due ``WAITING`` job counts a wake instead, so a park
    never spends the crash budget (``attempts`` stays what the fencing and ``max_attempts`` read).
    """
    at_dt = parse_timestamp(now) or utcnow()
    at = stamp(at_dt)
    expires = stamp(at_dt + timedelta(seconds=max(1, int(lease_seconds))))
    kind_sql, kind_params = _kinds_clause(kinds)
    with _write(db) as conn:
        row = conn.execute(
            f"""SELECT * FROM engine_jobs
                 WHERE state IN (?, ?)
                   AND (not_before IS NULL OR not_before <= ?){kind_sql}
                 ORDER BY priority DESC, created_at ASC, rowid ASC
                 LIMIT 1""",
            (QUEUED, WAITING, at, *kind_params),
        ).fetchone()
        if row is None:
            return None
        job_id = str(row["job_id"])
        waking = str(row["state"]) == WAITING
        conn.execute(
            """UPDATE engine_jobs
                  SET state=?, lease_owner=?, lease_expires_at=?, heartbeat_at=?, started_at=?,
                      attempts=attempts + ?, wake_count=wake_count + ?, not_before=NULL, pid=NULL,
                      process_start=NULL, updated_at=?
                WHERE job_id=?""",
            (RUNNING, str(owner), expires, at, at, 0 if waking else 1, 1 if waking else 0, at, job_id),
        )
        return _row(conn, job_id)


def attach_process(
    db: Path | str, job_id: str, owner: str, pid: int, process_start: int | None
) -> dict[str, Any] | None:
    """Record the child process of a job this owner holds; ``None`` when the owner no longer holds it."""
    at = stamp(utcnow())
    with _write(db) as conn:
        changed = conn.execute(
            """UPDATE engine_jobs SET pid=?, process_start=?, updated_at=?
                WHERE job_id=? AND lease_owner=? AND state=?""",
            (int(pid), process_start, at, job_id, str(owner), RUNNING),
        ).rowcount
        return _row(conn, job_id) if changed else None


def renew(
    db: Path | str, job_id: str, owner: str, lease_seconds: int = DEFAULT_LEASE_SECONDS
) -> dict[str, Any] | None:
    """Extend the lease of a job this owner still holds; ``None`` when it does not (another Engine adopted it)."""
    now = utcnow()
    at = stamp(now)
    expires = stamp(now + timedelta(seconds=max(1, int(lease_seconds))))
    with _write(db) as conn:
        changed = conn.execute(
            """UPDATE engine_jobs SET lease_expires_at=?, heartbeat_at=?, updated_at=?
                WHERE job_id=? AND lease_owner=? AND state=?""",
            (expires, at, at, job_id, str(owner), RUNNING),
        ).rowcount
        return _row(conn, job_id) if changed else None


def set_step(
    db: Path | str, job_id: str, step: str | None, *, expected_attempt: int | None = None
) -> dict[str, Any] | None:
    """Record the step a running job reached, so a later attempt can resume from it (ADR 0015 §3).

    With ``expected_attempt``, a step written by a child whose attempt the row no longer holds is a no-op that
    returns ``{"stale": True}``.
    """
    at = stamp(utcnow())
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if str(job["state"]) in FINISHED_STATES:
            return None
        if not _fenced(job, expected_attempt):
            return _stale()
        conn.execute("UPDATE engine_jobs SET step=?, updated_at=? WHERE job_id=?", (step, at, job_id))
        return _row(conn, job_id)


def update_payload(
    db: Path | str,
    job_id: str,
    payload: Mapping[str, Any],
    *,
    expected_attempt: int | None = None,
) -> dict[str, Any] | None:
    """Replace a running job's payload, so a later attempt reads what this one recorded (ADR 0015 §3).

    The ``execution`` kind uses it for the two values only a running attempt knows: the ``exec_id`` of the execution
    it started, and the heartbeat of the work it did. A payload is replaced, never merged, so the caller writes the
    whole mapping it wants the next attempt to read. Fenced like ``set_step``.
    """
    at = stamp(utcnow())
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if str(job["state"]) in FINISHED_STATES:
            return None
        if not _fenced(job, expected_attempt):
            return _stale()
        conn.execute(
            "UPDATE engine_jobs SET payload_json=?, updated_at=? WHERE job_id=?",
            (_json(dict(payload)), at, job_id),
        )
        return _row(conn, job_id)


def requeue(db: Path | str, job_id: str, *, now: Any = None) -> dict[str, Any] | None:
    """Put a ``NEEDS_ATTENTION`` job back in ``QUEUED``, so the Engine runs it again (ADR 0015 §5).

    This is what ``agimaestro jobs resume`` does once the user cleared the reason the job waited: the reason and the
    command are dropped, the job is due at once, and its attempts are left as they are (the user's decision is not a
    crash).

    ``wake_count`` is reset, and so is the ``reserve_parks`` counter the payload keeps (ADR 0016 §2), because those are
    what bound the parks and not what records the work: a job the user resumed after ``[engine] max_quota_parks``
    parks must be able to park again, or its very first transient park after resuming would push it straight back to
    ``NEEDS_ATTENTION`` without ever retrying. A payload that does not count reserve parks is written back unchanged.

    A job in any other state is returned unchanged, so the caller can say why nothing happened; an unknown job
    answers ``None``.
    """
    at = stamp(parse_timestamp(now) or utcnow())
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if str(job["state"]) != NEEDS_ATTENTION:
            return job
        payload = _payload_of(job)
        if payload.pop("reserve_parks", None) is not None:
            conn.execute(
                "UPDATE engine_jobs SET payload_json=? WHERE job_id=?", (_json(payload), job_id)
            )
        conn.execute(
            """UPDATE engine_jobs
                  SET state=?, error=NULL, result_json=NULL, not_before=NULL, finished_at=NULL,
                      cancel_requested=0, lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                      pid=NULL, process_start=NULL, wake_count=0, updated_at=?
                WHERE job_id=?""",
            (QUEUED, at, job_id),
        )
        return _row(conn, job_id)


def complete(
    db: Path | str,
    job_id: str,
    result: Mapping[str, Any] | None = None,
    *,
    expected_attempt: int | None = None,
) -> dict[str, Any] | None:
    """End a job as ``SUCCEEDED``. Repeating it is a no-op; a job finished another way is refused (``None``).

    A job the user cancelled becomes ``CANCELLED`` instead, exactly as ``fail``, ``wait`` and ``needs_attention`` do:
    a handler that finishes before the runner killed its process tree never undoes the cancellation.
    """
    at = stamp(utcnow())
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if job["state"] == SUCCEEDED:
            return job
        if job["state"] in (FAILED, CANCELLED):
            return None
        if not _fenced(job, expected_attempt):
            return _stale()
        if job.get("cancel_requested"):
            return _cancel_now(conn, job_id, at)
        conn.execute(
            """UPDATE engine_jobs
                  SET state=?, result_json=?, error=NULL, finished_at=?, cancel_requested=0,
                      lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                      pid=NULL, process_start=NULL, updated_at=?
                WHERE job_id=?""",
            (SUCCEEDED, _json(dict(result or {})), at, at, job_id),
        )
        return _row(conn, job_id)


def fail(
    db: Path | str,
    job_id: str,
    error: str,
    *,
    retry: bool = False,
    expected_attempt: int | None = None,
) -> dict[str, Any] | None:
    """End a job as ``FAILED``, or queue it again with a backoff while attempts remain.

    ``retry=True`` and ``attempts < max_attempts`` puts the job back in ``QUEUED`` with ``not_before`` set to the
    backoff; otherwise it becomes ``FAILED``. Repeating it is a no-op; a job finished another way is refused. The
    message is scrubbed of secrets before it is stored.
    """
    now = utcnow()
    at = stamp(now)
    message = _scrub(error)
    ended: dict[str, Any] | None = None
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if job["state"] == FAILED:
            return job
        if job["state"] in (SUCCEEDED, CANCELLED):
            return None
        if not _fenced(job, expected_attempt):
            return _stale()
        if job.get("cancel_requested"):
            return _cancel_now(conn, job_id, at)
        attempts = int(job["attempts"] or 0)
        max_attempts = int(job["max_attempts"] or DEFAULT_MAX_ATTEMPTS)
        if retry and attempts < max_attempts:
            conn.execute(
                """UPDATE engine_jobs
                      SET state=?, error=?, not_before=?, finished_at=NULL, cancel_requested=0,
                          lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                          pid=NULL, process_start=NULL, updated_at=?
                    WHERE job_id=?""",
                (QUEUED, message, stamp(now + timedelta(seconds=backoff_seconds(attempts))), at, job_id),
            )
        else:
            conn.execute(
                """UPDATE engine_jobs
                      SET state=?, error=?, finished_at=?, cancel_requested=0,
                          lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                          pid=NULL, process_start=NULL, updated_at=?
                    WHERE job_id=?""",
                (FAILED, message, at, at, job_id),
            )
        ended = _row(conn, job_id)
    if ended is not None and str(ended.get("state")) == FAILED:
        # A job that ran out of attempts is the user's business (ADR 0015 §6); a retry is not.
        _notify_job(db, ended, "JOB_FAILED", "error", "failed")
    return ended


def wait(
    db: Path | str,
    job_id: str,
    not_before: Any,
    reason: str | None = None,
    *,
    expected_attempt: int | None = None,
) -> dict[str, Any] | None:
    """Park a job as ``WAITING`` until ``not_before`` (a quota park, a retry backoff, a delivery waiting for CI).

    The reason is scrubbed of secrets before it is stored.
    """
    at = stamp(utcnow())
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if job["state"] in FINISHED_STATES:
            return None
        if not _fenced(job, expected_attempt):
            return _stale()
        if job.get("cancel_requested"):
            return _cancel_now(conn, job_id, at)
        conn.execute(
            """UPDATE engine_jobs
                  SET state=?, not_before=?, error=?, finished_at=NULL, cancel_requested=0,
                      lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                      pid=NULL, process_start=NULL, updated_at=?
                WHERE job_id=?""",
            (WAITING, stamp(not_before), _scrub(reason) or None, at, job_id),
        )
        return _row(conn, job_id)


def wake(db: Path | str, job_id: str, *, now: Any = None) -> dict[str, Any] | None:
    """Make a ``WAITING`` job due now, so a new event is not held behind a park's backoff (ADR 0015 §6).

    Only a ``WAITING`` job is pulled forward: a ``QUEUED`` retry keeps its backoff, and a finished job is left alone.
    """
    at = stamp(parse_timestamp(now) or utcnow())
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if str(job["state"]) != WAITING:
            return job
        conn.execute("UPDATE engine_jobs SET not_before=?, updated_at=? WHERE job_id=?", (at, at, job_id))
        return _row(conn, job_id)


def needs_attention(
    db: Path | str,
    job_id: str,
    reason: str,
    command: str | None = None,
    *,
    expected_attempt: int | None = None,
) -> dict[str, Any] | None:
    """Park a job as ``NEEDS_ATTENTION``: it waits for the user, with the reason and the command to run.

    The reason is scrubbed of secrets before it is stored.
    """
    at = stamp(utcnow())
    parked: dict[str, Any] | None = None
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        if job["state"] == NEEDS_ATTENTION:
            return job
        if job["state"] in FINISHED_STATES:
            return None
        if not _fenced(job, expected_attempt):
            return _stale()
        if job.get("cancel_requested"):
            return _cancel_now(conn, job_id, at)
        conn.execute(
            """UPDATE engine_jobs
                  SET state=?, error=?, result_json=?, finished_at=NULL, cancel_requested=0,
                      lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                      pid=NULL, process_start=NULL, updated_at=?
                WHERE job_id=?""",
            (NEEDS_ATTENTION, _scrub(reason), _json({"command": command}), at, job_id),
        )
        parked = _row(conn, job_id)
    if parked is not None:
        # The job waits for the user: that is exactly what a notification is for (ADR 0015 §6).
        _notify_job(db, parked, "JOB_NEEDS_ATTENTION", "warning", "needs attention")
    return parked


def request_cancel(db: Path | str, job_id: str, *, force: bool = False) -> dict[str, Any] | None:
    """Cancel a job.

    A ``QUEUED``, ``WAITING`` or ``NEEDS_ATTENTION`` job becomes ``CANCELLED`` at once. A ``RUNNING`` job only gets
    ``cancel_requested = 1``: the runner kills its process tree and then marks it ``CANCELLED`` with ``force=True``
    (the process is already gone, so nothing is left to ask). A finished job is left alone and returned unchanged.
    """
    at = stamp(utcnow())
    with _write(db) as conn:
        job = _row(conn, job_id)
        if job is None:
            return None
        state = str(job["state"])
        if state in (QUEUED, WAITING, NEEDS_ATTENTION) or (force and state == RUNNING):
            conn.execute(
                """UPDATE engine_jobs
                      SET state=?, cancel_requested=1, finished_at=?,
                          lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                          pid=NULL, process_start=NULL, updated_at=?
                    WHERE job_id=?""",
                (CANCELLED, at, at, job_id),
            )
        elif state == RUNNING:
            conn.execute(
                "UPDATE engine_jobs SET cancel_requested=1, updated_at=? WHERE job_id=?", (at, job_id)
            )
        return _row(conn, job_id)


def cancel(
    db: Path | str,
    job_id: str,
    *,
    home: Path | None = None,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    """Cancel one job exactly as `agimaestro jobs cancel` does, and return its document (ADR 0015 §2, ADR 0018 §4).

    The one function the CLI, the HTTP API and the MCP tool ``agimaestro_cancel_job`` share, so the three surfaces
    cannot disagree about what a cancellation is. A job with no child is cancelled here, not by the runner: its kind
    closes what the job owned now, and a hook that raises is logged and never fails the cancellation. ``None`` when
    the id is unknown; a job that already finished is returned unchanged.
    """
    job = request_cancel(db, job_id)
    if job is None:
        return None
    if str(job["state"]) == CANCELLED:
        from agi_maestro.engine import kinds as job_kinds

        job_kinds.notify_cancelled(db, job, log=log)
    return job_document(job, db_path=Path(db), home=home)


def recover_expired(
    db: Path | str,
    *,
    now: Any = None,
    is_alive: Callable[[int | None, int | None], bool],
    owner: str | None = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> dict[str, list[str]]:
    """Recover every ``RUNNING`` job whose lease expired (ADR 0015 §2).

    - its process is still alive (``is_alive(pid, process_start)``): the lease is renewed, for ``owner`` when one is
      given, so the job is adopted and its child is left alone;
    - the user asked for it to be cancelled: a live process is adopted so the runner kills it, and a dead one becomes
      ``CANCELLED`` at once (never requeued, never ``FAILED``);
    - otherwise it goes back to ``QUEUED``, with the attempt already counted at claim time;
    - or it becomes ``FAILED`` when ``attempts >= max_attempts``.

    Returns ``{"adopted": [...], "requeued": [...], "failed": [...], "cancelled": [...]}``.
    """
    at_dt = parse_timestamp(now) or utcnow()
    at = stamp(at_dt)
    expires = stamp(at_dt + timedelta(seconds=max(1, int(lease_seconds))))
    with _read(db) as conn:
        rows = [
            dict(row)
            for row in conn.execute(
                """SELECT * FROM engine_jobs
                    WHERE state=? AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
                    ORDER BY created_at ASC, rowid ASC""",
                (RUNNING, at),
            ).fetchall()
        ]
    if not rows:
        return {"adopted": [], "requeued": [], "failed": [], "cancelled": []}
    # The probe runs outside every transaction: on macOS it starts `ps`, and a connection is never held across a
    # subprocess (ADR 0015 §2).
    alive: dict[str, bool] = {}
    for row in rows:
        try:
            alive[str(row["job_id"])] = bool(is_alive(row["pid"], row["process_start"]))
        except Exception:  # noqa: BLE001 - a process probe never breaks the recovery pass
            alive[str(row["job_id"])] = False
    adopted: list[str] = []
    requeued: list[str] = []
    failed: list[str] = []
    cancelled: list[str] = []
    failed_rows: list[dict[str, Any]] = []
    with _write(db) as conn:
        for row in rows:
            job_id = str(row["job_id"])
            current = _row(conn, job_id)
            # Re-read under the write lock: another Engine may have recovered or finished it meanwhile.
            if current is None or current["state"] != RUNNING:
                continue
            if current["lease_expires_at"] is not None and str(current["lease_expires_at"]) > str(at):
                continue
            if current.get("cancel_requested"):
                if alive.get(job_id):
                    # The process is still there: adopt it, and the runner kills it on its next pass.
                    conn.execute(
                        """UPDATE engine_jobs
                              SET lease_owner=COALESCE(?, lease_owner), lease_expires_at=?, heartbeat_at=?,
                                  updated_at=?
                            WHERE job_id=?""",
                        (str(owner) if owner else None, expires, at, at, job_id),
                    )
                    adopted.append(job_id)
                else:
                    _cancel_now(conn, job_id, at)
                    cancelled.append(job_id)
                continue
            if alive.get(job_id):
                conn.execute(
                    """UPDATE engine_jobs
                          SET lease_owner=COALESCE(?, lease_owner), lease_expires_at=?, heartbeat_at=?, updated_at=?
                        WHERE job_id=?""",
                    (str(owner) if owner else None, expires, at, at, job_id),
                )
                adopted.append(job_id)
                continue
            attempts = int(current["attempts"] or 0)
            max_attempts = int(current["max_attempts"] or DEFAULT_MAX_ATTEMPTS)
            if attempts >= max_attempts:
                conn.execute(
                    """UPDATE engine_jobs
                          SET state=?, error=?, finished_at=?, cancel_requested=0,
                              lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                              pid=NULL, process_start=NULL, updated_at=?
                        WHERE job_id=?""",
                    (
                        FAILED,
                        f"{LEASE_EXPIRED}: the lease expired after {attempts} of {max_attempts} attempts",
                        at,
                        at,
                        job_id,
                    ),
                )
                failed.append(job_id)
                row_now = _row(conn, job_id)
                if row_now is not None:
                    failed_rows.append(row_now)
            else:
                conn.execute(
                    """UPDATE engine_jobs
                          SET state=?, error=?, not_before=?, finished_at=NULL,
                              lease_owner=NULL, lease_expires_at=NULL, heartbeat_at=NULL,
                              pid=NULL, process_start=NULL, updated_at=?
                        WHERE job_id=?""",
                    (QUEUED, LEASE_EXPIRED, at, at, job_id),
                )
                requeued.append(job_id)
    for row_now in failed_rows:
        # A job that ran out of attempts is the user's business (ADR 0015 §6).
        _notify_job(db, row_now, "JOB_FAILED", "error", "failed")
    return {"adopted": adopted, "requeued": requeued, "failed": failed, "cancelled": cancelled}


# --- reading --------------------------------------------------------------------------------------------------------

def get_job(db: Path | str, job_id: str) -> dict[str, Any] | None:
    """One job row, or ``None``."""
    with _read(db) as conn:
        return _row(conn, str(job_id))


def resume_preview(db: Path | str, job_id: str, *, home: Path | None = None) -> dict[str, Any]:
    """The job `agimaestro jobs resume` would requeue, or a ``ValueError`` saying why it cannot.

    The checks are the ones the command makes before its typed confirmation: the job exists, it is
    ``NEEDS_ATTENTION``, and an execution past its 24-hour window names ``approve --exec`` instead (ADR 0015 §3).
    Nothing is written, so the command's own progress line and the GUI's preview read the same answer.
    """
    from agi_maestro.engine import execution as execution_kind

    job = get_job(db, job_id)
    if job is None:
        raise ValueError(f"Unknown job '{job_id}'.")
    document = job_document(job, db_path=Path(db), home=home)
    if str(document["state"]) != NEEDS_ATTENTION:
        raise ValueError(
            f"Job '{job_id}' is {document['state']}, not {NEEDS_ATTENTION}: there is nothing to resume."
        )
    if str(job.get("kind") or "") == str(execution_kind.EXECUTION_KIND):
        allowed, reason, _approval = execution_kind.resume_authorization(db, job)
        if not allowed:
            raise ValueError(reason)
    return document


def resume(db: Path | str, job_id: str, *, home: Path | None = None) -> dict[str, Any]:
    """Requeue a ``NEEDS_ATTENTION`` job exactly as `agimaestro jobs resume` does, and answer its document.

    The one function the command and the GUI's ``jobs.resume`` operation share (ADR 0019 §2.1): the checks of
    :func:`resume_preview` first, then :func:`requeue`, then the document the command prints.
    """
    resume_preview(db, job_id, home=home)
    requeued = requeue(db, job_id)
    if requeued is None:
        raise ValueError(f"Unknown job '{job_id}'.")
    return job_document(requeued, db_path=Path(db), home=home)


def list_jobs(
    db: Path | str,
    *,
    state: str | None = None,
    kind: str | None = None,
    project_key: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Jobs, newest first. An unknown ``state`` is a ``ValueError`` (the CLI reports it as a usage error)."""
    clauses: list[str] = []
    params: list[Any] = []
    if state:
        wanted = str(state).strip().upper()
        if wanted not in STATES:
            raise ValueError(f"Unknown job state '{state}'; one of {', '.join(STATES)}.")
        clauses.append("state=?")
        params.append(wanted)
    if kind:
        clauses.append("kind=?")
        params.append(str(kind))
    if project_key:
        clauses.append("project_key=?")
        params.append(str(project_key))
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, int(limit)))
    with _read(db) as conn:
        rows = conn.execute(
            f"SELECT * FROM engine_jobs{where} ORDER BY created_at DESC, rowid DESC LIMIT ?", params
        ).fetchall()
    return [dict(row) for row in rows]


def running_jobs(db: Path | str) -> list[dict[str, Any]]:
    """Every ``RUNNING`` job, oldest start first: what the Engine holds right now."""
    with _read(db) as conn:
        rows = conn.execute(
            "SELECT * FROM engine_jobs WHERE state=? ORDER BY started_at ASC, rowid ASC", (RUNNING,)
        ).fetchall()
    return [dict(row) for row in rows]


def state_counts(db: Path | str) -> dict[str, int]:
    """How many jobs are in each state, with a zero for every state that has none."""
    counts = {state: 0 for state in STATES}
    with _read(db) as conn:
        for row in conn.execute("SELECT state, COUNT(*) AS n FROM engine_jobs GROUP BY state").fetchall():
            counts[str(row["state"])] = int(row["n"])
    return counts


def job_summary(job: Mapping[str, Any]) -> dict[str, Any]:
    """The fields a listing shows: enough to follow a job, and no payload or result."""
    return {
        "job_id": job.get("job_id"),
        "kind": job.get("kind"),
        "project_key": job.get("project_key"),
        "state": job.get("state"),
        "step": job.get("step"),
        "priority": job.get("priority"),
        "attempts": job.get("attempts"),
        "max_attempts": job.get("max_attempts"),
        "not_before": job.get("not_before"),
        "pid": job.get("pid"),
        "cancel_requested": bool(job.get("cancel_requested")),
        "created_at": job.get("created_at"),
        "started_at": job.get("started_at"),
        "finished_at": job.get("finished_at"),
        "updated_at": job.get("updated_at"),
        "error": job.get("error"),
    }


def job_document(
    job: Mapping[str, Any], *, db_path: Path | None = None, home: Path | None = None
) -> dict[str, Any]:
    """One job as `jobs show` prints it: the summary, the payload, the result and the command to run.

    ``budget`` is the job's usage per quota pool against its limits (ADR 0015 §8): the job's scope is its own id, so
    ``jobs show`` and ``GET /jobs/<id>`` read the same document from the same function. ``db_path`` is the database
    the usage is read from; without it the process's own database is used.

    ``steps`` and ``log_tail`` are what the GUI's job screen shows (ADR 0018 §2): the step the job reached, and the
    last lines of the job's own log, scrubbed. ``home`` is the data directory the log is read from; without it the
    process's own data directory is used.
    """
    document = job_summary(job)
    document["payload"] = _loads(job.get("payload_json"))
    document["result"] = _loads(job.get("result_json"))
    document["dedupe_key"] = job.get("dedupe_key")
    document["parent_job_id"] = job.get("parent_job_id")
    document["schedule_id"] = job.get("schedule_id")
    document["wake_count"] = job.get("wake_count")
    document["lease_owner"] = job.get("lease_owner")
    document["lease_expires_at"] = job.get("lease_expires_at")
    document["heartbeat_at"] = job.get("heartbeat_at")
    document["process_start"] = job.get("process_start")
    result = document["result"]
    document["command"] = result.get("command") if isinstance(result, dict) else None
    document["budget"] = _budget_document(job, db_path)
    document["steps"] = _steps_document(job)
    document["log_tail"] = _log_tail(job, home)
    if str(job.get("kind") or "") == "audit":
        document["verification_budget"] = _verification_budget_document(job, db_path)
    return document


def _steps_document(job: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The step the job reached, with the job's own start and end (ADR 0018 §2).

    The queue stores one step at a time (``set_step``), not a history: a resumed attempt overwrites the step it
    reached, so the document reports that one step, and a job that recorded none has an empty list.
    """
    step = str(job.get("step") or "").strip()
    if not step:
        return []
    return [
        {
            "name": step,
            "state": job.get("state"),
            "started_at": job.get("started_at"),
            "finished_at": job.get("finished_at"),
        }
    ]


def _log_tail(job: Mapping[str, Any], home: Path | None) -> list[str]:
    """The last ``LOG_TAIL_LINES`` non-empty lines of the job's own log, scrubbed (ADR 0015 §2, ADR 0018 §2).

    The log is ``logs/engine/job-<job_id>.log``, the file the Engine gives the job's child as its stdout and stderr.
    Only the tail of the file is read, so a long-running job's log is never loaded whole, and every line goes through
    :func:`agi_maestro.redaction.redact_text`: a token that reached a log line is replaced with ``<REDACTED>``.

    The read window is the last ``LOG_TAIL_MAX_BYTES`` bytes. A window that begins exactly at a line boundary keeps
    its first line, which is complete; only a window that began mid-line has a partial first line, and that one is
    not a line of the log.
    """
    from agi_maestro import paths

    job_id = str(job.get("job_id") or "").strip()
    if not job_id:
        return []
    root = Path(home) if home is not None else paths.app_home()
    path = paths.engine_logs_dir(root) / f"job-{job_id}.log"
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = max(0, size - LOG_TAIL_MAX_BYTES)
            at_boundary = start == 0
            if not at_boundary:
                handle.seek(start - 1)
                at_boundary = handle.read(1) in (b"\n", b"\r")
            handle.seek(start)
            raw = handle.read()
    except OSError:
        return []
    lines = [line for line in raw.decode("utf-8", errors="replace").splitlines() if line.strip()]
    if not at_boundary and lines:
        # The window began mid-line: that first, partial line is not a line of the log.
        lines = lines[1:]
    return [redaction.redact_text(line) for line in lines[-LOG_TAIL_LINES:]]


def _budget_document(job: Mapping[str, Any], db_path: Path | None) -> dict[str, Any]:
    """The job's usage per pool against its limits (ADR 0015 §8), or an empty document when it cannot be read."""
    from agi_maestro import budget, paths

    job_id = str(job.get("job_id") or "")
    kind = str(job.get("kind") or "")
    if not job_id:
        return {"scope": "", "kind": "", "pools": [], "default_limits": None}
    scope = f"{job_id}{budget.VERIFICATION_SUFFIX}" if kind == budget.KIND_VERIFICATION else job_id
    try:
        return budget.usage_document(
            db_path if db_path is not None else paths.database_path(),
            scope=scope,
            kind=kind,
        )
    except Exception:  # noqa: BLE001 - a job document is never a reason to fail a command
        return {"scope": scope, "kind": kind, "pools": [], "default_limits": None}


def _verification_budget_document(job: Mapping[str, Any], db_path: Path | None) -> dict[str, Any]:
    """The verification share of an audit job (``<job_id>:verification``, ADR 0014 §5, ADR 0015 §8)."""
    from agi_maestro import budget, paths

    job_id = str(job.get("job_id") or "")
    if not job_id:
        return {"scope": "", "kind": budget.KIND_VERIFICATION, "pools": [], "default_limits": None}
    scope = f"{job_id}{budget.VERIFICATION_SUFFIX}"
    try:
        return budget.usage_document(
            db_path if db_path is not None else paths.database_path(),
            scope=scope,
            kind=budget.KIND_VERIFICATION,
        )
    except Exception:  # noqa: BLE001 - a job document is never a reason to fail a command
        return {"scope": scope, "kind": budget.KIND_VERIFICATION, "pools": [], "default_limits": None}


def _loads(raw: Any) -> Any:
    if raw is None:
        return None
    try:
        return json.loads(str(raw))
    except (TypeError, ValueError):
        return None
