"""The Engine's measurement lock (ADR 0017 §3).

Measurement is exclusive: one measurement holds the Engine's lock, and while it does the Engine claims no new job. The
lock is one leased row in SQLite (``engine_measurement_lock``, migration 39), taken in ``BEGIN IMMEDIATE`` and released
on exit, on cancel, or by lease recovery.

- :func:`try_acquire` succeeds when there is no row, when its lease expired, or when its holder is gone: a job that is
  not ``RUNNING``, or a process :func:`agi_maestro.engine.runner._process_alive` says is not alive.
- :func:`renew` and :func:`release` act only on the holder's own row, so a process that lost the lock can never extend
  or drop the row of the one that took it over.
- :func:`renewer` is what a *running* measurement uses: the callable its runner calls while the benchmark runs, so the
  lease of a measurement that takes minutes never expires under it (``benchmarks/runner.py`` renews it on a thread).
- :func:`acquire_exclusive` is the job's path: it takes the lock, then waits up to ``[benchmark] lock_wait_seconds`` for
  the other ``RUNNING`` jobs to finish, renewing its lease as it waits. It answers ``acquired``, ``timeout`` (it
  released the lock) or ``busy`` (another holder has it).
- :func:`park_waiting` is what the caller does on ``busy`` or ``timeout``: the job is parked ``WAITING`` for
  :data:`PARK_SECONDS`, so two jobs never deadlock and a waiting job holds no slot.
- :func:`recover` is the Engine's recovery pass: it releases a lock whose holder is gone or whose lease expired.

A foreground command (no job) takes the same lock with its pid; when it cannot, the measurement goes on with
``exclusive = 0`` and its evidence says the host was not exclusive.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from agi_maestro.db import connect
from agi_maestro.engine import jobs

# The one row the table may hold.
LOCK_ID = 1
# The lease a holder renews while it measures.
DEFAULT_LEASE_SECONDS = 120
# How often `acquire_exclusive` looks at the other jobs, and how long it sleeps between two looks.
POLL_SECONDS = 1.0
# How long a job parked for the lock waits before the Engine may claim it again.
PARK_SECONDS = 60
LOCK_WAIT_REASON = "waiting for the measurement lock"

HOLDER_JOB = "job"
HOLDER_PROCESS = "process"
HOLDER_KINDS: tuple[str, ...] = (HOLDER_JOB, HOLDER_PROCESS)

ACQUIRED = "acquired"
TIMEOUT = "timeout"
BUSY = "busy"
OUTCOMES: tuple[str, ...] = (ACQUIRED, TIMEOUT, BUSY)

# The seams: whether a process is alive, and the state of a job.
Alive = Callable[[Any, Any], bool]
JobState = Callable[[str], str | None]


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


# --- the holder ------------------------------------------------------------------------------------------------------

def _identity(job_id: Any, pid: Any) -> tuple[str, str | None, int | None]:
    """``(holder_kind, job_id, pid)`` of one holder; a holder is either a job or a process, never both."""
    job = str(job_id).strip() if job_id else None
    process: int | None = None
    if pid is not None:
        try:
            process = int(pid)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"a pid must be an integer, not {pid!r}") from exc
        if process <= 0:
            raise ValueError(f"a pid must be positive, not {pid!r}")
    if job and process is not None:
        raise ValueError("a lock holder is either a job or a process, not both")
    if not job and process is None:
        raise ValueError("a lock holder needs a job id or a pid")
    if job:
        return HOLDER_JOB, job, None
    return HOLDER_PROCESS, None, process


def _alive(pid: Any, process_start: Any) -> bool:
    """Whether the process a lock recorded is still the same process (ADR 0015 §1's identity)."""
    from agi_maestro.engine.runner import _process_alive

    return _process_alive(pid, process_start)


def _job_state_on(conn: sqlite3.Connection, job_id: str) -> str | None:
    """One job's state, read on the connection the caller already holds."""
    row = conn.execute("SELECT state FROM engine_jobs WHERE job_id=?", (job_id,)).fetchone()
    return str(row["state"]) if row is not None else None


def _job_state(db: Path | str, job_id: str) -> str | None:
    """One job's state, on its own short read."""
    with _read(db) as conn:
        return _job_state_on(conn, job_id)


def is_live(
    db: Path | str,
    row: Mapping[str, Any],
    *,
    now: datetime,
    is_alive: Alive | None = None,
    job_state: JobState | None = None,
) -> bool:
    """Whether a lock row's holder is still there and its lease has not expired.

    A row whose lease cannot be read is not live: the lock fails closed, so a corrupt row never blocks the Engine.
    """
    expires = jobs.parse_timestamp(row.get("lease_expires_at"))
    if expires is None or expires <= now:
        return False
    kind = str(row.get("holder_kind") or "")
    if kind == HOLDER_JOB:
        job_id = str(row.get("job_id") or "")
        if not job_id:
            return False
        state = job_state(job_id) if job_state is not None else _job_state(db, job_id)
        return state == jobs.RUNNING
    if kind == HOLDER_PROCESS:
        alive = is_alive if is_alive is not None else _alive
        return bool(alive(row.get("pid"), row.get("process_start")))
    return False


# --- the lock --------------------------------------------------------------------------------------------------------

def holder(db: Path | str) -> dict[str, Any] | None:
    """The lock's row, or ``None`` when nobody holds it."""
    with _read(db) as conn:
        row = conn.execute(
            "SELECT * FROM engine_measurement_lock WHERE lock_id=?", (LOCK_ID,)
        ).fetchone()
    return dict(row) if row is not None else None


def try_acquire(
    db: Path | str,
    *,
    job_id: Any = None,
    pid: Any = None,
    process_start: Any = None,
    now: Any,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    is_alive: Alive | None = None,
    job_state: JobState | None = None,
) -> bool:
    """Take the lock when it is free, its lease expired, or its holder is gone; ``False`` when it is held.

    The whole decision runs in one ``BEGIN IMMEDIATE`` transaction, so two processes cannot both see a free row.
    """
    kind, job, process = _identity(job_id, pid)
    moment = jobs.parse_timestamp(now) or jobs.utcnow()
    acquired_at = jobs.stamp(moment)
    expires = jobs.stamp(moment + timedelta(seconds=int(lease_seconds)))
    with _write(db) as conn:
        row = conn.execute(
            "SELECT * FROM engine_measurement_lock WHERE lock_id=?", (LOCK_ID,)
        ).fetchone()
        if row is not None:
            reader: JobState = job_state if job_state is not None else (
                lambda one: _job_state_on(conn, one)
            )
            if is_live(db, dict(row), now=moment, is_alive=is_alive, job_state=reader):
                return False
            conn.execute("DELETE FROM engine_measurement_lock WHERE lock_id=?", (LOCK_ID,))
        conn.execute(
            """INSERT INTO engine_measurement_lock(
                   lock_id, holder_kind, job_id, pid, process_start, acquired_at, lease_expires_at
               ) VALUES(?, ?, ?, ?, ?, ?, ?)""",
            (
                LOCK_ID,
                kind,
                job,
                process,
                None if process_start is None else str(process_start),
                acquired_at,
                expires,
            ),
        )
        return True


def renew(
    db: Path | str,
    *,
    job_id: Any = None,
    pid: Any = None,
    now: Any,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> bool:
    """Extend the holder's own lease; ``False`` when the row is not the caller's any more."""
    kind, job, process = _identity(job_id, pid)
    moment = jobs.parse_timestamp(now) or jobs.utcnow()
    expires = jobs.stamp(moment + timedelta(seconds=int(lease_seconds)))
    column = "job_id" if kind == HOLDER_JOB else "pid"
    value = job if kind == HOLDER_JOB else process
    with _write(db) as conn:
        cursor = conn.execute(
            f"UPDATE engine_measurement_lock SET lease_expires_at=? "
            f"WHERE lock_id=? AND holder_kind=? AND {column}=?",
            (expires, LOCK_ID, kind, value),
        )
        return int(cursor.rowcount or 0) > 0


def release(db: Path | str, *, job_id: Any = None, pid: Any = None) -> bool:
    """Drop the holder's own row; ``False`` when the row is not the caller's any more."""
    kind, job, process = _identity(job_id, pid)
    column = "job_id" if kind == HOLDER_JOB else "pid"
    value = job if kind == HOLDER_JOB else process
    with _write(db) as conn:
        cursor = conn.execute(
            f"DELETE FROM engine_measurement_lock WHERE lock_id=? AND holder_kind=? AND {column}=?",
            (LOCK_ID, kind, value),
        )
        return int(cursor.rowcount or 0) > 0


def recover(
    db: Path | str,
    *,
    now: Any,
    is_alive: Alive | None = None,
    job_state: JobState | None = None,
) -> dict[str, Any] | None:
    """Release a lock whose holder is gone or whose lease expired; the removed row, or ``None``.

    The Engine's recovery pass calls this at start and every minute, so a crashed measurement never blocks the queue.
    """
    moment = jobs.parse_timestamp(now) or jobs.utcnow()
    with _write(db) as conn:
        row = conn.execute(
            "SELECT * FROM engine_measurement_lock WHERE lock_id=?", (LOCK_ID,)
        ).fetchone()
        if row is None:
            return None
        reader: JobState = job_state if job_state is not None else (
            lambda one: _job_state_on(conn, one)
        )
        if is_live(db, dict(row), now=moment, is_alive=is_alive, job_state=reader):
            return None
        conn.execute("DELETE FROM engine_measurement_lock WHERE lock_id=?", (LOCK_ID,))
        return dict(row)


def acquire_exclusive(
    db: Path | str,
    *,
    job_id: str,
    now_fn: Callable[[], datetime],
    sleep_fn: Callable[[float], None],
    lock_wait_seconds: int,
    running_jobs: Callable[[Path | str], list[dict[str, Any]]] = jobs.running_jobs,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> str:
    """Take the lock and wait for the other running jobs to finish: ``acquired``, ``timeout`` or ``busy``.

    The wait is bounded by ``lock_wait_seconds`` and by a poll count, so a clock that does not move cannot hang the
    caller. On ``timeout`` the lock is released before returning: the caller parks the job ``WAITING``, and a parked
    job must not keep the lock the next measurement needs.
    """
    moment = now_fn()
    if not try_acquire(db, job_id=job_id, now=moment, lease_seconds=lease_seconds):
        return BUSY
    deadline = moment + timedelta(seconds=int(lock_wait_seconds))
    max_polls = int(max(1, int(lock_wait_seconds)) / POLL_SECONDS) + 1
    polls = 0
    while True:
        others = [
            job for job in running_jobs(db) if str(job.get("job_id")) != str(job_id)
        ]
        if not others:
            return ACQUIRED
        moment = now_fn()
        if moment >= deadline or polls >= max_polls:
            release(db, job_id=job_id)
            return TIMEOUT
        renew(db, job_id=job_id, now=moment, lease_seconds=lease_seconds)
        sleep_fn(POLL_SECONDS)
        polls += 1


def park_waiting(db: Path | str, job_id: str, *, now: Any = None) -> dict[str, Any] | None:
    """Park a job that could not take the lock: ``WAITING`` for :data:`PARK_SECONDS`, holding no slot."""
    moment = jobs.parse_timestamp(now) or jobs.utcnow()
    return jobs.wait(
        db, job_id, moment + timedelta(seconds=PARK_SECONDS), LOCK_WAIT_REASON
    )


def renewer(
    db: Path | str,
    *,
    job_id: Any = None,
    pid: Any = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> Callable[[], bool]:
    """The callable a running measurement hands its runner, to keep its own lease alive (ADR 0017 §3).

    The lease is :data:`DEFAULT_LEASE_SECONDS` and a measurement is not short: the sandbox plus 2 warm-up runs per side
    and 7 pairs is 16 to 18 container runs, so a measurement that never renewed its lease was dropped by the Engine's
    recovery pass while it was still running, and another job could then measure on the same host and skew its numbers.

    It renews on the wall clock and answers whether the row is still the caller's. Any failure — a lease another
    process took over, a database that cannot be written for a moment — answers ``False``: a renewal never raises into
    the measurement, which records itself as not exclusive instead.
    """
    _kind, job, process = _identity(job_id, pid)

    def renew_lease() -> bool:
        """Renew the lease once; ``False`` when the row is not the caller's any more."""
        try:
            return renew(db, job_id=job, pid=process, now=jobs.utcnow(), lease_seconds=lease_seconds)
        except sqlite3.Error:
            return False

    return renew_lease


__all__ = [
    "ACQUIRED",
    "BUSY",
    "DEFAULT_LEASE_SECONDS",
    "HOLDER_JOB",
    "HOLDER_KINDS",
    "HOLDER_PROCESS",
    "LOCK_ID",
    "LOCK_WAIT_REASON",
    "OUTCOMES",
    "PARK_SECONDS",
    "POLL_SECONDS",
    "TIMEOUT",
    "acquire_exclusive",
    "holder",
    "is_live",
    "park_waiting",
    "recover",
    "release",
    "renew",
    "try_acquire",
]
