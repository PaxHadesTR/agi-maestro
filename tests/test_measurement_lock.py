"""ADR 0017 §3: the Engine's measurement lock, and the Engine's two hooks into it.

Hermetic: a throw-away database, fake clocks and fake liveness seams. Nothing sleeps, nothing spawns a child and no
real process is inspected.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro.benchmarks import lock
from agi_maestro.db import connect, initialize
from agi_maestro.engine import jobs, runner

BASE = datetime(2030, 1, 1, 3, 0, tzinfo=timezone.utc)
LEASE = 120


def _db(tmp_path: Path) -> Path:
    """A throw-away database with the current schema."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _at(seconds: float = 0) -> datetime:
    return BASE + timedelta(seconds=seconds)


class _Clock:
    """A fake clock: ``sleep`` moves it forward, so a wait loop terminates without waiting."""

    def __init__(self, start: datetime = BASE) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now = self.now + timedelta(seconds=seconds)


def _running_job(db: Path, *, owner: str = "engine-test") -> dict[str, Any]:
    """One job claimed and therefore ``RUNNING``."""
    job = jobs.enqueue(db, "selftest")
    claimed = jobs.claim(db, owner, kinds=["selftest"], now=BASE, lease_seconds=LEASE)
    assert claimed is not None
    return claimed


def _alive(pid: Any, process_start: Any) -> bool:
    return True


def _dead(pid: Any, process_start: Any) -> bool:
    return False


# --- acquire, renew, release -----------------------------------------------------------------------------------------

def test_try_acquire_renew_and_release(tmp_path: Path) -> None:
    db = _db(tmp_path)

    assert lock.holder(db) is None
    assert lock.try_acquire(db, job_id="J1", now=_at(), lease_seconds=LEASE) is True
    held = lock.holder(db)
    assert held is not None
    assert held["holder_kind"] == lock.HOLDER_JOB
    assert held["job_id"] == "J1"
    assert held["lease_expires_at"] == jobs.stamp(_at(LEASE))

    assert lock.renew(db, job_id="J1", now=_at(60), lease_seconds=LEASE) is True
    renewed = lock.holder(db)
    assert renewed is not None
    assert renewed["lease_expires_at"] == jobs.stamp(_at(180))

    assert lock.release(db, job_id="J1") is True
    assert lock.holder(db) is None
    assert lock.release(db, job_id="J1") is False


def test_a_second_holder_cannot_take_a_live_lock(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = _running_job(db)
    assert (
        lock.try_acquire(db, job_id=str(job["job_id"]), now=_at(), lease_seconds=LEASE) is True
    )

    assert lock.try_acquire(db, job_id="J2", now=_at(1), lease_seconds=LEASE) is False
    assert lock.try_acquire(db, pid=4242, now=_at(1), lease_seconds=LEASE) is False
    held = lock.holder(db)
    assert held is not None and held["job_id"] == job["job_id"]


def test_a_dead_job_holder_is_taken_over(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert lock.try_acquire(db, job_id="J1", now=_at(), lease_seconds=LEASE) is True

    # The job is not RUNNING any more: its holder is gone even though the lease has not expired.
    assert lock.try_acquire(db, job_id="J2", now=_at(1), lease_seconds=LEASE) is True
    held = lock.holder(db)
    assert held is not None and held["job_id"] == "J2"


def test_a_running_job_holder_keeps_the_lock(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = _running_job(db)

    assert lock.try_acquire(db, job_id=job["job_id"], now=_at(), lease_seconds=LEASE) is True
    assert lock.try_acquire(db, job_id="other", now=_at(1), lease_seconds=LEASE) is False


def test_an_expired_lease_is_taken_over(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = _running_job(db)
    assert lock.try_acquire(db, job_id=job["job_id"], now=_at(), lease_seconds=LEASE) is True

    assert lock.try_acquire(db, job_id="J2", now=_at(LEASE + 1), lease_seconds=LEASE) is True
    held = lock.holder(db)
    assert held is not None and held["job_id"] == "J2"


def test_a_dead_process_holder_is_taken_over(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert (
        lock.try_acquire(
            db, pid=4242, process_start=99, now=_at(), lease_seconds=LEASE, is_alive=_dead
        )
        is True
    )
    held = lock.holder(db)
    assert held is not None
    assert held["holder_kind"] == lock.HOLDER_PROCESS
    assert held["pid"] == 4242
    assert held["process_start"] == "99"

    assert (
        lock.try_acquire(
            db, pid=4343, now=_at(1), lease_seconds=LEASE, is_alive=_dead
        )
        is True
    )
    assert lock.holder(db)["pid"] == 4343


def test_a_live_process_holder_keeps_the_lock(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert (
        lock.try_acquire(
            db, pid=4242, process_start=99, now=_at(), lease_seconds=LEASE, is_alive=_alive
        )
        is True
    )

    assert (
        lock.try_acquire(db, pid=4343, now=_at(1), lease_seconds=LEASE, is_alive=_alive) is False
    )


def test_release_and_renew_only_touch_the_holders_own_row(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert lock.try_acquire(db, job_id="J1", now=_at(), lease_seconds=LEASE) is True

    assert lock.renew(db, job_id="J2", now=_at(1), lease_seconds=LEASE) is False
    assert lock.release(db, job_id="J2") is False
    assert lock.release(db, pid=4242) is False
    assert lock.holder(db) is not None


def test_a_holder_is_either_a_job_or_a_process(tmp_path: Path) -> None:
    db = _db(tmp_path)

    with pytest.raises(ValueError):
        lock.try_acquire(db, now=_at(), lease_seconds=LEASE)
    with pytest.raises(ValueError):
        lock.try_acquire(db, job_id="J1", pid=4242, now=_at(), lease_seconds=LEASE)
    with pytest.raises(ValueError):
        lock.try_acquire(db, pid=0, now=_at(), lease_seconds=LEASE)


def test_a_corrupt_lease_is_not_live(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_measurement_lock(lock_id, holder_kind, job_id, acquired_at, lease_expires_at) "
            "VALUES(1, 'job', 'J1', '2030-01-01 03:00:00', 'not a timestamp')"
        )
        conn.commit()

    assert lock.try_acquire(db, job_id="J2", now=_at(), lease_seconds=LEASE) is True


# --- recover ---------------------------------------------------------------------------------------------------------

def test_recover_releases_a_dead_holders_lock(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert lock.try_acquire(db, job_id="J1", now=_at(), lease_seconds=LEASE) is True

    removed = lock.recover(db, now=_at(1))

    assert removed is not None
    assert removed["job_id"] == "J1"
    assert lock.holder(db) is None


def test_recover_leaves_a_live_holders_lock_alone(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = _running_job(db)
    assert lock.try_acquire(db, job_id=job["job_id"], now=_at(), lease_seconds=LEASE) is True

    assert lock.recover(db, now=_at(1)) is None
    assert lock.holder(db) is not None


def test_recover_releases_an_expired_lease(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = _running_job(db)
    assert lock.try_acquire(db, job_id=job["job_id"], now=_at(), lease_seconds=LEASE) is True

    removed = lock.recover(db, now=_at(LEASE + 1))

    assert removed is not None
    assert lock.holder(db) is None


def test_recover_with_no_lock_does_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)

    assert lock.recover(db, now=_at()) is None


# --- acquire_exclusive -----------------------------------------------------------------------------------------------

# --- the renewal a running measurement does (ADR 0017 §3) -------------------------------------------------------------

def test_the_renewer_keeps_a_running_measurements_lease_alive(tmp_path: Path) -> None:
    """A measurement outlives the 120 s lease (2 warm-ups per side and 7 pairs): the renewal is what keeps it.

    Without one, the Engine's `_recover_measurement_lock` found an expired lease under a measurement that was still
    running, dropped the row, and let another job measure on the same host.
    """
    db = _db(tmp_path)
    job = _running_job(db)
    # The measurement started long before: its lease would have expired a while ago.
    long_ago = jobs.utcnow() - timedelta(seconds=LEASE * 3)
    assert lock.try_acquire(db, job_id=job["job_id"], now=long_ago) is True
    stale = lock.holder(db)
    assert stale is not None and lock.is_live(db, stale, now=jobs.utcnow()) is False
    renew = lock.renewer(db, job_id=job["job_id"])

    assert renew() is True
    row = lock.holder(db)
    assert row is not None
    expires = jobs.parse_timestamp(row["lease_expires_at"])
    assert expires is not None and expires > jobs.utcnow() + timedelta(seconds=LEASE - 5)

    # The Engine's recovery pass leaves it alone, so no other job can measure on the same host.
    assert lock.recover(db, now=jobs.utcnow() + timedelta(seconds=LEASE - 5)) is None
    assert lock.holder(db) is not None and lock.is_live(db, row, now=jobs.utcnow()) is True


def test_the_renewer_says_so_when_the_lock_is_gone(tmp_path: Path) -> None:
    """A lock the recovery pass already released is not renewed: the measurement records itself not exclusive."""
    db = _db(tmp_path)
    job = _running_job(db)
    assert lock.try_acquire(db, job_id=job["job_id"], now=BASE) is True
    renew = lock.renewer(db, job_id=job["job_id"])
    assert lock.release(db, job_id=job["job_id"]) is True  # the row is somebody else's now

    assert renew() is False


def test_the_renewer_of_a_process_holder_never_raises(tmp_path: Path) -> None:
    """A database that cannot be written answers ``False``: a renewal never crashes a measurement."""
    db = _db(tmp_path)
    assert lock.try_acquire(db, pid=4321, process_start=1, now=BASE) is True
    renew = lock.renewer(db, pid=4321)
    assert renew() is True

    doomed = tmp_path / "gone.db"
    doomed.write_bytes(b"")
    broken = lock.renewer(doomed, pid=4321)  # no table at all: the write raises `sqlite3.Error`
    assert broken() is False


def test_the_renewer_needs_a_job_or_a_pid(tmp_path: Path) -> None:
    """A holder is either a job or a process, as `_identity` says, and the renewal is refused before it writes."""
    db = _db(tmp_path)

    with pytest.raises(ValueError):
        lock.renewer(db)


def test_acquire_exclusive_is_acquired_when_no_other_job_runs(tmp_path: Path) -> None:
    db = _db(tmp_path)
    clock = _Clock()

    outcome = lock.acquire_exclusive(
        db,
        job_id="J1",
        now_fn=clock,
        sleep_fn=clock.sleep,
        lock_wait_seconds=30,
        running_jobs=lambda _db: [],
    )

    assert outcome == lock.ACQUIRED
    assert clock.sleeps == []
    assert lock.holder(db)["job_id"] == "J1"


def test_acquire_exclusive_is_busy_when_another_holder_has_it(tmp_path: Path) -> None:
    db = _db(tmp_path)
    clock = _Clock()
    holder = _running_job(db)
    assert (
        lock.try_acquire(db, job_id=str(holder["job_id"]), now=_at(), lease_seconds=LEASE) is True
    )

    outcome = lock.acquire_exclusive(
        db,
        job_id="J2",
        now_fn=clock,
        sleep_fn=clock.sleep,
        lock_wait_seconds=30,
        running_jobs=lambda _db: [],
    )

    assert outcome == lock.BUSY
    assert lock.holder(db)["job_id"] == holder["job_id"]


def test_acquire_exclusive_times_out_and_releases_the_lock(tmp_path: Path) -> None:
    db = _db(tmp_path)
    clock = _Clock()
    other = _running_job(db)

    outcome = lock.acquire_exclusive(
        db,
        job_id="J2",
        now_fn=clock,
        sleep_fn=clock.sleep,
        lock_wait_seconds=30,
        running_jobs=lambda _db: [other],
    )

    assert outcome == lock.TIMEOUT
    assert lock.holder(db) is None
    assert clock.sleeps and all(seconds == lock.POLL_SECONDS for seconds in clock.sleeps)


def test_acquire_exclusive_waits_for_the_other_job_to_finish(tmp_path: Path) -> None:
    db = _db(tmp_path)
    clock = _Clock()
    other = _running_job(db)
    calls: list[int] = []

    def running(_db: Path) -> list[dict[str, Any]]:
        calls.append(1)
        # The other job finishes after three looks.
        return [other] if len(calls) <= 3 else []

    outcome = lock.acquire_exclusive(
        db,
        job_id="J2",
        now_fn=clock,
        sleep_fn=clock.sleep,
        lock_wait_seconds=30,
        running_jobs=running,
    )

    assert outcome == lock.ACQUIRED
    assert len(clock.sleeps) == 3
    assert lock.holder(db)["job_id"] == "J2"


def test_acquire_exclusive_ignores_the_callers_own_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    clock = _Clock()
    mine = _running_job(db)

    outcome = lock.acquire_exclusive(
        db,
        job_id=str(mine["job_id"]),
        now_fn=clock,
        sleep_fn=clock.sleep,
        lock_wait_seconds=30,
        running_jobs=lambda _db: [mine],
    )

    assert outcome == lock.ACQUIRED


def test_two_jobs_never_deadlock(tmp_path: Path) -> None:
    """The second job parks ``WAITING`` instead of holding a slot, and takes the lock once the first releases it."""
    db = _db(tmp_path)
    clock = _Clock()
    first = _running_job(db, owner="engine-a")
    second = jobs.enqueue(db, "selftest")
    second = jobs.claim(db, "engine-b", kinds=["selftest"], now=BASE, lease_seconds=LEASE)
    assert second is not None

    assert (
        lock.acquire_exclusive(
            db,
            job_id=str(first["job_id"]),
            now_fn=clock,
            sleep_fn=clock.sleep,
            lock_wait_seconds=30,
            running_jobs=lambda _db: [first],
        )
        == lock.ACQUIRED
    )
    assert (
        lock.acquire_exclusive(
            db,
            job_id=str(second["job_id"]),
            now_fn=clock,
            sleep_fn=clock.sleep,
            lock_wait_seconds=30,
            running_jobs=lambda _db: [first, second],
        )
        == lock.BUSY
    )

    parked = lock.park_waiting(db, str(second["job_id"]), now=_at())
    assert parked is not None
    assert parked["state"] == jobs.WAITING
    assert parked["error"] == lock.LOCK_WAIT_REASON
    assert parked["not_before"] == jobs.stamp(_at(lock.PARK_SECONDS))
    # A parked job holds no slot: the Engine's own count of RUNNING jobs no longer includes it.
    assert [job["job_id"] for job in jobs.running_jobs(db)] == [first["job_id"]]

    assert lock.release(db, job_id=str(first["job_id"])) is True
    assert (
        lock.acquire_exclusive(
            db,
            job_id=str(second["job_id"]),
            now_fn=clock,
            sleep_fn=clock.sleep,
            lock_wait_seconds=30,
            running_jobs=lambda _db: [],
        )
        == lock.ACQUIRED
    )


# --- the Engine's hooks ----------------------------------------------------------------------------------------------

def _log_lines(home: Path) -> list[dict[str, Any]]:
    """Every line of the Engine's own log, parsed."""
    directory = home / "logs" / "engine"
    lines: list[dict[str, Any]] = []
    for path in sorted(directory.glob("engine-*.log")):
        for raw in path.read_text(encoding="utf-8").splitlines():
            if raw.strip():
                lines.append(json.loads(raw))
    return lines


def test_the_engine_claims_nothing_while_the_lock_is_held(tmp_path: Path) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    holder = _running_job(db)
    job = jobs.enqueue(db, "selftest")
    assert (
        lock.try_acquire(db, job_id=str(holder["job_id"]), now=_at(), lease_seconds=LEASE) is True
    )
    spawned: list[Any] = []
    log = runner.EngineLog(home, lambda: BASE)
    state: dict[str, bool] = {"logged": False}

    for _ in range(3):
        runner._claim(
            db,
            home,
            {},
            "engine-test",
            2,
            lambda: BASE,
            lambda *args, **kwargs: spawned.append(args),
            log,
            lock_state=state,
        )

    assert spawned == []
    assert jobs.get_job(db, str(job["job_id"]))["state"] == jobs.QUEUED
    events = [line["event"] for line in _log_lines(home)]
    assert events.count("MEASUREMENT_LOCK_HELD") == 1


def test_the_engine_claims_again_once_the_lock_is_released(tmp_path: Path) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    holder = _running_job(db)
    jobs.enqueue(db, "selftest")
    assert (
        lock.try_acquire(db, job_id=str(holder["job_id"]), now=_at(), lease_seconds=LEASE) is True
    )
    spawned: list[Any] = []
    log = runner.EngineLog(home, lambda: BASE)
    state: dict[str, bool] = {"logged": False}

    runner._claim(
        db, home, {}, "engine-test", 2, lambda: BASE,
        lambda *args, **kwargs: spawned.append(args), log, lock_state=state,
    )
    assert lock.release(db, job_id=str(holder["job_id"])) is True
    runner._claim(
        db, home, {}, "engine-test", 2, lambda: BASE,
        lambda *args, **kwargs: spawned.append(args), log, lock_state=state,
    )

    assert len(spawned) == 1
    assert state["logged"] is False


def test_the_engine_recovers_a_dead_holders_lock(tmp_path: Path) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    assert lock.try_acquire(db, job_id="J1", now=_at(), lease_seconds=LEASE) is True
    log = runner.EngineLog(home, lambda: BASE)

    runner._recover_measurement_lock(db, lambda: _at(1), log)

    assert lock.holder(db) is None
    events = [line["event"] for line in _log_lines(home)]
    assert events == ["MEASUREMENT_LOCK_RECOVERED"]


def test_the_engine_leaves_a_live_holders_lock_alone(tmp_path: Path) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    job = _running_job(db)
    assert lock.try_acquire(db, job_id=str(job["job_id"]), now=_at(), lease_seconds=LEASE) is True
    log = runner.EngineLog(home, lambda: BASE)

    runner._recover_measurement_lock(db, lambda: _at(1), log)

    assert lock.holder(db) is not None
    assert _log_lines(home) == []
