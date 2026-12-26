"""ADR 0015 §1, §2: the Engine's runner, `ensure_engine`, the `_job` child and the CLI.

No test here starts a real process or waits: the spawner, the clock, the sleep and the tree kill are injected, and
the `selftest` kind runs with `seconds = 0`. The only real process probe is the test process itself, which is what
`engine.json` names in the `ensure_engine` tests.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import sys
import time
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

from agi_maestro import __version__, cli, cli_exit, osplatform, paths
from agi_maestro.db import connect, initialize
from agi_maestro.engine import child, jobs, kinds, runner
from agi_maestro.engine.child import JOB_ATTEMPT_ENV, JOB_OWNER_ENV


# --- fakes -----------------------------------------------------------------------------------------------------------

class FakeClock:
    """A clock that only moves when the Engine sleeps, so a test never waits."""

    def __init__(self, start: datetime | None = None, *, speed: float = 1.0) -> None:
        self.now = start or datetime.now(timezone.utc)
        self.speed = speed

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += timedelta(seconds=float(seconds) * self.speed)


class FakeMonotonic:
    """A monotonic clock that only moves when the Engine sleeps, so a cadence test never waits."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += float(seconds)


class FakeProcess:
    """A child handle with the methods the Engine uses: ``poll``, ``kill`` and ``wait``."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.returncode: int | None = None
        self.killed = False
        self.waited: list[float | None] = []

    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int | None:
        self.waited.append(timeout)
        return self.returncode


class FakeSpawner:
    """Records every spawn and hands back a fake child."""

    def __init__(
        self,
        *,
        exits_immediately: bool = False,
        on_spawn: Callable[[str], None] | None = None,
    ) -> None:
        self.calls: list[dict[str, Any]] = []
        self.processes: list[FakeProcess] = []
        self.exits_immediately = exits_immediately
        self.on_spawn = on_spawn

    def __call__(self, command: list[str], *, env: dict[str, str], log_path: Path) -> FakeProcess:
        proc = FakeProcess(pid=9000 + len(self.processes))
        self.processes.append(proc)
        job_id = str(command[-1])
        self.calls.append(
            {"command": list(command), "env": dict(env), "log_path": Path(log_path), "job_id": job_id, "proc": proc}
        )
        if self.exits_immediately:
            proc.returncode = 3
        if self.on_spawn is not None:
            self.on_spawn(job_id)
        return proc


@pytest.fixture()
def registry() -> Any:
    """Restore the kind registry after a test that registers its own kind."""
    saved = kinds.snapshot()
    try:
        yield
    finally:
        kinds.restore(saved)


def _setup(tmp_path: Path) -> tuple[Path, Path]:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    return db, home


def _run(
    db: Path,
    home: Path,
    *,
    stop_after: int | None = 1,
    config: dict[str, Any] | None = None,
    spawner: FakeSpawner | None = None,
    clock: FakeClock | None = None,
    monotonic: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    kill_tree: Callable[[Any], None] | None = None,
    kill_tree_pid: Callable[[int], None] | None = None,
    spawn_engine: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    clock = clock or FakeClock()
    spawner = spawner or FakeSpawner()
    return runner.run_engine(
        db_path=db,
        home=home,
        stop_after=stop_after,
        spawn_child=spawner,
        spawn_engine=spawn_engine or (lambda *args, **kwargs: FakeProcess(pid=1)),
        clock=clock,
        monotonic=monotonic,
        sleep=sleep or clock.sleep,
        kill_tree=kill_tree or (lambda proc: proc.kill()),
        kill_tree_pid=kill_tree_pid or (lambda pid: None),
        # The runner tests do not open the HTTP listener; tests/test_engine_api.py covers it.
        config=config if config is not None else {"engine": {"api": False}},
    )


def _engine_log(home: Path) -> str:
    files = sorted(paths.engine_logs_dir(home).glob("engine-*.log"))
    assert files, "the Engine wrote no log"
    return "\n".join(path.read_text(encoding="utf-8") for path in files)


def _write_state(home: Path, **overrides: Any) -> Path:
    info = {
        "pid": os.getpid(),
        "process_start": osplatform.process_start(os.getpid()),
        "version": __version__,
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "api_port": None,
    }
    info.update(overrides)
    target = paths.engine_state_path(home)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(info), encoding="utf-8")
    return target


# --- the loop --------------------------------------------------------------------------------------------------------

def test_the_engine_runs_up_to_max_jobs(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    for _ in range(3):
        jobs.enqueue(db, "selftest")
    spawner = FakeSpawner()

    result = _run(db, home, stop_after=1, config={"engine": {"max_jobs": 2}}, spawner=spawner)

    assert len(spawner.calls) == 2
    assert result["max_jobs"] == 2
    counts = jobs.state_counts(db)
    assert counts[jobs.RUNNING] == 2 and counts[jobs.QUEUED] == 1


def test_the_engine_starts_each_job_as_its_own_child(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    spawner = FakeSpawner()

    result = _run(db, home, stop_after=1, spawner=spawner)

    call = spawner.calls[0]
    assert call["command"][:4] == [sys.executable, "-P", "-m", "agi_maestro"]
    assert call["command"][-2:] == ["_job", job["job_id"]]
    assert call["env"][JOB_OWNER_ENV] == result["owner"]
    assert call["env"][JOB_ATTEMPT_ENV] == "1"  # the attempt fences every write the child makes
    assert call["env"]["AGI_MAESTRO_HOME"] == str(home)
    assert call["log_path"].name == f"job-{job['job_id']}.log"
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["pid"] == call["proc"].pid
    assert row["lease_owner"] == result["owner"]


def test_the_engine_respects_a_kinds_max_concurrent(tmp_path: Path, registry: Any) -> None:
    db, home = _setup(tmp_path)
    kinds.register("limited", lambda ctx: kinds.succeeded({}), max_concurrent=1)
    limited = [jobs.enqueue(db, "limited") for _ in range(2)]
    selftest = jobs.enqueue(db, "selftest")
    spawner = FakeSpawner()

    _run(db, home, stop_after=1, config={"engine": {"max_jobs": 3}}, spawner=spawner)

    spawned = [call["job_id"] for call in spawner.calls]
    limited_ids = {job["job_id"] for job in limited}
    assert len(spawned) == 2
    assert sum(1 for job_id in spawned if job_id in limited_ids) == 1
    assert selftest["job_id"] in spawned
    assert jobs.state_counts(db)[jobs.QUEUED] == 1


def test_the_engine_renews_the_lease_of_a_live_child(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    clock = FakeClock(speed=20)  # each 2 s loop sleep advances 40 s, past the 30 s renew interval

    _run(db, home, stop_after=2, config={"engine": {"max_jobs": 1}}, clock=clock)

    assert "JOB_LEASE_RENEWED" in _engine_log(home)
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING
    assert row["heartbeat_at"] != row["started_at"]


def test_a_child_that_exits_early_is_a_retry(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    spawner = FakeSpawner(exits_immediately=True)

    _run(db, home, stop_after=2, config={"engine": {"max_jobs": 1}}, spawner=spawner)

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.QUEUED
    assert "code 3" in str(row["error"])
    assert row["attempts"] == 1
    assert "JOB_PROCESS_EXITED" in _engine_log(home)


def test_the_engine_kills_the_tree_of_a_cancelled_job(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    spawner = FakeSpawner(on_spawn=lambda job_id: jobs.request_cancel(db, job_id))

    _run(db, home, stop_after=2, config={"engine": {"max_jobs": 1}}, spawner=spawner)

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.CANCELLED
    assert spawner.processes[0].killed is True


def test_the_engine_stops_on_the_stop_file_and_takes_no_new_jobs(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    jobs.enqueue(db, "selftest")
    paths.engine_stop_path(home).write_text("stop", encoding="utf-8")
    spawner = FakeSpawner()

    result = _run(db, home, stop_after=None, spawner=spawner)

    assert result["reason"] == runner.STOP_REQUESTED
    assert not paths.engine_stop_path(home).exists()
    assert spawner.calls == []
    assert jobs.state_counts(db)[jobs.QUEUED] == 1


def _remove_directory(folder: Path) -> None:
    """Delete a folder an Engine still writes to: Windows refuses while a background thread has the log open."""
    deadline = time.monotonic() + 10.0
    while folder.exists():
        try:
            shutil.rmtree(folder)
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def test_the_engine_exits_when_its_data_directory_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A data directory that is gone leaves nothing to serve: the Engine logs HOME_REMOVED and exits by itself.

    A test's temporary directory is deleted under the Engine it started, and the loop then ticked forever: the stop
    file can never appear again. The check is one `Path.is_dir()` every few seconds, and the exit is the normal one.
    Windows cannot delete a directory that holds the open lock file, so the lock lives outside the home here.
    """
    db, home = _setup(tmp_path)
    monkeypatch.setattr(paths, "engine_lock_path", lambda _home: tmp_path / "engine.lock")
    clock = FakeClock()
    monotonic = FakeMonotonic()
    ticks = {"count": 0}

    def sleep(seconds: float) -> None:
        ticks["count"] += 1
        assert ticks["count"] < 20, "the Engine kept ticking with no data directory"
        clock.sleep(seconds)
        monotonic.sleep(seconds)
        if home.is_dir():
            _remove_directory(home)  # the data directory disappears under the running Engine

    result = _run(db, home, stop_after=None, clock=clock, monotonic=monotonic, sleep=sleep)

    assert result["reason"] == runner.HOME_REMOVED
    assert result["iterations"] >= 2
    # The log lives in the home, so the exit line is what the Engine could still write there.
    assert '"reason": "HOME_REMOVED"' in _engine_log(home)


def test_the_engine_drains_and_leaves_its_children_running(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    spawner = FakeSpawner()

    result = _run(db, home, stop_after=1, spawner=spawner)

    assert result["reason"] == runner.STOP_AFTER
    assert "JOB_LEFT_RUNNING" in _engine_log(home)
    row = jobs.get_job(db, job["job_id"])
    assert row is not None and row["state"] == jobs.RUNNING  # not killed: its lease expires instead


def test_a_second_engine_is_refused_by_the_lock(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    lock_path = paths.engine_lock_path(home)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+b")
    try:
        assert osplatform.lock_exclusive(handle) is True
        with pytest.raises(cli_exit.Refused, match="Another Engine"):
            _run(db, home, stop_after=1)
    finally:
        osplatform.unlock(handle)
        handle.close()


def test_engine_json_is_written_during_the_run_and_removed_after_it(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    jobs.enqueue(db, "selftest")
    seen: dict[str, Any] = {}

    def on_spawn(job_id: str) -> None:
        seen["state"] = runner.read_engine_state(home)

    _run(db, home, stop_after=1, spawner=FakeSpawner(on_spawn=on_spawn))

    assert seen["state"] is not None
    assert seen["state"]["pid"] == os.getpid()
    assert seen["state"]["version"] == __version__
    assert seen["state"]["api_port"] is None  # the listener is off in these tests ([engine] api = false)
    assert seen["state"]["started_at"]
    assert not paths.engine_state_path(home).exists()


def test_the_engine_adopts_a_live_job_at_start(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    # A lease that expired an hour ago, held by an Engine that is gone, over a process that is still alive.
    jobs.claim(db, "engine-old", now=datetime.now(timezone.utc) - timedelta(hours=1), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "engine-old", os.getpid(), osplatform.process_start(os.getpid()))

    result = _run(db, home, stop_after=1, config={"engine": {"max_jobs": 1}})

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING
    assert row["lease_owner"] == result["owner"]
    assert "JOB_ADOPTED" in _engine_log(home)


def test_the_engine_requeues_a_job_whose_process_is_gone(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "engine-old", now=datetime.now(timezone.utc) - timedelta(hours=1), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "engine-old", 999_999, 1)  # no such process

    _run(db, home, stop_after=1, config={"engine": {"max_jobs": 1}})

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING  # requeued by the recovery pass, then claimed again
    assert row["attempts"] == 2
    assert "JOB_REQUEUED" in _engine_log(home)


def test_max_jobs_is_clamped_to_one_and_eight() -> None:
    assert runner.max_jobs({}) == runner.DEFAULT_MAX_JOBS
    assert runner.max_jobs({"engine": {"max_jobs": 0}}) == 1
    assert runner.max_jobs({"engine": {"max_jobs": 99}}) == 8
    assert runner.max_jobs({"engine": {"max_jobs": "nonsense"}}) == runner.DEFAULT_MAX_JOBS


# --- fencing by attempt ----------------------------------------------------------------------------------------------

def _requeue_and_reclaim(db: Path, job_id: str, owner: str) -> None:
    """Put the job at attempt 2 under the same owner, as a requeue and a second claim would."""
    jobs.fail(db, job_id, "requeued by hand", retry=True)
    claimed = jobs.claim(db, owner, now=datetime.now(timezone.utc) + timedelta(minutes=5), lease_seconds=60)
    assert claimed is not None and claimed["job_id"] == job_id and claimed["attempts"] == 2


def test_a_reaped_child_of_an_older_attempt_does_not_touch_the_job(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    spawner = FakeSpawner(exits_immediately=True)

    def on_spawn(job_id: str) -> None:
        _requeue_and_reclaim(db, job_id, spawner.calls[-1]["env"][JOB_OWNER_ENV])

    spawner.on_spawn = on_spawn

    _run(db, home, stop_after=2, config={"engine": {"max_jobs": 1}}, spawner=spawner)

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["attempts"] == 2
    assert row["state"] == jobs.RUNNING  # the stale reap did not requeue attempt 2
    assert "JOB_LEASE_LOST" in _engine_log(home)


def test_a_cancelled_child_of_an_older_attempt_is_not_killed(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    spawner = FakeSpawner()

    def on_spawn(job_id: str) -> None:
        _requeue_and_reclaim(db, job_id, spawner.calls[-1]["env"][JOB_OWNER_ENV])
        jobs.request_cancel(db, job_id)

    spawner.on_spawn = on_spawn

    _run(db, home, stop_after=2, config={"engine": {"max_jobs": 1}}, spawner=spawner)

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING  # attempt 2 is not this child's to cancel
    assert row["cancel_requested"] == 1
    assert spawner.processes[0].killed is False
    assert "JOB_LEASE_LOST" in _engine_log(home)


def test_the_engine_reaps_a_killed_child(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    jobs.enqueue(db, "selftest")
    spawner = FakeSpawner(on_spawn=lambda job_id: jobs.request_cancel(db, job_id))

    _run(db, home, stop_after=2, config={"engine": {"max_jobs": 1}}, spawner=spawner)

    assert spawner.processes[0].killed is True
    assert spawner.processes[0].waited == [5]  # a killed Popen is reaped, never left a zombie


# --- adopted jobs ----------------------------------------------------------------------------------------------------

def _adoptable(db: Path, *, cancel: bool = False) -> dict[str, Any]:
    """A job whose lease expired an hour ago over a process that is still alive: this test process."""
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "engine-old", now=datetime.now(timezone.utc) - timedelta(hours=1), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "engine-old", os.getpid(), osplatform.process_start(os.getpid()))
    if cancel:
        jobs.request_cancel(db, job["job_id"])
    return job


def test_the_engine_kills_an_adopted_job_that_was_cancelled(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = _adoptable(db, cancel=True)
    killed: list[int] = []

    _run(db, home, stop_after=1, config={"engine": {"max_jobs": 1}}, kill_tree_pid=killed.append)

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.CANCELLED
    assert killed == [os.getpid()]  # killed by pid: an adopted job has no Popen
    assert "JOB_ADOPTED" in _engine_log(home)
    assert "JOB_CANCELLED" in _engine_log(home)


def test_the_engine_renews_an_adopted_job(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = _adoptable(db)
    clock = FakeClock(speed=20)  # each 2 s loop sleep advances 40 s, past the 30 s renew interval

    _run(db, home, stop_after=2, config={"engine": {"max_jobs": 1}}, clock=clock)

    assert "JOB_ADOPTED" in _engine_log(home)
    assert "JOB_LEASE_RENEWED" in _engine_log(home)
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING
    assert row["lease_owner"] != "engine-old"
    assert row["heartbeat_at"] != row["started_at"]


def test_the_engine_reaps_an_adopted_job_whose_process_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _setup(tmp_path)
    job = _adoptable(db)
    probes = {"n": 0}

    def alive_once(pid: Any, start: Any) -> bool:
        probes["n"] += 1
        return probes["n"] <= 1  # alive when the recovery pass adopts it, gone when the runner reaps it

    monkeypatch.setattr(runner, "_process_alive", alive_once)

    _run(db, home, stop_after=1, config={"engine": {"max_jobs": 1}})

    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.QUEUED  # requeued by the usual rule, not left RUNNING for ever
    assert "JOB_PROCESS_EXITED" in str(row["error"])
    assert "JOB_PROCESS_EXITED" in _engine_log(home)


# --- upgrades --------------------------------------------------------------------------------------------------------

def test_an_upgrade_drain_restarts_the_engine_with_the_new_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _setup(tmp_path)
    spawns: list[list[str]] = []
    lock_free: list[bool] = []

    def fake_spawn(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> FakeProcess:
        spawns.append(list(command))
        lock_free.append(not runner._engine_lock_held(home))
        return FakeProcess(pid=1)

    monkeypatch.setattr(runner, "installed_version", lambda: "99.0.0")

    result = _run(db, home, stop_after=1, spawn_engine=fake_spawn)

    assert result["reason"] == runner.UPGRADED
    assert spawns and spawns[0][-2:] == ["engine", "run"]
    assert lock_free == [True]  # the new Engine can take the lock the old one released
    assert "ENGINE_RESTARTED" in _engine_log(home)


def test_an_upgrade_drain_does_not_respawn_the_same_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _setup(tmp_path)
    spawns: list[list[str]] = []
    versions = {"n": 0}

    def fake_version() -> str:
        versions["n"] += 1
        return "99.0.0" if versions["n"] == 1 else __version__

    monkeypatch.setattr(runner, "installed_version", fake_version)

    result = _run(db, home, stop_after=1, spawn_engine=lambda *args, **kwargs: spawns.append(list(args[0])))

    assert result["reason"] == runner.UPGRADED
    assert spawns == []  # the version on disk is the one that just ran: no restart loop
    assert "ENGINE_RESTART_SKIPPED" in _engine_log(home)


# --- ensure_engine and stop_engine -----------------------------------------------------------------------------------

def test_ensure_engine_starts_the_engine_once(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    clock = FakeClock()
    spawns: list[list[str]] = []

    def spawn(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> FakeProcess:
        spawns.append(list(command))
        _write_state(home)
        return FakeProcess(pid=os.getpid())

    info = runner.ensure_engine(home, spawn=spawn, clock=clock, sleep=clock.sleep, timeout=1)

    assert info["started"] is True
    assert info["pid"] == os.getpid()
    assert len(spawns) == 1
    assert spawns[0][-2:] == ["engine", "run"]


def test_ensure_engine_returns_the_running_engine(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_state(home)

    def spawn(*args: Any, **kwargs: Any) -> FakeProcess:
        raise AssertionError("ensure_engine must not start a second Engine")

    info = runner.ensure_engine(home, spawn=spawn)

    assert info["started"] is False
    assert info["pid"] == os.getpid()


def test_ensure_engine_ignores_a_state_file_that_names_a_dead_process(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_state(home, pid=999_999, process_start=1)
    clock = FakeClock()
    spawns: list[list[str]] = []

    def spawn(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> FakeProcess:
        spawns.append(list(command))
        _write_state(home)
        return FakeProcess(pid=os.getpid())

    info = runner.ensure_engine(home, spawn=spawn, clock=clock, sleep=clock.sleep, timeout=1)

    assert info["started"] is True and len(spawns) == 1


def test_ensure_engine_times_out_cleanly(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    clock = FakeClock()

    with pytest.raises(cli_exit.CliExit, match="did not write"):
        runner.ensure_engine(
            home, spawn=lambda *args, **kwargs: FakeProcess(pid=1), clock=clock, sleep=clock.sleep, timeout=1
        )


def test_ensure_engine_reports_an_engine_that_exited_at_once(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    clock = FakeClock()
    dead = FakeProcess(pid=1)
    dead.returncode = 3

    with pytest.raises(cli_exit.CliExit, match="exited before it wrote"):
        runner.ensure_engine(home, spawn=lambda *args, **kwargs: dead, clock=clock, sleep=clock.sleep, timeout=1)


def test_ensure_engine_waits_for_the_winner_when_its_spawn_loses_the_lock(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    clock = FakeClock()
    loser = FakeProcess(pid=1)
    loser.returncode = cli_exit.REFUSED
    polls = {"n": 0}

    def sleep(seconds: float) -> None:
        clock.sleep(seconds)
        polls["n"] += 1
        if polls["n"] == 3:
            _write_state(home)  # the Engine that won the lock publishes its state

    info = runner.ensure_engine(home, spawn=lambda *args, **kwargs: loser, clock=clock, sleep=sleep, timeout=5)

    assert info["started"] is False  # another Engine won: this call did not start it
    assert info["pid"] == os.getpid()


def test_ensure_engine_waits_for_an_engine_that_holds_the_lock(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    lock_path = paths.engine_lock_path(home)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+b")
    clock = FakeClock()
    try:
        assert osplatform.lock_exclusive(handle) is True

        def sleep(seconds: float) -> None:
            clock.sleep(seconds)
            _write_state(home)

        info = runner.ensure_engine(
            home,
            spawn=lambda *args, **kwargs: pytest.fail("ensure_engine must not spawn while the lock is held"),
            clock=clock,
            sleep=sleep,
            timeout=5,
        )
    finally:
        osplatform.unlock(handle)
        handle.close()

    assert info["started"] is False
    assert info["pid"] == os.getpid()


def test_ensure_engine_keeps_polling_when_the_spawn_mode_cannot_report_an_exit_code(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    clock = FakeClock()
    launcher = FakeProcess(pid=1)
    launcher.mode = "wmi"  # type: ignore[attr-defined]
    launcher.returncode = 0  # the launcher is gone, and its code says nothing about the Engine
    polls = {"n": 0}

    def sleep(seconds: float) -> None:
        clock.sleep(seconds)
        polls["n"] += 1
        if polls["n"] == 2:
            _write_state(home)

    info = runner.ensure_engine(home, spawn=lambda *args, **kwargs: launcher, clock=clock, sleep=sleep, timeout=5)

    assert info["started"] is True
    assert info["pid"] == os.getpid()


def test_stop_engine_reports_a_timeout(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_state(home)
    clock = FakeClock()

    result = runner.stop_engine(home, clock=clock, sleep=clock.sleep, timeout=1)

    assert result["running"] is True
    assert result["stopped"] is False  # the Engine did not go away, and the CLI exits 1 on this
    assert result["waited_seconds"] >= 1.0


def test_stop_engine_writes_nothing_when_the_engine_is_not_running(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()

    result = runner.stop_engine(home)

    assert result["running"] is False and result["stopped"] is True
    assert not paths.engine_stop_path(home).exists()


def test_stop_engine_writes_the_stop_file_and_waits(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _write_state(home)
    clock = FakeClock()

    def sleep(seconds: float) -> None:
        clock.sleep(seconds)
        paths.engine_state_path(home).unlink(missing_ok=True)  # the Engine exits on its next iteration

    result = runner.stop_engine(home, clock=clock, sleep=sleep, timeout=5)

    assert result["running"] is True and result["stopped"] is True
    assert paths.engine_stop_path(home).exists()


# --- the restart request (ADR 0015 §1, §9, ADR 0019 §2) --------------------------------------------------------------


def _ask_for_a_restart(home: Path) -> Callable[[float], None]:
    """A loop pause in which somebody asks the running Engine to restart."""
    return lambda _seconds: paths.engine_restart_path(home).write_text("restart", encoding="utf-8") and None


def test_a_restart_request_an_earlier_engine_never_read_does_not_end_the_next_one(tmp_path: Path) -> None:
    """The Engine died with the request unread; the start that follows is already the restart it asked for."""
    db, home = _setup(tmp_path)
    paths.engine_restart_path(home).write_text("restart", encoding="utf-8")

    result = _run(db, home, stop_after=3)

    assert result["iterations"] == 3 and result["reason"] != runner.RESTART_REQUESTED
    assert not paths.engine_restart_path(home).exists()


def test_a_restart_request_of_a_supervised_engine_leaves_with_the_managers_exit_code(tmp_path: Path,
                                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """systemd and launchd restart the unit on exit 75, and kill the unit's process group when it exits: a supervised
    restart is a plain drain and exit 75, never a helper child (ADR 0015 §9)."""
    db, home = _setup(tmp_path)
    monkeypatch.setenv(osplatform.SUPERVISED_ENV, "1")

    with pytest.raises(SystemExit) as raised:
        _run(db, home, stop_after=5, sleep=_ask_for_a_restart(home))

    assert raised.value.code == runner.SUPERVISED_EXIT_CODE == 75
    assert not paths.engine_restart_path(home).exists()  # the Engine consumed it
    assert not paths.engine_state_path(home).exists()  # and left no `engine.json` behind
    log = _engine_log(home)
    assert "ENGINE_RESTART_REQUESTED" in log and "ENGINE_SUPERVISED_RESTART" in log


def test_a_restart_request_of_an_unsupervised_engine_is_a_plain_exit(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    """No service manager: the Engine leaves with 0, and the helper `engine.restart` spawned starts it again."""
    db, home = _setup(tmp_path)
    monkeypatch.delenv(osplatform.SUPERVISED_ENV, raising=False)

    result = _run(db, home, stop_after=5, sleep=_ask_for_a_restart(home))

    assert result["reason"] == runner.RESTART_REQUESTED
    assert result["iterations"] == 2  # the request ends the loop at the first iteration that sees it
    assert not paths.engine_restart_path(home).exists()


def test_a_supervised_restart_writes_the_request_and_spawns_no_helper(tmp_path: Path) -> None:
    """The GUI's restart under a service manager: exit 75 is the restart, so no helper is started."""
    db, home = _setup(tmp_path)
    _write_state(home)  # this process is the live Engine
    spawned: list[dict[str, Any]] = []

    def spawn(command: list[str], **kwargs: Any) -> Any:
        spawned.append({"command": list(command), **kwargs})
        return FakeProcess(pid=4242)

    answer = runner.restart_engine(home, db_path=db, spawn=spawn, supervised=True)

    assert answer["status"] == "RESTARTING" and answer["supervised"] is True
    assert answer["helper_pid"] is None and spawned == []
    assert paths.engine_restart_path(home).exists()
    assert not paths.engine_stop_path(home).exists()  # a stop would leave the unit stopped for good


def test_a_restart_asked_from_outside_still_leaves_a_supervised_engine_to_its_manager(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The tray and the CLI run in their own process: `engine.json` is what says the Engine is supervised."""
    db, home = _setup(tmp_path)
    monkeypatch.delenv(osplatform.SUPERVISED_ENV, raising=False)  # the caller is not the supervised process
    _write_state(home, supervised=True)
    spawned: list[Any] = []

    answer = runner.restart_engine(home, db_path=db, spawn=lambda *a, **kw: spawned.append(kw) or FakeProcess(pid=1))

    assert answer["supervised"] is True and spawned == []
    assert paths.engine_restart_path(home).exists()


def test_an_unsupervised_restart_spawns_the_helper(tmp_path: Path) -> None:
    """No manager: the helper waits for this Engine and starts the next one, exactly as before."""
    db, home = _setup(tmp_path)
    _write_state(home)
    spawned: list[dict[str, Any]] = []

    def spawn(command: list[str], **kwargs: Any) -> Any:
        spawned.append({"command": list(command), **kwargs})
        return FakeProcess(pid=4242)

    answer = runner.restart_engine(home, db_path=db, spawn=spawn, supervised=False)

    assert answer["helper_pid"] == 4242 and answer["supervised"] is False
    assert spawned[0]["command"][-1] == "_restart"
    assert paths.engine_restart_path(home).exists()
    assert not paths.engine_stop_path(home).exists()


def test_a_restart_request_nobody_reads_is_never_written(tmp_path: Path) -> None:
    """With no Engine running the file would end the *next* one at its first iteration, as a stale stop file would."""
    db, home = _setup(tmp_path)

    answer = runner.restart_engine(home, db_path=db, spawn=lambda *a, **kw: FakeProcess(pid=1), supervised=False)

    assert answer["request"]["running"] is False and answer["request"]["requested"] is False
    assert not paths.engine_restart_path(home).exists()


def test_the_restart_spawns_the_helper_before_it_writes_the_request(tmp_path: Path) -> None:
    """The helper waits for `engine.json` to go away, so it may start first: the request a hair later cannot be lost."""
    db, home = _setup(tmp_path)
    _write_state(home)
    seen: list[bool] = []

    def spawn(command: list[str], **kwargs: Any) -> Any:
        seen.append(paths.engine_restart_path(home).exists())
        return FakeProcess(pid=4242)

    answer = runner.restart_engine(home, db_path=db, spawn=spawn, supervised=False)

    assert seen == [False]  # the helper is running before anything asks the Engine to go away
    assert answer["helper_pid"] == 4242 and answer["request"]["requested"] is True
    assert paths.engine_restart_path(home).exists()


def test_a_helper_that_cannot_be_spawned_writes_no_request(tmp_path: Path) -> None:
    """No helper means no restart: a request written now would leave the Engine stopped for good."""
    db, home = _setup(tmp_path)
    _write_state(home)

    def spawn(command: list[str], **kwargs: Any) -> Any:
        raise OSError("no space left on device")

    with pytest.raises(OSError):
        runner.restart_engine(home, db_path=db, spawn=spawn, supervised=False)

    assert not paths.engine_restart_path(home).exists()


def test_the_restart_helper_waits_for_the_running_engine_it_was_started_beside(tmp_path: Path) -> None:
    """The helper is spawned while the Engine still runs: it waits that Engine out before it starts anything."""
    db, home = _setup(tmp_path)
    _write_state(home)
    clock = FakeClock()
    ran: list[list[str]] = []

    def sleep(seconds: float) -> None:
        clock.sleep(seconds)
        if clock.now >= datetime.now(timezone.utc) + timedelta(seconds=1):
            paths.engine_state_path(home).unlink(missing_ok=True)  # the Engine drained and left

    def run(command: list[str], **kwargs: Any) -> Any:
        ran.append(list(command))
        return types.SimpleNamespace(returncode=0, stdout="Engine started")

    result = runner.restart_helper(home, db_path=db, clock=clock, sleep=sleep, run=run)

    assert result["status"] == "STARTED" and result["waited_seconds"] >= runner.RESTART_HELPER_POLL_SECONDS
    assert ran[0][-2:] == ["engine", "start"]
    # The wait covers an Engine that drains its children before it exits, with room to spare.
    assert runner.RESTART_HELPER_TIMEOUT_SECONDS > runner.DRAIN_TIMEOUT_SECONDS


def test_the_restart_helper_starts_the_registered_service_when_asked(tmp_path: Path) -> None:
    """`engine install` from the GUI: the helper starts the entry the install registered, not an unsupervised Engine."""
    db, home = _setup(tmp_path)
    asked: list[Path] = []
    ran: list[list[str]] = []

    def supervisor(path: Path) -> dict[str, Any]:
        asked.append(Path(path))
        return {"status": "STARTED", "via": "systemd"}

    def run(command: list[str], **kwargs: Any) -> Any:
        ran.append(list(command))
        return types.SimpleNamespace(returncode=0, stdout="")

    result = runner.restart_helper(home, db_path=db, service=True, supervisor=supervisor, run=run)

    assert result["started"] is True and result["via"] == "systemd"
    assert asked == [home] and ran == []  # nothing spawned an unsupervised Engine


def test_a_service_that_cannot_start_falls_back_to_engine_start(tmp_path: Path) -> None:
    """Windows has no service to ask, and a manager that refuses is reported: `engine start` is the fallback."""
    db, home = _setup(tmp_path)
    ran: list[list[str]] = []

    def run(command: list[str], **kwargs: Any) -> Any:
        ran.append(list(command))
        return types.SimpleNamespace(returncode=0, stdout="Engine started: pid 7")

    result = runner.restart_helper(
        home, db_path=db, service=True, run=run, supervisor=lambda path: {"status": "UNSUPPORTED"},
    )

    assert result["started"] is True and ran[0][-2:] == ["engine", "start"]


# --- a database that is busy or damaged (ADR 0015 §2) ----------------------------------------------------------------

def test_a_transient_database_error_in_a_tick_does_not_stop_the_engine(tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    """A write lock another writer holds past `busy_timeout` is logged once and retried, never the end of the Engine."""
    db, home = _setup(tmp_path)

    def busy(_db: Any) -> list[dict[str, Any]]:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(runner.jobs, "running_jobs", busy)
    sleeps: list[float] = []
    clock = FakeClock()

    def sleep(seconds: float) -> None:
        sleeps.append(float(seconds))
        clock.sleep(seconds)

    result = _run(db, home, stop_after=3, clock=clock, sleep=sleep)

    assert result["iterations"] == 3 and result["reason"] == runner.STOP_AFTER
    log = _engine_log(home)
    assert log.count("ENGINE_DB_BUSY") == 1  # once per streak, not once every 2 s
    assert "ENGINE_DB_DAMAGED" not in log
    # The loop backs off, and never past the cap.
    assert sleeps and max(sleeps) <= runner.DB_BUSY_BACKOFF_MAX_SECONDS
    assert sleeps[0] > runner.LOOP_INTERVAL_SECONDS


def test_a_damaged_database_ends_the_engine_with_a_clear_line(tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """`file is not a database` never heals itself: the Engine ends, with a line that says what happened."""
    db, home = _setup(tmp_path)

    def damaged(_db: Any) -> list[dict[str, Any]]:
        raise sqlite3.DatabaseError("file is not a database")

    monkeypatch.setattr(runner.jobs, "running_jobs", damaged)

    with pytest.raises(sqlite3.DatabaseError):
        _run(db, home, stop_after=3)

    log = _engine_log(home)
    assert "ENGINE_DB_DAMAGED" in log and "file is not a database" in log
    assert "ENGINE_DB_BUSY" not in log
    assert not paths.engine_state_path(home).exists()


def test_the_next_tick_after_a_busy_one_reports_the_recovery(tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """A streak that ends is said once, so the log reads as one episode instead of a silent gap."""
    db, home = _setup(tmp_path)
    original = runner.jobs.running_jobs
    state = {"fail": True}

    def flaky(db_path: Any) -> list[dict[str, Any]]:
        if state["fail"]:
            raise sqlite3.OperationalError("database is locked")
        return original(db_path)

    monkeypatch.setattr(runner.jobs, "running_jobs", flaky)
    clock = FakeClock()

    def sleep(seconds: float) -> None:
        state["fail"] = False  # the lock clears while the Engine backs off
        clock.sleep(seconds)

    result = _run(db, home, stop_after=2, clock=clock, sleep=sleep)

    assert result["iterations"] == 2
    log = _engine_log(home)
    assert log.count("ENGINE_DB_BUSY") == 1 and log.count("ENGINE_DB_RECOVERED") == 1


def test_engine_status_reports_the_queue(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    jobs.enqueue(db, "selftest")

    document = runner.engine_status(home, db)

    assert document["running"] is False
    assert document["counts"][jobs.QUEUED] == 1
    assert document["running_jobs"] == []
    assert document["state_path"] == str(paths.engine_state_path(home))


# --- engine.json is the user's alone ---------------------------------------------------------------------------------

def test_engine_json_is_restricted_to_the_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    restricted: list[Path] = []
    monkeypatch.setattr(
        osplatform, "restrict_to_user", lambda path: restricted.append(Path(path)) or True
    )

    runner._write_engine_state(home, {"pid": os.getpid(), "version": __version__})

    assert len(restricted) == 1
    assert restricted[0].name.startswith("engine.json.")
    assert restricted[0].suffix == ".tmp"  # restricted before it is renamed into place
    assert paths.engine_state_path(home).exists()


def test_restrict_to_user_uses_icacls_on_windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "engine.json"
    target.write_text("{}", encoding="utf-8")
    calls: list[tuple[list[str], dict[str, Any]]] = []

    class _Completed:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        calls.append((list(argv), dict(kwargs)))
        return _Completed()

    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "ACL_RUNNER", fake_run)
    monkeypatch.setenv("USERDOMAIN", "CONTOSO")
    monkeypatch.setenv("USERNAME", "alice")

    assert osplatform.restrict_to_user(target) is True

    argv, kwargs = calls[0]
    assert argv == ["icacls", str(target), "/inheritance:r", "/grant:r", "CONTOSO\\alice:F"]
    assert not kwargs.get("shell")  # run without a shell: the path is an argument, never a command line


def test_restrict_to_user_never_raises_when_icacls_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "engine.json"
    target.write_text("{}", encoding="utf-8")

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        raise OSError("icacls is missing")

    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "ACL_RUNNER", fake_run)

    assert osplatform.restrict_to_user(target) is False  # logged, never fatal


@pytest.mark.skipif(osplatform.IS_WINDOWS, reason="POSIX file modes only")
def test_restrict_to_user_sets_the_posix_mode(tmp_path: Path) -> None:
    target = tmp_path / "engine.json"
    target.write_text("{}", encoding="utf-8")
    os.chmod(target, 0o644)

    assert osplatform.restrict_to_user(target) is True

    assert stat.S_IMODE(target.stat().st_mode) == 0o600


# --- the `_job` child ------------------------------------------------------------------------------------------------

def test_the_job_child_records_the_steps_of_the_selftest_kind(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest", payload={"seconds": 0})
    jobs.claim(db, "owner-1", lease_seconds=60)

    result = child.run_job(db, job["job_id"], owner="owner-1", sleep=lambda seconds: None)

    assert result["status"] == "SUCCEEDED"
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.SUCCEEDED
    assert row["step"] == "end"
    assert json.loads(str(row["result_json"]))["steps"] == ["start", "middle", "end"]


def test_the_job_child_stops_on_a_cancellation(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest", payload={"seconds": 0})
    jobs.claim(db, "owner-1", lease_seconds=60)
    jobs.request_cancel(db, job["job_id"])

    result = child.run_job(db, job["job_id"], owner="owner-1", sleep=lambda seconds: None)

    assert result["status"] == "CANCELLED"
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING  # the runner marks it CANCELLED after it killed the tree
    assert row["step"] == "start"


def test_the_job_child_turns_an_exception_into_a_scrubbed_retry(tmp_path: Path, registry: Any) -> None:
    db, _home = _setup(tmp_path)

    def boom(ctx: kinds.JobContext) -> kinds.HandlerResult:
        raise RuntimeError("token=supersecretvalue123")

    kinds.register("boom", boom)
    job = jobs.enqueue(db, "boom", max_attempts=1)
    jobs.claim(db, "owner-1", lease_seconds=60)

    result = child.run_job(db, job["job_id"], owner="owner-1")

    assert result["status"] == "FAILED"
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.FAILED
    assert "<REDACTED>" in str(row["error"])
    assert "supersecretvalue123" not in str(row["error"])


def test_the_job_child_writes_each_handler_result(tmp_path: Path, registry: Any) -> None:
    db, _home = _setup(tmp_path)
    kinds.register("parked", lambda ctx: kinds.waiting("2030-01-01T00:00:00+00:00", "quota"))
    kinds.register("human", lambda ctx: kinds.needs_attention("BUDGET_EXHAUSTED", "agimaestro jobs show JOB-1"))
    kinds.register("broken", lambda ctx: kinds.failed("it broke", retry=False))

    parked = jobs.enqueue(db, "parked")
    human = jobs.enqueue(db, "human")
    broken = jobs.enqueue(db, "broken")
    for job in (parked, human, broken):
        jobs.claim(db, "owner-1", lease_seconds=60)

    child.run_job(db, parked["job_id"], owner="owner-1")
    child.run_job(db, human["job_id"], owner="owner-1")
    child.run_job(db, broken["job_id"], owner="owner-1")

    assert jobs.get_job(db, parked["job_id"])["state"] == jobs.WAITING
    assert jobs.get_job(db, parked["job_id"])["error"] == "quota"
    assert jobs.get_job(db, human["job_id"])["state"] == jobs.NEEDS_ATTENTION
    assert jobs.job_document(jobs.get_job(db, human["job_id"]))["command"] == "agimaestro jobs show JOB-1"
    assert jobs.get_job(db, broken["job_id"])["state"] == jobs.FAILED


def test_the_job_child_refuses_a_job_it_does_not_own(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", lease_seconds=60)

    result = child.run_job(db, job["job_id"], owner="owner-2")

    assert result["status"] == "NOT_OWNED"
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.RUNNING


def test_the_job_child_refuses_an_empty_owner(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "", lease_seconds=60)

    assert child.run_job(db, job["job_id"], owner="")["status"] == "NOT_OWNED"
    assert child.run_job(db, job["job_id"], owner=None)["status"] == "NOT_OWNED"
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.RUNNING


def test_the_job_child_refuses_a_row_with_an_empty_lease_owner(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", lease_seconds=60)
    with connect(db) as conn:
        conn.execute("UPDATE engine_jobs SET lease_owner='' WHERE job_id=?", (job["job_id"],))
        conn.commit()

    assert child.run_job(db, job["job_id"], owner="")["status"] == "NOT_OWNED"
    assert child.run_job(db, job["job_id"], owner="owner-1")["status"] == "NOT_OWNED"
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.RUNNING


def test_the_job_child_fences_its_writes_by_attempt(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest", payload={"seconds": 0})
    jobs.claim(db, "owner-1", lease_seconds=60)
    _requeue_and_reclaim(db, job["job_id"], "owner-1")

    stale = child.run_job(db, job["job_id"], owner="owner-1", attempt=1, sleep=lambda seconds: None)

    assert stale["stale"] is True
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING  # attempt 2 is untouched by the child of attempt 1
    assert row["attempts"] == 2
    assert row["step"] is None

    fresh = child.run_job(db, job["job_id"], owner="owner-1", attempt=2, sleep=lambda seconds: None)

    assert fresh["status"] == "SUCCEEDED"
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.SUCCEEDED


def test_the_job_child_refuses_a_job_that_is_not_running(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "selftest")

    assert child.run_job(db, job["job_id"])["status"] == "NOT_RUNNING"
    assert child.run_job(db, "JOB-NOPE")["status"] == "NOT_FOUND"


def test_the_job_child_refuses_an_unknown_kind(tmp_path: Path) -> None:
    db, _home = _setup(tmp_path)
    job = jobs.enqueue(db, "not-registered")
    jobs.claim(db, "owner-1", lease_seconds=60)

    result = child.run_job(db, job["job_id"], owner="owner-1")

    assert result["status"] == "UNKNOWN_KIND"
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.RUNNING


# --- the CLI ---------------------------------------------------------------------------------------------------------

def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def test_engine_status_json_when_not_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "status", "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["running"] is False
    assert payload["pid"] is None
    assert payload["counts"][jobs.QUEUED] == 0
    assert payload["running_jobs"] == []


def test_engine_stop_exits_one_when_the_engine_does_not_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "stop"])
    monkeypatch.setattr(
        runner,
        "stop_engine",
        lambda home, **kwargs: {"running": True, "stopped": False, "waited_seconds": 40.0},
    )

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == cli_exit.ERROR
    assert "did not stop" in capsys.readouterr().out


def test_engine_stop_exits_zero_when_the_console_streams_are_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Under `pythonw.exe` both streams are None: a console write is skipped, never raised (ADR 0016 §0).

    The stop path writes one line on stdout. A write to a missing stream raised, `run()` turned it into exit 1, and
    Task Scheduler reported result 1 for a clean stop. `run()` returning is exit 0.
    """
    _cli(tmp_path, monkeypatch, ["engine", "stop"])
    monkeypatch.setattr(runner, "stop_engine", lambda home, **kwargs: {"running": True, "stopped": True})
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)

    cli.run()  # a clean stop returns: no SystemExit, so the process exits 0


def test_engine_run_exits_zero_when_the_console_streams_are_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`engine run` under `pythonw.exe`: the stop line is skipped, never raised (ADR 0016 §0).

    The process Task Scheduler reported as exit 1 was `engine run`: after `run_engine` returned, the command printed
    "The Engine stopped (...)" on stdout, which is None under `pythonw`. `run()` returning is exit 0.
    """
    _cli(tmp_path, monkeypatch, ["engine", "run"])
    monkeypatch.setattr(runner, "run_engine", lambda **kwargs: {"reason": "stop requested"})
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)

    cli.run()  # a clean stop returns: no SystemExit, so the process exits 0


def test_jobs_list_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["jobs", "list", "--json"])
    jobs.enqueue(db, "selftest", project_key="svc")
    jobs.enqueue(db, "selftest")

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 2
    assert {job["kind"] for job in payload["jobs"]} == {"selftest"}
    assert all(job["state"] == jobs.QUEUED for job in payload["jobs"])


def test_jobs_list_refuses_an_unknown_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["jobs", "list", "--state", "BOGUS"])

    with pytest.raises(cli_exit.Usage):
        cli.main()


def test_jobs_show_prints_the_command_of_a_job_that_needs_attention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["jobs", "show", "JOB-1", "--json"])
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", lease_seconds=60)
    jobs.needs_attention(db, job["job_id"], "BUDGET_EXHAUSTED", "agimaestro jobs cancel JOB-1")
    monkeypatch.setattr(sys, "argv", ["cli.py", "jobs", "show", job["job_id"], "--json"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == cli_exit.NEEDS_HUMAN
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == jobs.NEEDS_ATTENTION
    assert payload["command"] == "agimaestro jobs cancel JOB-1"


def test_jobs_show_of_a_failed_job_exits_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["jobs", "show", "JOB-1", "--json"])
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", lease_seconds=60)
    jobs.fail(db, job["job_id"], "boom", retry=False)
    monkeypatch.setattr(sys, "argv", ["cli.py", "jobs", "show", job["job_id"], "--json"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == cli_exit.ERROR
    assert json.loads(capsys.readouterr().out)["state"] == jobs.FAILED


def test_jobs_show_of_an_unknown_job_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["jobs", "show", "JOB-NOPE", "--json"])

    with pytest.raises(cli_exit.CliExit, match="Unknown job"):
        cli.main()


def test_jobs_cancel_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["jobs", "cancel", "JOB-1", "--json"])
    job = jobs.enqueue(db, "selftest")
    monkeypatch.setattr(sys, "argv", ["cli.py", "jobs", "cancel", job["job_id"], "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == jobs.CANCELLED
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.CANCELLED


def test_jobs_enqueue_selftest_is_hidden_and_enqueues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["jobs", "enqueue-selftest", "--seconds", "0", "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "selftest"
    assert payload["state"] == jobs.QUEUED
    assert json.loads(str(jobs.get_job(db, payload["job_id"])["payload_json"])) == {"seconds": 0.0}


def test_jobs_enqueue_selftest_refuses_a_long_sleep(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["jobs", "enqueue-selftest", "--seconds", "601"])

    with pytest.raises(cli_exit.Usage):
        cli.main()


def test_the_job_command_runs_the_job_in_this_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["_job", "JOB-1", "--json"])
    job = jobs.enqueue(db, "selftest", payload={"seconds": 0})
    jobs.claim(db, "owner-1", lease_seconds=60)
    monkeypatch.setenv(JOB_OWNER_ENV, "owner-1")
    monkeypatch.setattr(sys, "argv", ["cli.py", "_job", job["job_id"], "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "SUCCEEDED"
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.SUCCEEDED


def test_the_job_command_refuses_a_job_it_does_not_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["_job", "JOB-1", "--json"])
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", lease_seconds=60)
    monkeypatch.setenv(JOB_OWNER_ENV, "owner-2")
    monkeypatch.setattr(sys, "argv", ["cli.py", "_job", job["job_id"], "--json"])

    with pytest.raises(SystemExit) as exc:
        cli.main()

    assert exc.value.code == cli_exit.ERROR
    assert json.loads(capsys.readouterr().out)["status"] == "NOT_OWNED"
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.RUNNING
