"""The Engine: one process per user that claims jobs and runs each in its own child (ADR 0015 §1, §2).

- **One instance.** An exclusive lock on ``locks/engine.lock``; a second Engine exits at once with code 4.
- **``engine.json``.** Written atomically in the data directory, readable by the user only, and removed on exit. It
  holds the pid, the process start time, the version, the start time and the API port (null when the API is off).
- **The local HTTP API.** A ``ThreadingHTTPServer`` in a thread of this process, on ``127.0.0.1`` and a port chosen at
  start; the real port is what ``engine.json`` publishes. ``[engine] api = false`` turns it off (ADR 0015 §5).
- **The loop.** About every 2 s: recover expired leases and close the runs no job holds any more (at start and
  every 60 s), sync the schedules and run what is due (at start and every 60 s), re-read the quota of every installed
  backend (at start and every ``QUOTA_REFRESH_SECONDS``, in a background thread), reap the children that exited,
  renew the leases of the live ones, kill the process tree of a cancelled job, and claim while fewer than
  ``[engine] max_jobs`` jobs run, respecting each kind's ``max_concurrent``.
- **The upkeep pass.** A fourth background thread of the same shape looks, at the start plus two minutes and then
  every `UPKEEP_CHECK_SECONDS`, for what a rule can repair by itself (ADR 0025 §1). It only detects: when something
  waits it queues one `upkeep` job with the dedupe key `upkeep`, and a quiet installation has no hourly job at all.
- **The schedules.** The startup pass syncs ``engine_schedules`` from the projects and the global ``model_sync``, then
  catches up what was missed while the computer was off; the periodic pass does the same without the catch-up
  (ADR 0015 §4).
- **A database that is busy.** A tick that fails on ``sqlite3.OperationalError`` — a write lock another writer holds
  past ``busy_timeout``, a disk that is full for a moment — is logged once per streak (``ENGINE_DB_BUSY``, never once
  every 2 s), the loop waits longer each time, up to ``DB_BUSY_BACKOFF_MAX_SECONDS``, and the next tick tries again.
  A damaged file (``sqlite3.DatabaseError`` that is not operational) ends the Engine instead, with
  ``ENGINE_DB_DAMAGED`` in its log (ADR 0015 §2).
- **Adopted jobs.** A job whose lease expired while its process is still alive is adopted: the Engine renews it,
  kills it when the user cancels it, and requeues it when the process is gone. It has no ``Popen``, so it is tracked
  by pid and process start time.
- **Fencing.** Every write the Engine makes for a child carries the attempt of the child it started, and only a row
  that is still ``RUNNING`` under this Engine's lease at that attempt is written.
- **Stopping.** ``engine.stop`` in the data directory: the Engine removes it, takes no new jobs, waits up to 30 s for
  its children and exits without killing them. Their leases expire, and the next Engine adopts or requeues them. A
  data directory that is gone (deleted by hand, or a test's temporary directory) is the same kind of exit: the loop
  finds no home, logs ``ENGINE_EXITED`` with ``HOME_REMOVED`` and leaves, instead of ticking forever.
- **Restarting.** ``engine.restart`` in the data directory: the same drain, and then the Engine leaves so that it is
  started again — exit 75 under a service manager, which restarts the unit itself, and a plain exit otherwise, where
  the helper ``agimaestro _restart`` (spawned before the request) starts the Engine (ADR 0019 §2).
- **Upgrades.** When the version on disk differs from the running one, the Engine drains the same way, releases its
  lock, starts the new version detached and exits 0. Under a service manager (``AGI_MAESTRO_ENGINE_SUPERVISED=1``, set
  by the systemd unit and the launchd agent) it does not spawn: it exits 75 and the manager restarts the unit with the
  new code (ADR 0015 §1, §9).

The process spawning, the clock, the sleep and the tree kill are injectable, so a test runs the whole loop without a
real child and without waiting.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import __version__, cli_exit, cli_versions, osplatform, paths, quota_refresh, redaction, updates
from agi_maestro.engine import api, jobs, kinds, schedules, update_check
from agi_maestro.engine.child import JOB_ATTEMPT_ENV, JOB_OWNER_ENV
from agi_maestro.tray import launch as tray_launch
from agi_maestro.upkeep import checker as upkeep_checker

LOOP_INTERVAL_SECONDS = 2.0
# The longest the loop waits after a tick that failed on a transient database error (ADR 0015 §2): a lock another
# writer holds passes, so the Engine backs off instead of ending, and never hammers a locked database.
DB_BUSY_BACKOFF_MAX_SECONDS = 30.0
LEASE_SECONDS = jobs.DEFAULT_LEASE_SECONDS  # 120 s
RENEW_INTERVAL_SECONDS = 30.0
RECOVERY_INTERVAL_SECONDS = 60.0
SCHEDULE_INTERVAL_SECONDS = 60.0
# How often the Engine re-reads the quota of every installed backend (ADR 0016 §2). Reading is free, and the Usage
# screen shows the newest sample, so a stale one must not look current: the constant lives in `quota_refresh`, which
# the dashboard reads it from too.
QUOTA_REFRESH_SECONDS = quota_refresh.QUOTA_REFRESH_SECONDS
# How often the Engine checks the installed backends' versions (ADR 0016 §2). The agent CLIs update themselves outside
# AGI Maestro, and a version change is what breaks their models: the constant lives in `cli_versions`, which the check
# and its tests read it from.
VERSION_CHECK_SECONDS = cli_versions.VERSION_CHECK_SECONDS
# How often the Engine looks for what a rule can repair by itself (ADR 0025 §1). The constant lives in
# `upkeep.checker`, which the check and its tests read it from; the first pass runs two minutes after the
# Engine's start, so it never competes with the recovery pass and the schedules.
UPKEEP_CHECK_SECONDS = upkeep_checker.UPKEEP_INTERVAL_SECONDS
UPKEEP_FIRST_DELAY_SECONDS = upkeep_checker.UPKEEP_FIRST_DELAY_SECONDS
# How often the Engine asks the origin the program came from for a newer version (ADR 0025 §5). The constant lives in
# `engine.update_check`, which the check and its tests read it from.
UPDATE_CHECK_SECONDS = update_check.UPDATE_CHECK_INTERVAL_SECONDS
UPDATE_FIRST_DELAY_SECONDS = update_check.UPDATE_CHECK_FIRST_DELAY_SECONDS
# A build identity that changes twice inside a minute is a Git operation in progress, not a new version: the Engine
# takes the new code only after the identity has been the same for this long (ADR 0025 §5).
BUILD_STABLE_SECONDS = 30.0
DRAIN_TIMEOUT_SECONDS = 30.0
DRAIN_POLL_SECONDS = 0.5
ENSURE_POLL_SECONDS = 0.1
STOP_POLL_SECONDS = 0.2
DEFAULT_MAX_JOBS = 2
MAX_JOBS_LIMIT = 8

STOP_REQUESTED = "STOP_REQUESTED"
RESTART_REQUESTED = "RESTART_REQUESTED"
UPGRADED = "UPGRADED"
STOP_AFTER = "STOP_AFTER"
STOPPED = "STOPPED"
# The data directory went away under the running Engine: there is nothing left to serve, so it exits by itself.
HOME_REMOVED = "HOME_REMOVED"
# How often the loop looks for its data directory: one `Path.is_dir()`, so a few seconds is enough.
HOME_CHECK_SECONDS = 5.0
# A supervised Engine (systemd, launchd) does not respawn itself: it exits with this code and the service manager
# starts the new version (ADR 0015 §1, §9).
SUPERVISED_EXIT_CODE = 75
# The restart helper of ADR 0019 §2: how often it looks for the Engine to go away, how long it waits before it gives
# up, and how long it waits for `engine start` itself.
RESTART_HELPER_POLL_SECONDS = 0.5
RESTART_HELPER_TIMEOUT_SECONDS = 300.0
RESTART_START_TIMEOUT_SECONDS = 120.0
# How long a start waits for the Engine's `engine.json`. A cold Python on a busy computer needs more than ten seconds,
# and "it did not start" about an Engine that is there a moment later sends the user to the wrong place. An Engine that
# exits is noticed at once, so a start that fails never waits this long.
ENSURE_TIMEOUT_SECONDS = 30.0


# --- the Engine's own log --------------------------------------------------------------------------------------------

class EngineLog:
    """``logs/engine/engine-<date>.log``: one line per state change, with no secrets (ADR 0015 §2)."""

    def __init__(self, home: Path, clock: Callable[[], datetime]) -> None:
        self.home = Path(home)
        self.clock = clock

    def path(self) -> Path:
        day = self.clock().astimezone(timezone.utc).strftime("%Y-%m-%d")
        return paths.engine_logs_dir(self.home) / f"engine-{day}.log"

    def write(self, event: str, **fields: Any) -> None:
        line = {
            "at": self.clock().astimezone(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            **fields,
        }
        text = redaction.redact_text(json.dumps(line, ensure_ascii=False, sort_keys=True, default=str))
        target = self.path()
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as handle:
                handle.write(text + "\n")
        except OSError:
            # A log that cannot be written never stops the Engine: the queue is the record of what happened.
            pass


# --- engine.json -----------------------------------------------------------------------------------------------------

def read_engine_state(home: Path) -> dict[str, Any] | None:
    """The parsed ``engine.json``, or ``None`` when it is missing or unreadable."""
    try:
        raw = paths.engine_state_path(Path(home)).read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return None
    try:
        info = json.loads(raw)
    except (TypeError, ValueError):
        return None
    return info if isinstance(info, dict) else None


def _write_engine_state(home: Path, info: Mapping[str, Any]) -> Path:
    """Write ``engine.json`` atomically, readable by the user only (``osplatform.restrict_to_user``)."""
    target = paths.engine_state_path(Path(home))
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(info), handle, ensure_ascii=False, sort_keys=True)
        # The mode above restricts nothing on Windows, where access is decided by ACLs: the platform layer sets the
        # user-only permission on both, and a failure there is logged rather than fatal.
        osplatform.restrict_to_user(tmp)
        # Windows refuses to replace a file another process has open for reading; a reader is brief, so retry.
        for attempt in range(5):
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return target


def _remove_engine_state(home: Path) -> None:
    try:
        paths.engine_state_path(Path(home)).unlink()
    except OSError:
        pass


def _remove_stop_file(home: Path) -> None:
    try:
        paths.engine_stop_path(Path(home)).unlink()
    except OSError:
        pass


def _remove_restart_file(home: Path) -> None:
    try:
        paths.engine_restart_path(Path(home)).unlink()
    except OSError:
        pass


def live_engine_state(home: Path) -> dict[str, Any] | None:
    """``engine.json`` when it names a process that is still the one it recorded, else ``None``.

    The process start time is what makes this safe against PID reuse: a pid that now belongs to another program is
    not the Engine, however recently it started.
    """
    info = read_engine_state(home)
    if not info:
        return None
    try:
        pid = int(info.get("pid") or 0)
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    current = osplatform.process_start(pid)
    if current is None:
        return None
    recorded = info.get("process_start")
    try:
        recorded = int(recorded) if recorded is not None else None
    except (TypeError, ValueError):
        recorded = None
    if recorded not in (None, 0) and current not in (0, recorded):
        return None
    return info


# --- small helpers ---------------------------------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _process_alive(pid: Any, process_start: Any) -> bool:
    """Whether the process a job recorded is still the same process (its creation time is its identity)."""
    try:
        number = int(pid or 0)
    except (TypeError, ValueError):
        return False
    if number <= 0:
        return False
    current = osplatform.process_start(number)
    if current is None:
        return False
    try:
        recorded = int(process_start) if process_start is not None else None
    except (TypeError, ValueError):
        recorded = None
    if recorded in (None, 0) or current == 0:
        return True  # running, and its start time is unknown on one side: it cannot be told apart
    return current == recorded


def installed_version() -> str | None:
    """The version of the package on disk, or ``None`` when it cannot be read (then no upgrade is detected)."""
    try:
        text = (paths.package_root() / "__init__.py").read_text(encoding="utf-8")
    except OSError:
        return None
    match = re.search(r"""^__version__\s*=\s*["']([^"']+)["']""", text, re.MULTILINE)
    return match.group(1) if match else None


def max_jobs(config: Mapping[str, Any] | None = None) -> int:
    """``[engine] max_jobs``: 2 by default, clamped to 1-8 (ADR 0015 §2)."""
    if config is None:
        try:
            config = paths.load_config()
        except Exception:  # noqa: BLE001 - a broken config file must not stop the Engine
            config = {}
    node = config.get("engine") if isinstance(config, Mapping) else None
    raw = node.get("max_jobs") if isinstance(node, Mapping) else None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MAX_JOBS
    return max(1, min(value, MAX_JOBS_LIMIT))


def _spawn_job_child(command: list[str], *, env: dict[str, str], log_path: Path) -> Any:
    """Start one job child: no console window, its own session (so its whole tree can be stopped), log to a file."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "ab") as log:
        return subprocess.Popen(
            command,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            close_fds=True,
            **osplatform.no_window_kwargs(),
            **osplatform.own_session_kwargs(),
        )


def _spawn_engine(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> Any:
    """Start the Engine detached, so it outlives the client that asked for it (ADR 0015 §1).

    It works from the data directory, not from the folder the command was typed in: Windows locks the working
    directory of a running process, so an Engine started inside a project kept that folder from being renamed.
    """
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "ab") as log:
        return osplatform.spawn_detached(command, env=env, stdout=log, log_path=log_path, app_home=home, cwd=home)


@dataclass
class _Child:
    """One job child this Engine holds the lease of: a process it started, or one it adopted by pid.

    ``proc`` is the ``Popen`` of a child this Engine started. An adopted child has none: the Engine did not start it,
    so its pid and process start time are all it has, and its exit code is unknown.
    """

    job_id: str
    kind: str
    pid: int
    attempt: int
    started_at: datetime
    last_renewed: datetime
    proc: Any = None
    process_start: int | None = None

    @property
    def adopted(self) -> bool:
        return self.proc is None


def _child_exit(child: _Child) -> tuple[bool, int | None]:
    """Whether the child is gone, and its exit code when it was a process this Engine started."""
    if child.proc is not None:
        code = child.proc.poll()
        return (code is not None, code)
    return (not _process_alive(child.pid, child.process_start), None)


def _still_ours(job: Mapping[str, Any], child: _Child, owner: str) -> bool:
    """Whether the row is still this Engine's, at the attempt of the child it started.

    A row another Engine adopted, or one that a later attempt now holds, is not this child's to write: the runner
    must not fail, cancel or requeue it on behalf of a process that lost it.
    """
    if str(job.get("state")) != jobs.RUNNING:
        return False
    if str(job.get("lease_owner") or "") != str(owner):
        return False
    try:
        return int(job.get("attempts") or 0) == int(child.attempt)
    except (TypeError, ValueError):
        return False


# --- the loop --------------------------------------------------------------------------------------------------------

def run_engine(
    *,
    db_path: Path | str,
    home: Path | str,
    stop_after: int | None = None,
    spawn_child: Callable[..., Any] | None = None,
    spawn_engine: Callable[..., Any] | None = None,
    clock: Callable[[], datetime] | None = None,
    monotonic: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    kill_tree: Callable[[Any], None] | None = None,
    kill_tree_pid: Callable[[int], None] | None = None,
    config: Mapping[str, Any] | None = None,
    start_api: Callable[..., Any] | None = None,
    build: Callable[[], str | None] | None = None,
    tray_keeper: Any = None,
) -> dict[str, Any]:
    """Run the Engine in this process until it is asked to stop.

    ``stop_after`` stops the loop after that many iterations (a test's way to run a bounded Engine). ``spawn_child``,
    ``spawn_engine``, ``clock``, ``monotonic``, ``sleep``, ``kill_tree``, ``kill_tree_pid`` and ``start_api`` are
    injectable, so a test runs the whole loop without a real child, without a real listener and without waiting.
    ``clock`` is the wall clock the queue's timestamps come from; ``monotonic`` is the loop's own cadence, so a system
    clock that steps backwards cannot stall the recovery and schedule passes. A second Engine on the same data
    directory raises :class:`agi_maestro.cli_exit.Refused` (exit code 4), except under a service manager, where it
    exits 0 so the manager does not restart it. An upgrade drain under a service manager (systemd, launchd) raises
    ``SystemExit(75)`` instead of spawning the new version, because the manager restarts the unit itself. ``build``
    is the identity of the code on disk (``updates.build_id``, the installed commit or the checkout's HEAD): a build
    that differs from the one this Engine started with drains the same way, so code that was pulled, or a tool
    environment that was upgraded by hand under the same version number, runs after the next pass. ``None`` from the
    seam means "unknown" and never restarts.
    """
    home_path = Path(home)
    db = Path(db_path)
    clock = clock or _utcnow
    monotonic = monotonic or time.monotonic
    sleep = sleep or time.sleep
    spawn_child = spawn_child or _spawn_job_child
    spawn_engine = spawn_engine or _spawn_engine
    kill_tree = kill_tree or osplatform.kill_tree
    kill_tree_pid = kill_tree_pid or osplatform.kill_tree_pid
    start_api = start_api or api.start_server
    build_identity = build or updates.build_id
    lock_path = paths.engine_lock_path(home_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_handle = open(lock_path, "a+b")
    result: dict[str, Any] | None = None
    try:
        if not osplatform.lock_exclusive(lock_handle):
            if _supervised():
                # A service manager restarts a non-zero exit, and launchd cannot tell exit 4 from a crash: a
                # supervised Engine that lost the lock exits cleanly, so the manager leaves it stopped instead of
                # restarting it forever (ADR 0015 §1, §9).
                EngineLog(home_path, clock).write("ENGINE_LOCK_HELD", lock=str(lock_path))
                raise SystemExit(0)
            raise cli_exit.Refused(
                f"Another Engine already holds {lock_path}; one Engine runs per user (ADR 0015 §1)."
            )
        result = _run_locked(
            db=db,
            home=home_path,
            stop_after=stop_after,
            spawn_child=spawn_child,
            clock=clock,
            monotonic=monotonic,
            sleep=sleep,
            kill_tree=kill_tree,
            kill_tree_pid=kill_tree_pid,
            config=config,
            start_api=start_api,
            build=build_identity,
            tray_keeper=tray_keeper,
        )
    finally:
        try:
            osplatform.unlock(lock_handle)
        finally:
            lock_handle.close()
    if result is not None and result.get("reason") in (UPGRADED, RESTART_REQUESTED):
        if _supervised():
            # systemd and launchd kill the unit's process group when its main process exits, and they restart the
            # unit themselves: a self-respawn — or a helper child of ours — would be killed with the old process
            # group, so a supervised Engine leaves with the code the manager restarts a failure with (ADR 0015 §1,
            # §9). `Restart=on-failure` and `KeepAlive: {SuccessfulExit: false}` both restart exit 75.
            EngineLog(home_path, clock).write(
                "ENGINE_SUPERVISED_RESTART",
                exit_code=SUPERVISED_EXIT_CODE,
                version=result.get("version"),
                reason=result.get("reason"),
            )
            raise SystemExit(SUPERVISED_EXIT_CODE)
        if result.get("reason") == UPGRADED:
            # The lock is free again, so the new version can take it: an upgraded Engine restarts itself (ADR 0015 §1).
            # A restart request needs nothing there: the helper `engine.restart` spawned runs `engine start`.
            _restart_after_upgrade(home_path, db, result, spawn_engine, clock, build=build_identity)

    assert result is not None  # _run_locked either returns its result or raises
    return result


def _supervised() -> bool:
    """Whether a service manager owns this Engine and restarts it (ADR 0015 §1, §9).

    The service entry sets ``AGI_MAESTRO_ENGINE_SUPERVISED=1`` on Linux and macOS. On Windows the task does not kill
    the children of its action, so the self-respawn stays and the variable is never set.
    """
    raw = str(os.environ.get(osplatform.SUPERVISED_ENV, "")).strip().lower()
    return raw in ("1", "true", "yes", "on")


class _BuildWatch:
    """The build identity this Engine started with, and whether a different one has settled.

    ADR 0025 §5 asks for the commit as well as the version number, so code that was pulled by hand under the same
    version runs after the next pass instead of after the next restart. A build that changes twice inside a minute is
    a Git operation in progress rather than a new version: the new code is taken only after the identity has been the
    same for ``BUILD_STABLE_SECONDS``. ``None`` on either side means "unknown", which never restarts.
    """

    def __init__(self, running: str | None, *, stable_seconds: float = BUILD_STABLE_SECONDS) -> None:
        self.running = running
        self.stable_seconds = float(stable_seconds)
        self.seen: str | None = None
        self.since: float | None = None

    def changed(self, current: str | None, now: float) -> bool:
        """Whether ``current`` is a settled build that differs from the one this Engine started with.

        The first sighting of a different identity starts the clock, and a second different identity restarts it: a
        checkout in the middle of a ``git fetch`` therefore reports nothing until it stops moving.
        """
        if current is None or self.running is None or current == self.running:
            self.seen = None
            self.since = None
            return False
        if current != self.seen:
            self.seen = current
            self.since = now
            return False
        return (now - float(self.since if self.since is not None else now)) >= self.stable_seconds


def _restart_after_upgrade(
    home: Path,
    db: Path,
    result: Mapping[str, Any],
    spawn_engine: Callable[..., Any],
    clock: Callable[[], datetime],
    *,
    build: Callable[[], str | None] | None = None,
) -> None:
    """Start the new version detached, now that this Engine released its lock.

    The guard against a restart loop is the code itself: when what is on disk is what just ran — the same version and
    the same build — nothing is started, so a drain that was not caused by an upgrade can never spawn Engine after
    Engine. ``build`` is the identity seam (``updates.build_id`` by default), and ``None`` from it means unknown,
    which is never a reason to start a second Engine.
    """
    running = str(result.get("version") or __version__)
    installed = installed_version()
    log = EngineLog(home, clock)
    running_build = result.get("build")
    current_build = (build or updates.build_id)()
    same_version = installed is not None and installed == running
    same_build = running_build is None or current_build is None or current_build == str(running_build)
    if same_version and same_build:
        log.write("ENGINE_RESTART_SKIPPED", running=running, installed=installed, build=running_build)
        return
    log_path = paths.engine_logs_dir(home) / (
        f"engine-stdout-{clock().astimezone(timezone.utc).strftime('%Y-%m-%d')}.log"
    )
    command = paths.cli_command("engine", "run")
    env = paths.child_environment(home=home, db=db)
    try:
        spawn_engine(command, env=env, log_path=log_path, home=home)
    except Exception as exc:  # noqa: BLE001 - a restart that fails is reported, and the next CLI call starts it
        log.write("ENGINE_RESTART_FAILED", error=redaction.sanitize_exception(exc))
        return
    log.write("ENGINE_RESTARTED", running=running, installed=installed, build=running_build)


def _run_locked(
    *,
    db: Path,
    home: Path,
    stop_after: int | None,
    spawn_child: Callable[..., Any],
    clock: Callable[[], datetime],
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
    kill_tree: Callable[[Any], None],
    kill_tree_pid: Callable[[int], None],
    config: Mapping[str, Any] | None,
    start_api: Callable[..., Any],
    build: Callable[[], str | None] | None = None,
    tray_keeper: Any = None,
) -> dict[str, Any]:
    owner = f"engine-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    started = clock()
    log = EngineLog(home, clock)
    # The identity of the code this process runs (ADR 0025 §5), recorded in `engine.json` so that a reader — and the
    # next Engine — can tell two builds of the same version apart. A seam that answers `None` means unknown.
    build_identity = build or updates.build_id
    started_build = build_identity()
    info = {
        "pid": os.getpid(),
        "process_start": osplatform.process_start(os.getpid()),
        "version": __version__,
        # The commit (or version text) of the code on disk: the Engine compares it every tick as well as the
        # version number, so code updated by hand is running after the next pass (ADR 0025 §5).
        "build": started_build,
        "started_at": started.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "api_port": None,
        "owner": owner,
        # Whether a service manager owns this Engine: a caller that asks for a restart (the GUI, the tray, the CLI)
        # then knows the Engine exits 75 and the manager starts it again, instead of spawning a helper that would be
        # killed with the unit's process group (ADR 0015 §1, §9). An older `engine.json` has no key, which reads as
        # an unsupervised Engine: the helper is the fallback, exactly as before.
        "supervised": _supervised(),
    }
    # The local HTTP API is a thread of this process (ADR 0015 §5): it binds port 0, and the real port is what
    # `engine.json` publishes. `[engine] api = false` leaves `api_port` null.
    api_server: Any = None
    limit = max_jobs(config)
    children: dict[str, _Child] = {}
    # Whether the measurement lock was already logged as held: one line per change, not one per tick (ADR 0017 §3).
    measurement_lock: dict[str, bool] = {"logged": False}
    # The quota re-read (ADR 0016 §2): a background thread with a guard, so the loop never waits for a reader and two
    # reads never overlap. It runs at the Engine's start and then at most every `QUOTA_REFRESH_SECONDS`.
    quota = quota_refresh.QuotaRefresher(
        db, config=config, clock=clock, monotonic=monotonic, log=log.write, interval=QUOTA_REFRESH_SECONDS
    )
    # The version check (ADR 0016 §2): the same shape as the quota re-read — a background thread with a guard, so the
    # loop never waits for a CLI and two checks never overlap. It runs at the Engine's start and then at most every
    # `VERSION_CHECK_SECONDS`; an update stores a snapshot, logs `CLI_UPDATED` and enqueues the `model_check` job.
    versions = cli_versions.VersionChecker(
        db, config=config, clock=clock, monotonic=monotonic, log=log.write, interval=VERSION_CHECK_SECONDS
    )
    # The upkeep pass (ADR 0025 §1): the same shape as the two above, and it only detects. When a rule can repair
    # something it queues ONE `upkeep` job, with the dedupe key `upkeep`, so a quiet installation has no hourly job.
    upkeep = upkeep_checker.UpkeepChecker(
        db,
        home=home,
        config=config,
        clock=clock,
        monotonic=monotonic,
        log=log.write,
        interval=UPKEEP_CHECK_SECONDS,
        first_delay=UPKEEP_FIRST_DELAY_SECONDS,
    )
    # The daily update check (ADR 0025 §5): the same shape again, and the first pass runs five minutes in. It records
    # what the helper of an installation left behind, asks the origin once a day, and — with `mode = auto` — starts
    # an installation while the computer is quiet.
    updating = update_check.UpdateChecker(
        db,
        home=home,
        config=config,
        clock=clock,
        monotonic=monotonic,
        log=log.write,
        interval=UPDATE_CHECK_SECONDS,
        first_delay=UPDATE_FIRST_DELAY_SECONDS,
    )
    # The notification-area icon (ADR 0026 §8): started once at the Engine's start and toggled on `[tray] enabled`
    # flips in config.toml. On platforms with no tray backend, both `start` and `tick` do nothing and log nothing.
    tray = tray_keeper if tray_keeper is not None else tray_launch.TrayKeeper(
        home,
        db_path=db,
        log=log.write,
        monotonic=monotonic,
    )
    # The build this Engine runs, and the watch that decides when a different one has settled (ADR 0025 §5).
    builds = _BuildWatch(started_build)
    iterations = 0
    reason = STOPPED
    try:
        # The listener and `engine.json` are inside the `try`: a failure in either still stops the listener, so a
        # half-started Engine never leaves a socket open (ADR 0015 §5).
        api_server = _start_api(home, db, clock, log, config, start_api)
        if api_server is not None:
            info["api_port"] = int(getattr(api_server, "port", 0) or 0) or None
        # A restart is only ever asked of a live Engine. A request that is already here was meant for an Engine that
        # died before it read it, and this start is the restart it asked for: left in place, it would end this Engine
        # at its first iteration with nobody left to start it again.
        _remove_restart_file(home)
        _write_engine_state(home, info)
        log.write("ENGINE_STARTED", pid=info["pid"], version=info["version"], owner=owner)
        _recover(db, owner, clock, log, children, home=home)
        last_recovery = monotonic()
        # The startup pass of ADR 0015 §4: sync the schedules, then catch up what was missed while the computer was
        # off. Several missed occurrences of one schedule give a single job.
        _schedules(db, clock, log, startup=True)
        last_schedule = monotonic()
        # The quota is read at the Engine's start too: a machine that was off for a day must not show yesterday's
        # percentage as today's (ADR 0016 §2).
        quota.start()
        versions.start()
        upkeep.start()
        # A helper that replaced the code while this Engine was down left its answer in the data directory: the new
        # Engine is the first reader of it, so the journal and the owner hear about it at once (ADR 0025 §5).
        _record_finished_update(db, home, clock, log)
        updating.start()
        tray.start()
        last_home_check = monotonic()
        # A transient database error is not the end of the Engine (ADR 0015 §2): a write lock another process holds
        # past `busy_timeout`, or a disk that is full for a moment, makes one tick fail while the next one succeeds.
        # The tick is logged once per streak — never once every 2 s — and the loop pauses longer each time, up to
        # `DB_BUSY_BACKOFF_MAX_SECONDS`, so a database that stays locked is not hammered.
        db_streak = 0
        db_pause = 0.0
        while True:
            iterations += 1
            if paths.engine_restart_path(home).exists():
                # A restart request drains exactly like a stop, and where the Engine goes next is not the same: it
                # exits 75 under a service manager, which starts the unit again, and a plain exit otherwise, where
                # the helper `engine.restart` spawned runs `engine start` (ADR 0015 §1, §9, ADR 0019 §2).
                _remove_restart_file(home)
                reason = RESTART_REQUESTED
                log.write("ENGINE_RESTART_REQUESTED")
                break
            if paths.engine_stop_path(home).exists():
                _remove_stop_file(home)
                reason = STOP_REQUESTED
                log.write("ENGINE_STOP_REQUESTED")
                break
            on_disk = installed_version()
            if on_disk is not None and on_disk != __version__:
                reason = UPGRADED
                log.write("ENGINE_UPGRADE_DETECTED", running=__version__, installed=on_disk)
                break
            # The build is compared as well (ADR 0025 §5): a checkout that was pulled, or an environment that was
            # upgraded by hand under the same version number, is new code all the same. A build that keeps moving is
            # a Git operation in progress, and the watch waits until it has been still for `BUILD_STABLE_SECONDS`.
            current_build = build_identity()
            if builds.changed(current_build, monotonic()):
                reason = UPGRADED
                log.write("ENGINE_BUILD_CHANGED", running=builds.running, installed=current_build)
                break
            # A data directory that is gone leaves nothing to serve: the stop file can never appear again, so the
            # Engine exits by itself instead of ticking forever. One `Path.is_dir()` every few seconds.
            if monotonic() - last_home_check >= HOME_CHECK_SECONDS:
                last_home_check = monotonic()
                if not home.is_dir():
                    reason = HOME_REMOVED
                    break
            try:
                # The cadence is monotonic: a system clock that steps backwards must not freeze the passes.
                if monotonic() - last_recovery >= RECOVERY_INTERVAL_SECONDS:
                    _recover(db, owner, clock, log, children, home=home)
                    last_recovery = monotonic()
                if monotonic() - last_schedule >= SCHEDULE_INTERVAL_SECONDS:
                    _schedules(db, clock, log, startup=False)
                    last_schedule = monotonic()
                # The quota pass answers at once when a read still runs or the interval has not passed, so it costs
                # the loop a lock and a comparison and never a reader's timeout.
                quota.start()
                versions.start()
                upkeep.start()
                updating.start()
                tray.tick()
                _reap(db, children, owner, log)
                _renew(db, children, owner, clock, log)
                _cancel(db, children, owner, log, kill_tree, kill_tree_pid)
                _claim(db, home, children, owner, limit, clock, spawn_child, log, lock_state=measurement_lock)
            except sqlite3.OperationalError as exc:
                # `database is locked`, `database or disk is full`, `disk I/O error`: the tick did nothing, and the
                # next one tries again. Nothing is drained and nothing is lost: the children keep their leases until
                # a tick renews them, and their own writes set the same `busy_timeout`.
                db_streak += 1
                db_pause = min(LOOP_INTERVAL_SECONDS * (2 ** db_streak), DB_BUSY_BACKOFF_MAX_SECONDS)
                if db_streak == 1:
                    log.write("ENGINE_DB_BUSY", error=redaction.sanitize_exception(exc), attempt=db_streak)
            except sqlite3.DatabaseError as exc:
                # A damaged database (`file is not a database`, an unreadable page) never heals itself: the Engine
                # ends here with a line that says what happened, instead of ticking against a file it cannot read.
                log.write("ENGINE_DB_DAMAGED", error=redaction.sanitize_exception(exc))
                raise
            else:
                if db_streak:
                    log.write("ENGINE_DB_RECOVERED", attempt=db_streak)
                db_streak = 0
                db_pause = 0.0
            if stop_after is not None and iterations >= int(stop_after):
                reason = STOP_AFTER
                break
            sleep(db_pause or LOOP_INTERVAL_SECONDS)
    finally:
        _stop_api(api_server, log)
        # A read still running is waited for, bounded: its thread is a daemon, so a reader that outlives this never
        # keeps the Engine alive.
        quota.stop()
        versions.stop()
        upkeep.stop()
        updating.stop()
        tray.stop()
        _drain(children, clock, sleep, log)
        _remove_engine_state(home)
        log.write("ENGINE_EXITED", reason=reason, children_left=len(children))
    return {
        "status": STOPPED,
        "reason": reason,
        "pid": info["pid"],
        "owner": owner,
        "version": info["version"],
        "build": info["build"],
        "iterations": iterations,
        "max_jobs": limit,
        "state_path": str(paths.engine_state_path(home)),
        "log_path": str(log.path()),
    }


def _record_finished_update(db: Path, home: Path, clock: Callable[[], datetime], log: "EngineLog") -> None:
    """Record what the helper of an installation left behind, once, at the Engine's start (ADR 0025 §5).

    The helper replaces the code and starts the Engine again, so the first thing the new Engine does is read its
    answer: one journal row (kind ``UPDATE``, code ``program_update``) and one notification. Nothing here may keep the
    Engine from starting, so every failure is one log line.
    """
    try:
        update_check.record_finished_update(db, home=home, now=clock(), log=log.write)
    except Exception as exc:  # noqa: BLE001 - an unreadable answer never stops the Engine
        log.write("UPDATE_RESULT_FAILED", error=redaction.sanitize_exception(exc))


def _start_api(
    home: Path,
    db: Path,
    clock: Callable[[], datetime],
    log: EngineLog,
    config: Mapping[str, Any] | None,
    start_api: Callable[..., Any],
) -> Any:
    """Start the local HTTP API in a thread of this process; ``None`` when it is off or cannot bind (ADR 0015 §5).

    The token is created at the Engine's start when it is missing, whatever the switch says: `engine rotate-token`
    and a client's configuration need it, and the file is the only place it lives. The port is not logged: it is
    published in ``engine.json`` only, which is readable by the user alone.
    """
    try:
        api.ensure_token(home)
    except Exception as exc:  # noqa: BLE001 - a token that cannot be written leaves the API closed, not the Engine down
        log.write("ENGINE_TOKEN_FAILED", error=redaction.sanitize_exception(exc))
    if not api.api_enabled(config):
        log.write("ENGINE_API_DISABLED")
        return None
    try:
        server = start_api(home=home, db_path=db, clock=clock, log=log.write)
    except Exception as exc:  # noqa: BLE001 - a listener that cannot bind is reported and never stops the Engine
        log.write("ENGINE_API_FAILED", error=redaction.sanitize_exception(exc))
        return None
    log.write("ENGINE_API_STARTED")
    warm = getattr(server, "warm", None)
    if callable(warm):
        warm()
    return server


def _stop_api(server: Any, log: EngineLog) -> None:
    """Stop the listener, if one runs; a listener that cannot stop never blocks the Engine's exit."""
    if server is None:
        return
    try:
        server.stop()
    except Exception as exc:  # noqa: BLE001 - the Engine exits either way
        log.write("ENGINE_API_STOP_FAILED", error=redaction.sanitize_exception(exc))


def _recover(
    db: Path,
    owner: str,
    clock: Callable[[], datetime],
    log: EngineLog,
    children: dict[str, _Child],
    *,
    home: Path | None = None,
) -> dict[str, list[str]]:
    """The startup and periodic pass: adopt a live process, requeue a dead one, fail one out of attempts.

    The pass also runs the stale-run recovery (ADR 0015 §2, ADR 0016 §0): a run or an execution abandoned outside
    the Engine's leases — no job, or a job that ended — is closed here, on this same cadence, instead of waiting for
    the next audit's own pass. It runs without ``force``, so a run inside its project's idle timeout is left alone,
    and the Engine-owned exemption is the one ``recover_stale_runs`` already applies: a run whose job is ``QUEUED``,
    ``RUNNING``, ``WAITING`` or ``NEEDS_ATTENTION`` is never marked ``STALE`` here.

    A delivery whose job ended or was cancelled is recovered on this cadence too
    (``auto_delivery.recover_interrupted_deliveries``, ADR 0015 §2): a delivery waiting for CI is not a running
    process, so the queue is the only thing that can tell its work is gone.

    The pass opens its own connections, so none is held across it.
    """
    result = jobs.recover_expired(
        db, now=clock(), is_alive=_process_alive, owner=owner, lease_seconds=LEASE_SECONDS
    )
    for job_id in result["adopted"]:
        log.write("JOB_ADOPTED", job_id=job_id)
        _track_adopted(db, job_id, owner, clock, children)
    for job_id in result["requeued"]:
        log.write("JOB_REQUEUED", job_id=job_id)
    for job_id in result["failed"]:
        log.write("JOB_FAILED", job_id=job_id, reason=jobs.LEASE_EXPIRED)
    for job_id in result.get("cancelled", []):
        log.write("JOB_CANCELLED", job_id=job_id, reason="CANCEL_REQUESTED")
        row = jobs.get_job(db, job_id)
        if row is not None:
            # The process is gone and the job is CANCELLED: the kind closes what the job owned (ADR 0015 §2). The
            # row has no pid left, so every unexpired lease of its run is another process's and the hook leaves it.
            kinds.notify_cancelled(
                db, row, log=lambda message: log.write("JOB_CANCEL_HOOK_FAILED", job_id=job_id, error=message)
            )
    _recover_stale(db, log, home=home)
    _recover_deliveries(db, log, home=home)
    _reap_runtime_contexts(db, log, home=home)
    _recover_measurement_lock(db, clock, log)
    return result


def _recover_deliveries(db: Path, log: EngineLog, *, home: Path | None) -> None:
    """Restart a delivery whose work ended without a result, and close one the user cancelled (ADR 0015 §2, §3).

    A delivery waiting for CI is not a running process, so only the queue says whether its work is still there: a
    delivery whose job ended, vanished or was cancelled is marked here instead of waiting for the next audit's own
    pass (``cli.scheduled_audit``) or a manual ``agimaestro recover``.

    The pass never raises: a database that cannot be read is logged and the next pass tries again. It never starts an
    Engine, because the Engine running it is the one that would, and it holds no connection across the pass.
    """
    from agi_maestro import auto_delivery

    try:
        recovered = auto_delivery.recover_interrupted_deliveries(
            db,
            home,
            jsonl_path=paths.events_log(home) if home is not None else None,
            start_engine=False,
        )
    except Exception as exc:  # noqa: BLE001 - the recovery pass must never stop the Engine
        log.write("DELIVERY_RECOVERY_FAILED", error=redaction.sanitize_exception(exc))
        return
    for entry in recovered:
        log.write(
            "DELIVERY_RECOVERED",
            exec_id=str(entry.get("exec_id") or ""),
            status=str(entry.get("status") or ""),
        )


def _recover_measurement_lock(db: Path, clock: Callable[[], datetime], log: EngineLog) -> None:
    """Release the measurement lock whose holder is gone or whose lease expired (ADR 0017 §3).

    The pass never raises: a database that cannot be read is logged and the next pass tries again. A lock whose holder
    is a live job, or a live foreground process, is left alone.
    """
    from agi_maestro.benchmarks import lock as measurement_lock

    try:
        removed = measurement_lock.recover(db, now=clock(), is_alive=_process_alive)
    except sqlite3.Error as exc:
        log.write("MEASUREMENT_LOCK_RECOVER_FAILED", error=redaction.sanitize_exception(exc))
        return
    if removed is None:
        return
    log.write(
        "MEASUREMENT_LOCK_RECOVERED",
        holder_kind=str(removed.get("holder_kind") or ""),
        job_id=removed.get("job_id"),
        pid=removed.get("pid"),
    )


def _reap_runtime_contexts(db: Path, log: EngineLog, *, home: Path | None) -> None:
    """Remove the labelled resources of a runtime context whose owner is gone (ADR 0017 §1).

    The pass never raises: a Docker daemon that is unreachable, a database that cannot be read or a resource that
    cannot be removed is logged and the next pass tries again. A context whose owner is alive is left alone, and so is
    every holder container (``agimaestro.keep=true``).
    """
    from agi_maestro.runtime_context import reaper

    try:
        result = reaper.reap_orphans(db, is_alive=_process_alive, home=home)
    except Exception as exc:  # noqa: BLE001 - the recovery pass must never stop the Engine
        log.write("RUNTIME_CONTEXT_REAP_FAILED", error=redaction.sanitize_exception(exc))
        return
    if result.get("skipped"):
        return
    removed = result.get("removed") or {}
    counts = {kind: len(items) for kind, items in removed.items() if items}
    if counts:
        log.write("RUNTIME_CONTEXT_REAPED", **counts)
    for error in result.get("errors") or []:
        log.write("RUNTIME_CONTEXT_REAP_FAILED", error=str(error)[:300])


def _recover_stale(db: Path, log: EngineLog, *, home: Path | None) -> None:
    """Close the runs and executions no Engine job holds any more (ADR 0015 §2, ADR 0016 §0).

    A database that cannot be read, or a worktree that cannot be discarded, is logged and never stops the Engine:
    the next pass tries again, exactly as the schedule passes do.
    """
    from agi_maestro.db import recover_stale_runs

    try:
        stale = recover_stale_runs(db, jsonl_path=paths.events_log(home) if home is not None else None)
    except (sqlite3.Error, OSError) as exc:
        log.write("STALE_RECOVERY_FAILED", error=redaction.sanitize_exception(exc))
        return
    for run_id in stale.get("recovered_audit_runs") or []:
        log.write("AUDIT_RUN_STALE", run_id=run_id)
    for exec_id in stale.get("recovered_execution_runs") or []:
        log.write("EXECUTION_STALE", exec_id=exec_id)


def _schedules(db: Path, clock: Callable[[], datetime], log: EngineLog, *, startup: bool) -> None:
    """Sync the schedules from their sources and run what is due (ADR 0015 §4).

    ``startup`` is the catch-up pass: a schedule whose ``next_run_at`` passed while the computer was off runs once,
    and several missed occurrences give a single job. A database that cannot be read is logged and never stops the
    Engine: the next pass tries again.
    """
    now = clock()
    try:
        synced = schedules.sync_schedules(db, now=now, log=log.write)
    except sqlite3.Error as exc:
        log.write("SCHEDULE_SYNC_FAILED", error=redaction.sanitize_exception(exc))
        return
    for schedule_id in synced["created"]:
        log.write(schedules.SCHEDULE_CREATED, schedule_id=schedule_id)
    for schedule_id in synced["updated"]:
        log.write(schedules.SCHEDULE_UPDATED, schedule_id=schedule_id)
    for schedule_id in synced["removed"]:
        log.write(schedules.SCHEDULE_REMOVED, schedule_id=schedule_id)
    try:
        fired = schedules.run_due(db, now=now, log=log.write, startup=startup)
    except sqlite3.Error as exc:
        log.write("SCHEDULE_RUN_FAILED", error=redaction.sanitize_exception(exc))
        return
    for job in fired:
        log.write("SCHEDULE_JOB_ENQUEUED", job_id=str(job.get("job_id")), kind=str(job.get("kind")))


def _track_adopted(
    db: Path, job_id: str, owner: str, clock: Callable[[], datetime], children: dict[str, _Child]
) -> None:
    """Follow an adopted job by pid and process start time: it has no ``Popen``, so nothing else identifies it."""
    if job_id in children:
        return
    job = jobs.get_job(db, job_id)
    if job is None or str(job["state"]) != jobs.RUNNING or str(job.get("lease_owner") or "") != owner:
        return
    try:
        pid = int(job.get("pid") or 0)
    except (TypeError, ValueError):
        return
    if pid <= 0:
        return
    now = clock()
    children[job_id] = _Child(
        job_id=job_id,
        kind=str(job["kind"]),
        pid=pid,
        attempt=int(job.get("attempts") or 0),
        started_at=jobs.parse_timestamp(job.get("started_at")) or now,
        last_renewed=now,
        proc=None,
        process_start=job.get("process_start"),
    )


def _notify_cancelled(db: Path, job: Mapping[str, Any], child: _Child, log: EngineLog) -> None:
    """Tell the kind of a cancelled job that its work is over, with the pid of the child this Engine killed.

    ``jobs.request_cancel`` clears the row's ``pid`` when it marks the job ``CANCELLED``, and the kind's hook needs
    it to tell the cancelled child's own verification leases from another worker's (ADR 0015 §2). A hook that raises
    is logged and never stops the runner.
    """
    kinds.notify_cancelled(
        db,
        {**dict(job), "pid": child.pid},
        log=lambda message: log.write("JOB_CANCEL_HOOK_FAILED", job_id=str(job.get("job_id")), error=message),
    )


def _reap(db: Path, children: dict[str, _Child], owner: str, log: EngineLog) -> None:
    """A child that exited without finishing its job is a retry, with its exit code in the error."""
    for job_id, child in list(children.items()):
        exited, code = _child_exit(child)
        if not exited:
            continue
        children.pop(job_id, None)
        job = jobs.get_job(db, job_id)
        if job is None:
            log.write("JOB_VANISHED", job_id=job_id, exit_code=code)
            continue
        if str(job["state"]) != jobs.RUNNING:
            log.write("JOB_FINISHED", job_id=job_id, state=job["state"], exit_code=code)
            if str(job["state"]) == jobs.CANCELLED:
                # The child exited after the cancel request: the job is CANCELLED and its process tree is gone, so
                # the kind closes what the job owned (ADR 0015 §2).
                _notify_cancelled(db, job, child, log)
            continue
        if not _still_ours(job, child, owner):
            # Another Engine adopted the job, or a later attempt holds it: this process has nothing left to write.
            log.write("JOB_LEASE_LOST", job_id=job_id, exit_code=code)
            continue
        if job.get("cancel_requested"):
            cancelled = jobs.request_cancel(db, job_id, force=True)
            log.write("JOB_CANCELLED", job_id=job_id, exit_code=code)
            if cancelled is not None:
                # The child is gone and the job is CANCELLED: the kind closes what the job owned (ADR 0015 §2).
                _notify_cancelled(db, cancelled, child, log)
            continue
        if code is None:
            message = "JOB_PROCESS_EXITED: the job process is gone before finishing the job"
        else:
            message = f"JOB_PROCESS_EXITED: the job process exited with code {code} before finishing the job"
        failed = jobs.fail(db, job_id, message, retry=True, expected_attempt=child.attempt)
        log.write("JOB_PROCESS_EXITED", job_id=job_id, exit_code=code)
        if failed is not None and str(failed.get("state")) == jobs.CANCELLED:
            # The cancel request arrived between the read above and this write, so `fail` marked the job CANCELLED
            # instead of queueing a retry: the kind closes what the job owned (ADR 0015 §2).
            _notify_cancelled(db, failed, child, log)


def _renew(db: Path, children: dict[str, _Child], owner: str, clock: Callable[[], datetime], log: EngineLog) -> None:
    """Renew the lease of every live child every 30 s; a lease another Engine took is not fought over."""
    now = clock()
    for job_id, child in list(children.items()):
        if (now - child.last_renewed).total_seconds() < RENEW_INTERVAL_SECONDS:
            continue
        if jobs.renew(db, job_id, owner, LEASE_SECONDS) is None:
            children.pop(job_id, None)
            job = jobs.get_job(db, job_id)
            if job is not None and str(job["state"]) != jobs.RUNNING:
                # The child wrote its result between the reap and the renew: nothing was lost.
                log.write("JOB_FINISHED", job_id=job_id, state=job["state"])
                if str(job["state"]) == jobs.CANCELLED:
                    _notify_cancelled(db, job, child, log)
            else:
                log.write("JOB_LEASE_LOST", job_id=job_id)
            continue
        child.last_renewed = now
        log.write("JOB_LEASE_RENEWED", job_id=job_id)


def _kill_child(child: _Child, kill_tree: Callable[[Any], None], kill_tree_pid: Callable[[int], None]) -> None:
    """Stop a child's process tree, and reap it when it is a ``Popen`` this Engine started."""
    try:
        if child.adopted:
            kill_tree_pid(child.pid)
        else:
            kill_tree(child.proc)
    except Exception:  # noqa: BLE001 - a process that is already gone is the outcome we wanted
        pass
    if not child.adopted:
        try:
            child.proc.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _cancel(
    db: Path,
    children: dict[str, _Child],
    owner: str,
    log: EngineLog,
    kill_tree: Callable[[Any], None],
    kill_tree_pid: Callable[[int], None],
) -> None:
    """Kill the process tree of a child whose job has ``cancel_requested``, and mark the job ``CANCELLED``."""
    for job_id, child in list(children.items()):
        job = jobs.get_job(db, job_id)
        if job is None or not job.get("cancel_requested"):
            continue
        if not _still_ours(job, child, owner):
            children.pop(job_id, None)
            log.write("JOB_LEASE_LOST", job_id=job_id)
            continue
        _kill_child(child, kill_tree, kill_tree_pid)
        cancelled = jobs.request_cancel(db, job_id, force=True)
        children.pop(job_id, None)
        log.write("JOB_CANCELLED", job_id=job_id, pid=child.pid)
        if cancelled is not None:
            # The job is CANCELLED and its process tree is gone: the kind closes what the job owned (ADR 0015 §2).
            _notify_cancelled(db, cancelled, child, log)


def _claim(
    db: Path,
    home: Path,
    children: dict[str, _Child],
    owner: str,
    limit: int,
    clock: Callable[[], datetime],
    spawn_child: Callable[..., Any],
    log: EngineLog,
    *,
    lock_state: dict[str, bool] | None = None,
) -> None:
    """Claim while fewer than ``limit`` jobs run, respecting each kind's ``max_concurrent``.

    While the measurement lock is held the Engine claims nothing (ADR 0017 §3): a measurement needs the host to
    itself, so a new job would make its numbers meaningless. The held state is logged once per change, not once per
    tick, through ``lock_state``.
    """
    from agi_maestro.benchmarks import lock as measurement_lock

    held = measurement_lock.holder(db)
    if held is not None and measurement_lock.is_live(
        db, held, now=clock(), is_alive=_process_alive
    ):
        if lock_state is not None and not lock_state.get("logged"):
            log.write(
                "MEASUREMENT_LOCK_HELD",
                holder_kind=str(held.get("holder_kind") or ""),
                job_id=held.get("job_id"),
                pid=held.get("pid"),
            )
            lock_state["logged"] = True
        return
    if lock_state is not None and lock_state.get("logged"):
        lock_state["logged"] = False
    running = jobs.running_jobs(db)
    total = len(running)
    per_kind: Counter[str] = Counter(str(job["kind"]) for job in running)
    while total < limit:
        allowed = [kind for kind in kinds.kinds() if _has_room(kind, per_kind)]
        if not allowed:
            return
        job = jobs.claim(db, owner, kinds=allowed, now=clock(), lease_seconds=LEASE_SECONDS)
        if job is None:
            return
        job_id = str(job["job_id"])
        kind = str(job["kind"])
        attempt = int(job["attempts"] or 0)
        log.write("JOB_CLAIMED", job_id=job_id, kind=kind, attempt=attempt)
        command = paths.cli_command("_job", job_id)
        env = paths.child_environment(home=home, db=db)
        env[JOB_OWNER_ENV] = owner
        env[JOB_ATTEMPT_ENV] = str(attempt)
        log_path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
        try:
            proc = spawn_child(command, env=env, log_path=log_path)
        except Exception as exc:  # noqa: BLE001 - a spawn that fails is a retry, and this round stops claiming
            message = redaction.sanitize_exception(exc)
            jobs.fail(db, job_id, f"SPAWN_FAILED: {message}", retry=True, expected_attempt=attempt)
            log.write("JOB_SPAWN_FAILED", job_id=job_id, error=message)
            return
        pid = int(getattr(proc, "pid", 0) or 0)
        process_start = osplatform.process_start(pid) if pid > 0 else None
        jobs.attach_process(db, job_id, owner, pid, process_start)
        now = clock()
        children[job_id] = _Child(
            job_id=job_id,
            kind=kind,
            pid=pid,
            attempt=attempt,
            started_at=now,
            last_renewed=now,
            proc=proc,
            process_start=process_start,
        )
        total += 1
        per_kind[kind] += 1
        log.write("JOB_STARTED", job_id=job_id, kind=kind, pid=pid)


def _has_room(kind: str, per_kind: Mapping[str, int]) -> bool:
    limit = kinds.max_concurrent(kind)
    return limit is None or per_kind.get(kind, 0) < limit


def _drain(
    children: dict[str, _Child], clock: Callable[[], datetime], sleep: Callable[[float], None], log: EngineLog
) -> None:
    """Wait up to 30 s for the children this Engine started, and leave the rest running.

    An adopted child is not waited for: the Engine did not start it, so it has no handle to wait on. Its lease
    expires, and the next Engine adopts it again.
    """
    if not children:
        return
    pending = {job_id: child for job_id, child in children.items() if child.proc is not None}
    if pending:
        deadline = clock() + timedelta(seconds=DRAIN_TIMEOUT_SECONDS)
        max_polls = int(DRAIN_TIMEOUT_SECONDS / DRAIN_POLL_SECONDS) + 1
        polls = 0
        while pending and polls < max_polls and clock() < deadline:
            for job_id, child in list(pending.items()):
                if child.proc.poll() is not None:
                    pending.pop(job_id, None)
                    log.write("JOB_FINISHED_DURING_DRAIN", job_id=job_id)
            if not pending:
                break
            sleep(DRAIN_POLL_SECONDS)
            polls += 1
    for job_id, child in children.items():
        if child.adopted or job_id in pending:
            log.write("JOB_LEFT_RUNNING", job_id=job_id)


# --- starting and stopping the Engine --------------------------------------------------------------------------------

def _engine_lock_held(home: Path) -> bool:
    """Whether a process holds ``locks/engine.lock`` right now.

    A probe, not a claim: the lock is taken and given back at once. It answers "would a spawn of mine only lose the
    lock?", which is what keeps ``ensure_engine`` from failing before the Engine that won has written ``engine.json``.
    """
    path = paths.engine_lock_path(Path(home))
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(path, "a+b")
    except OSError:
        return False
    try:
        if not osplatform.lock_exclusive(handle):
            return True
        osplatform.unlock(handle)
        return False
    except osplatform.LockUnsupported:
        return False
    finally:
        handle.close()


def _spawn_exit_code(proc: Any) -> int | None:
    """The exit code of a spawned Engine, or ``None`` while it runs or when its mode cannot report one.

    A WMI start is a launcher process that runs the Engine and returns its code, so ``poll()`` says only that the
    launcher is gone: the exit code of the Engine is not available, and ``engine.json`` is the only evidence.
    """
    if str(getattr(proc, "mode", "") or "") == "wmi":
        return None
    poll = getattr(proc, "poll", None)
    if not callable(poll):
        return None
    return poll()


def _await_engine_state(
    home: Path,
    *,
    clock: Callable[[], datetime],
    sleep: Callable[[float], None],
    deadline: datetime,
    max_polls: int,
    log_path: Path,
    timeout: float,
    started: bool,
    proc: Any = None,
) -> dict[str, Any]:
    """Poll ``engine.json`` until the deadline, and report whether this call is the one that started the Engine.

    A spawn that lost the lock (exit 4) is not an error: another Engine won, and its ``engine.json`` is the answer.
    """
    state_path = paths.engine_state_path(home)
    refused = not started
    polls = 0
    while polls < max_polls and clock() < deadline:
        live = live_engine_state(home)
        if live is not None:
            return {**live, "started": started and not refused}
        if proc is not None:
            code = _spawn_exit_code(proc)
            if code is not None:
                if code == cli_exit.REFUSED:
                    # Another Engine holds the lock: wait for it to publish engine.json instead of failing first.
                    refused = True
                else:
                    raise cli_exit.CliExit(
                        f"The Engine exited before it wrote {state_path}; another Engine may hold the lock. "
                        f"See {log_path}."
                    )
        sleep(ENSURE_POLL_SECONDS)
        polls += 1
    live = live_engine_state(home)
    if live is not None:
        return {**live, "started": started and not refused}
    raise cli_exit.CliExit(f"The Engine did not write {state_path} within {timeout} s; see {log_path}.")


def ensure_engine(
    home: Path | str,
    *,
    timeout: float = ENSURE_TIMEOUT_SECONDS,
    db_path: Path | str | None = None,
    spawn: Callable[..., Any] | None = None,
    clock: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Return the running Engine's info, starting it detached when it is not running (ADR 0015 §1).

    It never starts a second Engine: the lock decides, and a spawned Engine that loses it exits at once. A caller
    that loses the race waits for the winner's ``engine.json`` and reports ``started: False`` with the winner's info,
    instead of failing before the winner has written it. A timeout raises a clear error instead of waiting forever.
    """
    home_path = Path(home)
    clock = clock or _utcnow
    sleep = sleep or time.sleep
    live = live_engine_state(home_path)
    if live is not None:
        return {**live, "started": False}
    state_path = paths.engine_state_path(home_path)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    # The detached Engine's stdout and stderr go to their own file: the Engine's structured log is written by the
    # Engine itself, and two writers appending to one file interleave and clobber each other's lines on Windows.
    log_path = paths.engine_logs_dir(home_path) / (
        f"engine-stdout-{clock().astimezone(timezone.utc).strftime('%Y-%m-%d')}.log"
    )
    deadline = clock() + timedelta(seconds=float(timeout))
    max_polls = int(float(timeout) / ENSURE_POLL_SECONDS) + 1
    if _engine_lock_held(home_path):
        # Another Engine is starting or running: a spawn of ours would only exit 4, so wait for its engine.json.
        return _await_engine_state(
            home_path,
            clock=clock,
            sleep=sleep,
            deadline=deadline,
            max_polls=max_polls,
            log_path=log_path,
            timeout=timeout,
            started=False,
        )
    command = paths.cli_command("engine", "run")
    env = paths.child_environment(home=home_path, db=Path(db_path) if db_path is not None else None)
    proc = (spawn or _spawn_engine)(command, env=env, log_path=log_path, home=home_path)
    return _await_engine_state(
        home_path,
        clock=clock,
        sleep=sleep,
        deadline=deadline,
        max_polls=max_polls,
        log_path=log_path,
        timeout=timeout,
        started=True,
        proc=proc,
    )


def wait_for_engine(
    home: Path | str,
    *,
    timeout: float = 30,
    clock: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Wait for the Engine a service manager started to publish ``engine.json`` (ADR 0015 §1, §9).

    `engine install` hands the Engine to systemd or launchd, which start it asynchronously. Spawning one through
    :func:`ensure_engine` instead would race the manager and could leave an unsupervised Engine holding the lock, so
    the install waits for the manager's Engine. A timeout raises a clear error rather than waiting forever.
    """
    home_path = Path(home)
    clock = clock or _utcnow
    sleep = sleep or time.sleep
    state_path = paths.engine_state_path(home_path)
    deadline = clock() + timedelta(seconds=float(timeout))
    max_polls = int(float(timeout) / ENSURE_POLL_SECONDS) + 1
    polls = 0
    while polls < max_polls and clock() < deadline:
        live = live_engine_state(home_path)
        if live is not None:
            return {**live, "started": True}
        sleep(ENSURE_POLL_SECONDS)
        polls += 1
    live = live_engine_state(home_path)
    if live is not None:
        return {**live, "started": True}
    raise cli_exit.CliExit(
        f"The supervised Engine did not write {state_path} within {timeout} s; "
        f"see the service's log in {paths.engine_logs_dir(home_path)}."
    )


def stop_engine(
    home: Path | str,
    *,
    wait: bool = True,
    timeout: float = 40,
    clock: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Ask the Engine to stop and, with ``wait``, wait for ``engine.json`` to go away (ADR 0015 §1).

    ``stopped`` is ``True`` only when the Engine really went away: a timeout reports ``running: True`` and
    ``stopped: False``, and the CLI exits 1 on it.
    """
    home_path = Path(home)
    clock = clock or _utcnow
    sleep = sleep or time.sleep
    stop_path = paths.engine_stop_path(home_path)
    result: dict[str, Any] = {
        "stop_file": str(stop_path),
        "running": False,
        "stopped": True,
        "waited_seconds": 0.0,
    }
    if live_engine_state(home_path) is None:
        # Nothing to stop: writing the file would stop the *next* Engine at its first iteration.
        return result
    result["running"] = True
    result["stopped"] = False
    stop_path.parent.mkdir(parents=True, exist_ok=True)
    stop_path.write_text(clock().astimezone(timezone.utc).isoformat(timespec="seconds"), encoding="utf-8")
    if not wait:
        return result
    started = clock()
    deadline = started + timedelta(seconds=float(timeout))
    max_polls = int(float(timeout) / STOP_POLL_SECONDS) + 1
    polls = 0
    while polls < max_polls and clock() < deadline:
        if live_engine_state(home_path) is None:
            result["stopped"] = True
            break
        sleep(STOP_POLL_SECONDS)
        polls += 1
    result["waited_seconds"] = round((clock() - started).total_seconds(), 3)
    return result


def request_restart(home: Path | str, *, clock: Callable[[], datetime] | None = None) -> dict[str, Any]:
    """Write ``engine.restart`` for the running Engine, which drains and leaves so it is started again (ADR 0019 §2).

    The file is written only while an Engine is live: a request nobody consumes would end the *next* Engine at its
    first iteration, exactly as a stale stop file would (``stop_engine`` skips it for the same reason). The answer
    says what was written and whether anything was running to read it.
    """
    home_path = Path(home)
    clock = clock or _utcnow
    restart_path = paths.engine_restart_path(home_path)
    result: dict[str, Any] = {
        "restart_file": str(restart_path),
        "running": False,
        "requested": False,
    }
    if live_engine_state(home_path) is None:
        return result
    result["running"] = True
    try:
        restart_path.parent.mkdir(parents=True, exist_ok=True)
        restart_path.write_text(clock().astimezone(timezone.utc).isoformat(timespec="seconds"), encoding="utf-8")
    except OSError as exc:
        result["error"] = redaction.sanitize_exception(exc)
        return result
    result["requested"] = True
    return result


def restart_engine(
    home: Path | str,
    *,
    db_path: Path | str | None = None,
    spawn: Callable[..., Any] | None = None,
    clock: Callable[[], datetime] | None = None,
    supervised: bool | None = None,
    service: bool = False,
) -> dict[str, Any]:
    """Ask the Engine to restart, the one way each platform can start it again (ADR 0019 §2, ADR 0015 §1, §9).

    The request is ``engine.restart``, not ``engine.stop``, and that is what makes the restart work: the Engine drains
    the same way, but it leaves with the exit code its own start depends on.

    - **Under a service manager** (``AGI_MAESTRO_ENGINE_SUPERVISED=1``, set by the systemd unit and the launchd
      agent) nothing is spawned: the Engine exits 75 and the manager restarts the unit, exactly as the upgrade drain
      does. A helper child here would be killed with the unit's process group when the main process exits, which is
      how a supervised Engine used to stay stopped for good.
    - **Otherwise** the detached helper ``agimaestro _restart`` is spawned, as before: it waits for ``engine.json`` to
      go away and starts the Engine again, because this Engine's exit kills nothing here. ``service`` is the one case
      the helper needs to know about: ``engine install`` from the GUI has just registered the platform's entry, so the
      helper asks the service manager to start *it* instead of spawning an unsupervised Engine that would win the
      lock while the unit stayed inactive (``restart_helper``).

    The helper is spawned *before* the request is written, which is the order the helper's own wait makes safe: it
    waits for ``engine.json`` to go away, so an Engine that is still running at its start is waited for, never
    replaced. A spawn that fails writes no request, and an Engine that then keeps running is the one the owner still
    has. The stop is requested without waiting — the answer has to reach the browser before the Engine stops — so
    ``stopped`` is not part of the answer: the Engine goes away at its next iteration. ``spawn`` is the launcher (a
    test's own, so no process is started), and ``supervised`` overrides the environment (a test's seam).
    """
    home_path = Path(home)
    clock = clock or _utcnow
    state = live_engine_state(home_path)
    if supervised is not None:
        under_manager = bool(supervised)
    else:
        # The Engine's own `engine.json` is the answer when it is there: the tray and the CLI run in their own process,
        # where the service manager's variable is not set, and the request they write must still leave the Engine with
        # the exit code its manager restarts (core `_supervised()` is the fallback for an Engine that is gone).
        under_manager = bool((state or {}).get("supervised")) if state is not None else _supervised()
    answer: dict[str, Any] = {
        "status": "RESTARTING",
        "request": None,
        "supervised": under_manager,
        "service": bool(service),
        "helper_pid": None,
        "log_path": None,
    }
    if not under_manager:
        log_path = paths.engine_logs_dir(home_path) / (
            f"engine-restart-{clock().astimezone(timezone.utc).strftime('%Y-%m-%d')}.log"
        )
        command = paths.cli_command("_restart")
        if service:
            command = [*command, "--service"]
        env = paths.child_environment(home=home_path, db=Path(db_path) if db_path is not None else None)
        # A spawn that raises is the caller's error to report, and it leaves no request behind: the running Engine
        # keeps running instead of draining with nothing left to start it again.
        proc = (spawn or _spawn_engine)(command, env=env, log_path=log_path, home=home_path)
        answer["helper_pid"] = getattr(proc, "pid", None)
        answer["log_path"] = str(log_path)
    # The request is written last, once the helper that waits for this Engine to go away is already running. With no
    # Engine to read it nothing is written at all (`request_restart`), and the helper starts one at once: a restart of
    # a stopped Engine is a start.
    answer["request"] = request_restart(home_path, clock=clock)
    return answer


def _start_supervised_engine(home: Path) -> dict[str, Any] | None:
    """Start the platform's registered Engine entry, or ``None`` when that platform has no service to ask.

    ``engine install`` registers the entry and then restarts the Engine the GUI is served by; the helper that waits
    for it must start the *entry*, or the service stays inactive while an unsupervised Engine wins the lock. Windows
    has nothing to ask — its entry runs at the next sign-in — so the helper there starts the Engine itself.
    """
    platform = osplatform.autostart_platform()
    if platform not in ("linux", "macos"):
        return None
    try:
        started = osplatform.autostart_start(osplatform.autostart_entry(home), platform=platform)
    except Exception as exc:  # noqa: BLE001 - a service that cannot be asked is reported, never a crash
        return {"status": "FAILED", "started": False, "platform": platform,
                "reason": redaction.sanitize_exception(exc)}
    return started


def restart_helper(
    home: Path | str,
    *,
    db_path: Path | str | None = None,
    clock: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
    timeout: float = RESTART_HELPER_TIMEOUT_SECONDS,
    run: Callable[..., Any] | None = None,
    service: bool = False,
    supervisor: Callable[[Path], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """Wait for the Engine to go away, then start it again (ADR 0019 §2).

    It is what ``agimaestro _restart`` runs, in the detached helper :func:`restart_engine` started. A timeout answers
    ``TIMEOUT`` and starts nothing: an Engine that is still running is never replaced. ``run`` is the launcher of the
    ``engine start`` command (a test's own, so no process is started).

    The wait is what makes the helper's earlier start safe: :func:`restart_engine` spawns it *before* it writes
    ``engine.restart``, so the Engine is still running when the helper looks. ``RESTART_HELPER_TIMEOUT_SECONDS`` is
    ten times the Engine's own drain (``DRAIN_TIMEOUT_SECONDS``), so an Engine that drains its children before it exits
    is still waited for, and only an Engine that is wedged ends the wait in ``TIMEOUT``.

    ``service`` is the request ``engine install`` from the GUI makes: the platform's entry is registered, so the
    helper starts *it* (``systemctl --user start``, ``launchctl kickstart``) instead of spawning an unsupervised Engine
    that would win the lock while the service stayed inactive. A platform with no service to ask, and a service that
    refuses, fall back to ``engine start``. ``supervisor`` is that call (a test's seam).
    """
    home_path = Path(home)
    clock = clock or _utcnow
    sleep = sleep or time.sleep
    deadline = clock() + timedelta(seconds=float(timeout))
    waited = 0.0
    while live_engine_state(home_path) is not None:
        if clock() >= deadline:
            return {"status": "TIMEOUT", "started": False, "waited_seconds": round(waited, 3)}
        sleep(RESTART_HELPER_POLL_SECONDS)
        waited += RESTART_HELPER_POLL_SECONDS
    if service:
        started = (supervisor or _start_supervised_engine)(home_path)
        if started is not None and started.get("status") == "STARTED":
            return {**started, "status": "STARTED", "started": True, "waited_seconds": round(waited, 3)}
    command = paths.cli_command("engine", "start")
    env = paths.child_environment(home=home_path, db=Path(db_path) if db_path is not None else None)
    completed = (run or subprocess.run)(
        command,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=RESTART_START_TIMEOUT_SECONDS,
        stdin=subprocess.DEVNULL,
        **osplatform.no_window_kwargs(),
    )
    code = int(completed.returncode)
    return {
        "status": "STARTED" if code == 0 else "FAILED",
        "started": code == 0,
        "returncode": code,
        "waited_seconds": round(waited, 3),
        "output": (completed.stdout or "").strip()[:2000],
    }


def _autostart_status(home: Path) -> dict[str, Any]:
    """The platform's autostart entry, as `engine status` reports it; a probe never fails the status query."""
    try:
        return osplatform.autostart_status(osplatform.autostart_entry(home))
    except Exception as exc:  # noqa: BLE001 - a status query reports what it could not read
        return {
            "platform": osplatform.autostart_platform(),
            "supported": False,
            "installed": False,
            "enabled": False,
            "reason": redaction.sanitize_exception(exc),
        }


def engine_status(
    home: Path | str,
    db_path: Path | str,
    *,
    clock: Callable[[], datetime] | None = None,
    autostart_status: Callable[[Path], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """What `engine status` prints: whether it runs, its pid, version and uptime, the queue and the autostart entry."""
    home_path = Path(home)
    clock = clock or _utcnow
    info = live_engine_state(home_path)
    document: dict[str, Any] = {
        "running": info is not None,
        "pid": info.get("pid") if info else None,
        "version": info.get("version") if info else None,
        "started_at": info.get("started_at") if info else None,
        "uptime_seconds": None,
        "api_port": info.get("api_port") if info else None,
        "state_path": str(paths.engine_state_path(home_path)),
        "lock_path": str(paths.engine_lock_path(home_path)),
        "log_dir": str(paths.engine_logs_dir(home_path)),
        "counts": {},
        "running_jobs": [],
        "autostart": (autostart_status or _autostart_status)(home_path),
    }
    if info:
        started = jobs.parse_timestamp(info.get("started_at"))
        if started is not None:
            document["uptime_seconds"] = round((clock() - started).total_seconds(), 1)
    try:
        document["counts"] = jobs.state_counts(db_path)
        document["running_jobs"] = [jobs.job_summary(job) for job in jobs.running_jobs(db_path)]
    except sqlite3.Error:
        # A database that cannot be read is reported by the command that needs it, not by a status query.
        pass
    return document
