"""The Engine's daily look at the origin the program came from (ADR 0025 §5).

The program never guesses where it came from: :mod:`agi_maestro.updates` reads the origin from the installed metadata or
the Git checkout, and this module is the part that asks it once a day and acts on the answer.

- **One pass, at the start plus five minutes and then every 24 hours.** ``[update] mode = off`` never asks the origin;
  ``notify`` (the default) only records what the answer said, so the alert and the Upkeep screen can show it; ``auto``
  starts the installation itself when nothing blocks it.
- **The helper's result comes first.** Every pass, and the Engine's own start, calls :func:`updates.finish_update`
  once: a helper that installed (or rolled back) a version while the Engine was down leaves its answer in
  ``update/result-<id>.json``, and the new Engine is the first thing that reads it. The answer is recorded in the
  journal (kind ``UPDATE``, code ``program_update``, the commit and the version before and after) and the owner gets
  one notification: ``PROGRAM_UPDATED`` (info) or ``PROGRAM_UPDATE_FAILED`` (error), localized like every other event.
- **``auto`` waits for a quiet moment.** New code is installed by itself only while no job runs and either the
  computer is inside the maintenance hours (02:00-06:00 local time) or the Engine has been idle for half an hour. The
  installation itself is ``updates.start_update``, which re-checks the blockers, backs the database up and starts the
  helper: this module only decides *when* to ask for it.
- **A supervised Engine starts the helper outside its own unit.** Under systemd the unit's cgroup is killed when the
  Engine exits, and the helper waits for exactly that: it is started through ``systemd-run --user --collect --quiet``,
  which puts it in a unit of its own. Without ``systemd-run`` the pass reports a blocker naming the manual command
  rather than starting a helper that would die with the Engine. launchd gives a spawned child its own session, so a new
  session is enough there, and Windows never sets the supervised flag.
- **Nothing here raises into the loop.** The pass is started in a background thread, at most one at a time, and every
  failure is logged and kept as the answer of that pass.

The clock, the monotonic clock, the origin, the helper's answer, the spawn and the platform questions are all
injectable, so a test runs the whole pass with fakes: it never asks a real origin, installs nothing and starts no
helper.
"""

from __future__ import annotations

import copy
import os
import shutil
import threading
import time
from datetime import datetime, time, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import osplatform, paths, redaction, updates
from agi_maestro.upkeep import journal

# One pass a day, the first one five minutes after the Engine started (ADR 0025 §5): the start belongs to the recovery,
# the schedules and the first quota read.
UPDATE_CHECK_INTERVAL_SECONDS = 24 * 3600
UPDATE_CHECK_FIRST_DELAY_SECONDS = 300.0
# The journal's code for a program update: one row per helper result, whatever the outcome.
PROGRAM_UPDATE = "program_update"
# `[update] mode = auto` installs inside these hours of the computer's own clock, or after this long without work.
MAINTENANCE_FROM = time(2, 0)
MAINTENANCE_TO = time(6, 0)
IDLE_SECONDS = 30 * 60
# The states a job row can hold while it still needs the Engine: an update never starts underneath one of them.
BUSY_STATES: tuple[str, ...] = ("RUNNING", "QUEUED", "WAITING")
# How long a stopping Engine waits for a pass that is running: its thread is a daemon, so a slow one is abandoned.
JOIN_TIMEOUT_SECONDS = 30.0

# The name a transient systemd unit of the helper carries: one per Engine process, so two Engines cannot collide.
SYSTEMD_RUN_UNIT_PREFIX = "agimaestro-update"

Runner = Callable[..., Any]
Spawner = Callable[..., Any]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _moment(value: Any = None) -> datetime:
    """The clock's answer as an aware UTC datetime; a naive one is read as UTC."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return _utcnow()


def _local(moment: datetime) -> datetime:
    """One moment on the computer's own clock, which is what the maintenance hours are written in."""
    return moment.astimezone()


def in_maintenance_hours(moment: datetime, *, to_local: Callable[[datetime], datetime] | None = None) -> bool:
    """Whether a moment is between 02:00 and 06:00 on this computer (ADR 0025 §5).

    ``to_local`` turns the moment into local time; the default is ``datetime.astimezone``, and a test passes its own
    so the answer never depends on where the test runs.
    """
    local = (to_local or _local)(_moment(moment))
    return MAINTENANCE_FROM <= local.time() < MAINTENANCE_TO


# --- a supervised Engine and its helper ------------------------------------------------------------------------------

def under_service_manager(home: Path | str | None = None) -> bool:
    """Whether a service manager owns the Engine that runs now (``engine.json``, else the entry's own variable).

    ``engine.json`` is the answer when it is there: the Engine records the flag it started with, and a caller in
    another process (the CLI, the GUI) reads the same file. Without it — no Engine running — the variable the unit
    sets is the fallback (ADR 0015 §1, §9).
    """
    if home is not None:
        info = updates.read_engine_state(Path(home))
        if info:
            return bool(info.get("supervised"))
    raw = str(os.environ.get(osplatform.SUPERVISED_ENV, "")).strip().lower()
    return raw in ("1", "true", "yes", "on")


def helper_command(
    command: Sequence[str],
    *,
    home: Path | str | None = None,
    which: Callable[[str], str | None] | None = None,
    platform: str | None = None,
) -> list[str]:
    """The command that starts the update helper outside the unit that would kill it (ADR 0025 §5).

    Under systemd the helper runs in a transient unit of its own, so the Engine's exit does not take it with it;
    everywhere else the command is the command. The unit's name carries this process's id, so two Engines — or a
    retried pass — never name the same unit twice.
    """
    argv = [str(part) for part in command]
    if not under_service_manager(home):
        return argv
    if (platform or osplatform.autostart_platform()) != "linux":
        # launchd starts a spawned child in its own session: a new session is enough there.
        return argv
    tool = (which or shutil.which)("systemd-run")
    if not tool:
        return argv  # nothing else to use: the caller refuses first (`helper_blockers`)
    return [
        str(tool), "--user", "--collect", "--quiet",
        f"--unit={SYSTEMD_RUN_UNIT_PREFIX}-{os.getpid()}",
        *argv,
    ]


def helper_blockers(
    *,
    home: Path | str | None = None,
    which: Callable[[str], str | None] | None = None,
    platform: str | None = None,
) -> list[str]:
    """Why the helper cannot be started safely here, as plain sentences; empty means it can (ADR 0025 §5).

    One case: a systemd unit owns the Engine, and ``systemd-run`` is not on this machine. The helper would join the
    unit's cgroup and be killed the moment it stopped the Engine it is replacing, so the update waits for the owner,
    and the sentence names the command that does it from a terminal.
    """
    if not under_service_manager(home):
        return []
    if (platform or osplatform.autostart_platform()) != "linux":
        return []
    if (which or shutil.which)("systemd-run"):
        return []
    return [
        "this Engine runs under systemd and systemd-run was not found, so an install started here would be killed "
        "with the service; run `agimaestro update` in a terminal instead",
    ]


def helper_spawn(
    command: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    stdout: Any = None,
    log_path: Path | str | None = None,
    app_home: Path | str | None = None,
    which: Callable[[str], str | None] | None = None,
    platform: str | None = None,
    popen: Spawner | None = None,
) -> Any:
    """Start the helper: ``updates.start_update``'s ``spawn`` seam, with the unit question answered.

    The keyword names are the ones ``osplatform.spawn_detached`` takes, so this is that function with one decision in
    front of it, and a test replaces ``popen`` to see the command without starting anything.
    """
    argv = helper_command(command, home=app_home, which=which, platform=platform)
    launcher = popen or osplatform.spawn_detached
    return launcher(argv, env=env, stdout=stdout, log_path=log_path, app_home=app_home)


# --- the settings of the pass ----------------------------------------------------------------------------------------

def _settings(config: Mapping[str, Any] | None) -> tuple[updates.UpdateSettings, str | None]:
    """``[update]``, and why it could not be read when it could not be: the defaults then, and one logged line."""
    if config is None:
        try:
            config = paths.load_config()
        except Exception as exc:  # noqa: BLE001 - a broken configuration never stops the Engine
            return updates.UpdateSettings(), f"the configuration could not be read ({redaction.sanitize_exception(exc)})"
    try:
        return updates.UpdateSettings.from_config(config), None
    except updates.UpdateConfigError as exc:
        # A typo must not turn the checks off either way: the default (notify) is what the program does, and the owner
        # reads the reason on the pass's row.
        return updates.UpdateSettings(), str(exc)


# --- what waits for a quiet moment -----------------------------------------------------------------------------------

def _busy_jobs(db_path: Path | str) -> tuple[int, str | None]:
    """How many jobs still need the Engine, and the moment the newest job row last moved.

    A read-only question: an update never starts underneath a running job, and "idle" means the newest row any job
    wrote is old enough that the owner has stopped working.
    """
    import sqlite3

    path = Path(db_path)
    if not path.is_file():
        return 0, None
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return 0, None
    try:
        marks = ",".join("?" for _ in BUSY_STATES)
        busy = int(conn.execute(f"SELECT COUNT(*) FROM engine_jobs WHERE state IN ({marks})", BUSY_STATES)
                   .fetchone()[0])
        row = conn.execute(
            "SELECT MAX(COALESCE(finished_at, heartbeat_at, started_at, created_at)) FROM engine_jobs"
        ).fetchone()
        return busy, (str(row[0]) if row and row[0] else None)
    except sqlite3.Error:
        return 0, None
    finally:
        conn.close()


def idle_long_enough(
    db_path: Path | str,
    moment: datetime,
    *,
    seconds: float = IDLE_SECONDS,
) -> bool:
    """Whether nothing has run for half an hour: the quiet moment ``mode = auto`` waits for (ADR 0025 §5)."""
    busy, newest = _busy_jobs(db_path)
    if busy:
        return False
    if not newest:
        return True  # a queue that never ran has nothing to interrupt
    try:
        last = datetime.fromisoformat(newest.replace(" ", "T"))
    except (AttributeError, TypeError, ValueError):
        return False
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    return (moment - last) >= timedelta(seconds=max(0.0, float(seconds)))


# --- recording what the helper did -----------------------------------------------------------------------------------

def record_result(
    db_path: Path | str,
    result: Mapping[str, Any],
    *,
    now: Any = None,
    log: Callable[..., None] | None = None,
    notify: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Record one helper result in the journal and tell the owner what came of it (ADR 0025 §5, §6).

    The journal row is kind ``UPDATE`` and code ``program_update``, its subject the update's own id, and its ``before``
    and ``after`` the commit and the version on each side. ``DONE`` is a ``DONE`` row, a rollback and a failure are
    ``FAILED`` rows with the reason the helper wrote: the Upkeep screen shows exactly what happened, and the owner can
    read it weeks later. The notification is the one the owner hears about: ``PROGRAM_UPDATED`` (info) or
    ``PROGRAM_UPDATE_FAILED`` (error). Neither write may fail the Engine, so both are guarded.
    """
    moment = _moment(now)
    from_document = result.get("from") if isinstance(result.get("from"), Mapping) else {}
    to_document = result.get("to") if isinstance(result.get("to"), Mapping) else {}
    update_id = str(result.get("id") or "")
    status = str(result.get("status") or updates.RESULT_FAILED).upper()
    done = status == updates.RESULT_DONE
    text = str(result.get("text") or result.get("reason") or "").strip()
    reason = text or (
        f"the program was updated to {to_document.get('version') or 'the new build'}"
        if done
        else f"the update to {to_document.get('version') or 'the new build'} did not finish"
    )
    before = {"version": from_document.get("version"), "commit": from_document.get("commit")}
    after = {"version": to_document.get("version"), "commit": to_document.get("commit")}
    action_id: str | None = None
    try:
        action_id = journal.record(
            Path(db_path),
            kind=journal.UPDATE,
            code=PROGRAM_UPDATE,
            subject=update_id or "program",
            reason=reason,
            decided_by=journal.BY_RULE,
            status=journal.DONE if done else journal.FAILED,
            before=before,
            after=after,
            error=None if done else (str(result.get("reason") or "") or None),
            now=moment,
        )
    except Exception as exc:  # noqa: BLE001 - a journal that cannot be written never fails the Engine
        _write(log, "UPDATE_JOURNAL_FAILED", error=redaction.sanitize_exception(exc))
    _notify(notify, db_path, result, done=done, reason=reason, moment=moment, log=log)
    return {
        "id": update_id or None,
        "status": status,
        "action_id": action_id,
        "before": before,
        "after": after,
        "text": text or None,
    }


def _notify(
    notify: Callable[..., Any] | None,
    db_path: Path | str,
    result: Mapping[str, Any],
    *,
    done: bool,
    reason: str,
    moment: datetime,
    log: Callable[..., None] | None,
) -> None:
    """One outbox row for the update: the localized text carries the version, and the payload the ids."""
    from agi_maestro import notifications

    to_document = result.get("to") if isinstance(result.get("to"), Mapping) else {}
    from_document = result.get("from") if isinstance(result.get("from"), Mapping) else {}
    version = str(to_document.get("version") or "") or None
    sender = notify or notifications.notify
    try:
        sender(
            Path(db_path),
            event=notifications.PROGRAM_UPDATED if done else notifications.PROGRAM_UPDATE_FAILED,
            project_key="_engine",
            severity=notifications.INFO if done else notifications.ERROR,
            title=(
                f"AGI Maestro was updated to {version or 'a newer build'}" if done
                else f"The update of AGI Maestro to {version or 'a newer build'} failed"
            ),
            ids={"update_id": str(result.get("id") or "")} if result.get("id") else None,
            link=None,
            payload={
                "version": version or "",
                "from_version": str(from_document.get("version") or ""),
                "reason": "" if done else str(reason or ""),
            },
            now=moment,
        )
    except Exception as exc:  # noqa: BLE001 - the journal is the record; a notification is best effort
        _write(log, "UPDATE_NOTIFY_FAILED", error=redaction.sanitize_exception(exc))


def record_finished_update(
    db_path: Path | str,
    *,
    home: Path | str | None = None,
    now: Any = None,
    log: Callable[..., None] | None = None,
    finish: Callable[..., Any] | None = None,
    notify: Callable[..., Any] | None = None,
) -> dict[str, Any] | None:
    """Read the helper's answer once and record it; ``None`` while the helper is still working.

    This is the part that runs at the Engine's start as well as in every pass: a helper that replaced the code while
    the Engine was down leaves its result in the data directory, and the new Engine is the first reader of it.
    """
    moment = _moment(now)
    home_path = Path(home) if home is not None else paths.app_home()
    try:
        result = (finish or updates.finish_update)(home_path, now=moment)
    except Exception as exc:  # noqa: BLE001 - an unreadable result must not stop the Engine
        _write(log, "UPDATE_RESULT_FAILED", error=redaction.sanitize_exception(exc))
        return None
    if result is None:
        return None
    document = record_result(Path(db_path), result, now=moment, log=log, notify=notify)
    _write(log, "UPDATE_RESULT_RECORDED", status=document["status"], update_id=document["id"])
    return document


# --- one pass --------------------------------------------------------------------------------------------------------

def check_updates(
    db_path: Path | str,
    *,
    home: Path | str | None = None,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
    log: Callable[..., None] | None = None,
    detect: Callable[..., Any] | None = None,
    finish: Callable[..., Any] | None = None,
    start: Callable[..., Any] | None = None,
    blocker_source: Callable[..., Any] | None = None,
    notify: Callable[..., Any] | None = None,
    spawn: Spawner | None = None,
    run: Runner | None = None,
    which: Callable[[str], str | None] | None = None,
    platform: str | None = None,
    to_local: Callable[[datetime], datetime] | None = None,
) -> dict[str, Any]:
    """One daily pass: the helper's result, one question to the origin, and — with ``mode = auto`` — an install.

    The order is the one a failure can survive: recording what the helper already did comes first, because it is the
    news the owner has not read yet; the question to the origin comes second and is skipped entirely with
    ``mode = off``; the installation comes last, and only when no blocker stands and the computer is quiet.

    The answer holds ``at``, ``mode``, ``finished``, ``status``, ``reason``, ``blockers``, ``started`` and ``errors``:
    the pass's own record, which is what the Engine log line and the tests read. A malformed ``[update]`` table is
    reported and read as the default; ``mode = off`` says so and asks nothing.
    """
    moment = _moment(now)
    home_path = Path(home) if home is not None else paths.app_home()
    document: dict[str, Any] = {
        "at": moment.isoformat(),
        "mode": None,
        "finished": None,
        "status": None,
        "reason": None,
        "blockers": [],
        "started": None,
        "errors": [],
    }
    finished = record_finished_update(Path(db_path), home=home_path, now=moment, log=log, finish=finish, notify=notify)
    if finished is not None:
        document["finished"] = finished
    settings, note = _settings(config)
    if note:
        document["errors"].append(note)
    document["mode"] = settings.mode
    if not settings.checks:
        document["status"] = updates.STATUS_OFF
        document["reason"] = "the [update] mode is off, so nothing was asked."
        _write(log, "UPDATE_CHECK_SKIPPED", reason=document["reason"])
        return document
    try:
        state = (detect or updates.check)(home_path, now=moment, config=config, run=run)
    except Exception as exc:  # noqa: BLE001 - a question that failed is the pass's answer, never the loop's end
        document["errors"].append(redaction.sanitize_exception(exc))
        document["status"] = updates.STATUS_ERROR
        _write(log, "UPDATE_CHECK_FAILED", error=document["errors"][-1])
        return document
    document["status"] = str(state.get("status") or "") or None
    document["reason"] = str(state.get("reason") or "") or None
    if settings.mode != updates.MODE_AUTO:
        _write(log, "UPDATE_CHECKED", mode=settings.mode, status=document["status"],
               errors=list(document["errors"]))
        return document
    if document["status"] != updates.STATUS_AVAILABLE:
        _write(log, "UPDATE_CHECKED", mode=settings.mode, status=document["status"],
               errors=list(document["errors"]))
        return document
    document["blockers"] = _install_blockers(
        home_path, db_path, state, blocker_source=blocker_source, run=run, which=which, platform=platform
    )
    if document["blockers"]:
        document["reason"] = document["blockers"][0]
        _write(log, "UPDATE_HELD", status=document["status"], blockers=list(document["blockers"]))
        return document
    if not in_maintenance_hours(moment, to_local=to_local) and not idle_long_enough(Path(db_path), moment):
        document["reason"] = "the computer is busy, and an automatic install waits for a quiet moment."
        _write(log, "UPDATE_HELD", status=document["status"], reason=document["reason"])
        return document
    document["started"] = _start_install(
        home_path, db_path, now=moment, config=config, run=run, spawn=spawn, which=which, platform=platform,
        starter=start,
    )
    _write(log, "UPDATE_STARTED" if document["started"].get("status") == updates.STATUS_STARTED else "UPDATE_HELD",
           status=document["started"].get("status"), update_id=document["started"].get("id"))
    return document


def _install_blockers(
    home: Path,
    db_path: Path | str,
    state: Mapping[str, Any],
    *,
    blocker_source: Callable[..., Any] | None,
    run: Runner | None,
    which: Callable[[str], str | None] | None,
    platform: str | None,
) -> list[str]:
    """Why an automatic install cannot start now: the program's own blockers, and the unit's (ADR 0025 §5)."""
    answers: list[str] = []
    try:
        source = updates.install_source()
        answers.extend(
            (blocker_source or updates.blockers)(
                home, Path(db_path), source, run=run, state=state, which=which
            )
        )
    except Exception as exc:  # noqa: BLE001 - a blocker list that cannot be built is why it does not start
        answers.append(f"the blockers could not be read ({redaction.sanitize_exception(exc)})")
    answers.extend(helper_blockers(home=home, which=which, platform=platform))
    return answers


def _start_install(
    home: Path,
    db_path: Path | str,
    *,
    now: datetime,
    config: Mapping[str, Any] | None,
    run: Runner | None,
    spawn: Spawner | None,
    which: Callable[[str], str | None] | None,
    platform: str | None,
    starter: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Ask ``updates.start_update`` for the installation, with the helper's own start seam."""
    if starter is not None:
        return dict(starter(
            home, db_path, spawn=spawn, now=now, config=config, run=run, which=which,
            supervised=under_service_manager(home),
        ))
    if spawn is None:
        def starter(command: Sequence[str], **kwargs: Any) -> Any:
            return helper_spawn(command, which=which, platform=platform, **kwargs)
    else:
        starter = spawn
    try:
        return dict(
            updates.start_update(
                home, db_path, spawn=starter, run=run, now=now, config=config, which=which,
                supervised=under_service_manager(home),
            )
        )
    except Exception as exc:  # noqa: BLE001 - a start that failed is a reason, and the next pass tries again
        return {"status": updates.STATUS_BLOCKED, "reason": redaction.sanitize_exception(exc),
                "blockers": [redaction.sanitize_exception(exc)]}


def _write(log: Callable[..., None] | None, event: str, **fields: Any) -> None:
    if log is None:
        return
    try:
        log(event, **fields)
    except Exception:  # noqa: BLE001 - a log that cannot be written never fails a pass
        return


# --- the Engine's checker --------------------------------------------------------------------------------------------

class UpdateChecker:
    """The Engine's daily update pass: one pass at a time, at most once a day, the first one five minutes in.

    The shape of ``cli_versions.VersionChecker`` and ``upkeep.checker.UpkeepChecker``: ``start`` is what the loop calls
    on every tick and answers ``False`` at once while a pass runs or the interval has not passed; a due pass runs in one
    daemon thread and its answer is logged and kept. ``checker`` is the pass (a test injects its own), and ``seams``
    are the keyword arguments it takes, so no test asks a real origin or starts a real helper.
    """

    def __init__(
        self,
        db_path: Path | str,
        *,
        home: Path | str | None = None,
        config: Mapping[str, Any] | None = None,
        clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        log: Callable[..., None] | None = None,
        interval: float = UPDATE_CHECK_INTERVAL_SECONDS,
        first_delay: float = UPDATE_CHECK_FIRST_DELAY_SECONDS,
        checker: Callable[..., dict[str, Any]] | None = None,
        seams: Mapping[str, Any] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.home = Path(home) if home is not None else paths.app_home()
        self.config = config
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.monotonic = monotonic or time.monotonic
        self.log = log
        self.interval = float(interval)
        self.first_delay = float(first_delay)
        self.checker = checker or check_updates
        self.seams = dict(seams or {})
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_started: float | None = None
        self._last_result: dict[str, Any] | None = None
        # The first pass is due five minutes after the Engine's own start: the start is for the recovery, the
        # schedules and the first quota read (ADR 0025 §5).
        self._first_due = self.monotonic() + max(0.0, self.first_delay)

    def running(self) -> bool:
        """Whether a pass is in flight."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def due(self) -> bool:
        """Whether a pass may start now: none runs, the first one is due, and the interval has passed since the last."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if self._last_started is None:
                return self.monotonic() >= self._first_due
            return (self.monotonic() - self._last_started) >= self.interval

    def start(self, *, force: bool = False) -> bool:
        """Start one pass in the background when one is due and none runs; answers whether it started one."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if not force:
                if self._last_started is None:
                    if self.monotonic() < self._first_due:
                        return False
                elif (self.monotonic() - self._last_started) < self.interval:
                    return False
            self._last_started = self.monotonic()
            thread = threading.Thread(target=self._run, name="engine-update-check", daemon=True)
            self._thread = thread
        thread.start()
        return True

    def _run(self) -> None:
        """One pass, in its own thread: the answer is logged and kept, and nothing here raises."""
        try:
            result = self.checker(
                self.db_path,
                home=self.home,
                config=self.config,
                now=self.clock(),
                log=self.log,
                **self.seams,
            )
        except Exception as exc:  # noqa: BLE001 - a pass that fails never stops the Engine
            note = redaction.sanitize_exception(exc)
            with self._lock:
                self._last_result = {"at": None, "mode": None, "finished": None, "status": None, "reason": None,
                                     "blockers": [], "started": None, "errors": [note]}
            _write(self.log, "UPDATE_CHECK_FAILED", error=note)
            return
        with self._lock:
            self._last_result = dict(result)
        _write(
            self.log,
            "UPDATE_CHECKED",
            mode=result.get("mode"),
            status=result.get("status"),
            finished=(result.get("finished") or {}).get("status") if isinstance(result.get("finished"), Mapping)
            else None,
            started=(result.get("started") or {}).get("status") if isinstance(result.get("started"), Mapping)
            else None,
            blockers=list(result.get("blockers") or []),
            errors=list(result.get("errors") or []),
        )

    def last_result(self) -> dict[str, Any] | None:
        """The last answer, or ``None`` when no pass has finished yet."""
        with self._lock:
            return copy.deepcopy(self._last_result)

    def wait(self, timeout: float | None = None) -> bool:
        """Wait for the running pass, if any; answers whether none is running any more."""
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def stop(self, timeout: float = JOIN_TIMEOUT_SECONDS) -> None:
        """Wait for a running pass, bounded: the thread is a daemon, so a slow one is abandoned."""
        self.wait(timeout)
