"""Starting, stopping and keeping the notification-area icon (ADR 0026 §8).

Platform-neutral, no ``ctypes``. The Engine starts the icon when it starts, replaces an icon running another build,
and follows changes to ``[tray] enabled`` within seconds without bringing back an icon the person quit.

- :data:`NO_TRAY_ENV` turns spawning off for tests and child processes without becoming a stored setting.
- :class:`TraySettings` validates ``[tray]`` in ``config.toml``; :func:`tray_enabled` never raises and answers the
  default (``True``) when the table is malformed.
- ``tray.json`` is written atomically at the tray's start and kept on exit; :func:`live_tray_state` checks pid and
  process start time the way ``runner.live_engine_state`` does.
- ``tray.stop`` asks the running tray to close and names its process: an icon obeys only a request that is meant for
  it (:func:`stop_requested`), so one that nobody read can never close the next icon.
- :func:`ensure_tray` starts or confirms the icon and never raises.
- :class:`TrayKeeper` drives :func:`ensure_tray` at the Engine's start and reacts to ``[tray] enabled`` flips on a
  daemon thread without blocking the Engine loop.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import __version__, cli_exit, osplatform, paths, redaction, updates
from agi_maestro.tray import core as tray_core

# Environment guard: when set to a non-empty value nothing is ever spawned (used by the test suite; same pattern as
# folder_picker.NO_WINDOW_ENV). Not in paths.PROGRAM_ENV_NAMES so adopt_environment leaves it in os.environ and
# paths.child_environment inherits it without turning it into a stored setting.
NO_TRAY_ENV = "AGI_MAESTRO_NO_TRAY"
ENV_ROLE = "AGI_MAESTRO_ROLE"
ROLE_ADVISOR = "advisor"

# Statuses returned by `ensure_tray`.
STATUS_STARTED = "STARTED"
STATUS_RUNNING = "RUNNING"
STATUS_OFF = "OFF"
STATUS_UNSUPPORTED = "UNSUPPORTED"
STATUS_REFUSED = "REFUSED"
STATUS_FAILED = "FAILED"

# How long a new icon may take to report itself. The Engine starts it at login, when every other program starts too.
ENSURE_TIMEOUT_SECONDS = 30.0
ENSURE_POLL_SECONDS = 0.1
STOP_TIMEOUT_SECONDS = 10.0
STOP_POLL_SECONDS = 0.1
# How often a stop looks for the state of an icon that already holds the lock before it calls it an older version.
STATE_POLLS = 10
DEFAULT_KEEPER_INTERVAL = 10.0
KEEPER_JOIN_TIMEOUT_SECONDS = 5.0

_KEYS = ("enabled",)


class TrayConfigError(ValueError):
    """The ``[tray]`` table of config.toml is malformed."""


@dataclass(frozen=True)
class TraySettings:
    """The ``[tray]`` table of config.toml: one switch, ``enabled``, on by default (ADR 0026 §8).

    Unknown keys and wrong types are errors, like ``[repair]`` and ``[upkeep]``.
    """

    enabled: bool = True

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> "TraySettings":
        """Read ``[tray]``. An unknown key, a wrong type or a table that is not a table raises."""
        table = (config or {}).get("tray", {})
        if not isinstance(table, Mapping):
            raise TrayConfigError("[tray] must be a table.")
        unknown = set(table) - set(_KEYS)
        if unknown:
            raise TrayConfigError(f"Unknown [tray] keys: {sorted(unknown)}.")
        enabled = table.get("enabled", True)
        if not isinstance(enabled, bool):
            raise TrayConfigError(f"tray.enabled must be true or false, not {enabled!r}.")
        return cls(enabled=enabled)


def tray_enabled(config: Mapping[str, Any] | None = None) -> bool:
    """``[tray] enabled``, default ``True``. Never raises: a malformed table answers the default."""
    try:
        loaded = paths.load_config(paths.config_path()) if config is None else config
        return TraySettings.from_config(loaded).enabled
    except Exception:  # noqa: BLE001 - a broken config never stops the Engine or crashes tray launch
        return True


# --- tray.json -------------------------------------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def read_tray_state(home: Path | str) -> dict[str, Any] | None:
    """The parsed ``tray.json``, or ``None`` when it is missing or unreadable."""
    try:
        info = json.loads(paths.tray_state_path(Path(home)).read_text(encoding="utf-8"))
    except (OSError, ValueError):  # a missing file, one that is not UTF-8 and one that is not JSON
        return None
    return info if isinstance(info, dict) else None


def write_tray_state(
    home: Path | str,
    *,
    build: str | None = None,
    clock: Callable[[], datetime] | None = None,
) -> Path:
    """Write ``tray.json`` atomically, readable by the user only. It is not deleted at exit."""
    now = (clock or _utcnow)().astimezone(timezone.utc).isoformat(timespec="seconds")
    info = {
        "pid": os.getpid(),
        "process_start": osplatform.process_start(os.getpid()),
        "build": updates.build_id() if build is None else build,
        "version": __version__,
        "started_at": now,
    }
    target = paths.tray_state_path(Path(home))
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(info, handle, ensure_ascii=False, sort_keys=True)
        osplatform.restrict_to_user(tmp)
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


def live_tray_state(home: Path | str) -> dict[str, Any] | None:
    """``tray.json`` when it names a process that is still the one it recorded, else ``None``.

    Checks pid and ``osplatform.process_start`` the exact way ``runner.live_engine_state`` does.
    """
    info = read_tray_state(home)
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


# --- lock and stop file ----------------------------------------------------------------------------------------------

def _tray_lock_held(home: Path | str) -> bool:
    """Whether a process holds ``locks/tray.lock`` right now."""
    path = paths.tray_lock_path(Path(home))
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
        # A file system that cannot lock (some network shares): the process ``tray.json`` names is the only witness.
        return live_tray_state(home) is not None
    finally:
        handle.close()


def remove_stop_file(home: Path | str) -> None:
    """Delete ``tray.stop`` if it exists."""
    try:
        paths.tray_stop_path(Path(home)).unlink()
    except OSError:
        pass


def stop_requested(home: Path | str, *, pid: int | None = None) -> bool:
    """Whether ``tray.stop`` asks this icon to close; the request is taken away either way.

    A request names the process it is for. Only one icon runs at a time, so one that names another process was meant
    for an icon that is gone.
    """
    try:
        wanted = paths.tray_stop_path(Path(home)).read_text(encoding="utf-8").strip()
    except (OSError, ValueError):
        return False
    remove_stop_file(home)
    return wanted == str(os.getpid() if pid is None else pid)


def stop_tray(
    home: Path | str,
    *,
    wait: bool = True,
    timeout: float = STOP_TIMEOUT_SECONDS,
    clock: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
    lock_held: Callable[[Path], bool] | None = None,
) -> dict[str, Any]:
    """Ask a running tray icon to close via ``tray.stop`` (ADR 0026 §8).

    Writes ``tray.stop``, with the process it is for, only when a tray holds ``locks/tray.lock``. With ``wait=True``,
    waits until the lock is free and removes a request nobody read. An icon that holds the lock and does not say which
    process it is (an older version, which reads no request) is left alone: ``stopped`` is then ``False``.
    """
    home_path = Path(home)
    clock = clock or _utcnow
    sleep = sleep or time.sleep
    is_held = lock_held or _tray_lock_held
    stop_path = paths.tray_stop_path(home_path)
    result: dict[str, Any] = {
        "stop_file": str(stop_path),
        "running": False,
        "stopped": True,
        "waited_seconds": 0.0,
    }
    if not is_held(home_path):
        # Nothing holds the lock: remove any stale request so the next icon never sees it.
        remove_stop_file(home_path)
        return result
    result["running"] = True
    result["stopped"] = False
    live = live_tray_state(home_path)
    for _ in range(STATE_POLLS):
        # An icon that has just started takes its lock a moment before it writes its state.
        if live is not None:
            break
        sleep(STOP_POLL_SECONDS)
        live = live_tray_state(home_path)
    pid = _as_pid((live or {}).get("pid"))
    if pid is None:
        return result
    stop_path.parent.mkdir(parents=True, exist_ok=True)
    stop_path.write_text(str(pid), encoding="utf-8")
    if not wait:
        return result
    started = clock()
    deadline = started + timedelta(seconds=float(timeout))
    max_polls = int(float(timeout) / STOP_POLL_SECONDS) + 1
    polls = 0
    try:
        while polls < max_polls and clock() < deadline:
            if not is_held(home_path):
                result["stopped"] = True
                break
            sleep(STOP_POLL_SECONDS)
            polls += 1
        if not result["stopped"] and not is_held(home_path):
            result["stopped"] = True
    finally:
        # Always remove a request nobody consumed: a stale tray.stop must never close the next icon.
        remove_stop_file(home_path)
    result["waited_seconds"] = round((clock() - started).total_seconds(), 3)
    return result


# --- spawning and ensuring -------------------------------------------------------------------------------------------

def _spawn_tray(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> Any:
    """Start the tray process detached, like ``runner._spawn_engine``."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "ab") as log:
        return osplatform.spawn_detached(command, env=env, stdout=log, log_path=log_path, app_home=home, cwd=home)


def _spawn_exit_code(proc: Any) -> int | None:
    if str(getattr(proc, "mode", "") or "") == "wmi":
        return None
    poll = getattr(proc, "poll", None)
    if not callable(poll):
        return None
    return poll()


def _result(status: str, *, pid: int | None = None, reason: str | None = None) -> dict[str, Any]:
    return {"status": status, "pid": pid, "reason": reason}


def ensure_tray(
    home: Path | str,
    *,
    db_path: Path | str | None = None,
    force: bool = False,
    spawn: Callable[..., Any] | None = None,
    build: Callable[[], str | None] | None = None,
    supported: Callable[[], bool] | None = None,
    enabled: Callable[[], bool] | bool | None = None,
    clock: Callable[[], datetime] | None = None,
    sleep: Callable[[float], None] | None = None,
    lock_held: Callable[[Path], bool] | None = None,
    stop: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Start or confirm the notification-area icon for ``home`` (ADR 0026 §8). Never raises.

    ``force=True`` ignores ``[tray] enabled = false`` (a person typed ``agimaestro tray``), never the advisor role,
    unsupported platform, or :data:`NO_TRAY_ENV`.
    """
    try:
        return _ensure_tray_inner(
            Path(home),
            db_path=Path(db_path) if db_path is not None else None,
            force=bool(force),
            spawn=spawn,
            build=build,
            supported=supported,
            enabled=enabled,
            clock=clock or _utcnow,
            sleep=sleep or time.sleep,
            lock_held=lock_held or _tray_lock_held,
            stop=stop,
        )
    except Exception as exc:  # noqa: BLE001 - ensure_tray never raises
        return _result(STATUS_FAILED, reason=redaction.sanitize_exception(exc))


def _ensure_tray_inner(
    home_path: Path,
    *,
    db_path: Path | None,
    force: bool,
    spawn: Callable[..., Any] | None,
    build: Callable[[], str | None] | None,
    supported: Callable[[], bool] | None,
    enabled: Callable[[], bool] | bool | None,
    clock: Callable[[], datetime],
    sleep: Callable[[float], None],
    lock_held: Callable[[Path], bool],
    stop: Callable[..., dict[str, Any]] | None,
) -> dict[str, Any]:
    if os.environ.get(ENV_ROLE, "").strip().lower() == ROLE_ADVISOR:
        return _result(
            STATUS_REFUSED,
            reason=(
                f"The tray icon is a desktop UI; it refuses to run under the advisor ({ENV_ROLE}={ROLE_ADVISOR})."
            ),
        )
    if not (supported or tray_core.tray_supported)():
        return _result(
            STATUS_UNSUPPORTED,
            reason=(
                "The tray icon is unsupported on this platform: it needs the Windows notification area "
                "(Shell_NotifyIconW). Linux needs AppIndicator over D-Bus and macOS needs AppKit, which a "
                "zero-dependency package cannot reach (ADR 0022 §1). Nothing was installed."
            ),
        )
    if os.environ.get(NO_TRAY_ENV):
        return _result(STATUS_OFF, reason=f"{NO_TRAY_ENV} is set.")
    if not force:
        is_enabled = enabled() if callable(enabled) else (tray_enabled() if enabled is None else bool(enabled))
        if not is_enabled:
            return _result(STATUS_OFF, reason="[tray] enabled is false.")

    current_build = (build or updates.build_id)()
    if lock_held(home_path):
        live = live_tray_state(home_path)
        if live is None:
            # A lock held by a tray without a live tray.json (an older version): leave it untouched.
            return _result(STATUS_RUNNING)
        running_build = live.get("build")
        same_build = (
            current_build is None
            or running_build is None
            or str(running_build) == str(current_build)
        )
        if same_build and not paths.tray_stop_path(home_path).exists():
            return _result(STATUS_RUNNING, pid=_as_pid(live.get("pid")))
        # An icon of another build, or one that was already asked to close: wait until it is gone, then start a new one.
        stopper = stop or (lambda h, **kw: stop_tray(h, lock_held=lock_held, **kw))
        stopped = stopper(home_path, wait=True, clock=clock, sleep=sleep)
        if not stopped.get("stopped"):
            return _result(
                STATUS_FAILED,
                pid=_as_pid(live.get("pid")),
                reason="The older tray icon did not exit within the timeout.",
            )

    log_path = paths.engine_logs_dir(home_path) / (
        f"tray-stdout-{clock().astimezone(timezone.utc).strftime('%Y-%m-%d')}.log"
    )
    # The state of an earlier icon stays on disk, and its process may still be on its way out: only a new one counts.
    earlier = read_tray_state(home_path)
    command = paths.cli_command("tray", "--run")
    env = paths.child_environment(home=home_path, db=db_path)
    proc = (spawn or _spawn_tray)(command, env=env, log_path=log_path, home=home_path)

    deadline = clock() + timedelta(seconds=ENSURE_TIMEOUT_SECONDS)
    max_polls = int(ENSURE_TIMEOUT_SECONDS / ENSURE_POLL_SECONDS) + 1
    refused = False
    polls = 0
    while polls < max_polls and clock() < deadline:
        live = live_tray_state(home_path)
        if live is not None and live != earlier:
            return _result(
                STATUS_RUNNING if refused else STATUS_STARTED,
                pid=_as_pid(live.get("pid")),
            )
        if proc is not None:
            code = _spawn_exit_code(proc)
            if code is not None:
                if code == cli_exit.REFUSED:
                    refused = True
                else:
                    return _result(STATUS_FAILED, reason=str(log_path))
        sleep(ENSURE_POLL_SECONDS)
        polls += 1
    live = live_tray_state(home_path)
    if live is not None and live != earlier:
        return _result(
            STATUS_RUNNING if refused else STATUS_STARTED,
            pid=_as_pid(live.get("pid")),
        )
    return _result(STATUS_FAILED, reason=str(log_path))


def _as_pid(value: Any) -> int | None:
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


# --- the Engine's TrayKeeper -----------------------------------------------------------------------------------------

class TrayKeeper:
    """Keeps the tray icon in step with the Engine's start and ``[tray] enabled`` flips (ADR 0026 §8).

    - :meth:`start` runs once at the Engine's start on a daemon thread and logs one ``TRAY_ICON`` event.
    - :meth:`tick` runs on every loop pass, reads ``[tray] enabled`` from the config file at most every ``interval``
      seconds, and acts only when the value flipped since the last read (on -> ``ensure``, off -> ``stop``). An icon
      the person quit is therefore never brought back by a tick.
    - Where the platform has no tray, both do nothing and log nothing.
    """

    def __init__(
        self,
        home: Path | str,
        *,
        db_path: Path | str | None = None,
        log: Callable[..., Any] | None = None,
        monotonic: Callable[[], float] | None = None,
        interval: float = DEFAULT_KEEPER_INTERVAL,
        ensure: Callable[..., dict[str, Any]] = ensure_tray,
        stop: Callable[..., dict[str, Any]] = stop_tray,
        enabled: Callable[[], bool] | None = None,
        supported: Callable[[], bool] | None = None,
    ) -> None:
        self._home = Path(home)
        self._db_path = Path(db_path) if db_path is not None else None
        self._log = log
        self._monotonic = monotonic or time.monotonic
        self._interval = float(interval)
        self._ensure = ensure
        self._stop = stop
        self._enabled = enabled or tray_enabled
        self._supported = supported or tray_core.tray_supported
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_check: float | None = None
        self._last_enabled: bool | None = None

    def _is_supported(self) -> bool:
        try:
            return bool(self._supported())
        except Exception:  # noqa: BLE001
            return False

    def _read_enabled(self) -> bool:
        try:
            return bool(self._enabled())
        except Exception:  # noqa: BLE001
            return True

    def _emit(self, status: str, reason: str | None = None) -> None:
        if self._log is None:
            return
        try:
            self._log("TRAY_ICON", status=status, reason=reason)
        except Exception:  # noqa: BLE001
            pass

    def _launch(self, target: Callable[[], None]) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            thread = threading.Thread(target=target, name="agi-maestro-tray-keeper", daemon=True)
            self._thread = thread
            thread.start()
            return True

    def _run_ensure(self) -> None:
        try:
            outcome = self._ensure(self._home, db_path=self._db_path)
            status = str((outcome or {}).get("status") or STATUS_FAILED)
            reason = (outcome or {}).get("reason")
            self._emit(status, str(reason) if reason is not None else None)
        except Exception as exc:  # noqa: BLE001
            self._emit(STATUS_FAILED, redaction.sanitize_exception(exc))

    def _run_stop(self) -> None:
        try:
            outcome = self._stop(self._home, wait=True)
            stopped = bool((outcome or {}).get("stopped", True))
            running = bool((outcome or {}).get("running", False))
            status = "STOPPED" if (running and stopped) else ("OFF" if not running else STATUS_FAILED)
            reason = None if stopped else "The tray icon did not exit within the timeout."
            self._emit(status, reason)
        except Exception as exc:  # noqa: BLE001
            self._emit(STATUS_FAILED, redaction.sanitize_exception(exc))

    def start(self) -> bool:
        """Called once at the Engine's start: ensure the icon on a daemon thread and log ``TRAY_ICON``."""
        if not self._is_supported():
            return False
        try:
            self._last_check = self._monotonic()
            self._last_enabled = self._read_enabled()
            return self._launch(self._run_ensure)
        except Exception:  # noqa: BLE001 - never raises into the Engine
            return False

    def tick(self) -> bool:
        """Called on every pass of the Engine's loop: react only when ``[tray] enabled`` flipped."""
        if not self._is_supported():
            return False
        try:
            now = self._monotonic()
            if self._last_check is not None and (now - self._last_check) < self._interval:
                return False
            self._last_check = now
            current = self._read_enabled()
            if self._last_enabled is None:
                self._last_enabled = current
                return False
            if current == self._last_enabled:
                return False
            target = self._run_ensure if current else self._run_stop
            if self._launch(target):
                self._last_enabled = current
                return True
            return False
        except Exception:  # noqa: BLE001 - never raises into the Engine
            return False

    def stop(self, timeout: float = KEEPER_JOIN_TIMEOUT_SECONDS) -> None:
        """Wait briefly for any in-flight keeper thread on Engine exit."""
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=float(timeout))
