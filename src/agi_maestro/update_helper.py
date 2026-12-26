"""The update helper: one standalone script that installs the new code while the program is stopped (ADR 0025 §5).

It is started detached by :func:`agi_maestro.updates.start_update` with the *base* interpreter (``-I``) and a copy of
this file in the data directory, because the program it replaces is the program it was installed from: a helper that
imported ``agi_maestro`` while ``pip``/``uv``/``git`` rewrote ``site-packages`` or the checkout would run half of two
versions. So this file uses the standard library only and never imports the package.

The plan (``<home>/update/plan-<id>.json``, written by ``updates.start_update``) carries every command and every path,
and this script runs them in the order the owner's data can survive:

1. **Take the lock** (``locks/update.lock``), retrying briefly: the starter holds it while it writes the plan and
   starts this process.
2. **Ask the Engine to stop** through the existing ``engine.stop`` file, and wait until ``engine.json`` is gone or its
   process ended. A timeout ends the update as FAILED *before anything is changed*: an Engine that will not stop is a
   reason to keep the old code, not to install over a running database. The icon next to the clock (``tray.json``) is
   asked to close as well: it runs from the files that are about to be replaced, and Windows does not let a program
   be replaced while it runs. An icon that stays is logged and never stops an update. The new Engine brings its own
   icon; where no Engine was running, the icon that was closed is shown again.
3. **Install** the plan's steps for the kind of install (``uv tool upgrade``, ``pipx upgrade``, ``pip install``,
   ``git fetch`` + ``git merge --ff-only``).
4. **Start the Engine again** with the plan's command and wait until ``engine.json`` shows a live Engine of the new
   build (120 s). On a machine where no Engine was running, nothing is started: the new code is checked with
   ``--help``, an import and ``integrity-check`` instead, and the machine is left as it was found.
5. **DONE**, written atomically.

On any failure after the install began, the old code is installed again (the exact previous commit), the database
backup is restored **only when the schema version changed** (the newer file is kept beside the restored one), the
Engine is started again, and the result is ``ROLLED_BACK`` with the reason. ``git reset --keep`` is used and never
``--hard``: work the owner had uncommitted stays where it was, and a checkout that cannot be rolled back cleanly is
reported rather than forced.

Every step is written to ``<home>/update/result-<id>.json`` (atomically, so a reader never sees half a document) and
to ``<home>/update/update-<id>.log`` (one line per step, scrubbed of credentials). The result is what
:func:`agi_maestro.updates.finish_update` reads once the process is gone.

Everything is injectable — ``run``, ``popen``, ``sleep``, ``now`` and ``alive`` — so a test runs the whole flow,
including a failure at each step and both rollback shapes, without starting an installer, an Engine or a network
request.
"""

from __future__ import annotations

import json
import locale
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

DONE = "DONE"
ROLLED_BACK = "ROLLED_BACK"
FAILED = "FAILED"
RUNNING = "RUNNING"

POLL_SECONDS = 0.5
LOCK_WAIT_SECONDS = 20.0
LOCK_RETRY_SECONDS = 0.2
DEFAULT_STOP_TIMEOUT = 60.0
# The icon looks for its stop request every three seconds.
ICON_STOP_TIMEOUT = 15.0
DEFAULT_START_TIMEOUT = 120.0
DEFAULT_INSTALL_TIMEOUT = 900.0
# How much longer an Engine is waited for after its start command ended with an error: a slow computer's Engine may
# still come up, and one whose code cannot even be read never will.
START_FAILED_GRACE_SECONDS = 15.0
TAIL_CHARS = 400

_STILL_ACTIVE = 259  # Windows GetExitCodeProcess: the process has not exited
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class HelperError(RuntimeError):
    """A step of the update failed; the message is what the owner is shown."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def _scrub(value: Any, *, limit: int = TAIL_CHARS) -> str:
    """A short, secret-free text for a reason or a log line.

    This file cannot import the program's own redaction, so it does the part that matters for a command's output: a
    credential inside a URL is removed, and a token-shaped ``key=value`` is masked. The limit keeps a log readable.
    """
    import re

    text = " ".join(str(value or "").split())
    text = re.sub(r"(?i)\b([a-z][a-z0-9+.\-]*)://[^/\s@]+@", r"\1://", text)
    text = re.sub(r"(?i)\b((?:token|secret|password|api[_-]?key|apikey|auth)=\S+)", r"<REDACTED>", text)
    return text[:limit]


def _write_json_atomic(target: Path, document: Mapping[str, Any]) -> None:
    """Write JSON atomically: a temporary file next to the target, then ``os.replace``."""
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(dict(document), handle, ensure_ascii=False, sort_keys=True, indent=2, default=str)
        handle.write("\n")
    for attempt in range(5):
        try:
            os.replace(tmp, target)
            return
        except PermissionError:
            if attempt == 4:
                tmp.unlink(missing_ok=True)
                raise
            time.sleep(0.05)


def _read_json(target: Path | str) -> dict[str, Any]:
    """The parsed document, or ``{}`` when it is missing, unreadable or not an object."""
    try:
        raw = Path(target).read_text(encoding="utf-8")
    except (OSError, ValueError):
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _windows_alive(pid: int) -> bool:
    """Whether a process is running, on Windows, without ever touching it (``os.kill`` would terminate it)."""
    try:  # pragma: no cover - Windows only
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return int(code.value) == _STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001 - an unreadable process is not a reason to crash the helper
        return False


def process_alive(pid: int) -> bool:
    """Whether a process with this pid is running.

    On POSIX ``os.kill(pid, 0)`` only asks; on Windows the same call would end the process, so the API is asked
    instead. A process this user may not signal counts as running: it exists.
    """
    try:
        number = int(pid)
    except (TypeError, ValueError):
        return False
    if number <= 0:
        return False
    if os.name == "nt":
        return _windows_alive(number)
    try:
        os.kill(number, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


class Log:
    """``<home>/update/update-<id>.log``: one line per step, appended, never raising."""

    def __init__(self, path: Path | str, *, now: Callable[[], datetime] = _now) -> None:
        self.path = Path(path)
        self.now = now

    def write(self, text: str) -> None:
        line = f"{_iso(self.now())} {_scrub(text, limit=2000)}"
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass
        try:
            print(line)
        except (OSError, ValueError):
            pass


def _default_run(
    command: Sequence[str],
    *,
    cwd: Path | str | None = None,
    timeout: float = DEFAULT_INSTALL_TIMEOUT,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess:
    """One command, captured, without a window and without a terminal."""
    creationflags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
    kwargs = {"creationflags": creationflags} if creationflags else {}
    completed = subprocess.run(
        list(command),
        cwd=None if cwd is None else str(cwd),
        env=None if env is None else dict(env),
        capture_output=True,
        timeout=timeout,
        stdin=subprocess.DEVNULL,
        **kwargs,
    )
    return subprocess.CompletedProcess(
        completed.args, completed.returncode, stdout=_decoded(completed.stdout), stderr=_decoded(completed.stderr)
    )


def _decoded(raw: bytes | None) -> str:
    """What a command printed: UTF-8, or the system's own code page for a message Windows wrote in its language."""
    data = raw or b""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode(locale.getencoding() or "utf-8", errors="replace")


def _default_popen(
    command: Sequence[str],
    *,
    cwd: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    stdout: Any = None,
) -> Any:
    """Start a detached process that outlives this helper (the Engine), without a window."""
    if os.name == "nt":  # pragma: no cover - Windows only
        flags = 0x00000008 | 0x00000200 | 0x08000000  # DETACHED_PROCESS | NEW_PROCESS_GROUP | NO_WINDOW
        return subprocess.Popen(
            list(command),
            cwd=None if cwd is None else str(cwd),
            env=None if env is None else dict(env),
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=subprocess.STDOUT,
            creationflags=flags,
        )
    return subprocess.Popen(
        list(command),
        cwd=None if cwd is None else str(cwd),
        env=None if env is None else dict(env),
        stdin=subprocess.DEVNULL,
        stdout=stdout,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )


def _lock_handle(handle: Any) -> bool:
    """Take the OS lock on an open file without waiting; ``False`` when somebody else holds it."""
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock_handle(handle: Any) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def schema_version(db_path: Path | str) -> int | None:
    """The database's ``user_version``, read without writing anything, or ``None`` when it cannot be read."""
    path = Path(db_path)
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return None
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    except (sqlite3.Error, TypeError, ValueError):
        return None
    finally:
        conn.close()


class UpdateHelper:
    """One update, run from its plan: stop, install, start, verify, or roll back.

    The plan is the document ``updates.start_update`` wrote. ``run``, ``popen``, ``sleep``, ``now``, ``alive`` and
    ``lock_wait`` are the seams: a test replaces all of them, and the whole flow — including a failure at every step
    and both shapes of rollback — runs in a temporary directory without a real installer, Engine or network.
    """

    def __init__(
        self,
        plan: Mapping[str, Any],
        *,
        run: Callable[..., Any] | None = None,
        popen: Callable[..., Any] | None = None,
        sleep: Callable[[float], None] | None = None,
        now: Callable[[], datetime] | None = None,
        alive: Callable[[int], bool] | None = None,
        lock_wait: float = LOCK_WAIT_SECONDS,
        log: Log | None = None,
    ) -> None:
        self.plan = dict(plan)
        self.run = run or _default_run
        self.popen = popen or _default_popen
        self.sleep = sleep or time.sleep
        self.now = now or _now
        self.alive = alive or process_alive
        self.lock_wait = float(lock_wait)
        self.log = log or Log(str(self.plan.get("log_path") or os.devnull), now=self.now)
        self._lock_handle: Any = None
        self.install_began = False
        self.icon_closed = False
        self.steps: list[dict[str, Any]] = []

    # -- paths and the plan's own values ---------------------------------------------------------------

    @property
    def id(self) -> str:
        return str(self.plan.get("id") or "update")

    @property
    def home(self) -> Path:
        return Path(str(self.plan.get("home") or "."))

    @property
    def db(self) -> Path:
        return Path(str(self.plan.get("db") or ""))

    @property
    def engine_state_path(self) -> Path:
        return Path(str(self.plan.get("engine_state") or self.home / "engine.json"))

    @property
    def stop_file(self) -> Path:
        return Path(str(self.plan.get("stop_file") or self.home / "engine.stop"))

    @property
    def result_path(self) -> Path:
        return Path(str(self.plan.get("result_path") or self.home / "update" / f"result-{self.id}.json"))

    @property
    def lock_path(self) -> Path:
        return Path(str(self.plan.get("lock_path") or self.home / "locks" / "update.lock"))

    def timeout(self, name: str, default: float) -> float:
        """One of the plan's timeouts, or its default."""
        values = self.plan.get("timeouts") if isinstance(self.plan.get("timeouts"), Mapping) else {}
        try:
            return float(values.get(name, default))  # type: ignore[union-attr]
        except (TypeError, ValueError):
            return default

    def environment(self) -> dict[str, str]:
        """The environment a child gets: this process's, plus the variables the plan names."""
        env = dict(os.environ)
        extra = self.plan.get("env") if isinstance(self.plan.get("env"), Mapping) else {}
        for key, value in (extra or {}).items():
            env[str(key)] = str(value)
        return env

    # -- the engine -----------------------------------------------------------------------------------

    def engine_info(self) -> dict[str, Any] | None:
        """``engine.json`` when it names a running process, else ``None``."""
        info = _read_json(self.engine_state_path)
        if not info:
            return None
        try:
            pid = int(info.get("pid") or 0)
        except (TypeError, ValueError):
            return None
        return info if self.alive(pid) else None

    def _wait_gone(self, *, timeout: float, what: str) -> None:
        deadline = self.now() + timedelta(seconds=max(0.0, timeout))
        while self.engine_info() is not None:
            if self.now() >= deadline:
                raise HelperError(f"{what} did not stop within {timeout:g} s; nothing was changed.")
            self.sleep(POLL_SECONDS)

    def _stop_engine(self, offset: str) -> None:
        """Write the stop file the Engine already watches, then wait for it to go away."""
        timeout = self.timeout("stop", DEFAULT_STOP_TIMEOUT)
        try:
            self.stop_file.parent.mkdir(parents=True, exist_ok=True)
            self.stop_file.write_text(_iso(self.now()), encoding="utf-8")
        except OSError as exc:
            raise HelperError(f"the Engine could not be asked to stop: {_scrub(exc)}") from exc
        self.log.write(f"{offset}: asked the Engine to stop")
        try:
            self._wait_gone(timeout=timeout, what="the Engine")
        except HelperError:
            # The update is given up, so the request is withdrawn: an Engine that reads it later would stop, and
            # nothing would start it again.
            try:
                self.stop_file.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        self.log.write(f"{offset}: the Engine is gone")

    def _close_icon(self) -> None:
        """Ask the notification-area icon to close and wait a moment. It decides nothing about the update."""
        if not self._icon_open():
            return
        request = self.home / "tray.stop"
        try:
            # The request names the icon it is for, so one that nobody reads cannot close a later icon.
            request.write_text(str(_read_json(self.home / "tray.json").get("pid") or ""), encoding="utf-8")
            deadline = self.now() + timedelta(seconds=ICON_STOP_TIMEOUT)
            while self._icon_open() and self.now() < deadline:
                self.sleep(POLL_SECONDS)
            request.unlink(missing_ok=True)
        except OSError as exc:
            self.log.write(f"stop: the icon could not be asked to close: {_scrub(exc)}")
            return
        self.icon_closed = not self._icon_open()
        self.log.write("stop: the icon is closed" if self.icon_closed else "stop: the icon is still open")

    def _icon_open(self) -> bool:
        """Whether an icon runs: it holds ``locks/tray.lock`` for as long as it lives."""
        path = self.home / "locks" / "tray.lock"
        if not path.exists():
            return False
        try:
            with open(path, "a+b") as handle:
                if not _lock_handle(handle):
                    return True
                _unlock_handle(handle)
        except OSError:
            pass
        return False

    def _show_icon_again(self) -> None:
        """Bring back the icon this update closed. An Engine does that itself, so this is for one that stays stopped."""
        step = self.plan.get("icon") if isinstance(self.plan.get("icon"), Mapping) else {}
        command = [str(part) for part in (step or {}).get("command") or []]
        if not self.icon_closed or not command:
            return
        self.icon_closed = False
        try:
            with open(os.devnull, "ab") as nowhere:
                self.popen(command, cwd=step.get("cwd"), env=self.environment(), stdout=nowhere)
        except OSError as exc:
            self.log.write(f"the icon could not be shown again: {_scrub(exc)}")

    def _start_engine(self) -> None:
        """Start the Engine with the plan's command, detached, its output in the helper's log."""
        step = self.plan.get("start") if isinstance(self.plan.get("start"), Mapping) else {}
        command = list(step.get("command") or [])
        if not command:
            raise HelperError("the plan names no command to start the Engine.")
        self.log.write(f"start: {' '.join(command)}")
        handle = None
        try:
            handle = open(str(self.plan.get("log_path") or os.devnull), "ab")
            self.start_process = self.popen(command, cwd=step.get("cwd"), env=self.environment(), stdout=handle)
        except OSError as exc:
            raise HelperError(f"the Engine could not be started: {_scrub(exc)}") from exc
        finally:
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass

    def _is_new_build(self, info: Mapping[str, Any], before: Mapping[str, Any] | None) -> bool:
        """Whether this ``engine.json`` is the new build: a different process, and the new version when it differs."""
        if not info:
            return False
        if before is not None and str(info.get("pid")) == str(before.get("pid")):
            return False
        to_version = str((self.plan.get("to") or {}).get("version") or "")
        from_version = str((self.plan.get("from") or {}).get("version") or "")
        if to_version and to_version != from_version:
            return str(info.get("version") or "") == to_version
        # The same version number (a checkout, or a development build): the process identity is the evidence.
        return True

    def _is_previous_build(self, info: Mapping[str, Any]) -> bool:
        """Whether this ``engine.json`` is the build the rollback put back."""
        to_version = str((self.plan.get("to") or {}).get("version") or "")
        from_version = str((self.plan.get("from") or {}).get("version") or "")
        if from_version and from_version != to_version:
            return str(info.get("version") or "") == from_version
        # The same version number (a checkout, or a development build): any live Engine is the evidence.
        return True

    def _await_engine(
        self,
        matches: Callable[[Mapping[str, Any]], bool],
        *,
        timeout: float,
        what: str,
    ) -> None:
        deadline = self.now() + timedelta(seconds=max(0.0, timeout))
        refused: int | None = None
        while True:
            info = self.engine_info()
            if info is not None and matches(info):
                return
            if refused is None:
                refused = self._start_refusal()
                if refused is not None:
                    self.log.write(f"start: the start command ended with exit {refused}")
                    deadline = min(deadline, self.now() + timedelta(seconds=START_FAILED_GRACE_SECONDS))
            if self.now() >= deadline:
                if refused is not None:
                    raise HelperError(f"{what} did not start (its start command ended with exit {refused}).")
                raise HelperError(f"{what} did not answer within {timeout:g} s.")
            self.sleep(POLL_SECONDS)

    def _start_refusal(self) -> int | None:
        """The start command's exit code when it ended with an error, else ``None`` (it runs, or it went well)."""
        poll = getattr(getattr(self, "start_process", None), "poll", None)
        try:
            code = poll() if callable(poll) else None
        except OSError:
            return None
        return int(code) if isinstance(code, int) and code != 0 else None

    # -- running the plan's steps ----------------------------------------------------------------------

    def _run_step(self, step: Mapping[str, Any], *, offset: str) -> dict[str, Any]:
        """Run one command of the plan and record it; raises :class:`HelperError` when it fails."""
        command = [str(part) for part in (step.get("command") or [])]
        if not command:
            raise HelperError(f"the plan has an empty {offset} command.")
        timeout = float(step.get("timeout") or self.timeout(offset, DEFAULT_INSTALL_TIMEOUT))
        cwd = step.get("cwd")
        self.log.write(f"{offset}: {' '.join(command)}")
        record: dict[str, Any] = {"offset": offset, "command": command, "cwd": cwd, "returncode": None}
        try:
            completed = self.run(command, cwd=cwd, timeout=timeout, env=self.environment())
        except subprocess.TimeoutExpired as exc:
            record["returncode"] = "timeout"
            self.steps.append(record)
            raise HelperError(f"{offset} timed out after {timeout:g} s: {_scrub(exc)}") from exc
        except (OSError, ValueError) as exc:
            record["returncode"] = "not-started"
            self.steps.append(record)
            raise HelperError(f"{offset} could not be started: {_scrub(exc)}") from exc
        try:
            code = int(getattr(completed, "returncode", 1))
        except (TypeError, ValueError):
            code = 1  # an exit code that cannot be read is a failure, never a success
        record["returncode"] = code
        output = _scrub(" ".join(part for part in (
            str(getattr(completed, "stdout", "") or "").strip(),
            str(getattr(completed, "stderr", "") or "").strip()) if part))
        if output:
            record["output"] = output
            self.log.write(f"{offset}: {output}")
        self.steps.append(record)
        if code != 0:
            raise HelperError(f"{offset} failed ({command[0]} exited {code})"
                              + (f": {output}" if output else "."))
        return record

    def _install(self) -> None:
        steps = [step for step in (self.plan.get("install") or []) if isinstance(step, Mapping)]
        if not steps:
            raise HelperError("the plan has no commands to install the new code.")
        self.install_began = True
        for step in steps:
            self._run_step(step, offset="install")
        self.log.write("install: done")

    def _verify(self) -> None:
        steps = [step for step in (self.plan.get("verify") or []) if isinstance(step, Mapping)]
        if not steps:
            raise HelperError("the plan has no commands to check the new code.")
        for step in steps:
            self._run_step(step, offset="verify")
        self.log.write("verify: done")

    # -- the rollback ----------------------------------------------------------------------------------

    def _restore_database(self) -> dict[str, Any]:
        """Put the backup back, but only when the schema version changed; keep the newer file beside it."""
        backup = self.plan.get("backup") if isinstance(self.plan.get("backup"), Mapping) else {}
        path = Path(str((backup or {}).get("path") or ""))
        recorded = self.plan.get("schema_version")
        if not str(path) or not path.is_file():
            return {"restored": False, "reason": "the update took no database backup."}
        current = schema_version(self.db)
        if current is None:
            return {"restored": False, "reason": "the database cannot be read, so its schema cannot be compared."}
        try:
            recorded_number = int(recorded) if recorded is not None else None
        except (TypeError, ValueError):
            recorded_number = None
        if recorded_number is not None and current == recorded_number:
            return {"restored": False, "reason": "the schema did not change.", "schema": current}
        stamp = self.now().astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        newer = self.db.with_name(f"{self.db.stem}.newer-{stamp}{self.db.suffix}")
        # The write-ahead log and its shared memory belong to the database being replaced: a stale pair beside the
        # restored file would be replayed into it.
        for suffix in ("-wal", "-shm"):
            try:
                Path(f"{self.db}{suffix}").unlink()
            except OSError:
                pass
        try:
            os.replace(self.db, newer)
        except OSError as exc:
            raise HelperError(f"the newer database could not be moved aside: {_scrub(exc)}") from exc
        try:
            shutil.copyfile(path, self.db)
        except OSError as exc:
            raise HelperError(f"the database backup could not be restored: {_scrub(exc)}") from exc
        self.log.write(f"rollback: restored the database from {path} (the newer file is {newer.name})")
        return {
            "restored": True,
            "from": str(path),
            "newer": str(newer),
            "schema_before": recorded_number,
            "schema_after": current,
        }

    def _rollback(self, reason: str) -> dict[str, Any]:
        """Put the old code back, restore the database when its schema moved, and start the Engine again."""
        document: dict[str, Any] = {"ok": False, "reason": reason, "database": None, "engine": None}
        try:
            # A new Engine that did come up must be stopped before its files and database are replaced.
            if self.engine_info() is not None:
                self._stop_engine("rollback")
            self._close_icon()
            steps = [step for step in (self.plan.get("rollback") or []) if isinstance(step, Mapping)]
            if not steps:
                raise HelperError("the plan has no commands to put the old code back.")
            for step in steps:
                self._run_step(step, offset="rollback")
            document["database"] = self._restore_database()
            if self.plan.get("engine_running_before"):
                self._start_engine()
                self._await_engine(self._is_previous_build, timeout=self.timeout("start", DEFAULT_START_TIMEOUT),
                                   what="the previous Engine")
                document["engine"] = "started"
            else:
                self._show_icon_again()
            document["ok"] = True
        except HelperError as exc:
            document["reason"] = str(exc)
            self.log.write(f"rollback failed: {exc}")
        return document

    # -- the lock --------------------------------------------------------------------------------------

    def _take_lock(self) -> None:
        """Take ``locks/update.lock``, retrying for a moment: the starter holds it while it starts this process."""
        deadline = time.monotonic() + max(0.0, self.lock_wait)
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                handle = open(self.lock_path, "a+b")
            except OSError as exc:
                raise HelperError(f"the update lock could not be opened: {_scrub(exc)}") from exc
            if _lock_handle(handle):
                self._lock_handle = handle
                try:
                    handle.seek(0)
                    handle.truncate()
                    handle.write(json.dumps({"pid": os.getpid(), "owner": f"update-helper-{self.id}"}).encode())
                    handle.flush()
                except OSError:
                    pass
                return
            handle.close()
            if time.monotonic() >= deadline:
                raise HelperError("another update holds the lock, so this one did not start.")
            self.sleep(LOCK_RETRY_SECONDS)

    def _release_lock(self) -> None:
        if self._lock_handle is None:
            return
        try:
            _unlock_handle(self._lock_handle)
        finally:
            try:
                self._lock_handle.close()
            except OSError:
                pass
            self._lock_handle = None

    # -- the flow --------------------------------------------------------------------------------------

    def _result(self, status: str, *, reason: str = "", rolled_back: Mapping[str, Any] | None = None,
                started_at: datetime | None = None) -> dict[str, Any]:
        """The result document, written after every step and again when the update ends."""
        return {
            "id": self.id,
            "status": status,
            "reason": _scrub(reason),
            "started_at": _iso(started_at) if started_at else None,
            "finished_at": _iso(self.now()) if status != RUNNING else None,
            "install_began": bool(self.install_began),
            "from": dict(self.plan.get("from") or {}),
            "to": dict(self.plan.get("to") or {}),
            "backup": dict(self.plan.get("backup") or {}),
            "engine_running_before": bool(self.plan.get("engine_running_before")),
            "steps": list(self.steps),
            "rollback": None if rolled_back is None else dict(rolled_back),
        }

    def _write_result(self, document: Mapping[str, Any]) -> None:
        try:
            _write_json_atomic(self.result_path, document)
        except OSError as exc:
            self.log.write(f"result: could not write {self.result_path}: {_scrub(exc)}")

    def execute(self) -> dict[str, Any]:
        """Run the whole update and answer its final result document (also written to ``result-<id>.json``)."""
        started_at = self.now()
        self.log.write(f"update {self.id}: {self.plan.get('from')} -> {self.plan.get('to')}")
        self._write_result(self._result(RUNNING, started_at=started_at))
        status = FAILED
        reason = ""
        rolled_back: dict[str, Any] | None = None
        before: dict[str, Any] | None = None
        try:
            self._take_lock()
            before = self.engine_info()
            running = before is not None
            if running:
                self._stop_engine("stop")
            self._close_icon()
            self._install()
            self._write_result(self._result(RUNNING, started_at=started_at))
            if running:
                self._start_engine()
                self._await_engine(lambda info: self._is_new_build(info, before),
                                   timeout=self.timeout("start", DEFAULT_START_TIMEOUT), what="the new Engine")
                self.log.write("start: the new Engine answered")
            else:
                self._verify()
                self._show_icon_again()
            status = DONE
        except HelperError as exc:
            reason = str(exc)
            self.log.write(f"failed: {reason}")
            if self.install_began:
                rolled_back = self._rollback(reason)
                status = ROLLED_BACK if rolled_back.get("ok") else FAILED
                if rolled_back.get("ok"):
                    reason = f"{reason} The previous code and database were restored."
                else:
                    reason = f"{reason} The rollback did not finish: {rolled_back.get('reason')}"
            else:
                status = FAILED
        except Exception as exc:  # noqa: BLE001 - a helper that dies leaves no result at all, which is worse
            reason = f"the update helper failed unexpectedly: {type(exc).__name__}: {_scrub(exc)}"
            self.log.write(reason)
            if self.install_began:
                rolled_back = self._rollback(reason)
                status = ROLLED_BACK if rolled_back.get("ok") else FAILED
            else:
                status = FAILED
        finally:
            self._release_lock()
        document = self._result(status, reason=reason, rolled_back=rolled_back, started_at=started_at)
        self._write_result(document)
        self.log.write(f"update {self.id}: {status}")
        return document


def main(argv: Sequence[str] | None = None) -> int:
    """``python -I helper-<id>.py <plan>.json``: run one update and answer its exit code.

    ``0`` for DONE, ``1`` for ROLLED_BACK, ``2`` for FAILED or a plan that cannot be read. The exit code is a
    convenience for a person reading a shell; the result file is what the program reads.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: update_helper.py <plan.json>")
        return 2
    plan = _read_json(Path(args[0]))
    if not plan:
        print(f"the plan {args[0]} cannot be read")
        return 2
    result = UpdateHelper(plan).execute()
    status = str(result.get("status") or FAILED)
    print(json.dumps({"id": result.get("id"), "status": status, "reason": result.get("reason")}))
    return 0 if status == DONE else 1 if status == ROLLED_BACK else 2


if __name__ == "__main__":  # pragma: no cover - run as a script
    raise SystemExit(main())
