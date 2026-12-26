"""Everything that differs between Windows, Linux and macOS (ADR 0010).

No other module checks ``os.name`` or ``sys.platform``; each function here has a Windows and a POSIX implementation,
and Linux and macOS differ only where they must (the process start time).
"""

from __future__ import annotations

import json
import logging
import ntpath
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Callable, Mapping

from agi_maestro import cli_exit

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"

_LOGGER = logging.getLogger("agi_maestro")
# The runner for the platform's own tools (``icacls``): a seam, so a test never runs one.
ACL_RUNNER = subprocess.run

_CREATE_NO_WINDOW = 0x08000000
_CREATE_BREAKAWAY_FROM_JOB = 0x01000000
_STILL_ACTIVE = 259  # Windows GetExitCodeProcess
_WMI_TIMEOUT_SECONDS = 20
_REPARSE_TAG_MOUNT_POINT = 0xA0000003  # stat.IO_REPARSE_TAG_MOUNT_POINT, which exists only on Windows

# A launch file is a plain file in the data directory, and ``os.open(..., 0o600)`` restricts nothing on Windows
# (access is decided by ACLs there), so it must not carry a secret in the first place: only the program's own
# settings and what an interpreter needs to find the package and write UTF-8 may travel in it.
LAUNCH_ENV_NAMES = frozenset({
    "PYTHONPATH", "PYTHONIOENCODING", "PYTHONUTF8", "PYTHONHOME", "VIRTUAL_ENV", "PATH",
    # How this session reaches the network: files and commands, never a secret. Without them a detached child (the
    # Engine, the update helper) could not reach a host its parent had just talked to.
    "GIT_CONFIG_GLOBAL", "GIT_SSH_COMMAND", "GIT_SSL_CAINFO", "SSL_CERT_FILE", "SSL_CERT_DIR", "NO_PROXY", "no_proxy",
})
# A proxy address travels too, unless it carries a user name and a password.
LAUNCH_ENV_PROXY_NAMES = frozenset({
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
})
LAUNCH_ENV_PREFIX = "AGI_MAESTRO_"
LAUNCH_ENV_DENIED = frozenset({"AGI_MAESTRO_MCP_TOKEN"})
# A launch file that ``_launch`` has not read after this long belongs to a start that never happened.
LAUNCH_FILE_MAX_AGE_SECONDS = 3600
# Set by ``_launch`` for the child it starts, so the child can tell a WMI start (its parent is the launcher) from
# any other parent.
LAUNCHED_BY_ENV = "AGI_MAESTRO_LAUNCHED_BY"
LAUNCHED_BY_VALUE = "_launch"


# --- processes -----------------------------------------------------------------------------------------------------

def _kernel32() -> Any:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    k.OpenProcess.restype = wintypes.HANDLE
    k.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    k.GetExitCodeProcess.restype = wintypes.BOOL
    k.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    k.GetProcessTimes.restype = wintypes.BOOL
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    k.CloseHandle.restype = wintypes.BOOL
    return k


def _windows_process_start(pid: int) -> int | None:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    k = _kernel32()
    handle = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        code = wintypes.DWORD()
        if not k.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != _STILL_ACTIVE:
            return None
        times = [wintypes.FILETIME() for _ in range(4)]
        if not k.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
            return 0
        return (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    finally:
        k.CloseHandle(handle)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True  # exists, owned by someone else
    except OSError:
        return False


def _linux_process_start(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        return None
    except OSError:  # e.g. hidepid: the process exists but its details are hidden
        return 0 if _alive(pid) else None
    # The command name (field 2) is in parentheses and may contain spaces; fields after it are space-separated.
    fields = raw[raw.rfind(")") + 2:].split()
    try:
        if fields[0] == "Z":  # a zombie has exited
            return None
        return int(fields[19])  # field 22: starttime in clock ticks since boot
    except (IndexError, ValueError):
        return 0


def _macos_process_start(pid: int) -> int | None:
    if not _alive(pid):
        return None
    # A fixed locale and time zone make `lstart` the same text whoever asks (terminal, IDE, scheduled job).
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
    try:
        out = subprocess.run(["ps", "-o", "stat=,lstart=", "-p", str(pid)], capture_output=True, text=True,
                             timeout=10, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return 0  # running (it answered the signal), start time unknown
    text = out.stdout.strip()
    if out.returncode != 0 or not text:
        return None if not _alive(pid) else 0
    stat, _, lstart = text.partition(" ")
    if stat.startswith("Z"):  # a zombie has exited; only its parent has not reaped it yet
        return None
    import hashlib

    # `lstart` (one-second resolution) stays the same for the life of the process; its digest is the identity.
    return int(hashlib.sha256(lstart.strip().encode()).hexdigest()[:15], 16) or 0


def process_start(pid: int) -> int | None:
    """An identity of a running process against PID reuse (its creation time), 0 when it runs but the time cannot
    be read, or None when it is not running."""
    if pid <= 0:
        return None
    if IS_WINDOWS:
        return _windows_process_start(pid)
    if Path("/proc").is_dir() and not IS_MACOS:
        return _linux_process_start(pid)
    if IS_MACOS:
        return _macos_process_start(pid)
    return 0 if _alive(pid) else None


def no_window_kwargs() -> dict[str, Any]:
    """subprocess arguments that keep a child from opening a console window (Windows); nothing elsewhere."""
    return {"creationflags": _CREATE_NO_WINDOW} if IS_WINDOWS else {}


_CREATE_NEW_CONSOLE = 0x00000010
_DETACHED_PROCESS = 0x00000008
# The position of ``creationflags`` among ``Popen.__init__``'s parameters after ``self``: args, bufsize, executable,
# stdin, stdout, stderr, preexec_fn, close_fds, shell, cwd, env, universal_newlines, startupinfo, creationflags.
_POPEN_CREATIONFLAGS_INDEX = 13


def windowless_creationflags(flags: int) -> int:
    """``flags`` plus ``CREATE_NO_WINDOW``, unless the caller asked for a console of its own or none at all.

    ``CREATE_NO_WINDOW`` is ignored with ``CREATE_NEW_CONSOLE`` and ``DETACHED_PROCESS``, and a caller that names one
    of them chose the child's console itself, so the flags are left as they are.
    """
    if flags & (_CREATE_NEW_CONSOLE | _DETACHED_PROCESS):
        return flags
    return flags | _CREATE_NO_WINDOW


def _has_console() -> bool:
    """Whether this process has a console window (Windows); ``True`` when it cannot be told, so nothing changes."""
    try:
        import ctypes

        get_console_window = ctypes.windll.kernel32.GetConsoleWindow  # type: ignore[attr-defined]
        # An HWND is pointer-sized: the default c_int would cut a 64-bit handle to its low 32 bits.
        get_console_window.restype = ctypes.c_void_p
        get_console_window.argtypes = []
        return bool(get_console_window())
    except Exception:  # noqa: BLE001 - unknown means "leave the subprocess defaults alone"
        return True


def hide_child_consoles_when_windowless() -> bool:
    """In a process without a console, start every child without a console window (ADR 0015 §9). Idempotent.

    The Engine and its jobs run under ``pythonw.exe`` at login. A console program (``git``, ``docker``,
    ``wsl.exe``, a test runner) started from a process with no console gets a new console window of its own: a window
    flashes on the user's screen for every call, and each call costs about a second. ``subprocess.Popen`` then adds
    ``CREATE_NO_WINDOW`` to every child unless the caller chose the child's console itself. A process that has a
    console (a terminal, ``python.exe``) is left alone: there ``CREATE_NO_WINDOW`` would detach the child from the
    console the user is reading. A child that needs a console of its own (nothing the Engine starts does: it is a
    background service) passes ``CREATE_NEW_CONSOLE``. Returns whether the default was installed.
    """
    if not IS_WINDOWS or _has_console():
        return False
    original = subprocess.Popen.__init__
    if getattr(original, "_agi_maestro_windowless", False):
        return True

    def __init__(self: subprocess.Popen, *args: Any, **kwargs: Any) -> None:  # type: ignore[type-arg]
        if len(args) > _POPEN_CREATIONFLAGS_INDEX:
            # Passed by position (``Popen(args, bufsize, ..., creationflags)``): change it in place, never twice.
            flags = int(args[_POPEN_CREATIONFLAGS_INDEX] or 0)
            args = (
                *args[:_POPEN_CREATIONFLAGS_INDEX],
                windowless_creationflags(flags),
                *args[_POPEN_CREATIONFLAGS_INDEX + 1:],
            )
        else:
            kwargs["creationflags"] = windowless_creationflags(int(kwargs.get("creationflags") or 0))
        original(self, *args, **kwargs)

    __init__._agi_maestro_windowless = True  # type: ignore[attr-defined]
    subprocess.Popen.__init__ = __init__  # type: ignore[method-assign]
    return True


def own_session_kwargs() -> dict[str, Any]:
    """subprocess arguments that put a child into its own process group / session, so its whole tree can be
    stopped."""
    return {} if IS_WINDOWS else {"start_new_session": True}


class DetachedProcess:
    """Handle for a detached process started outside ``subprocess.Popen`` (Windows WMI fallback).

    ``poll()`` answers like ``Popen.poll()``. ``wait()`` returns ``None``: the exit code of a process this program
    did not start is not available, so a caller must not read it as success. ``kill()`` stops the process and
    everything it started.
    """

    def __init__(self, pid: int, *, mode: str = "wmi") -> None:
        self.pid = int(pid)
        self.mode = mode

    def poll(self) -> int | None:
        return None if process_start(self.pid) is not None else 0

    def wait(self, timeout: float | None = None) -> None:
        """Wait until the process is gone; ``None`` because its exit code is unknown."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while process_start(self.pid) is not None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(cmd=f"pid:{self.pid}", timeout=timeout or 0)
            time.sleep(0.05)

    def kill(self) -> None:
        """Stop the process and everything it started (``taskkill /F /T /PID``)."""
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.pid)], capture_output=True, timeout=30,
                           stdin=subprocess.DEVNULL, **no_window_kwargs())
        except (OSError, subprocess.TimeoutExpired):
            pass


# Windows PowerShell 5.1 treats the typographic single quotes as string delimiters too, so each of them doubles like
# ``'`` does; a path or a user name with a ``’`` would otherwise end the literal in ``-Command``.
PS_SINGLE_QUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def _ps_quote(value: str) -> str:
    """Single-quote a literal for PowerShell (every character is literal except a single quote, which doubles)."""
    text = str(value)
    for quote in PS_SINGLE_QUOTES:
        text = text.replace(quote, quote * 2)
    return "'" + text + "'"


def _wmi_powershell_command(argv: list[str], current_directory: str) -> list[str]:
    """Build the PowerShell argument list that creates ``argv`` via ``Win32_Process.Create``."""
    cmd_line = subprocess.list2cmdline(argv)
    script_parts = [
        "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
        f"-Arguments @{{CommandLine={_ps_quote(cmd_line)}; CurrentDirectory={_ps_quote(current_directory)}}}",
        "if ($r.ReturnValue -ne 0 -or -not $r.ProcessId) { exit 1 }",
        "Write-Output $r.ProcessId",
    ]
    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", "; ".join(script_parts)]


def launch_environment(env: Mapping[str, str]) -> dict[str, str]:
    """The part of a child environment that may travel in a launch file.

    Only the program's own settings (``AGI_MAESTRO_*``, never ``AGI_MAESTRO_MCP_TOKEN``), the variables an interpreter
    needs and the ones that say how to reach the network (a proxy without credentials) are kept; everything else stays in the parent's environment, where it cannot be read from a
    file that Windows does not protect with the ``0o600`` mode.
    """
    kept: dict[str, str] = {}
    for key, value in env.items():
        name = str(key)
        if name in LAUNCH_ENV_DENIED:
            continue
        if name in LAUNCH_ENV_NAMES or name.startswith(LAUNCH_ENV_PREFIX):
            kept[name] = str(value)
        elif name in LAUNCH_ENV_PROXY_NAMES and "@" not in str(value):
            kept[name] = str(value)
    return kept


def _cleanup_launch_files(locks_dir: Path, *, max_age_seconds: int = LAUNCH_FILE_MAX_AGE_SECONDS) -> list[Path]:
    """Delete launch files that ``_launch`` never consumed, and return the paths removed.

    ``_launch`` deletes its file as soon as it reads it, so one that is still there after an hour belongs to a start
    that never happened (WMI refused, the launcher died). It may hold the environment of that moment, so it goes.
    """
    removed: list[Path] = []
    cutoff = time.time() - max_age_seconds
    try:
        candidates = sorted(locks_dir.glob("launch-*.json"))
    except OSError:
        return removed
    for path in candidates:
        try:
            if path.stat().st_mtime >= cutoff:
                continue
            path.unlink()
        except OSError:
            continue
        removed.append(path)
    return removed


def _write_launch_file(locks_dir: Path, payload: dict[str, Any]) -> Path:
    """Write a private launch JSON file under ``locks_dir`` and return its path."""
    locks_dir.mkdir(parents=True, exist_ok=True)
    path = locks_dir / f"launch-{uuid.uuid4().hex}.json"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    return path


def _spawn_via_wmi(
    command: list[str],
    *,
    env: dict[str, str],
    log_path: Path,
    app_home: Path | None = None,
    cwd: Path | None = None,
) -> DetachedProcess | None:
    """Start ``command`` through WMI (outside the parent's job object), returning a handle or ``None`` on failure."""
    from agi_maestro import paths

    home = app_home if app_home is not None else paths.app_home(env)
    locks_dir = paths.locks_dir(home)
    _cleanup_launch_files(locks_dir)
    payload = {
        "argv": [str(part) for part in command],
        "env": launch_environment(env),
        "log_path": str(log_path),
        "cwd": str(cwd) if cwd is not None else os.getcwd(),
    }
    try:
        launch_file = _write_launch_file(locks_dir, payload)
    except OSError:
        return None
    launcher_argv = [windowless_python(), "-m", "agi_maestro", "_launch", str(launch_file)]
    ps_cmd = _wmi_powershell_command(launcher_argv, str(paths.import_root()))
    try:
        result = subprocess.run(
            ps_cmd,
            capture_output=True,
            text=True,
            timeout=_WMI_TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
            **no_window_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired):
        try:
            launch_file.unlink()
        except OSError:
            pass
        return None
    text = (result.stdout or "").strip()
    pid = int(text) if result.returncode == 0 and text.isdigit() else 0
    if pid <= 0:
        try:
            launch_file.unlink()
        except OSError:
            pass
        return None
    return DetachedProcess(pid, mode="wmi")


def spawn_detached(
    command: list[str],
    *,
    env: dict[str, str],
    stdout: IO[bytes],
    log_path: Path | None = None,
    app_home: Path | None = None,
    cwd: Path | None = None,
) -> Any:
    """Start a background process that outlives its parent (the MCP server may be closed by its client) and opens no
    window. ``cwd`` is its working directory, the caller's own when it is not given.

    The returned handle provides ``.pid``, ``.mode``, ``.poll()``, ``.wait()`` and ``.kill()``. The mode says how the
    process was started: ``'breakaway'`` (Windows, it left the parent's job object), ``'wmi'`` (Windows, created by
    WMI outside every job object), ``'in-job'`` (Windows, still inside the parent's job: it stops with the client)
    and ``'detached'`` (POSIX, a session of its own). ``'breakaway'``, ``'wmi'`` and ``'detached'`` survive the
    client; ``'in-job'`` does not.
    """
    kwargs: dict[str, Any] = {"stdin": subprocess.DEVNULL, "env": env, "close_fds": True, "stdout": stdout,
                              "stderr": subprocess.STDOUT}
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    if IS_WINDOWS:  # pragma: no cover - Windows only
        base = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200) | _CREATE_NO_WINDOW
        try:  # break away from the parent's job object when allowed
            proc = subprocess.Popen(command, creationflags=base | _CREATE_BREAKAWAY_FROM_JOB, **kwargs)
            proc.mode = "breakaway"  # type: ignore[attr-defined]
            return proc
        except OSError:
            pass
        resolved_log = log_path
        if resolved_log is None:
            name = getattr(stdout, "name", None)
            if isinstance(name, (str, Path)):
                resolved_log = Path(name)
        if resolved_log is not None:
            wmi_proc = _spawn_via_wmi(command, env=env, log_path=resolved_log, app_home=app_home, cwd=cwd)
            if wmi_proc is not None:
                return wmi_proc
        proc = subprocess.Popen(command, creationflags=base, **kwargs)
        proc.mode = "in-job"  # type: ignore[attr-defined]
        return proc
    proc = subprocess.Popen(command, start_new_session=True, **kwargs)
    proc.mode = "detached"  # type: ignore[attr-defined]
    return proc


def kill_tree(proc: subprocess.Popen | DetachedProcess) -> None:
    """Stop a process and everything it started. On POSIX the whole tree is reached only when the process was started
    with own_session_kwargs() (it leads its own group); otherwise only the process itself is killed. The caller reaps
    a ``Popen`` (proc.wait); a ``DetachedProcess`` has no handle to reap and kills its own tree."""
    if isinstance(proc, DetachedProcess):
        proc.kill()
        return
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=30)
        else:
            import signal

            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def kill_tree_pid(pid: int) -> None:
    """Stop a process and everything it started, from its pid alone.

    This is what an adopted job needs: the Engine did not start that process, so it has no ``Popen`` to kill. On POSIX
    the process leads its own group (``own_session_kwargs``), so the group is signalled; when it does not, the process
    itself is. A process that is already gone is the outcome the caller wanted.
    """
    try:
        number = int(pid)
    except (TypeError, ValueError):
        return
    if number <= 0:
        return
    if IS_WINDOWS:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(number)],
                capture_output=True,
                timeout=30,
                stdin=subprocess.DEVNULL,
                **no_window_kwargs(),
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        return
    import signal

    try:
        os.killpg(number, signal.SIGKILL)
        return
    except OSError:
        pass
    try:
        os.kill(number, signal.SIGKILL)
    except OSError:
        pass


# --- files ---------------------------------------------------------------------------------------------------------

def _windows_user_name() -> str:
    """``DOMAIN\\user`` for the account this process runs as, or ``""`` when it cannot be told."""
    domain = str(os.environ.get("USERDOMAIN") or "").strip()
    user = str(os.environ.get("USERNAME") or "").strip()
    if not user:
        import getpass

        try:
            user = str(getpass.getuser() or "").strip()
        except Exception:  # noqa: BLE001 - an unknown user name is reported, never raised
            user = ""
    if not domain and "\\" in user:
        domain, _, user = user.partition("\\")
    if not user:
        return ""
    return f"{domain}\\{user}" if domain else user


def _log_permission_failure(path: Path, exc: BaseException) -> None:
    """A permission that could not be restricted is logged and never fatal: the file is still written."""
    _LOGGER.warning("could not restrict %s to the current user: %s", path, exc)


def restrict_to_user(path: Path | str) -> bool:
    """Make a file readable and writable by the current user only (ADR 0015 §1).

    POSIX: ``chmod 0o600``. Windows: ``os.open(..., 0o600)`` sets no ACL there, so the inherited ACEs are removed and
    the current user is granted full control with ``icacls``, run without a shell. A failure is logged and returns
    ``False``; it never raises, because a file that cannot be restricted is still better than no file at all.
    """
    target = Path(path)
    if not IS_WINDOWS:
        try:
            os.chmod(target, 0o600)
            return True
        except OSError as exc:
            _log_permission_failure(target, exc)
            return False
    user = _windows_user_name()
    if not user:
        _log_permission_failure(target, OSError("the current user name is unknown"))
        return False
    try:
        completed = ACL_RUNNER(
            ["icacls", str(target), "/inheritance:r", "/grant:r", f"{user}:F"],
            capture_output=True,
            text=True,
            timeout=30,
            stdin=subprocess.DEVNULL,
            **no_window_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _log_permission_failure(target, exc)
        return False
    if int(getattr(completed, "returncode", 1) or 0) != 0:
        detail = str(getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or "").strip()
        _log_permission_failure(target, OSError(detail or "icacls failed"))
        return False
    return True


class LockUnsupported(OSError):
    """The file system cannot lock files (some network shares); the data directory must live elsewhere."""


def is_junction(path: Path | str) -> bool:
    """Whether a path is a Windows folder junction, also on Python 3.11, which has no ``Path.is_junction``.

    ``Path.is_symlink`` is ``False`` for a junction, so a caller that refuses links asks both.
    """
    try:
        tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    except (OSError, ValueError):
        return False
    return tag == _REPARSE_TAG_MOUNT_POINT


def lock_exclusive(fh: IO[bytes]) -> bool:
    """Take an exclusive, non-blocking lock on an open file. False if another holder has it; LockUnsupported if the
    file system cannot lock at all (so that never looks like a lock somebody holds)."""
    import errno

    held = {errno.EACCES, errno.EAGAIN, getattr(errno, "EWOULDBLOCK", errno.EAGAIN),
            getattr(errno, "EDEADLK", -1), getattr(errno, "EDEADLOCK", -1)}
    try:
        if IS_WINDOWS:
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as exc:
        if exc.errno in held:
            return False
        raise LockUnsupported(exc.errno, f"cannot lock {getattr(fh, 'name', 'the lock file')}: {exc.strerror}") from exc


def unlock(fh: IO[bytes]) -> None:
    try:
        if IS_WINDOWS:
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def case_insensitive_paths() -> bool:
    """Whether file names are case-insensitive by default (Windows, macOS)."""
    return IS_WINDOWS or IS_MACOS


_WINDOWS_DRIVE_PATH = re.compile(r"^([A-Za-z]):(?:[\\/](.*))?$")


def wsl_path(path: Path | str) -> str:
    """A Windows path as the default WSL distribution sees it: ``C:\\x\\y`` -> ``/mnt/c/x/y``.

    Only drive-letter paths are translated. A UNC path (``\\\\server\\share``) is returned unchanged: WSL mounts it
    at a distribution-specific place, or not at all, so a caller must not assume it is reachable. A path that is
    already POSIX is returned unchanged too.
    """
    text = str(path)
    match = _WINDOWS_DRIVE_PATH.match(text)
    if match is None:
        return text
    rest = (match.group(2) or "").replace("\\", "/")
    return f"/mnt/{match.group(1).lower()}" + (f"/{rest}" if rest else "")


def _windows_final_path(path: Path) -> str | None:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                              wintypes.DWORD, wintypes.HANDLE)
    k.CreateFileW.restype = wintypes.HANDLE
    k.GetFinalPathNameByHandleW.argtypes = (wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD)
    k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    share_all, open_existing, backup_semantics = 0x7, 3, 0x02000000  # backup semantics lets a directory be opened
    handle = k.CreateFileW(str(path), 0, share_all, None, open_existing, backup_semantics, None)
    if not handle or handle == wintypes.HANDLE(-1).value:
        return None
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = k.GetFinalPathNameByHandleW(handle, buf, len(buf), 0)
        return buf.value[:n] if 0 < n < len(buf) else None
    finally:
        k.CloseHandle(handle)


def _strip_extended_prefix(text: str) -> str:
    if text.startswith("\\\\?\\UNC\\"):
        return "\\\\" + text[len("\\\\?\\UNC\\"):]
    return text[len("\\\\?\\"):] if text.startswith("\\\\?\\") else text


def redirected_path(path: Path, *, final_path: Any = None) -> Path | None:
    """Where the operating system really keeps ``path`` when it silently redirects it, else ``None``.

    Windows redirects the folders that an app packaged as MSIX (such as the Claude desktop app) creates under
    AppData into the package's private ``Packages\\<name>\\LocalCache``. Processes the app starts inherit this view,
    even though they report no package identity, so other programs (a scheduled task, a terminal) never see those
    folders. The folder must exist; a missing one gives ``None``. Elsewhere the answer is always ``None``.
    """
    if not IS_WINDOWS and final_path is None:
        return None
    resolve = final_path or _windows_final_path
    try:
        real = resolve(path)
    except OSError:
        return None
    if not real:
        return None
    real_path = Path(_strip_extended_prefix(real))
    try:
        wanted = path.absolute()
    except OSError:
        return None
    if os.path.normcase(str(real_path)) == os.path.normcase(str(wanted)):
        return None
    parts = [p.lower() for p in real_path.parts]
    if "packages" in parts and "localcache" in parts:
        return real_path
    return None


# --- executables ---------------------------------------------------------------------------------------------------

def console_python() -> str:
    """The Python that shows output (python.exe next to pythonw.exe on Windows; the current one elsewhere)."""
    exe = Path(sys.executable)
    if IS_WINDOWS and exe.name.lower() == "pythonw.exe" and exe.with_name("python.exe").is_file():
        return str(exe.with_name("python.exe"))
    return sys.executable


def windowless_python() -> str:
    """The Python for background jobs without a console window (pythonw.exe on Windows; the current one
    elsewhere)."""
    exe = Path(sys.executable)
    if IS_WINDOWS and exe.with_name("pythonw.exe").is_file():
        return str(exe.with_name("pythonw.exe"))
    return sys.executable


def drive_roots() -> list[str]:
    """The places a folder list starts from: every drive on Windows, ``/`` everywhere else."""
    if not IS_WINDOWS:
        return [os.sep]
    try:
        import ctypes

        mask = int(ctypes.windll.kernel32.GetLogicalDrives())  # type: ignore[attr-defined]
        drives = [f"{chr(ord('A') + index)}:\\" for index in range(26) if mask & (1 << index)]
        if drives:
            return drives
    except Exception:  # noqa: BLE001 - a listing without the drives is still usable
        pass
    from agi_maestro import paths

    drive = str(paths.user_home().drive or "")
    return [f"{drive}\\"] if drive else [os.sep]


def enable_dpi_awareness() -> None:
    """Per-monitor DPI awareness on Windows, before this process opens its first window, so that it is sharp."""
    if not IS_WINDOWS:
        return
    try:
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001 - Windows 7 and older have no shcore
            ctypes.windll.user32.SetProcessDPIAware()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - a sharper window is a nicety, never a reason to fail
        pass


def venv_python(venv: Path) -> Path | None:
    """The interpreter of a virtual environment, on either layout (Scripts/python.exe, bin/python)."""
    for rel in ("Scripts/python.exe", "bin/python"):
        cand = venv / rel
        if cand.is_file():
            return cand
    return None


# --- autostart -----------------------------------------------------------------------------------------------------
#
# The Engine's autostart entry (ADR 0015 §1, §9): a Task Scheduler task on Windows, a systemd user unit on Linux and a
# launchd agent on macOS. Every command runs as an argument list, never through a shell, and the runner is a seam so a
# test never registers a task, enables a unit, bootstraps an agent or removes one.

# Set by the service entry on Linux and macOS: the service manager owns the Engine and restarts it, so an upgrade
# drain must not spawn a second Engine (ADR 0015 §1, §9).
SUPERVISED_ENV = "AGI_MAESTRO_ENGINE_SUPERVISED"
ENGINE_LABEL = "com.agimaestro.engine"
ENGINE_UNIT = "agimaestro-engine.service"
WINDOWS_TASK_PATH = "\\AGIMaestro\\"
WINDOWS_TASK_NAME = "Engine"
# The Windows action carries no environment of its own, so the kept environment travels in this file: the action
# names it with `--env-file`, and `agi_maestro.__main__` applies it before the CLI computes its paths.
ENV_FILE_NAME = "engine-env.json"
# What a removal answers when the computer's one login entry starts another installation's data directory (ADR 0026 §1).
OTHER_INSTALLATION = "OTHER_INSTALLATION"

# An earlier version ran the action through this file; `engine uninstall` still removes one that is left over.
LEGACY_LAUNCH_FILE_NAME = "engine-launch.cmd"
# The environment an autostart entry keeps: the program's own locations and the interpreter's import path, and only
# when the user set them. Everything else stays out of a file that a login session reads.
AUTOSTART_ENV_NAMES = ("AGI_MAESTRO_HOME", "AGI_MAESTRO_CONFIG", "AGI_MAESTRO_DB", "PYTHONPATH")
# What `engine-env.json` may hold: the kept names, and the supervised flag where the entry sets it. Nothing else is
# accepted when the file is read back, so a hand-edited file cannot smuggle a secret into the Engine's environment.
ENV_FILE_NAMES = frozenset((*AUTOSTART_ENV_NAMES, SUPERVISED_ENV))
# The runner for the platform's own tools (``powershell.exe``, ``systemctl``, ``launchctl``): a seam, so a test never
# runs one.
AUTOSTART_RUNNER = subprocess.run
AUTOSTART_TIMEOUT_SECONDS = 120
# The restart policy of the supervised Engine (ADR 0015 §1, §9). A clean `engine stop` exits 0 and stays stopped; a
# crash and an upgrade drain (exit 75) restart. Exit 4 means another Engine holds the lock, which a restart cannot
# fix, so systemd is told not to restart on it and a supervised Engine exits 0 on it instead (launchd has no
# per-exit-code setting).
ENGINE_LOCK_EXIT_CODE = cli_exit.REFUSED
RESTART_SECONDS = 5
# systemd's defaults (5 starts in 10 s) never trip with a 5-second restart delay, so a crash on start would loop
# forever; the window is widened past ``RESTART_SECONDS * START_LIMIT_BURST``.
START_LIMIT_INTERVAL_SECONDS = 300
START_LIMIT_BURST = 5
# launchd has no burst limit at all: this is the delay between two starts of a crashing agent.
THROTTLE_INTERVAL_SECONDS = 30


@dataclass(frozen=True)
class AutostartEntry:
    """What an autostart registration runs (ADR 0015 §1, §9).

    ``argv`` is the command, ``environment`` the variables the entry keeps, ``label`` the name the platform shows,
    ``home`` the data directory (the environment file and the Engine's logs live there) and ``user_home`` the
    directory the systemd unit and the launchd agent live under.
    """

    argv: tuple[str, ...]
    environment: Mapping[str, str]
    label: str
    home: Path
    user_home: Path

    @property
    def command(self) -> list[str]:
        """The argv as a list, which is what a document and a command line carry."""
        return list(self.argv)


def autostart_entry(
    home: Path | str,
    *,
    env: Mapping[str, str] | None = None,
    user_home: Path | str | None = None,
    label: str = ENGINE_LABEL,
) -> AutostartEntry:
    """The entry `engine install` registers: the Engine's argv, the environment it keeps and its label.

    The interpreter is ``windowless_python()``, so a login session opens no console window on Windows. Only the four
    names of :data:`AUTOSTART_ENV_NAMES` travel, and only when they are set: a login session does not inherit the
    shell that ran the install. On Windows the action adds ``--env-file <data dir>/engine-env.json`` to this argv
    (:func:`_windows_argv`), because a scheduled task's action cannot carry an environment.
    """
    from agi_maestro import paths

    source = paths.program_environment() if env is None else env
    kept = {name: str(source[name]) for name in AUTOSTART_ENV_NAMES if source.get(name)}
    return AutostartEntry(
        argv=(windowless_python(), "-m", "agi_maestro", "engine", "run"),
        environment=kept,
        label=label,
        home=Path(home),
        user_home=Path(user_home) if user_home is not None else paths.user_home(),
    )


def autostart_platform() -> str:
    """The autostart mechanism this machine has: ``windows``, ``macos`` or ``linux``."""
    if IS_WINDOWS:
        return "windows"
    if IS_MACOS:
        return "macos"
    return "linux"


def platform_name() -> str:
    """The platform this process runs on: ``windows``, ``macos`` or ``linux`` (ADR 0016 §4)."""
    return autostart_platform()


def machine_arch() -> str:
    """The CPU architecture this process runs on, lowercased (``x86_64``, ``amd64``, ``arm64``, ...)."""
    import platform

    try:
        return str(platform.machine() or "").strip().lower()
    except Exception:  # noqa: BLE001 - an unreadable architecture is an empty one, never a crash
        return ""


def autostart_entry_path(entry: AutostartEntry, platform: str | None = None) -> Path | str:
    """Where the platform keeps the entry: the task name on Windows, the unit file or the plist elsewhere."""
    name = platform or autostart_platform()
    if name == "windows":
        return WINDOWS_TASK_PATH + WINDOWS_TASK_NAME
    if name == "macos":
        return _macos_plist_path(entry)
    return _linux_unit_path(entry)


def linger_hint() -> str:
    """The optional step that keeps a user unit running after logout. It is printed, never run (ADR 0015 §9)."""
    user = _user_name()
    command = f"loginctl enable-linger {user}" if user else "loginctl enable-linger <user>"
    return f"{command} (optional: keeps the Engine running after you log out)"


def autostart_plan(entry: AutostartEntry, *, platform: str | None = None) -> dict[str, Any]:
    """What `engine install` will do, without doing any of it: the platform, the entry and the exact command."""
    from agi_maestro import paths

    name = platform or autostart_platform()
    document: dict[str, Any] = {
        "platform": name,
        "entry": str(autostart_entry_path(entry, name)),
        "label": entry.label,
        "command": entry.command,
        "home": str(entry.home),
        "environment": dict(entry.environment),
    }
    if name == "windows":
        document["command"] = list(_windows_argv(entry))
        document["env_file"] = str(_windows_env_file(entry))
    elif name == "macos":
        document["log_dir"] = str(paths.engine_logs_dir(entry.home))
    else:
        document["unit"] = ENGINE_UNIT
        document["linger"] = linger_hint()
    return document


def autostart_install(
    entry: AutostartEntry,
    *,
    platform: str | None = None,
    runner: Callable[..., Any] | None = None,
    uid: int | None = None,
) -> dict[str, Any]:
    """Register the Engine at login with the platform's own mechanism (ADR 0015 §1, §9)."""
    name = platform or autostart_platform()
    if name == "windows":
        return _windows_autostart_install(entry, runner=runner)
    if name == "macos":
        return _macos_autostart_install(entry, runner=runner, uid=uid)
    return _linux_autostart_install(entry, runner=runner)


def autostart_uninstall(
    entry: AutostartEntry,
    *,
    platform: str | None = None,
    runner: Callable[..., Any] | None = None,
    uid: int | None = None,
) -> dict[str, Any]:
    """Remove the Engine's autostart entry (ADR 0015 §1, §9).

    A computer has one login entry. One that starts another installation's data directory is that installation's: it
    is left as it is, and the answer names whose it is (ADR 0026 §1).
    """
    name = platform or autostart_platform()
    status = autostart_status(entry, platform=name, runner=runner, uid=uid)
    if status.get("other_installation"):
        return {
            "status": OTHER_INSTALLATION,
            "platform": name,
            "supported": True,
            "entry": status.get("entry"),
            "home": status.get("home"),
            "reason": f"the login entry belongs to the installation in {status.get('home')}, so it stays",
        }
    if name == "windows":
        return _windows_autostart_uninstall(entry, runner=runner)
    if name == "macos":
        return _macos_autostart_uninstall(entry, runner=runner, uid=uid)
    return _linux_autostart_uninstall(entry, runner=runner)


def autostart_start(
    entry: AutostartEntry,
    *,
    platform: str | None = None,
    runner: Callable[..., Any] | None = None,
    uid: int | None = None,
) -> dict[str, Any]:
    """Ask the platform's own mechanism to start the Engine now (ADR 0015 §1, §9).

    This is what starts a *supervised* Engine: a detached ``engine start`` would give a second, unsupervised Engine on
    a machine whose entry says the service owns it, which is how ``engine install`` from the GUI used to leave the
    service inactive. The caller asks only after the entry is registered and nothing else holds the Engine's lock —
    the helper of ``engine.restart`` does exactly that (``runner.restart_helper``).

    Windows answers ``status: UNSUPPORTED``: its entry is a logon task, and there is nothing to ask in the middle of a
    session, so the caller falls back to ``engine start`` there.
    """
    name = platform or autostart_platform()
    if name == "windows":
        return {
            "status": "UNSUPPORTED",
            "platform": "windows",
            "supported": False,
            "reason": "the Engine starts at the next sign-in, from the logon task",
            "entry": str(autostart_entry_path(entry, name)),
        }
    if name == "macos":
        return _macos_autostart_start(entry, runner=runner, uid=uid)
    return _linux_autostart_start(entry, runner=runner)


def autostart_start_command(*, platform: str | None = None, uid: int | None = None) -> list[str] | None:
    """The command that starts the Engine through its service manager, or ``None`` where there is none.

    A supervised Engine is started by the manager, and the update helper needs the same command in its plan: after it
    stops the Engine and installs the new code, a detached ``engine start`` would leave an unsupervised Engine beside
    the unit. Linux answers ``systemctl --user start <unit>``, macOS ``launchctl kickstart -k gui/<uid>/<label>`` (``-k``
    replaces a run that is still winding down), and Windows ``None``: its entry is a logon task, and the detached start
    is the fallback there.
    """
    name = platform or autostart_platform()
    if name == "windows":
        return None
    if name == "macos":
        return ["launchctl", "kickstart", "-k", f"gui/{_user_id(uid)}/{ENGINE_LABEL}"]
    return ["systemctl", "--user", "start", ENGINE_UNIT]


def autostart_status(
    entry: AutostartEntry,
    *,
    platform: str | None = None,
    runner: Callable[..., Any] | None = None,
    uid: int | None = None,
) -> dict[str, Any]:
    """Whether the entry is registered and enabled, whose it is, and the last result where the platform has one.

    ``home`` is the data directory the registered entry starts, and ``other_installation`` says that this is not this
    installation's: a computer has one login entry, and a second installation must not take it for its own (ADR 0026
    §1). ``home`` is ``None`` when the entry does not say, which counts as ours: it always did.

    A status query never raises: a platform tool that is missing or refuses is reported as ``supported: false`` with
    the reason, because `engine status` must still answer (ADR 0015 §1).
    """
    name = platform or autostart_platform()
    try:
        if name == "windows":
            document = _windows_autostart_status(entry, runner=runner)
        elif name == "macos":
            document = _macos_autostart_status(entry, runner=runner, uid=uid)
        else:
            document = _linux_autostart_status(entry, runner=runner)
        registered = document.get("home") if document.get("installed") else None
        document["home"] = registered
        document["other_installation"] = registered is not None and not _same_directory(registered, entry.home)
        return document
    except Exception as exc:  # noqa: BLE001 - a probe that fails is a reported state, never a failed status query
        return {
            "platform": name,
            "supported": False,
            "installed": False,
            "enabled": False,
            "entry": str(autostart_entry_path(entry, name)),
            "home": None,
            "other_installation": False,
            "reason": f"{type(exc).__name__}: {exc}",
        }


def _same_directory(left: Path | str, right: Path | str) -> bool:
    """Whether two paths name one directory, whatever their spelling."""
    return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def _default_directory() -> str:
    """The data directory of a program that is told none, whatever this process was started with."""
    from agi_maestro import paths

    return str(paths.app_home({name: value for name, value in os.environ.items() if name != paths.ENV_HOME}))


def _task_directory(arguments: str) -> str | None:
    """The data directory a scheduled task's arguments name: the folder of its ``--env-file`` (:func:`_windows_argv`)."""
    match = re.search(r'--env-file[ =](?:"([^"]+)"|(\S+))', arguments)
    folder, name = ntpath.split(match.group(1) or match.group(2)) if match else ("", "")
    return folder if folder and name == ENV_FILE_NAME else None


def _unit_directory(text: str) -> str:
    """The data directory a systemd unit names in its ``Environment=`` lines; the default one when it names none."""
    match = re.search(r'^Environment="?AGI_MAESTRO_HOME=(.+?)"?\s*$', text, re.MULTILINE)
    if match is None:
        return _default_directory()
    return re.sub(r"\\(.)", r"\1", match.group(1)).replace("%%", "%")


def _agent_directory(raw: bytes) -> str | None:
    """The data directory a launchd agent names in its environment; the default one when it names none."""
    import plistlib
    from xml.parsers.expat import ExpatError

    from agi_maestro import paths

    try:
        payload = plistlib.loads(raw)
    except (ValueError, ExpatError):
        return None
    if not isinstance(payload, dict):
        return None
    environment = payload.get("EnvironmentVariables")
    named = environment.get(paths.ENV_HOME) if isinstance(environment, dict) else None
    return str(named) if named else _default_directory()


# --- the Task Scheduler's result codes ------------------------------------------------------------------------------
#
# ``Get-ScheduledTaskInfo`` answers ``LastTaskResult`` as the HRESULT of the task's last run, and `engine status` used
# to print that number alone: ``last result: 267009`` says nothing to a person. The well-known values are translated,
# and the number stays in brackets so a support message can quote it (`docs/cli.md`).

TASK_RESULT_TEXT: dict[int, str] = {
    0: "ok",
    267009: "running",
    267011: "has not run yet",
    267014: "terminated by the user",
    2147750687: "already running",
}


def task_result_text(code: Any) -> str:
    """One line for a Task Scheduler result code: the meaning, and the number in brackets.

    ``code`` is what PowerShell answered (a number, or the string of one). A value this program does not know keeps
    its number and says so, instead of disappearing: an unknown result is still what the task reported.
    """
    if isinstance(code, bool):  # JSON's true/false is never a result code
        return f"unknown ({int(code)})"
    raw = str(code).strip()
    if not raw or raw.lower() in ("none", "null"):
        return "never"
    try:
        number = int(raw, 16) if raw.lower().startswith("0x") else int(float(raw))
    except (TypeError, ValueError):
        return raw
    text = TASK_RESULT_TEXT.get(number)
    return f"{text} ({number})" if text else f"unknown ({number})"


# --- the GUI's launcher (ADR 0018 §1) --------------------------------------------------------------------------------
#
# `engine install` offers one more thing: a launcher that opens the GUI, so the owner never needs a terminal afterwards.
# Windows gets a `.lnk` in the Start Menu Programs folder, created through PowerShell's `WScript.Shell` COM object;
# Linux gets a `.desktop` entry in the user's applications directory; macOS gets nothing, and the command is printed
# instead. Every platform part is a seam (`platform`, `env`, `runner`), so a test never creates a shortcut.

GUI_LAUNCHER_NAME = "AGI Maestro.lnk"
GUI_DESKTOP_NAME = "agi-maestro.desktop"
GUI_LAUNCHER_LABEL = "AGI Maestro"


def gui_launcher_entry(
    home: Path | str,
    *,
    env: Mapping[str, str] | None = None,
    user_home: Path | str | None = None,
) -> AutostartEntry:
    """The launcher `engine install` offers: the GUI's argv, the environment it keeps and its label.

    The argv is ``windowless_python() -m agi_maestro gui``: no console window on Windows, and the same interpreter the
    Engine's own entry uses. The environment is the same four names the Engine's entry keeps, so a data directory or a
    ``PYTHONPATH`` the owner set reaches the GUI too.
    """
    from agi_maestro import paths

    source = paths.program_environment() if env is None else env
    kept = {name: str(source[name]) for name in AUTOSTART_ENV_NAMES if source.get(name)}
    return AutostartEntry(
        argv=(windowless_python(), "-m", "agi_maestro", "gui"),
        environment=kept,
        label=GUI_LAUNCHER_LABEL,
        home=Path(home),
        user_home=Path(user_home) if user_home is not None else paths.user_home(),
    )


def gui_launcher_path(
    entry: AutostartEntry, *, platform: str | None = None, env: Mapping[str, str] | None = None
) -> Path | None:
    """Where the launcher lives, or ``None`` on a platform that gets none (macOS)."""
    from agi_maestro import paths

    name = platform or autostart_platform()
    if name == "windows":
        return paths.start_menu_programs_dir(env) / GUI_LAUNCHER_NAME
    if name == "linux":
        return paths.applications_dir(env) / GUI_DESKTOP_NAME
    return None


def gui_launcher_plan(
    entry: AutostartEntry, *, platform: str | None = None, env: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """What `engine install` will create, without creating it: the platform, the path and the exact command."""
    name = platform or autostart_platform()
    target = gui_launcher_path(entry, platform=name, env=env)
    document: dict[str, Any] = {
        "platform": name,
        "supported": target is not None,
        "path": str(target) if target is not None else None,
        "label": entry.label,
        "command": list(entry.argv),
        "environment": dict(entry.environment),
    }
    if target is None:
        document["reason"] = "macOS has no launcher this command creates; run `agimaestro gui`."
    return document


def gui_launcher_install(
    entry: AutostartEntry,
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Create the launcher (ADR 0018 §1): a `.lnk` on Windows, a `.desktop` entry on Linux, nothing on macOS."""
    name = platform or autostart_platform()
    target = gui_launcher_path(entry, platform=name, env=env)
    if target is None:
        return {**gui_launcher_plan(entry, platform=name, env=env), "status": "UNSUPPORTED"}
    if name == "windows":
        return _windows_gui_launcher_install(entry, target, runner=runner)
    return _linux_gui_launcher_install(entry, target)


def gui_launcher_uninstall(
    entry: AutostartEntry, *, platform: str | None = None, env: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Remove the launcher; one that was never created is `NOT_PRESENT`, never an error."""
    name = platform or autostart_platform()
    return _launcher_removal(name, gui_launcher_path(entry, platform=name, env=env))


def _launcher_removal(name: str, target: Path | None) -> dict[str, Any]:
    """Remove one launcher file: a platform without one is `UNSUPPORTED`, a missing file `NOT_PRESENT`."""
    if target is None:
        return {"platform": name, "supported": False, "status": "UNSUPPORTED", "path": None}
    if not target.exists():
        return {"platform": name, "supported": True, "status": "NOT_PRESENT", "path": str(target)}
    try:
        target.unlink()
    except OSError as exc:
        return {"platform": name, "supported": True, "status": "ERROR", "path": str(target), "error": str(exc)}
    return {"platform": name, "supported": True, "status": "REMOVED", "path": str(target)}


def gui_launcher_status(
    entry: AutostartEntry, *, platform: str | None = None, env: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Whether the launcher exists, and where it would be."""
    name = platform or autostart_platform()
    target = gui_launcher_path(entry, platform=name, env=env)
    return {
        "platform": name,
        "supported": target is not None,
        "installed": bool(target is not None and target.exists()),
        "path": str(target) if target is not None else None,
    }


# --- the legacy Startup-folder tray shortcut (ADR 0026 §8) -----------------------------------------------------------
#
# Older versions created a Startup-folder `.lnk` for the tray icon. The Engine now starts the icon itself, so no new
# shortcut is created; `tray_launcher_path` and `tray_launcher_uninstall` stay so `engine uninstall` still removes one
# an older version made (`NOT_PRESENT` when there is none).

TRAY_LAUNCHER_NAME = "AGI Maestro Tray.lnk"


def tray_launcher_path(
    *, platform: str | None = None, env: Mapping[str, str] | None = None
) -> Path | None:
    """Where an older version's Startup-folder tray shortcut lived, or ``None`` off Windows (ADR 0026 §8)."""
    from agi_maestro import paths

    name = platform or autostart_platform()
    if name == "windows":
        return paths.startup_dir(env) / TRAY_LAUNCHER_NAME
    return None


def tray_launcher_uninstall(
    *, platform: str | None = None, env: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Remove a Startup-folder tray shortcut an older version made; missing is ``NOT_PRESENT``."""
    name = platform or autostart_platform()
    return _launcher_removal(name, tray_launcher_path(platform=name, env=env))


def _ps_single_quote(value: str) -> str:
    """A PowerShell single-quoted string: every ``'`` doubled, so no user data is ever interpolated."""
    return "'" + str(value).replace("'", "''") + "'"


def _windows_gui_launcher_script(entry: AutostartEntry, target: Path) -> str:
    """The GUI launcher's script: the same shortcut, for the entry :func:`gui_launcher_entry` builds."""
    return _windows_shortcut_script(entry, target)


def _windows_shortcut_script(entry: AutostartEntry, target: Path) -> str:
    """The PowerShell script that creates the `.lnk` through `WScript.Shell`, as one argument list element.

    The target is ``windowless_python()``, the arguments are the entry's own (``-m agi_maestro gui``,
    with the Engine's own ``--env-file`` when the entry keeps an environment, because a shortcut cannot carry one), and the working directory is the package's import root, so ``-m agi_maestro`` resolves
    from a source checkout.
    """
    from agi_maestro import paths

    arguments = list(entry.argv[1:])
    if entry.environment:
        arguments = [*arguments[:2], "--env-file", str(_windows_env_file(entry)), *arguments[2:]]
    return "; ".join(
        [
            "$ErrorActionPreference='Stop'",
            "$s = New-Object -ComObject WScript.Shell",
            f"$l = $s.CreateShortcut({_ps_single_quote(str(target))})",
            f"$l.TargetPath = {_ps_single_quote(entry.argv[0])}",
            f"$l.Arguments = {_ps_single_quote(subprocess.list2cmdline(arguments))}",
            f"$l.WorkingDirectory = {_ps_single_quote(str(paths.import_root()))}",
            f"$l.Description = {_ps_single_quote(entry.label)}",
            "$l.Save()",
        ]
    )


def _windows_gui_launcher_install(
    entry: AutostartEntry, target: Path, *, runner: Callable[..., Any] | None = None
) -> dict[str, Any]:
    """Create the GUI's `.lnk`; the shortcut itself is :func:`_windows_shortcut_install`."""
    return _windows_shortcut_install(entry, target, runner=runner)


def _windows_shortcut_install(
    entry: AutostartEntry, target: Path, *, runner: Callable[..., Any] | None = None
) -> dict[str, Any]:
    """Create the `.lnk` with PowerShell's `WScript.Shell` COM object, through `subprocess` and an argv list."""
    target.parent.mkdir(parents=True, exist_ok=True)
    argv = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        _windows_shortcut_script(entry, target),
    ]
    result = _run_autostart(runner, argv)
    if _completed_code(result) != 0:
        return {
            "status": "ERROR",
            "platform": "windows",
            "supported": True,
            "path": str(target),
            "command": argv,
            "error": _completed_error(result)[:600],
        }
    return {
        "status": "INSTALLED",
        "platform": "windows",
        "supported": True,
        "path": str(target),
        "command": argv,
        "home": str(entry.home),
    }


def _desktop_exec_quote(value: str) -> str:
    """One ``Exec=`` argument, quoted the way the Desktop Entry specification says."""
    text = str(value)
    if text and not any(character in text for character in ' \t\n"\'\\><~|&;$*?#()`'):
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$")
    return f'"{escaped}"'


def _linux_gui_launcher_text(entry: AutostartEntry) -> str:
    """The `.desktop` entry: the same command, the same environment and the import root as its working directory."""
    from agi_maestro import paths

    command = list(entry.argv)
    if entry.environment:
        command = ["env", *[f"{name}={value}" for name, value in sorted(entry.environment.items())], *command]
    lines = [
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.0",
        f"Name={entry.label}",
        "Comment=Open the AGI Maestro GUI",
        "Exec=" + " ".join(_desktop_exec_quote(part) for part in command),
        f"Path={paths.import_root()}",
        "Terminal=false",
        "Categories=Development;",
        "",
    ]
    return "\n".join(lines)


def _linux_gui_launcher_install(entry: AutostartEntry, target: Path) -> dict[str, Any]:
    """Write the `.desktop` entry; the applications directory is the user's own, so no elevation is needed."""
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_linux_gui_launcher_text(entry), encoding="utf-8", newline="")
    try:
        target.chmod(0o755)
    except OSError:
        pass
    return {
        "status": "INSTALLED",
        "platform": "linux",
        "supported": True,
        "path": str(target),
        "command": list(entry.argv),
        "home": str(entry.home),
    }


# --- autostart: the shared helpers ---------------------------------------------------------------------------------

def _user_name() -> str:
    """The account this process runs as, or ``""`` when it cannot be told."""
    import getpass

    try:
        return str(getpass.getuser() or "").strip()
    except Exception:  # noqa: BLE001 - an unknown user name is reported, never raised
        return ""


def _user_id(uid: int | None = None) -> int:
    """The numeric user id launchd's ``gui/<uid>`` domain needs; 0 where the platform has none."""
    if uid is not None:
        return int(uid)
    getuid = getattr(os, "getuid", None)
    try:
        return int(getuid()) if callable(getuid) else 0
    except OSError:
        return 0


def _run_autostart(runner: Callable[..., Any] | None, argv: list[str]) -> Any:
    """Run one platform command as an argument list, never through a shell."""
    run = runner or AUTOSTART_RUNNER
    return run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=AUTOSTART_TIMEOUT_SECONDS,
        stdin=subprocess.DEVNULL,
        **no_window_kwargs(),
    )


def _completed_code(result: Any) -> int:
    """A completed process's exit code, 1 when it cannot be read."""
    try:
        return int(getattr(result, "returncode", 1))
    except (TypeError, ValueError):
        return 1


def _completed_text(result: Any) -> str:
    return str(getattr(result, "stdout", "") or "")


def _completed_error(result: Any) -> str:
    return str(getattr(result, "stderr", "") or getattr(result, "stdout", "") or "").strip()


def _remove_file(path: Path) -> bool:
    """Delete a file, and say whether it was there."""
    try:
        path.unlink()
        return True
    except OSError:
        return False


# --- autostart: Windows ---------------------------------------------------------------------------------------------

def _windows_env_file(entry: AutostartEntry) -> Path:
    return entry.home / ENV_FILE_NAME


def _windows_argv(entry: AutostartEntry) -> tuple[str, ...]:
    """The action's command: ``windowless_python()``, the module, the environment file and ``engine run``.

    No ``cmd.exe`` and no console window: the task starts the interpreter itself, and the environment the action
    cannot carry travels in ``engine-env.json`` (ADR 0015 §1, §9).
    """
    return (windowless_python(), "-m", "agi_maestro", "--env-file", str(_windows_env_file(entry)), "engine", "run")


def _windows_env_document(entry: AutostartEntry) -> dict[str, str]:
    """The ``engine-env.json`` content: the kept environment, and the supervised flag when the entry carries it.

    Only the names of :data:`ENV_FILE_NAMES` travel, and only when they are set; a secret never does.
    """
    document = {name: str(entry.environment[name]) for name in AUTOSTART_ENV_NAMES if entry.environment.get(name)}
    if entry.environment.get(SUPERVISED_ENV):
        document[SUPERVISED_ENV] = str(entry.environment[SUPERVISED_ENV])
    return document


def _windows_env_text(entry: AutostartEntry) -> str:
    return json.dumps(_windows_env_document(entry), indent=2, sort_keys=True) + "\n"


def _windows_install_script(entry: AutostartEntry, user: str) -> str:
    """The PowerShell script that registers ``\\AGIMaestro\\Engine`` for the current user, without administrator rights.

    The trigger is ``AtLogOn`` for the user, the action runs ``windowless_python()`` with ``-m agi_maestro
    --env-file <data dir>\\engine-env.json engine run`` from the package's import root, and the settings keep one
    instance, no time limit, three restarts a minute apart, a start after a missed time, and a run on batteries.
    """
    from agi_maestro import paths

    argv = _windows_argv(entry)
    action_argument = subprocess.list2cmdline(list(argv[1:]))
    return "; ".join([
        "$ErrorActionPreference='Stop'",
        f"$a = New-ScheduledTaskAction -Execute {_ps_quote(argv[0])} -Argument {_ps_quote(action_argument)}"
        f" -WorkingDirectory {_ps_quote(str(paths.import_root()))}",
        f"$t = New-ScheduledTaskTrigger -AtLogOn -User {_ps_quote(user)}",
        "$s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero)"
        " -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable"
        " -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries",
        f"$p = New-ScheduledTaskPrincipal -UserId {_ps_quote(user)} -LogonType Interactive -RunLevel Limited",
        f"Register-ScheduledTask -TaskPath {_ps_quote(WINDOWS_TASK_PATH)} -TaskName {_ps_quote(WINDOWS_TASK_NAME)}"
        " -Action $a -Trigger $t -Settings $s -Principal $p"
        " -Description 'AGI Maestro: the Engine, started at logon' -Force | Out-Null",
    ])


def _windows_autostart_install(entry: AutostartEntry, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    user = _windows_user_name()
    if not user:
        raise RuntimeError("The current Windows user name is unknown, so the task cannot be registered for it.")
    env_file = _windows_env_file(entry)
    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_file.write_text(_windows_env_text(entry), encoding="utf-8", newline="")
    restricted = restrict_to_user(env_file)
    result = _run_autostart(
        runner,
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _windows_install_script(entry, user)],
    )
    if _completed_code(result) != 0:
        raise RuntimeError(f"Register-ScheduledTask failed: {_completed_error(result)[:600]}")
    return {
        "status": "INSTALLED",
        "platform": "windows",
        "supported": True,
        "entry": WINDOWS_TASK_PATH + WINDOWS_TASK_NAME,
        "task": WINDOWS_TASK_PATH + WINDOWS_TASK_NAME,
        "env_file": str(env_file),
        "env_file_restricted": restricted,
        "command": list(_windows_argv(entry)),
        "home": str(entry.home),
    }


def _windows_autostart_status(entry: AutostartEntry, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    script = (
        f"$t = Get-ScheduledTask -TaskPath {_ps_quote(WINDOWS_TASK_PATH)} -TaskName {_ps_quote(WINDOWS_TASK_NAME)}"
        " -ErrorAction SilentlyContinue; "
        "if ($t) { $i = $t | Get-ScheduledTaskInfo; "
        "[pscustomobject]@{state=[string]$t.State; arguments=[string]$t.Actions[0].Arguments; "
        "last_result=$i.LastTaskResult; "
        "last_run=[string]$i.LastRunTime; next_run=[string]$i.NextRunTime} | ConvertTo-Json -Compress }"
    )
    result = _run_autostart(
        runner, ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
    )
    document: dict[str, Any] = {
        "platform": "windows",
        "supported": True,
        "installed": False,
        "enabled": False,
        "entry": WINDOWS_TASK_PATH + WINDOWS_TASK_NAME,
        "task": WINDOWS_TASK_PATH + WINDOWS_TASK_NAME,
        "env_file": str(_windows_env_file(entry)),
    }
    text = _completed_text(result).strip()
    if _completed_code(result) != 0 or not text:
        return document
    try:
        parsed = json.loads(text)
    except ValueError:
        return document
    if not isinstance(parsed, dict):
        return document
    state = str(parsed.get("state") or "")
    document.update({
        "installed": True,
        "enabled": state.lower() != "disabled",
        "home": _task_directory(str(parsed.get("arguments") or "")),
        "state": state,
        "last_result": parsed.get("last_result"),
        "last_run": parsed.get("last_run"),
        "next_run": parsed.get("next_run"),
    })
    return document


def _windows_autostart_uninstall(entry: AutostartEntry, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Remove the task, and tell a task that was never there apart from a removal that failed.

    ``Unregister-ScheduledTask`` fails for a missing task and for a permission error alike, so the script probes the
    task first and says ``NOT_PRESENT`` itself; any other non-zero exit is a real error and is reported as ``ERROR``
    with its message, never mapped to ``NOT_PRESENT`` (ADR 0015 §1, §9).
    """
    script = "; ".join([
        "$ErrorActionPreference='Stop'",
        f"$t = Get-ScheduledTask -TaskPath {_ps_quote(WINDOWS_TASK_PATH)}"
        f" -TaskName {_ps_quote(WINDOWS_TASK_NAME)} -ErrorAction SilentlyContinue",
        "if (-not $t) { Write-Output 'NOT_PRESENT'; exit 0 }",
        f"Unregister-ScheduledTask -TaskPath {_ps_quote(WINDOWS_TASK_PATH)}"
        f" -TaskName {_ps_quote(WINDOWS_TASK_NAME)} -Confirm:$false",
        "Write-Output 'REMOVED'",
    ])
    result = _run_autostart(
        runner, ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]
    )
    code = _completed_code(result)
    text = _completed_text(result).strip()
    if code != 0:
        status = "ERROR"
    elif "NOT_PRESENT" in text:
        status = "NOT_PRESENT"
    else:
        status = "REMOVED"
    env_file = _windows_env_file(entry)
    removed_env = _remove_file(env_file)
    # An entry an earlier version registered ran through this file; it is ours to remove too.
    removed_legacy = _remove_file(entry.home / LEGACY_LAUNCH_FILE_NAME)
    document: dict[str, Any] = {
        "status": status,
        "platform": "windows",
        "supported": True,
        "entry": WINDOWS_TASK_PATH + WINDOWS_TASK_NAME,
        "task": WINDOWS_TASK_PATH + WINDOWS_TASK_NAME,
        "env_file": str(env_file),
        "env_file_removed": removed_env,
        "legacy_launch_file_removed": removed_legacy,
    }
    if status == "ERROR":
        document["error"] = _completed_error(result)[:600] or "Unregister-ScheduledTask failed."
    return document


# --- autostart: Linux -----------------------------------------------------------------------------------------------

def _linux_unit_path(entry: AutostartEntry) -> Path:
    return entry.user_home / ".config" / "systemd" / "user" / ENGINE_UNIT


def _single_line(value: str, *, directive: str) -> str:
    """A value that must stay on one line, refused when it carries ``\\r`` or ``\\n``.

    A raw line break would split a unit directive or a plist value in two, so it is refused before anything is
    written rather than escaped (ADR 0015 §1, §9).
    """
    text = str(value)
    if "\r" in text or "\n" in text:
        raise ValueError(f"{directive} cannot carry a line break: {text!r}")
    return text


def _systemd_exec_quote(value: str) -> str:
    """One ``ExecStart=`` argument: quoted, with ``$`` doubled because systemd expands it in that directive only."""
    escaped = (
        _single_line(value, directive="ExecStart=")
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "$$")
        .replace("%", "%%")
    )
    return f'"{escaped}"'


def _systemd_path_quote(value: str) -> str:
    """A ``WorkingDirectory=`` value: unquoted, because systemd does not unquote it and needs a leading ``/``.

    Only ``%`` doubles: ``WorkingDirectory=`` expands specifiers but not ``$``, so a ``$$`` there would stay literal.
    """
    return _single_line(value, directive="WorkingDirectory=").replace("%", "%%")


def _systemd_env_quote(value: str) -> str:
    """An ``Environment=`` value: quoted, with ``\\``, ``"`` and ``%`` escaped and ``$`` left alone.

    ``Environment=`` does not expand ``$``, so doubling it there would put a literal ``$$`` in the Engine's
    environment.
    """
    escaped = (
        _single_line(value, directive="Environment=")
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("%", "%%")
    )
    return f'"{escaped}"'


def _linux_unit_text(entry: AutostartEntry) -> str:
    """The systemd user unit: the argv, the environment, the restart policy and ``WantedBy=default.target``.

    ``WorkingDirectory`` is the package's import root, so ``-m agi_maestro`` resolves from a source checkout even when
    ``PYTHONPATH`` is not set (ADR 0015 §1, §9). ``Restart=on-failure`` keeps a clean `engine stop` (exit 0) stopped
    and ``RestartPreventExitStatus=4`` keeps a second Engine that lost the lock from looping, while an upgrade drain
    (exit 75) and a crash still restart. ``StartLimitIntervalSec`` and ``StartLimitBurst`` bound a crash on start:
    systemd's defaults (5 starts in 10 s) never trip with ``RestartSec=5``.
    """
    from agi_maestro import paths

    environment = {**entry.environment, SUPERVISED_ENV: "1"}
    lines = [
        "[Unit]",
        "Description=AGI Maestro Engine",
        f"StartLimitIntervalSec={START_LIMIT_INTERVAL_SECONDS}",
        f"StartLimitBurst={START_LIMIT_BURST}",
        "",
        "[Service]",
        "Type=simple",
        f"WorkingDirectory={_systemd_path_quote(str(paths.import_root()))}",
        "ExecStart=" + " ".join(_systemd_exec_quote(part) for part in entry.argv),
    ]
    lines.extend(
        f"Environment={_systemd_env_quote(f'{name}={value}')}" for name, value in sorted(environment.items())
    )
    lines.extend([
        "Restart=on-failure",
        f"RestartSec={RESTART_SECONDS}",
        f"RestartPreventExitStatus={ENGINE_LOCK_EXIT_CODE}",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ])
    return "\n".join(lines)


def _linux_user_systemd(runner: Callable[..., Any] | None) -> tuple[bool, str]:
    """Whether a user systemd instance answers. There is no cron fallback (ADR 0015 §9)."""
    try:
        result = _run_autostart(runner, ["systemctl", "--user", "show-environment"])
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"systemctl is not available: {exc}"
    if _completed_code(result) == 0:
        return True, ""
    detail = _completed_error(result)
    return False, f"no user systemd instance{': ' + detail if detail else ''}"


def _linux_autostart_install(entry: AutostartEntry, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Write the unit and hand the Engine to systemd.

    A re-install of an already active unit uses ``restart``: ``enable --now`` leaves an active unit alone, so the new
    settings and the new environment would not take effect until the next login (ADR 0015 §1, §9).
    """
    unit = _linux_unit_path(entry)
    available, reason = _linux_user_systemd(runner)
    if not available:
        return {
            "status": "UNSUPPORTED",
            "platform": "linux",
            "supported": False,
            "reason": reason,
            "entry": str(unit),
            "unit": ENGINE_UNIT,
            "command": entry.command,
        }
    text = _linux_unit_text(entry)  # refuses a line break before anything is written
    active = _completed_code(_run_autostart(runner, ["systemctl", "--user", "is-active", ENGINE_UNIT])) == 0
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(text, encoding="utf-8")
    commands = [["systemctl", "--user", "daemon-reload"]]
    if active:
        commands.extend([
            ["systemctl", "--user", "enable", ENGINE_UNIT],
            ["systemctl", "--user", "restart", ENGINE_UNIT],
        ])
    else:
        commands.append(["systemctl", "--user", "enable", "--now", ENGINE_UNIT])
    for argv in commands:
        result = _run_autostart(runner, argv)
        if _completed_code(result) != 0:
            raise RuntimeError(f"{' '.join(argv)} failed: {_completed_error(result)[:600]}")
    return {
        "status": "INSTALLED",
        "platform": "linux",
        "supported": True,
        "entry": str(unit),
        "unit": ENGINE_UNIT,
        "command": entry.command,
        "home": str(entry.home),
        "restarted": active,
        "linger": linger_hint(),
    }


def _linux_autostart_status(entry: AutostartEntry, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    unit = _linux_unit_path(entry)
    document: dict[str, Any] = {
        "platform": "linux",
        "supported": True,
        "installed": unit.is_file(),
        "enabled": False,
        "active": False,
        "entry": str(unit),
        "unit": ENGINE_UNIT,
        "linger": linger_hint(),
    }
    if document["installed"]:
        document["home"] = _unit_directory(unit.read_text(encoding="utf-8", errors="replace"))
    available, reason = _linux_user_systemd(runner)
    if not available:
        return {**document, "supported": False, "status": "UNSUPPORTED", "reason": reason}
    enabled = _run_autostart(runner, ["systemctl", "--user", "is-enabled", ENGINE_UNIT])
    active = _run_autostart(runner, ["systemctl", "--user", "is-active", ENGINE_UNIT])
    document["enabled"] = _completed_code(enabled) == 0
    document["active"] = _completed_code(active) == 0
    document["state"] = _completed_text(active).strip() or ("active" if document["active"] else "inactive")
    return document


def _linux_autostart_start(entry: AutostartEntry, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    """``systemctl --user start`` the Engine's unit: the one way a supervised Engine comes back (ADR 0015 §1, §9)."""
    available, reason = _linux_user_systemd(runner)
    unit = _linux_unit_path(entry)
    if not available:
        return {
            "status": "UNSUPPORTED",
            "platform": "linux",
            "supported": False,
            "reason": reason,
            "entry": str(unit),
            "unit": ENGINE_UNIT,
        }
    result = _run_autostart(runner, ["systemctl", "--user", "start", ENGINE_UNIT])
    if _completed_code(result) != 0:
        return {
            "status": "FAILED",
            "platform": "linux",
            "supported": True,
            "reason": _completed_error(result)[:600],
            "entry": str(unit),
            "unit": ENGINE_UNIT,
        }
    return {
        "status": "STARTED",
        "platform": "linux",
        "supported": True,
        "via": "systemd",
        "entry": str(unit),
        "unit": ENGINE_UNIT,
    }


def _linux_autostart_uninstall(entry: AutostartEntry, *, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    unit = _linux_unit_path(entry)
    available, reason = _linux_user_systemd(runner)
    if not available:
        # The unit file is still ours to remove, even when nothing can be told to stop.
        removed = _remove_file(unit)
        return {
            "status": "REMOVED" if removed else "NOT_PRESENT",
            "platform": "linux",
            "supported": False,
            "reason": reason,
            "entry": str(unit),
            "unit": ENGINE_UNIT,
        }
    _run_autostart(runner, ["systemctl", "--user", "disable", "--now", ENGINE_UNIT])
    removed = _remove_file(unit)
    _run_autostart(runner, ["systemctl", "--user", "daemon-reload"])
    return {
        "status": "REMOVED" if removed else "NOT_PRESENT",
        "platform": "linux",
        "supported": True,
        "entry": str(unit),
        "unit": ENGINE_UNIT,
    }


# --- autostart: macOS -----------------------------------------------------------------------------------------------

def _macos_plist_path(entry: AutostartEntry) -> Path:
    return entry.user_home / "Library" / "LaunchAgents" / f"{entry.label}.plist"


def _macos_plist(entry: AutostartEntry) -> dict[str, Any]:
    """The launchd agent: the argv, the environment, ``RunAtLoad``, ``KeepAlive`` and the Engine's log files.

    ``WorkingDirectory`` is the package's import root, so ``-m agi_maestro`` resolves from a source checkout even when
    ``PYTHONPATH`` is not set (ADR 0015 §1, §9). ``KeepAlive`` restarts only an unsuccessful exit, so a clean
    `engine stop` (exit 0) stays stopped while a crash and an upgrade drain (exit 75) restart; ``ThrottleInterval``
    is the only backoff launchd has, because it has no burst limit.
    """
    from agi_maestro import paths

    log_dir = paths.engine_logs_dir(entry.home)
    environment = {**entry.environment, SUPERVISED_ENV: "1"}
    return {
        "Label": _single_line(entry.label, directive="Label"),
        "ProgramArguments": [_single_line(part, directive="ProgramArguments") for part in entry.command],
        "WorkingDirectory": _single_line(str(paths.import_root()), directive="WorkingDirectory"),
        "EnvironmentVariables": {
            _single_line(name, directive="EnvironmentVariables"): _single_line(
                value, directive="EnvironmentVariables"
            )
            for name, value in environment.items()
        },
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": THROTTLE_INTERVAL_SECONDS,
        "StandardOutPath": _single_line(str(log_dir / "engine-stdout.log"), directive="StandardOutPath"),
        "StandardErrorPath": _single_line(str(log_dir / "engine-stderr.log"), directive="StandardErrorPath"),
    }


def _macos_loaded(entry: AutostartEntry, *, runner: Callable[..., Any] | None, uid: int | None) -> bool:
    result = _run_autostart(runner, ["launchctl", "print", f"gui/{_user_id(uid)}/{entry.label}"])
    return _completed_code(result) == 0


def _macos_autostart_install(
    entry: AutostartEntry, *, runner: Callable[..., Any] | None = None, uid: int | None = None
) -> dict[str, Any]:
    import plistlib

    from agi_maestro import paths

    plist_path = _macos_plist_path(entry)
    payload = _macos_plist(entry)  # refuses a line break before anything is written
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    paths.engine_logs_dir(entry.home).mkdir(parents=True, exist_ok=True)
    plist_path.write_bytes(plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True))
    domain = f"gui/{_user_id(uid)}"
    if _macos_loaded(entry, runner=runner, uid=uid):
        # launchd refuses a second bootstrap of a loaded label: unload it first.
        _run_autostart(runner, ["launchctl", "bootout", f"{domain}/{entry.label}"])
    result = _run_autostart(runner, ["launchctl", "bootstrap", domain, str(plist_path)])
    if _completed_code(result) != 0:
        raise RuntimeError(f"launchctl bootstrap failed: {_completed_error(result)[:600]}")
    return {
        "status": "INSTALLED",
        "platform": "macos",
        "supported": True,
        "entry": str(plist_path),
        "label": entry.label,
        "domain": domain,
        "command": entry.command,
        "home": str(entry.home),
        "log_dir": str(paths.engine_logs_dir(entry.home)),
    }


def _macos_autostart_status(
    entry: AutostartEntry, *, runner: Callable[..., Any] | None = None, uid: int | None = None
) -> dict[str, Any]:
    plist_path = _macos_plist_path(entry)
    loaded = _macos_loaded(entry, runner=runner, uid=uid)
    installed = plist_path.is_file()
    return {
        "platform": "macos",
        "supported": True,
        "installed": installed,
        "home": _agent_directory(plist_path.read_bytes()) if installed else None,
        "enabled": loaded,
        "loaded": loaded,
        "entry": str(plist_path),
        "label": entry.label,
        "domain": f"gui/{_user_id(uid)}",
    }


def _macos_autostart_start(
    entry: AutostartEntry, *, runner: Callable[..., Any] | None = None, uid: int | None = None
) -> dict[str, Any]:
    """``launchctl kickstart`` the Engine's agent: the one way a supervised Engine comes back (ADR 0015 §1, §9)."""
    plist_path = _macos_plist_path(entry)
    domain = f"gui/{_user_id(uid)}"
    # `-k` replaces a run that is still winding down: the Engine that asked for the restart has just released its
    # lock, and the agent must not be left loaded but stopped.
    result = _run_autostart(runner, ["launchctl", "kickstart", "-k", f"{domain}/{entry.label}"])
    document: dict[str, Any] = {
        "platform": "macos",
        "supported": True,
        "via": "launchd",
        "entry": str(plist_path),
        "label": entry.label,
        "domain": domain,
    }
    if _completed_code(result) != 0:
        return {**document, "status": "FAILED", "reason": _completed_error(result)[:600]}
    return {**document, "status": "STARTED"}


def _macos_autostart_uninstall(
    entry: AutostartEntry, *, runner: Callable[..., Any] | None = None, uid: int | None = None
) -> dict[str, Any]:
    plist_path = _macos_plist_path(entry)
    _run_autostart(runner, ["launchctl", "bootout", f"gui/{_user_id(uid)}/{entry.label}"])
    removed = _remove_file(plist_path)
    return {
        "status": "REMOVED" if removed else "NOT_PRESENT",
        "platform": "macos",
        "supported": True,
        "entry": str(plist_path),
        "label": entry.label,
    }


# --- hardware ------------------------------------------------------------------------------------------------------

def _windows_total_memory() -> int | None:  # pragma: no cover - Windows only
    import ctypes

    class MemoryStatusEx(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    status = MemoryStatusEx()
    status.dwLength = ctypes.sizeof(MemoryStatusEx)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return int(status.ullTotalPhys) or None


def _linux_total_memory() -> int | None:
    try:
        raw = Path("/proc/meminfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in raw.splitlines():
        key, _, rest = line.partition(":")
        if key.strip() != "MemTotal":
            continue
        fields = rest.split()
        if fields and fields[0].isdigit():
            return int(fields[0]) * 1024  # /proc/meminfo reports kB
        return None
    return None


def _macos_total_memory() -> int | None:  # pragma: no cover - macOS only
    try:
        out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=10,
                             stdin=subprocess.DEVNULL, **no_window_kwargs())
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (out.stdout or "").strip()
    return int(text) if out.returncode == 0 and text.isdigit() else None


def total_memory_bytes() -> int | None:
    """The machine's physical memory in bytes, or ``None`` when it cannot be read (ADR 0011 §1: discovery reports
    facts, it never raises)."""
    try:
        if IS_WINDOWS:
            return _windows_total_memory()
        if IS_MACOS:
            return _macos_total_memory()
        return _linux_total_memory()
    except Exception:  # noqa: BLE001 - a hardware probe never fails discovery
        return None


# --- desktop notifications ------------------------------------------------------------------------------------------

DESKTOP_APP_ID = "AGI Maestro"
DESKTOP_TIMEOUT_SECONDS = 10
# The statuses a desktop notification reports: it was shown, the platform has no facility for it, or the facility
# itself failed. A missing facility is never an error (ADR 0015 §6).
DESKTOP_SENT = "sent"
DESKTOP_SKIPPED = "skipped"
DESKTOP_FAILED = "failed"

# The Windows toast, through the Windows Runtime from PowerShell: no new dependency, and the text is a literal that
# `_ps_quote` quotes, so a quote, a newline or a typographic apostrophe in it cannot end the string.
_WINDOWS_TOAST_SCRIPT = """
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml({xml})
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier({app_id}).Show($toast)
"""

# The macOS notification: the text travels as `argv`, so `osascript` never parses it as AppleScript source.
_MACOS_NOTIFY_SCRIPT = (
    "on run argv\n"
    "  display notification (item 1 of argv) with title (item 2 of argv)\n"
    "end run\n"
)

# The characters a notification's text never carries: the C0 and C1 control ranges, and the two Unicode line
# separators. A terminal escape or a carriage return in a title is not text, it is an instruction to the terminal.
# Each one becomes a space, so removing it never joins two words.
_CONTROL_CHARACTERS: dict[int, str] = {
    **{code: " " for code in range(0x00, 0x20)},
    **{code: " " for code in range(0x7F, 0xA0)},
    0x2028: " ",
    0x2029: " ",
}


def notification_text(value: Any) -> str:
    """A title or a body as a notification carries it: one line, no control character, and never a leading ``-``.

    ``--`` in the argument list already ends option parsing (ADR 0015 §6); this is the second line of defence, so a
    text can never be read as a flag even by a program that ignores ``--``, and a control character can never reach a
    terminal, a toast's XML or a notification daemon.
    """
    text = " ".join(str(value or "").translate(_CONTROL_CHARACTERS).split())
    if text.startswith("-"):
        text = f" {text}"
    return text


def _desktop_platform(platform: str | None = None) -> str:
    """``windows``, ``macos`` or ``linux``: the platform whose facility a notification uses."""
    if platform:
        return str(platform).strip().lower()
    if IS_WINDOWS:
        return "windows"
    if IS_MACOS:
        return "macos"
    return "linux"


def _toast_xml(title: str, body: str) -> str:
    """The toast's XML, with every text node escaped: the title and the body are data, never markup."""
    from xml.sax.saxutils import escape

    lines = [f"<text>{escape(str(title))}</text>"]
    if str(body or "").strip():
        lines.append(f"<text>{escape(str(body))}</text>")
    return (
        '<toast><visual><binding template="ToastGeneric">'
        + "".join(lines)
        + "</binding></visual></toast>"
    )


def desktop_notify(
    title: str,
    body: str = "",
    *,
    platform: str | None = None,
    runner: Callable[..., Any] | None = None,
    which: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Show one desktop notification (ADR 0015 §6), and report what happened.

    - **Windows:** a toast through the Windows Runtime, from PowerShell, with the app id ``AGI Maestro``. The script
      is one argument of an argument list, and the title and the body are PowerShell literals (``_ps_quote``), so no
      shell ever parses them.
    - **Linux:** ``notify-send`` when it is on ``PATH``.
    - **macOS:** ``osascript``, with the text passed as ``argv`` through ``on run argv``.

    On Linux and macOS the text follows a ``--``, so a title or a body that starts with ``-`` is never read as an
    option, and :func:`notification_text` strips the control characters and the leading ``-`` of both (ADR 0015 §6).

    A missing facility is ``skipped`` with the reason, never an error. ``runner`` and ``which`` are the seams a test
    fakes, so no test starts PowerShell, ``notify-send`` or ``osascript``.
    """
    run = runner or subprocess.run
    find = which or shutil.which
    target = _desktop_platform(platform)
    text = notification_text(title) or "AGI Maestro"
    detail = notification_text(body)
    if target == "windows":
        script = _WINDOWS_TOAST_SCRIPT.format(
            xml=_ps_quote(_toast_xml(text, detail)), app_id=_ps_quote(DESKTOP_APP_ID)
        )
        argv = ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]
    elif target == "macos":
        argv = ["osascript", "-e", _MACOS_NOTIFY_SCRIPT, "--", detail, text]
    else:
        binary = find("notify-send")
        if not binary:
            return {
                "status": DESKTOP_SKIPPED,
                "reason": "notify-send is not on PATH",
                "platform": target,
                "argv": [],
            }
        argv = [str(binary), "--app-name", DESKTOP_APP_ID, "--", text]
        if detail:
            argv.append(detail)
    try:
        completed = run(
            argv,
            capture_output=True,
            text=True,
            timeout=DESKTOP_TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
            shell=False,
            **no_window_kwargs(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "status": DESKTOP_FAILED,
            "reason": f"{type(exc).__name__}: {exc}",
            "platform": target,
            "argv": argv,
        }
    code = int(getattr(completed, "returncode", 1) or 0)
    if code != 0:
        detail_text = str(getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or "").strip()
        return {
            "status": DESKTOP_FAILED,
            "reason": (detail_text or f"the notification command exited with code {code}")[:400],
            "platform": target,
            "argv": argv,
        }
    return {"status": DESKTOP_SENT, "reason": None, "platform": target, "argv": argv}
