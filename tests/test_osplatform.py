"""ADR 0010: the platform layer works on the platform it runs on (these tests run on Windows and Linux in CI), and no
other module checks the operating system itself."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from agi_maestro import osplatform, paths


def test_process_start_identifies_a_running_process_and_reports_ended_ones() -> None:
    me = osplatform.process_start(os.getpid())
    assert me is not None and me == osplatform.process_start(os.getpid())  # stable for one process
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], **osplatform.own_session_kwargs())
    try:
        started = osplatform.process_start(child.pid)
        assert started is not None
        if sys.platform in ("win32", "linux"):
            assert started not in (0, me)  # a real, distinct start time
    finally:
        osplatform.kill_tree(child)
        child.wait(timeout=30)
    deadline = time.monotonic() + 10
    while osplatform.process_start(child.pid) is not None and time.monotonic() < deadline:
        time.sleep(0.2)
    assert osplatform.process_start(child.pid) is None
    assert osplatform.process_start(0) is None and osplatform.process_start(-5) is None


def test_exclusive_lock_is_exclusive(tmp_path: Path) -> None:
    lock_file = tmp_path / "x.lock"
    with open(lock_file, "a+b") as first:
        assert osplatform.lock_exclusive(first)
        # A second holder in another process must not get it.
        code = ("import sys; sys.path.insert(0, sys.argv[2]); from agi_maestro import osplatform\n"
                "fh = open(sys.argv[1], 'a+b'); sys.exit(0 if osplatform.lock_exclusive(fh) else 3)")
        other = subprocess.run([sys.executable, "-c", code, str(lock_file), str(paths.import_root())], timeout=60)
        assert other.returncode == 3
        osplatform.unlock(first)
        # Still open here: the lock must be free because of unlock(), not because the file was closed.
        other = subprocess.run([sys.executable, "-c", code, str(lock_file), str(paths.import_root())], timeout=60)
        assert other.returncode == 0


def test_a_file_system_that_cannot_lock_is_not_a_held_lock(tmp_path: Path, monkeypatch) -> None:
    import errno

    import pytest

    def no_locks(*_a: object) -> None:
        raise OSError(errno.ENOLCK, "No locks available")

    if sys.platform == "win32":
        import msvcrt

        monkeypatch.setattr(msvcrt, "locking", no_locks)
    else:
        import fcntl

        monkeypatch.setattr(fcntl, "flock", no_locks)
    with open(tmp_path / "x.lock", "a+b") as fh, pytest.raises(osplatform.LockUnsupported, match="cannot lock"):
        osplatform.lock_exclusive(fh)


def test_detached_child_runs_and_writes_its_output(tmp_path: Path) -> None:
    out = tmp_path / "out.log"
    code = "import os, sys; print('hello from the child'); print(os.getsid(0) if hasattr(os, 'getsid') else -1)"
    with open(out, "ab") as log:
        proc = osplatform.spawn_detached([sys.executable, "-c", code], env=dict(os.environ), stdout=log)
    proc.wait(timeout=60)
    text = out.read_text(encoding="utf-8", errors="replace").split()
    assert "hello" in text
    if hasattr(os, "getsid"):  # POSIX: a session of its own, so closing the parent's terminal does not stop it
        assert int(text[-1]) != os.getsid(0)


def test_interpreters_and_defaults() -> None:
    assert Path(osplatform.console_python()).exists() and Path(osplatform.windowless_python()).exists()
    assert osplatform.case_insensitive_paths() is (sys.platform in ("win32", "darwin"))
    assert osplatform.no_window_kwargs() == ({"creationflags": 0x08000000} if sys.platform == "win32" else {})


def test_only_the_platform_layer_checks_the_operating_system() -> None:
    # The platform layer, by path: `osplatform.py`, and the tray's Win32 backend, which cannot reach the
    # notification area any other way than through ctypes (ADR 0022 §1). The update helper is the third: it runs as
    # one copied file while the installed package, `osplatform` included, is being replaced (ADR 0025 §5).
    allowed = {"osplatform.py", "tray/windows.py", "update_helper.py"}
    offenders = []
    root = paths.package_root()
    for f in sorted(root.rglob("*.py")):
        if f.relative_to(root).as_posix() in allowed:
            continue
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and (
                    (node.value.id == "os" and node.attr in ("name", "uname"))
                    or (node.value.id == "sys" and node.attr == "platform")
                    or (node.value.id == "platform" and node.attr in ("system", "platform", "win32_ver", "mac_ver"))):
                offenders.append(f"{f.name}:{node.lineno}")
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
                if {"msvcrt", "fcntl", "ctypes", "winreg"} & set(names):
                    offenders.append(f"{f.name}:{node.lineno} imports an OS module")
    assert offenders == [], "use agi_maestro.osplatform instead:\n" + "\n".join(offenders)


def test_weekly_schedule_outside_windows_says_what_to_do(monkeypatch) -> None:
    import pytest

    from agi_maestro import weekly_scheduler as ws

    monkeypatch.setattr(osplatform, "IS_WINDOWS", False)
    with pytest.raises(ValueError):  # bad input is reported first, on every platform
        ws.install(paths.app_home(), day="XYZ")
    with pytest.raises(ws.ScheduleUnsupported, match="-m agi_maestro weekly") as err:
        ws.install(paths.app_home(), day="wed", time="05:30")
    assert "30 5 * * 3  cd " in str(err.value) and str(paths.import_root()) in str(err.value)
    assert ws.status() == {"installed": False, "supported": False, "manual": ws.manual_schedule_hint()}
    assert ws.remove(paths.app_home()) == {"status": "NOT_PRESENT", "supported": False}


def test_redirected_path_reports_only_a_package_redirect(tmp_path: Path) -> None:
    home = tmp_path / "AppData" / "Local" / "agi-maestro"
    home.mkdir(parents=True)
    package = tmp_path / "Packages" / "Claude_abc" / "LocalCache" / "Local" / "agi-maestro"
    package.mkdir(parents=True)
    assert osplatform.redirected_path(home, final_path=lambda _p: str(package)) == package
    assert osplatform.redirected_path(home, final_path=lambda _p: str(home)) is None  # not redirected
    junction = tmp_path / "elsewhere" / "agi-maestro"
    junction.mkdir(parents=True)
    assert osplatform.redirected_path(home, final_path=lambda _p: str(junction)) is None  # a junction, not a package

    def failing(_p: Path) -> str:
        raise OSError("cannot resolve")

    assert osplatform.redirected_path(home, final_path=failing) is None
    assert osplatform.redirected_path(home, final_path=lambda _p: "") is None


def test_redirected_path_strips_the_extended_prefix(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    package = tmp_path / "Packages" / "Claude_abc" / "LocalCache" / "home"
    package.mkdir(parents=True)
    assert osplatform.redirected_path(home, final_path=lambda _p: "\\\\?\\" + str(package)) == package
    assert osplatform._strip_extended_prefix("\\\\?\\C:\\Users\\x") == "C:\\Users\\x"
    assert osplatform._strip_extended_prefix("\\\\?\\UNC\\server\\share\\x") == "\\\\server\\share\\x"
    assert osplatform._strip_extended_prefix("C:\\Users\\x") == "C:\\Users\\x"


def test_total_memory_bytes_is_a_positive_int_or_none() -> None:
    value = osplatform.total_memory_bytes()
    assert value is None or (isinstance(value, int) and value > 0)


class _FakePopen:
    def __init__(self, pid: int) -> None:
        self.pid = pid

    def poll(self) -> int | None:
        return None


def test_spawn_detached_windows_order_and_modes(tmp_path: Path, monkeypatch) -> None:
    import json

    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    log_file = tmp_path / "out.log"

    # 1. Breakaway succeeds -> mode 'breakaway', WMI never called.
    wmi_calls: list[tuple[Any, dict[str, Any]]] = []
    popen_flags: list[int] = []

    def fake_run(cmd: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        wmi_calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="4242\n", stderr="")

    def fake_popen_breakaway(_cmd: list[str], **kwargs: Any) -> _FakePopen:
        popen_flags.append(int(kwargs.get("creationflags") or 0))
        return _FakePopen(1111)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", fake_popen_breakaway)
    with open(log_file, "ab") as log:
        proc = osplatform.spawn_detached(["echo", "hi"], env={"K": "V"}, stdout=log, app_home=tmp_path)
    assert proc.pid == 1111 and proc.mode == "breakaway"
    assert popen_flags[-1] & osplatform._CREATE_BREAKAWAY_FROM_JOB
    assert wmi_calls == []

    # 2. Breakaway raises OSError, WMI succeeds -> mode 'wmi' with WMI pid and launch file written.
    def fake_popen_no_breakaway(_cmd: list[str], **kwargs: Any) -> _FakePopen:
        flags = int(kwargs.get("creationflags") or 0)
        if flags & osplatform._CREATE_BREAKAWAY_FROM_JOB:
            raise OSError("job forbids breakaway")
        return _FakePopen(2222)

    monkeypatch.setattr(subprocess, "Popen", fake_popen_no_breakaway)
    with open(log_file, "ab") as log:
        proc = osplatform.spawn_detached(["echo", "hi"], env={"K": "V"}, stdout=log, app_home=tmp_path)
    assert proc.pid == 4242 and proc.mode == "wmi"
    assert len(wmi_calls) == 1
    ps_cmd, ps_kwargs = wmi_calls[0]
    assert isinstance(ps_cmd, list) and ps_cmd[:4] == ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
    assert ps_kwargs.get("shell") is not True
    launch_files = list((tmp_path / "locks").glob("launch-*.json"))
    assert len(launch_files) == 1
    payload = json.loads(launch_files[0].read_text(encoding="utf-8"))
    # "K" is not on the allow-list: a launch file carries only the program's own settings and the interpreter's.
    assert payload["argv"] == ["echo", "hi"] and payload["env"] == {} and payload["log_path"] == str(log_file)
    launch_files[0].unlink()

    # 3. Both breakaway and WMI fail -> mode 'in-job' and launch file cleaned up.
    def fake_run_fail(cmd: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Access denied")

    monkeypatch.setattr(subprocess, "run", fake_run_fail)
    with open(log_file, "ab") as log:
        proc = osplatform.spawn_detached(["echo", "hi"], env={"K": "V"}, stdout=log, app_home=tmp_path)
    assert proc.pid == 2222 and proc.mode == "in-job"
    assert list((tmp_path / "locks").glob("launch-*.json")) == []


def test_wmi_powershell_command_is_list_and_quotes_single_quote(tmp_path: Path, monkeypatch) -> None:
    quoted_home = tmp_path / "O'Brien"
    launch_file = quoted_home / "locks" / "launch-1.json"
    cmd = osplatform._wmi_powershell_command(
        [sys.executable, "-m", "agi_maestro", "_launch", str(launch_file)],
        str(quoted_home / "src"),
    )
    assert isinstance(cmd, list)
    assert cmd[:4] == ["powershell", "-NoProfile", "-NonInteractive", "-Command"]
    assert "Invoke-CimMethod" in cmd[4] and "Win32_Process" in cmd[4]
    assert "O''Brien" in cmd[4]
    assert "O'Brien" not in cmd[4]

    # Also verify spawn_detached passes an argument list without shell=True when app_home contains a single quote.
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    recorded: list[tuple[Any, dict[str, Any]]] = []

    def fail_breakaway(_cmd: list[str], **kwargs: Any) -> _FakePopen:
        if int(kwargs.get("creationflags") or 0) & osplatform._CREATE_BREAKAWAY_FROM_JOB:
            raise OSError("denied")
        return _FakePopen(3333)

    def fake_run(ps_cmd: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((ps_cmd, kwargs))
        return subprocess.CompletedProcess(ps_cmd, 0, stdout="5150\n", stderr="")

    monkeypatch.setattr(subprocess, "Popen", fail_breakaway)
    monkeypatch.setattr(subprocess, "run", fake_run)
    log_file = tmp_path / "wmi.log"
    with open(log_file, "ab") as log:
        proc = osplatform.spawn_detached(["echo", "x"], env={}, stdout=log, app_home=quoted_home)
    assert proc.mode == "wmi" and proc.pid == 5150
    ps_cmd, ps_kwargs = recorded[0]
    assert isinstance(ps_cmd, list) and ps_kwargs.get("shell") is not True
    assert "O''Brien" in ps_cmd[4]


def test_internal_launch_subcommand_applies_env_appends_log_deletes_file_and_returns_exit_code(
    tmp_path: Path, monkeypatch
) -> None:
    import json

    import pytest

    from agi_maestro import cli

    log_file = tmp_path / "logs" / "child.log"
    log_file.parent.mkdir(parents=True, exist_ok=True)
    log_file.write_text("before-launch\n", encoding="utf-8")

    child_code = (
        "import os, sys; "
        "print('env=' + os.environ.get('AGI_MAESTRO_LAUNCH_MARKER', '')); "
        "print('dropped=' + os.environ.get('AGI_LAUNCH_MARKER', 'absent')); "
        "print('launched_by=' + os.environ.get('AGI_MAESTRO_LAUNCHED_BY', '')); "
        "sys.stderr.write('stderr-line\\n'); "
        "sys.exit(7)"
    )
    launch_file = tmp_path / "locks" / "launch-test.json"
    launch_file.parent.mkdir(parents=True, exist_ok=True)
    launch_file.write_text(
        json.dumps({
            "argv": [sys.executable, "-c", child_code],
            # Only the allow-listed keys reach the child; AGI_LAUNCH_MARKER is not one of them.
            "env": {**os.environ, "AGI_MAESTRO_LAUNCH_MARKER": "from-launch-file",
                    "AGI_LAUNCH_MARKER": "must-not-travel"},
            "log_path": str(log_file),
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(sys, "argv", ["cli.py", "_launch", str(launch_file)])
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 7
    assert not launch_file.exists()
    content = log_file.read_text(encoding="utf-8")
    assert "before-launch" in content
    assert "env=from-launch-file" in content
    assert "dropped=absent" in content
    assert "launched_by=_launch" in content
    assert "stderr-line" in content


def _wmi_only_spawn(monkeypatch: Any) -> None:
    """Make spawn_detached take the WMI path: breakaway is refused, WMI answers with a pid."""
    def fake_popen(_cmd: list[str], **kwargs: Any) -> _FakePopen:
        if int(kwargs.get("creationflags") or 0) & osplatform._CREATE_BREAKAWAY_FROM_JOB:
            raise OSError("job forbids breakaway")
        return _FakePopen(2222)

    def fake_run(cmd: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="4242\n", stderr="")

    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    monkeypatch.setattr(subprocess, "run", fake_run)


def test_launch_file_carries_no_secret_and_only_the_allow_listed_environment(
    tmp_path: Path, monkeypatch
) -> None:
    import json

    _wmi_only_spawn(monkeypatch)
    log_file = tmp_path / "out.log"
    child_env = {
        "AGI_MAESTRO_HOME": str(tmp_path),
        "AGI_MAESTRO_MCP_TOKEN": "token-that-must-not-travel",
        "SECRET_X": "secret-that-must-not-travel",
        "PATH": "/usr/bin",
        "PYTHONPATH": "/src",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PYTHONHOME": "/py",
        "VIRTUAL_ENV": "/venv",
        "UNRELATED": "dropped",
    }
    with open(log_file, "ab") as log:
        proc = osplatform.spawn_detached(["echo", "hi"], env=child_env, stdout=log, app_home=tmp_path)
    assert proc.mode == "wmi"

    launch_files = list((tmp_path / "locks").glob("launch-*.json"))
    assert len(launch_files) == 1
    text = launch_files[0].read_text(encoding="utf-8")
    assert json.loads(text)["env"] == {
        "AGI_MAESTRO_HOME": str(tmp_path),
        "PATH": "/usr/bin",
        "PYTHONPATH": "/src",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PYTHONHOME": "/py",
        "VIRTUAL_ENV": "/venv",
    }
    # The token and an unrelated secret are not in the file at all, not even as a name.
    assert "AGI_MAESTRO_MCP_TOKEN" not in text and "token-that-must-not-travel" not in text
    assert "SECRET_X" not in text and "secret-that-must-not-travel" not in text
    assert "UNRELATED" not in text


def test_old_launch_files_are_cleaned_on_spawn(tmp_path: Path, monkeypatch) -> None:
    _wmi_only_spawn(monkeypatch)
    locks = tmp_path / "locks"
    locks.mkdir()
    old = locks / "launch-old.json"
    old.write_text("{}", encoding="utf-8")
    stale = time.time() - osplatform.LAUNCH_FILE_MAX_AGE_SECONDS - 60
    os.utime(old, (stale, stale))
    fresh = locks / "launch-fresh.json"
    fresh.write_text("{}", encoding="utf-8")

    log_file = tmp_path / "out.log"
    with open(log_file, "ab") as log:
        osplatform.spawn_detached(["echo", "hi"], env={}, stdout=log, app_home=tmp_path)

    assert not old.exists()  # never consumed by _launch: removed
    assert fresh.exists()  # young enough to belong to a start in progress
    assert len(list(locks.glob("launch-*.json"))) == 2  # the fresh one and the one just written


def test_detached_process_wait_returns_none_and_kill_stops_the_tree(monkeypatch) -> None:
    proc = osplatform.DetachedProcess(4321, mode="wmi")
    monkeypatch.setattr(osplatform, "process_start", lambda _pid: None)
    assert proc.wait(timeout=1) is None  # no exit code to report: never a fake success

    calls: list[tuple[Any, dict[str, Any]]] = []

    def fake_run(cmd: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    proc.kill()
    assert calls[0][0] == ["taskkill", "/F", "/T", "/PID", "4321"]
    osplatform.kill_tree(proc)  # no Popen handle to reap: kill_tree uses the handle's own kill
    assert calls[1][0] == ["taskkill", "/F", "/T", "/PID", "4321"]


def test_lock_ownership_accepts_the_parent_pid_only_for_the_wmi_launcher(monkeypatch) -> None:
    from agi_maestro import cli

    monkeypatch.delenv(osplatform.LAUNCHED_BY_ENV, raising=False)
    assert cli._lock_owner_pids() == {os.getpid()}
    monkeypatch.setenv(osplatform.LAUNCHED_BY_ENV, osplatform.LAUNCHED_BY_VALUE)
    assert cli._lock_owner_pids() == {os.getpid(), os.getppid()}
    monkeypatch.setenv(osplatform.LAUNCHED_BY_ENV, "a-shell")
    assert cli._lock_owner_pids() == {os.getpid()}


def test_a_detached_start_keeps_the_way_to_the_network_and_no_credential() -> None:
    kept = osplatform.launch_environment({
        "AGI_MAESTRO_HOME": "/data", "AGI_MAESTRO_MCP_TOKEN": "secret", "GIT_CONFIG_GLOBAL": "/etc/gitconfig",
        "SSL_CERT_FILE": "/etc/ca.pem", "HTTPS_PROXY": "http://proxy.example:8080",
        "HTTP_PROXY": "http://user:password@proxy.example:8080", "SOME_API_KEY": "secret",
    })
    assert kept == {"AGI_MAESTRO_HOME": "/data", "GIT_CONFIG_GLOBAL": "/etc/gitconfig",
                    "SSL_CERT_FILE": "/etc/ca.pem", "HTTPS_PROXY": "http://proxy.example:8080"}


def test_a_folder_junction_is_recognised_without_the_newer_pathlib(tmp_path: Path) -> None:
    """Python 3.11 has no `Path.is_junction`, and a junction is no symlink for any version."""
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    assert not osplatform.is_junction(target)
    assert not osplatform.is_junction(link)  # nothing there
    if sys.platform != "win32":
        return
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True, timeout=60)
    assert osplatform.is_junction(link) and not link.is_symlink()
    link.rmdir()
