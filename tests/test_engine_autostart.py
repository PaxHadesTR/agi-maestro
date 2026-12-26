"""ADR 0015 §1, §9: autostart on Windows, Linux and macOS, the supervised drain, and `engine install|uninstall`.

Every platform is exercised on every operating system: the platform functions take the platform explicitly and the
command runner is a fake, so no test registers a task, enables a unit, bootstraps an agent, runs `loginctl`, or starts
a real Engine. `tmp_path` is both the data directory and the user's home directory.
"""

from __future__ import annotations

import builtins
import json
import os
import plistlib
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import __main__ as entrypoint
from agi_maestro import cli, cli_exit, osplatform, paths, weekly_scheduler
from agi_maestro.db import initialize
from agi_maestro.engine import runner


# --- fakes -----------------------------------------------------------------------------------------------------------

def _completed(argv: list[str], code: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, code, stdout=stdout, stderr=stderr)


class FakeRunner:
    """Records every argument list and answers with the queued results, then with ``default_code``."""

    def __init__(self, results: list[Any] | None = None, *, default_code: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.options: list[dict[str, Any]] = []
        self.results = list(results or [])
        self.default_code = default_code

    def __call__(self, argv: list[str], **kwargs: Any) -> Any:
        self.calls.append([str(part) for part in argv])
        self.options.append(dict(kwargs))
        if self.results:
            return self.results.pop(0)
        return _completed(argv, self.default_code)


class FakeClock:
    """A clock that only moves when the Engine sleeps, so a test never waits."""

    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += timedelta(seconds=float(seconds))


class FakeProcess:
    """A child handle with the methods the Engine uses: ``poll``, ``kill`` and ``wait``."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int | None:
        return self.returncode


def _entry(
    tmp_path: Path,
    *,
    argv: tuple[str, ...] = ("/opt/agi/bin/python", "-m", "agi_maestro", "engine", "run"),
    environment: dict[str, str] | None = None,
) -> osplatform.AutostartEntry:
    return osplatform.AutostartEntry(
        argv=argv,
        environment=environment if environment is not None else {"AGI_MAESTRO_HOME": str(tmp_path / "data")},
        label=osplatform.ENGINE_LABEL,
        home=tmp_path / "data",
        user_home=tmp_path,
    )


# --- the entry -------------------------------------------------------------------------------------------------------

def test_the_entry_keeps_only_the_four_names_and_only_when_they_are_set(tmp_path: Path) -> None:
    entry = osplatform.autostart_entry(
        tmp_path / "data",
        env={
            "AGI_MAESTRO_HOME": "/h",
            "AGI_MAESTRO_DB": "/d",
            "PATH": "/bin",
            "AGI_MAESTRO_MCP_TOKEN": "agm_secret",
        },
        user_home=tmp_path,
    )

    assert entry.environment == {"AGI_MAESTRO_HOME": "/h", "AGI_MAESTRO_DB": "/d"}
    assert entry.argv[1:] == ("-m", "agi_maestro", "engine", "run")
    assert entry.label == "com.agimaestro.engine"
    assert entry.home == tmp_path / "data"
    assert entry.user_home == tmp_path
    assert entry.command == list(entry.argv)


def test_the_plan_names_the_entry_and_the_command_without_running_anything(tmp_path: Path) -> None:
    entry = _entry(tmp_path)

    plan = osplatform.autostart_plan(entry, platform="linux")

    assert plan["platform"] == "linux"
    assert plan["entry"] == str(tmp_path / ".config" / "systemd" / "user" / "agimaestro-engine.service")
    assert plan["command"] == list(entry.argv)
    assert plan["home"] == str(tmp_path / "data")
    assert "loginctl enable-linger" in plan["linger"]


def test_the_windows_plan_names_the_env_file_and_the_windowless_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "windowless_python", lambda: r"C:\Python313\pythonw.exe")
    entry = _entry(tmp_path)

    plan = osplatform.autostart_plan(entry, platform="windows")

    env_file = tmp_path / "data" / "engine-env.json"
    assert plan["entry"] == "\\AGIMaestro\\Engine"
    assert plan["env_file"] == str(env_file)
    assert plan["command"] == [
        r"C:\Python313\pythonw.exe", "-m", "agi_maestro", "--env-file", str(env_file), "engine", "run",
    ]


# --- Windows ---------------------------------------------------------------------------------------------------------

def test_windows_install_registers_the_task_with_the_documented_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "_windows_user_name", lambda: "DOMAIN\\tester")
    monkeypatch.setattr(osplatform, "ACL_RUNNER", lambda argv, **kwargs: _completed(argv, 0))
    monkeypatch.setattr(osplatform, "windowless_python", lambda: r"C:\Python313\pythonw.exe")
    entry = _entry(tmp_path)
    fake = FakeRunner()

    document = osplatform.autostart_install(entry, platform="windows", runner=fake)

    assert document["status"] == "INSTALLED"
    assert document["entry"] == "\\AGIMaestro\\Engine"
    assert document["task"] == "\\AGIMaestro\\Engine"
    assert len(fake.calls) == 1
    argv = fake.calls[0]
    assert argv[:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    assert fake.options[0].get("shell") is not True  # an argument list, never a shell
    script = argv[4]
    assert "Register-ScheduledTask" in script
    assert "-TaskPath '\\AGIMaestro\\'" in script
    assert "-TaskName 'Engine'" in script
    assert "New-ScheduledTaskTrigger -AtLogOn -User 'DOMAIN\\tester'" in script
    assert "-MultipleInstances IgnoreNew" in script
    assert "-ExecutionTimeLimit ([TimeSpan]::Zero)" in script
    assert "-RestartCount 3" in script
    assert "-RestartInterval (New-TimeSpan -Minutes 1)" in script
    assert "-StartWhenAvailable" in script
    assert "-AllowStartIfOnBatteries" in script
    assert "-DontStopIfGoingOnBatteries" in script
    assert "-LogonType Interactive -RunLevel Limited" in script


def test_windows_the_action_runs_pythonw_with_the_env_file_and_no_cmd_exe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "_windows_user_name", lambda: "DOMAIN\\tester")
    monkeypatch.setattr(osplatform, "ACL_RUNNER", lambda argv, **kwargs: _completed(argv, 0))
    monkeypatch.setattr(osplatform, "windowless_python", lambda: r"C:\Python313\pythonw.exe")
    entry = _entry(tmp_path)
    fake = FakeRunner()

    document = osplatform.autostart_install(entry, platform="windows", runner=fake)

    script = fake.calls[0][4]
    env_file = tmp_path / "data" / "engine-env.json"
    expected_argument = subprocess.list2cmdline(
        ["-m", "agi_maestro", "--env-file", str(env_file), "engine", "run"]
    )
    assert f"-Execute 'C:\\Python313\\pythonw.exe'" in script
    assert f"-Argument '{expected_argument}'" in script
    assert "-m agi_maestro --env-file" in script
    assert "engine run" in script
    assert f"-WorkingDirectory '{paths.import_root()}'" in script
    assert "cmd.exe" not in script
    assert "engine-launch.cmd" not in script
    assert document["command"] == [
        r"C:\Python313\pythonw.exe", "-m", "agi_maestro", "--env-file", str(env_file), "engine", "run",
    ]


def test_windows_install_writes_the_env_file_with_the_kept_environment_and_restricts_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "_windows_user_name", lambda: "DOMAIN\\tester")
    acl: list[list[str]] = []

    def fake_acl(argv: list[str], **kwargs: Any) -> Any:
        acl.append([str(part) for part in argv])
        return _completed(argv, 0)

    monkeypatch.setattr(osplatform, "ACL_RUNNER", fake_acl)
    entry = _entry(
        tmp_path,
        environment={
            "AGI_MAESTRO_HOME": str(tmp_path / "data"),
            "PYTHONPATH": "/src",
            "AGI_MAESTRO_MCP_TOKEN": "agm_secret",
        },
    )

    document = osplatform.autostart_install(entry, platform="windows", runner=FakeRunner())

    env_file = tmp_path / "data" / "engine-env.json"
    text = env_file.read_text(encoding="utf-8")
    assert json.loads(text) == {"AGI_MAESTRO_HOME": str(tmp_path / "data"), "PYTHONPATH": "/src"}
    assert "agm_secret" not in text  # a secret never travels in the file
    assert acl == [["icacls", str(env_file), "/inheritance:r", "/grant:r", "DOMAIN\\tester:F"]]
    assert document["env_file"] == str(env_file)
    assert document["env_file_restricted"] is True


def test_windows_the_env_file_carries_the_supervised_flag_when_the_entry_has_it(tmp_path: Path) -> None:
    entry = _entry(
        tmp_path,
        environment={"AGI_MAESTRO_HOME": "/h", osplatform.SUPERVISED_ENV: "1", "AGI_MAESTRO_MCP_TOKEN": "agm_x"},
    )

    assert osplatform._windows_env_document(entry) == {
        "AGI_MAESTRO_HOME": "/h",
        osplatform.SUPERVISED_ENV: "1",
    }


def test_windows_status_parses_the_task(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    payload = {"state": "Ready", "last_result": 0, "last_run": "2026-12-07 10:00:00", "next_run": ""}
    fake = FakeRunner([_completed([], 0, stdout=json.dumps(payload))])

    document = osplatform.autostart_status(entry, platform="windows", runner=fake)

    assert document["installed"] is True
    assert document["enabled"] is True
    assert document["state"] == "Ready"
    assert document["last_result"] == 0
    assert document["last_run"] == "2026-12-07 10:00:00"
    assert document["entry"] == "\\AGIMaestro\\Engine"
    assert fake.calls[0][:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    assert "Get-ScheduledTask" in fake.calls[0][4]


def test_a_task_result_code_is_printed_in_words() -> None:
    """`Get-ScheduledTaskInfo` answers an HRESULT: `last result: 267009` says nothing, `running` says it all."""
    assert osplatform.task_result_text(0) == "ok (0)"
    assert osplatform.task_result_text("0") == "ok (0)"
    assert osplatform.task_result_text(267009) == "running (267009)"
    assert osplatform.task_result_text("267009") == "running (267009)"
    assert osplatform.task_result_text("0x41301") == "running (267009)"  # the same code in hexadecimal
    assert osplatform.task_result_text(267011) == "has not run yet (267011)"
    assert osplatform.task_result_text(267014) == "terminated by the user (267014)"
    assert osplatform.task_result_text(2147750687) == "already running (2147750687)"
    # A code this program does not know keeps its number: it is still what the task reported.
    assert osplatform.task_result_text(2147500000) == "unknown (2147500000)"
    assert osplatform.task_result_text(None) == "never"
    assert osplatform.task_result_text("something else") == "something else"


def test_engine_status_prints_the_task_result_in_words(capsys: pytest.CaptureFixture[str]) -> None:
    cli._print_engine_status({
        "running": False,
        "counts": {"QUEUED": 0},
        "autostart": {"installed": True, "enabled": True, "platform": "windows",
                      "entry": r"\AGIMaestro\Engine", "last_result": 267009},
    })

    out = capsys.readouterr().out
    assert "last result: running (267009)" in out


def test_windows_status_reports_a_missing_and_a_disabled_task(tmp_path: Path) -> None:
    entry = _entry(tmp_path)

    missing = osplatform.autostart_status(entry, platform="windows", runner=FakeRunner([_completed([], 0)]))
    assert missing["installed"] is False and missing["enabled"] is False

    disabled = osplatform.autostart_status(
        entry, platform="windows", runner=FakeRunner([_completed([], 0, stdout=json.dumps({"state": "Disabled"}))])
    )
    assert disabled["installed"] is True and disabled["enabled"] is False


def test_ps_quote_doubles_every_single_quote_powershell_accepts() -> None:
    assert osplatform._ps_quote("a'b") == "'a''b'"
    # Windows PowerShell 5.1 reads the typographic single quotes as delimiters too.
    for quote in ("\u2018", "\u2019", "\u201a", "\u201b"):
        assert osplatform._ps_quote(f"a{quote}b") == f"'a{quote}{quote}b'"


def test_windows_the_install_script_quotes_a_typographic_apostrophe_in_the_user_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "_windows_user_name", lambda: "O\u2019Brien")
    monkeypatch.setattr(osplatform, "ACL_RUNNER", lambda argv, **kwargs: _completed(argv, 0))
    monkeypatch.setattr(osplatform, "windowless_python", lambda: r"C:\Python313\pythonw.exe")
    fake = FakeRunner()

    osplatform.autostart_install(_entry(tmp_path), platform="windows", runner=fake)

    script = fake.calls[0][4]
    # A single `’` would end the single-quoted literal and the rest of the script would run as code.
    assert "-User 'O\u2019\u2019Brien'" in script
    assert "-UserId 'O\u2019\u2019Brien'" in script


def test_windows_uninstall_reports_a_task_that_was_never_registered(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    fake = FakeRunner([_completed([], 0), _completed([], 0, stdout="NOT_PRESENT\n")])

    document = osplatform.autostart_uninstall(entry, platform="windows", runner=fake)

    assert document["status"] == "NOT_PRESENT"
    assert "error" not in document
    # The probe is what tells a missing task from a removal that failed.
    assert "Get-ScheduledTask" in fake.calls[1][4]


def test_windows_uninstall_reports_a_failed_removal_instead_of_not_present(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    fake = FakeRunner([_completed([], 0), _completed([], 1, stderr="Access is denied.")])

    document = osplatform.autostart_uninstall(entry, platform="windows", runner=fake)

    assert document["status"] == "ERROR"
    assert "Access is denied." in document["error"]


def test_windows_uninstall_removes_the_env_file_and_a_leftover_launch_file(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    env_file = tmp_path / "data" / "engine-env.json"
    legacy = tmp_path / "data" / "engine-launch.cmd"
    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_file.write_text("{}\n", encoding="utf-8")
    legacy.write_text("@echo off\r\n", encoding="utf-8")
    fake = FakeRunner()

    document = osplatform.autostart_uninstall(entry, platform="windows", runner=fake)

    assert document["status"] == "REMOVED"
    assert "Unregister-ScheduledTask" in fake.calls[1][4]
    assert "-TaskName 'Engine'" in fake.calls[1][4]
    assert not env_file.exists()
    assert not legacy.exists()
    assert document["env_file_removed"] is True
    assert document["legacy_launch_file_removed"] is True


# --- the environment file (`python -m agi_maestro --env-file ...`) ---------------------------------------------------

def test_the_env_file_is_applied_before_the_cli_is_imported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / "engine-env.json"
    env_file.write_text(
        json.dumps({"AGI_MAESTRO_HOME": str(tmp_path / "home"), "PYTHONPATH": str(tmp_path / "src")}),
        encoding="utf-8",
    )
    # `monkeypatch` puts both back afterwards, whether they were set or not.
    monkeypatch.setenv("AGI_MAESTRO_HOME", "before")
    monkeypatch.setenv("PYTHONPATH", "before")

    rest = entrypoint.apply_env_file(["--env-file", str(env_file), "engine", "run"])

    assert rest == ["engine", "run"]
    assert os.environ["AGI_MAESTRO_HOME"] == str(tmp_path / "home")
    assert os.environ["PYTHONPATH"] == str(tmp_path / "src")
    # `cli` computes its paths at import, so `__main__` must not have imported it before the file was applied.
    assert not hasattr(entrypoint, "run")
    source = Path(entrypoint.__file__).read_text(encoding="utf-8")
    assert source.index("apply_env_file(args)") < source.index("from agi_maestro.cli import run")


def test_without_the_flag_nothing_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGI_MAESTRO_HOME", "before")

    assert entrypoint.apply_env_file(["engine", "run"]) == ["engine", "run"]
    assert os.environ["AGI_MAESTRO_HOME"] == "before"


def test_a_later_env_file_flag_is_left_alone() -> None:
    argv = ["engine", "run", "--env-file", "engine-env.json"]

    assert entrypoint.apply_env_file(argv) == argv


def test_a_bad_env_file_key_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    env_file = tmp_path / "engine-env.json"
    env_file.write_text(json.dumps({"AGI_MAESTRO_MCP_TOKEN": "agm_secret"}), encoding="utf-8")

    with pytest.raises(SystemExit) as raised:
        entrypoint.main(["--env-file", str(env_file), "engine", "run"])

    assert raised.value.code == 2
    err = capsys.readouterr().err
    assert "AGI_MAESTRO_MCP_TOKEN" in err
    assert "AGI_MAESTRO_HOME" in err  # the message names what may travel
    assert "agm_secret" not in err


@pytest.mark.parametrize(
    "payload",
    [
        "[]",
        '"a string"',
        '{"AGI_MAESTRO_HOME": 1}',
        '{"AGI_MAESTRO_HOME": null}',
        "not json",
    ],
)
def test_a_bad_env_file_shape_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], payload: str
) -> None:
    env_file = tmp_path / "engine-env.json"
    env_file.write_text(payload, encoding="utf-8")

    with pytest.raises(SystemExit) as raised:
        entrypoint.main(["--env-file", str(env_file)])

    assert raised.value.code == 2
    assert "environment file" in capsys.readouterr().err


def test_a_missing_env_file_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        entrypoint.main(["--env-file", str(tmp_path / "absent.json")])

    assert raised.value.code == 2
    assert "cannot read the environment file" in capsys.readouterr().err


# --- Linux -----------------------------------------------------------------------------------------------------------

def test_linux_install_writes_the_unit_and_enables_it(tmp_path: Path) -> None:
    entry = _entry(tmp_path, environment={"AGI_MAESTRO_HOME": "/srv/agi-maestro"})
    # `show-environment` answers, `is-active` says the unit is not running yet.
    fake = FakeRunner([_completed([], 0), _completed([], 3)])

    document = osplatform.autostart_install(entry, platform="linux", runner=fake)

    unit = tmp_path / ".config" / "systemd" / "user" / "agimaestro-engine.service"
    text = unit.read_text(encoding="utf-8")
    assert 'ExecStart="/opt/agi/bin/python" "-m" "agi_maestro" "engine" "run"' in text
    # `-m` resolves the package from the working directory, so a source checkout needs no PYTHONPATH.
    working = [line for line in text.splitlines() if line.startswith("WorkingDirectory=")]
    assert working == [f"WorkingDirectory={paths.import_root()}".replace("%", "%%")]
    assert 'Environment="AGI_MAESTRO_HOME=/srv/agi-maestro"' in text
    assert 'Environment="AGI_MAESTRO_ENGINE_SUPERVISED=1"' in text
    assert "Restart=on-failure" in text
    assert "RestartSec=5" in text
    assert "WantedBy=default.target" in text
    assert fake.calls == [
        ["systemctl", "--user", "show-environment"],
        ["systemctl", "--user", "is-active", "agimaestro-engine.service"],
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "--now", "agimaestro-engine.service"],
    ]
    assert document["status"] == "INSTALLED"
    assert document["entry"] == str(unit)
    assert document["restarted"] is False
    assert "loginctl enable-linger" in document["linger"]
    assert not any("loginctl" in call[0] for call in fake.calls)  # printed, never run


def test_the_linux_unit_restarts_only_a_failed_engine(tmp_path: Path) -> None:
    text = osplatform._linux_unit_text(_entry(tmp_path))

    assert "Restart=on-failure" in text
    assert "Restart=always" not in text
    assert "RestartSec=5" in text
    # Exit 4 is another Engine holding the lock: a restart cannot fix it, so systemd must not try.
    assert f"RestartPreventExitStatus={cli_exit.REFUSED}" in text
    assert cli_exit.REFUSED == 4


def test_the_linux_unit_bounds_a_crash_on_start(tmp_path: Path) -> None:
    text = osplatform._linux_unit_text(_entry(tmp_path))
    unit_section = text.split("[Service]")[0]

    assert "StartLimitIntervalSec=300" in unit_section
    assert "StartLimitBurst=5" in unit_section
    # systemd's defaults (5 starts in 10 s) never trip with a 5-second delay, so the window must be wider.
    assert osplatform.START_LIMIT_INTERVAL_SECONDS > osplatform.RESTART_SECONDS * osplatform.START_LIMIT_BURST


def test_the_macos_agent_restarts_only_an_unsuccessful_exit(tmp_path: Path) -> None:
    payload = osplatform._macos_plist(_entry(tmp_path))

    # A clean `engine stop` exits 0 and stays stopped; a crash and an upgrade drain (exit 75) restart.
    assert payload["KeepAlive"] == {"SuccessfulExit": False}
    # launchd has no burst limit, so the throttle is the only backoff a crash on start gets.
    assert payload["ThrottleInterval"] == 30


def test_systemd_quotes_each_directive_by_its_own_rules(tmp_path: Path) -> None:
    entry = _entry(
        tmp_path,
        argv=("/opt/agi/bin/python", "-m", "agi_maestro", "--flag=$HOME", "engine", "run"),
        environment={"AGI_MAESTRO_HOME": '/srv/a $b %c "d" \\e'},
    )

    text = osplatform._linux_unit_text(entry)

    # `ExecStart=` is the only directive where systemd expands `$`, so only there does it double.
    assert 'ExecStart="/opt/agi/bin/python" "-m" "agi_maestro" "--flag=$$HOME" "engine" "run"' in text
    # `WorkingDirectory=` is not unquoted by systemd and must start with `/`, so it carries no quotes at all.
    working = [line for line in text.splitlines() if line.startswith("WorkingDirectory=")]
    assert working == [f"WorkingDirectory={paths.import_root()}".replace("%", "%%")]
    assert '"' not in working[0]
    # `Environment=` is quoted, escapes `\` and `"`, doubles `%`, and leaves `$` alone.
    assert 'Environment="AGI_MAESTRO_HOME=/srv/a $b %%c \\"d\\" \\\\e"' in text


@pytest.mark.parametrize("value", ["/srv/a\nb", "/srv/a\rb"])
def test_a_line_break_in_an_environment_value_is_refused_before_the_unit_is_written(
    tmp_path: Path, value: str
) -> None:
    entry = _entry(tmp_path, environment={"AGI_MAESTRO_HOME": value})
    fake = FakeRunner()

    with pytest.raises(ValueError, match="Environment="):
        osplatform.autostart_install(entry, platform="linux", runner=fake)

    assert not (tmp_path / ".config" / "systemd" / "user" / "agimaestro-engine.service").exists()


def test_a_line_break_in_the_argv_is_refused_before_the_unit_is_written(tmp_path: Path) -> None:
    entry = _entry(tmp_path, argv=("/opt/agi/bin/python", "-m", "agi_maestro\nengine", "run"))

    with pytest.raises(ValueError, match="ExecStart="):
        osplatform._linux_unit_text(entry)


def test_a_line_break_in_a_plist_value_is_refused_before_the_plist_is_written(tmp_path: Path) -> None:
    entry = _entry(tmp_path, environment={"AGI_MAESTRO_HOME": "/srv/a\nb"})

    with pytest.raises(ValueError, match="EnvironmentVariables"):
        osplatform.autostart_install(entry, platform="macos", runner=FakeRunner(), uid=501)

    assert not (tmp_path / "Library" / "LaunchAgents" / "com.agimaestro.engine.plist").exists()


def test_linux_reinstall_restarts_an_active_unit(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    # `show-environment` answers and `is-active` says the unit is already running.
    fake = FakeRunner([_completed([], 0), _completed([], 0)])

    document = osplatform.autostart_install(entry, platform="linux", runner=fake)

    assert document["restarted"] is True
    assert [call[1:] for call in fake.calls] == [
        ["--user", "show-environment"],
        ["--user", "is-active", "agimaestro-engine.service"],
        ["--user", "daemon-reload"],
        ["--user", "enable", "agimaestro-engine.service"],
        ["--user", "restart", "agimaestro-engine.service"],
    ]


def test_autostart_start_asks_the_manager_for_the_registered_entry(tmp_path: Path) -> None:
    """The helper of `engine.restart` starts the *entry*, never a second unsupervised Engine (ADR 0015 §9)."""
    entry = _entry(tmp_path)
    fake = FakeRunner([_completed([], 0), _completed([], 0)])  # show-environment answers, the start succeeds

    document = osplatform.autostart_start(entry, platform="linux", runner=fake)

    assert document["status"] == "STARTED" and document["via"] == "systemd"
    assert [call[1:] for call in fake.calls] == [
        ["--user", "show-environment"],
        ["--user", "start", "agimaestro-engine.service"],
    ]


def test_autostart_start_reports_a_manager_that_refuses(tmp_path: Path) -> None:
    """A unit that cannot start answers ``FAILED`` with the manager's own error, so the helper can fall back."""
    entry = _entry(tmp_path)
    fake = FakeRunner([_completed([], 0), _completed([], 1, stderr="Unit agimaestro-engine.service not found.")])

    document = osplatform.autostart_start(entry, platform="linux", runner=fake)

    assert document["status"] == "FAILED" and "not found" in document["reason"]


def test_autostart_start_kickstarts_the_macos_agent(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    fake = FakeRunner()

    document = osplatform.autostart_start(entry, platform="macos", runner=fake, uid=501)

    assert document["status"] == "STARTED" and document["via"] == "launchd"
    assert fake.calls[0][:3] == ["launchctl", "kickstart", "-k"]
    assert fake.calls[0][3] == f"gui/501/{entry.label}"


def test_autostart_start_has_nothing_to_ask_on_windows(tmp_path: Path) -> None:
    """The Windows entry is a logon task: there is no service to ask mid-session, and nothing is run."""
    entry = _entry(tmp_path)
    fake = FakeRunner()

    document = osplatform.autostart_start(entry, platform="windows", runner=fake)

    assert document["status"] == "UNSUPPORTED" and document["supported"] is False
    assert fake.calls == []


def test_linux_without_a_user_systemd_is_unsupported_and_never_uses_cron(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    fake = FakeRunner([_completed([], 1, stderr="Failed to connect to bus: No such file or directory")])

    document = osplatform.autostart_install(entry, platform="linux", runner=fake)

    assert document["status"] == "UNSUPPORTED"
    assert document["supported"] is False
    assert "no user systemd instance" in document["reason"]
    assert not (tmp_path / ".config" / "systemd" / "user" / "agimaestro-engine.service").exists()
    assert [call[0] for call in fake.calls] == ["systemctl"]
    assert not any("cron" in " ".join(call) for call in fake.calls)


def test_linux_status_reports_enabled_and_active(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    unit = tmp_path / ".config" / "systemd" / "user" / "agimaestro-engine.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    fake = FakeRunner()

    document = osplatform.autostart_status(entry, platform="linux", runner=fake)

    assert document["installed"] is True
    assert document["enabled"] is True
    assert document["active"] is True
    assert [call[1:] for call in fake.calls] == [
        ["--user", "show-environment"],
        ["--user", "is-enabled", "agimaestro-engine.service"],
        ["--user", "is-active", "agimaestro-engine.service"],
    ]


def test_linux_status_without_a_user_systemd_is_unsupported(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    fake = FakeRunner([_completed([], 1, stderr="Failed to connect to bus")])

    document = osplatform.autostart_status(entry, platform="linux", runner=fake)

    assert document["supported"] is False
    assert document["status"] == "UNSUPPORTED"
    assert "no user systemd instance" in document["reason"]


def test_linux_uninstall_disables_the_unit_and_removes_the_file(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    unit = tmp_path / ".config" / "systemd" / "user" / "agimaestro-engine.service"
    unit.parent.mkdir(parents=True)
    unit.write_text(osplatform._linux_unit_text(entry), encoding="utf-8")
    fake = FakeRunner()

    document = osplatform.autostart_uninstall(entry, platform="linux", runner=fake)

    assert document["status"] == "REMOVED"
    assert not unit.exists()
    assert ["systemctl", "--user", "disable", "--now", "agimaestro-engine.service"] in fake.calls
    assert ["systemctl", "--user", "daemon-reload"] in fake.calls


# --- macOS -----------------------------------------------------------------------------------------------------------

def test_macos_install_writes_the_plist_and_bootstraps_it(tmp_path: Path) -> None:
    entry = _entry(tmp_path, environment={"AGI_MAESTRO_HOME": str(tmp_path / "data")})
    fake = FakeRunner([_completed([], 1)])  # `launchctl print` says the agent is not loaded

    document = osplatform.autostart_install(entry, platform="macos", runner=fake, uid=501)

    plist_path = tmp_path / "Library" / "LaunchAgents" / "com.agimaestro.engine.plist"
    payload = plistlib.loads(plist_path.read_bytes())
    assert payload["Label"] == "com.agimaestro.engine"
    assert payload["ProgramArguments"] == ["/opt/agi/bin/python", "-m", "agi_maestro", "engine", "run"]
    # `-m` resolves the package from the working directory, so a source checkout needs no PYTHONPATH.
    assert payload["WorkingDirectory"] == str(paths.import_root())
    assert payload["EnvironmentVariables"]["AGI_MAESTRO_HOME"] == str(tmp_path / "data")
    assert payload["EnvironmentVariables"]["AGI_MAESTRO_ENGINE_SUPERVISED"] == "1"
    assert payload["RunAtLoad"] is True
    # A clean `engine stop` exits 0 and must stay stopped; a crash and an upgrade drain (exit 75) restart.
    assert payload["KeepAlive"] == {"SuccessfulExit": False}
    assert payload["ThrottleInterval"] == 30
    assert payload["StandardOutPath"] == str(tmp_path / "data" / "logs" / "engine" / "engine-stdout.log")
    assert payload["StandardErrorPath"] == str(tmp_path / "data" / "logs" / "engine" / "engine-stderr.log")
    assert fake.calls == [
        ["launchctl", "print", "gui/501/com.agimaestro.engine"],
        ["launchctl", "bootstrap", "gui/501", str(plist_path)],
    ]
    assert document["status"] == "INSTALLED"
    assert document["entry"] == str(plist_path)


def test_macos_install_boots_out_a_loaded_agent_first(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    fake = FakeRunner()  # every call succeeds: `launchctl print` says the agent is loaded

    osplatform.autostart_install(entry, platform="macos", runner=fake, uid=501)

    assert [call[:2] for call in fake.calls] == [
        ["launchctl", "print"],
        ["launchctl", "bootout"],
        ["launchctl", "bootstrap"],
    ]
    assert fake.calls[1] == ["launchctl", "bootout", "gui/501/com.agimaestro.engine"]


def test_macos_status_reports_whether_the_agent_is_loaded(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    plist_path = tmp_path / "Library" / "LaunchAgents" / "com.agimaestro.engine.plist"
    plist_path.parent.mkdir(parents=True)
    plist_path.write_bytes(b"<plist/>")

    loaded = osplatform.autostart_status(entry, platform="macos", runner=FakeRunner(), uid=501)
    assert loaded["installed"] is True and loaded["enabled"] is True and loaded["loaded"] is True

    unloaded = osplatform.autostart_status(
        entry, platform="macos", runner=FakeRunner([_completed([], 1)]), uid=501
    )
    assert unloaded["installed"] is True and unloaded["enabled"] is False


def test_macos_uninstall_boots_out_and_removes_the_plist(tmp_path: Path) -> None:
    entry = _entry(tmp_path)
    plist_path = tmp_path / "Library" / "LaunchAgents" / "com.agimaestro.engine.plist"
    plist_path.parent.mkdir(parents=True)
    plist_path.write_bytes(b"<plist/>")  # an agent that cannot be read names nobody: it is removed as before
    fake = FakeRunner()

    document = osplatform.autostart_uninstall(entry, platform="macos", runner=fake, uid=501)

    assert document["status"] == "REMOVED"
    assert not plist_path.exists()
    assert fake.calls[-1] == ["launchctl", "bootout", "gui/501/com.agimaestro.engine"]


# --- whose login entry it is (ADR 0026 §1) ---------------------------------------------------------------------------

def _registered(platform: str, tmp_path: Path, home: Path) -> FakeRunner:
    """A computer whose login entry starts ``home``, as each platform reports it."""
    if platform == "windows":
        task = {"state": "Ready", "arguments": f'-m agi_maestro --env-file "{home / "engine-env.json"}" engine run'}
        return FakeRunner([_completed([], 0, stdout=json.dumps(task))])
    other = osplatform.AutostartEntry(
        argv=("/opt/agi/bin/python", "-m", "agi_maestro", "engine", "run"),
        environment={"AGI_MAESTRO_HOME": str(home)}, label=osplatform.ENGINE_LABEL, home=home, user_home=tmp_path,
    )
    path = Path(str(osplatform.autostart_entry_path(other, platform)))
    path.parent.mkdir(parents=True, exist_ok=True)
    if platform == "macos":
        path.write_bytes(plistlib.dumps(osplatform._macos_plist(other)))
    else:
        path.write_text(osplatform._linux_unit_text(other), encoding="utf-8")
    return FakeRunner()


@pytest.mark.parametrize("platform", ["windows", "linux", "macos"])
def test_the_status_says_whose_login_entry_it_is(tmp_path: Path, platform: str) -> None:
    entry = _entry(tmp_path)
    for folder, other in ((tmp_path / "data", False), (tmp_path / "Someone's other 100% home", True)):
        status = osplatform.autostart_status(
            entry, platform=platform, runner=_registered(platform, tmp_path, folder), uid=501)
        assert status["installed"] is True
        assert Path(status["home"]) == folder
        assert status["other_installation"] is other


@pytest.mark.parametrize("platform", ["windows", "linux", "macos"])
def test_the_login_entry_of_another_installation_stays(tmp_path: Path, platform: str) -> None:
    fake = _registered(platform, tmp_path, tmp_path / "other")
    env_file = tmp_path / "data" / "engine-env.json"
    env_file.parent.mkdir(parents=True, exist_ok=True)
    env_file.write_text("{}\n", encoding="utf-8")

    document = osplatform.autostart_uninstall(_entry(tmp_path), platform=platform, runner=fake, uid=501)

    assert document["status"] == osplatform.OTHER_INSTALLATION
    assert Path(document["home"]) == tmp_path / "other"
    assert env_file.exists()
    commands = [" ".join(call) for call in fake.calls]
    assert not any(word in line for line in commands for word in ("Unregister", "disable", "bootout"))


def test_an_entry_that_names_no_directory_starts_the_default_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "_default_directory", lambda: str(tmp_path / "default"))
    assert osplatform._unit_directory("[Unit]\n") == str(tmp_path / "default")
    assert osplatform._agent_directory(plistlib.dumps({"Label": "x"})) == str(tmp_path / "default")
    # An older task runs something this program cannot read a directory from: nobody is named.
    assert osplatform._task_directory('/c "C:\\data\\engine-launch.cmd"') is None


def test_uninstalling_beside_another_installation_stops_only_this_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "uninstall"], typed="uninstall engine")
    kept = {"status": osplatform.OTHER_INSTALLATION, "reason": "the login entry belongs to the installation in /other"}
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path, "linux"))
    monkeypatch.setattr(osplatform, "autostart_status",
                        lambda entry, **kwargs: {"installed": True, "home": "/other", "other_installation": True})
    monkeypatch.setattr(osplatform, "autostart_uninstall", lambda entry, **kwargs: dict(kept))
    for name in ("gui_launcher_uninstall", "tray_launcher_uninstall"):
        monkeypatch.setattr(osplatform, name, lambda *a, **kw: pytest.fail("the shortcuts are the other installation's"))
    monkeypatch.setattr("agi_maestro.tray.launch.stop_tray", lambda *a, **kw: pytest.fail("other installation's tray"))
    monkeypatch.setattr(runner, "stop_engine", lambda home, **kwargs: {"running": True, "stopped": True})

    cli.main()

    out = capsys.readouterr().out
    assert "Kept: the login entry belongs to the installation in /other." in out
    assert "The Engine stopped." in out


def test_engine_status_names_the_installation_that_starts_at_login(capsys: pytest.CaptureFixture[str]) -> None:
    cli._print_engine_status({"running": False, "counts": {}, "autostart": {
        "installed": True, "enabled": True, "platform": "windows", "home": "/other", "other_installation": True}})
    assert "autostart: not this installation; this computer's login entry starts the one in /other" \
        in capsys.readouterr().out


# --- the supervised drain --------------------------------------------------------------------------------------------

def _setup(tmp_path: Path) -> tuple[Path, Path]:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    return db, home


def _run(db: Path, home: Path, *, spawn_engine: Any = None) -> dict[str, Any]:
    clock = FakeClock()
    return runner.run_engine(
        db_path=db,
        home=home,
        stop_after=1,
        spawn_child=lambda *args, **kwargs: FakeProcess(pid=1),
        spawn_engine=spawn_engine or (lambda *args, **kwargs: FakeProcess(pid=1)),
        clock=clock,
        sleep=clock.sleep,
        kill_tree=lambda proc: proc.kill(),
        kill_tree_pid=lambda pid: None,
        config={},
    )


def _engine_log(home: Path) -> str:
    files = sorted(paths.engine_logs_dir(home).glob("engine-*.log"))
    assert files, "the Engine wrote no log"
    return "\n".join(path.read_text(encoding="utf-8") for path in files)


def test_a_supervised_drain_exits_75_and_spawns_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _setup(tmp_path)
    spawns: list[list[str]] = []
    monkeypatch.setattr(runner, "installed_version", lambda: "99.0.0")
    monkeypatch.setenv(osplatform.SUPERVISED_ENV, "1")

    with pytest.raises(SystemExit) as raised:
        _run(db, home, spawn_engine=lambda *args, **kwargs: spawns.append(list(args[0])))

    assert raised.value.code == runner.SUPERVISED_EXIT_CODE == 75
    assert spawns == []  # the service manager restarts the unit, not the Engine
    assert "ENGINE_SUPERVISED_RESTART" in _engine_log(home)


def test_an_unsupervised_drain_still_respawns_the_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _setup(tmp_path)
    spawns: list[list[str]] = []
    monkeypatch.setattr(runner, "installed_version", lambda: "99.0.0")
    monkeypatch.delenv(osplatform.SUPERVISED_ENV, raising=False)

    result = _run(db, home, spawn_engine=lambda *args, **kwargs: spawns.append(list(args[0])))

    assert result["reason"] == runner.UPGRADED
    assert spawns and spawns[0][-2:] == ["engine", "run"]
    assert "ENGINE_RESTARTED" in _engine_log(home)


def test_a_supervised_engine_that_lost_the_lock_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _setup(tmp_path)
    lock_path = paths.engine_lock_path(home)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_path, "a+b")
    monkeypatch.setenv(osplatform.SUPERVISED_ENV, "1")
    try:
        assert osplatform.lock_exclusive(handle) is True
        with pytest.raises(SystemExit) as raised:
            _run(db, home)
    finally:
        osplatform.unlock(handle)
        handle.close()

    # launchd cannot tell exit 4 from a crash, so a supervised Engine that lost the lock exits cleanly and the
    # manager leaves it stopped instead of restarting it forever.
    assert raised.value.code == 0
    assert "ENGINE_LOCK_HELD" in _engine_log(home)


def _write_engine_state(home: Path) -> None:
    """A live ``engine.json`` for this process, as the supervised Engine would write it."""
    target = paths.engine_state_path(home)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({
            "pid": os.getpid(),
            "process_start": osplatform.process_start(os.getpid()),
            "version": "0.1.0.dev0",
            "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "api_port": None,
        }),
        encoding="utf-8",
    )


def test_wait_for_engine_returns_the_engine_the_service_manager_started(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    clock = FakeClock()
    polls = {"n": 0}

    def sleep(seconds: float) -> None:
        clock.sleep(seconds)
        polls["n"] += 1
        if polls["n"] == 3:
            _write_engine_state(home)  # systemd or launchd starts the Engine a moment later

    info = runner.wait_for_engine(home, clock=clock, sleep=sleep, timeout=5)

    assert info["started"] is True
    assert info["pid"] == os.getpid()


def test_wait_for_engine_times_out_with_a_clear_message(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    clock = FakeClock()

    with pytest.raises(cli_exit.CliExit, match="did not write"):
        runner.wait_for_engine(home, clock=clock, sleep=clock.sleep, timeout=1)


# --- the CLI ---------------------------------------------------------------------------------------------------------

def _cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
    *,
    tty: bool = True,
    typed: str = "install engine",
) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(builtins, "input", lambda prompt="": typed)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    # Never this machine's own login entry: a test that needs one replaces this answer.
    monkeypatch.setattr(osplatform, "autostart_status", lambda entry, **kwargs: {"installed": False, "enabled": False})
    return db


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def _fake_plan(tmp_path: Path, platform: str = "windows") -> dict[str, Any]:
    return {
        "platform": platform,
        "entry": "\\AGIMaestro\\Engine" if platform == "windows" else str(tmp_path / "agimaestro-engine.service"),
        "command": [r"C:\Python313\pythonw.exe", "-m", "agi_maestro", "engine", "run"],
        "home": str(tmp_path),
        "env_file": str(tmp_path / "engine-env.json") if platform == "windows" else None,
    }


def test_engine_install_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install"], tty=False)
    monkeypatch.setattr(osplatform, "autostart_install",
                        lambda *args, **kwargs: pytest.fail("nothing may be installed without a terminal"))
    monkeypatch.setattr(runner, "ensure_engine",
                        lambda *args, **kwargs: pytest.fail("no Engine may be started without a terminal"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    assert "interactive terminal" in capsys.readouterr().err


def test_engine_install_refuses_under_the_advisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(osplatform, "autostart_install",
                        lambda *args, **kwargs: pytest.fail("the advisor must never install the Engine"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    assert "human-only" in capsys.readouterr().err


def test_engine_install_refuses_a_redirected_data_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install"])
    redirected = tmp_path / "Packages" / "Claude_abc" / "LocalCache" / "Local" / "agi-maestro"
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: str(redirected))
    monkeypatch.setattr(osplatform, "autostart_install",
                        lambda *args, **kwargs: pytest.fail("a redirected data directory must not be installed"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.REFUSED == 4
    err = capsys.readouterr().err
    assert "WARNING: the data directory is redirected" in err
    assert str(redirected) in err


def test_engine_install_removes_the_weekly_task_only_after_the_entry_is_registered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install", "--json"], typed="install engine")
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path))
    calls: list[str] = []
    monkeypatch.setattr(
        osplatform, "autostart_install",
        lambda entry, **kwargs: calls.append("install") or {"status": "INSTALLED", "entry": "\\AGIMaestro\\Engine"},
    )
    monkeypatch.setattr(
        osplatform, "autostart_status",
        lambda entry, **kwargs: calls.append("status") or {"installed": True, "enabled": True},
    )
    monkeypatch.setattr(
        weekly_scheduler, "remove",
        lambda home: calls.append("weekly") or {"status": "REMOVED"},
    )
    monkeypatch.setattr(
        runner, "ensure_engine",
        lambda home, **kwargs: calls.append("ensure") or {"pid": 4321, "started": True},
    )
    monkeypatch.setattr(
        runner, "wait_for_engine",
        lambda *args, **kwargs: pytest.fail("the Windows task starts at the next logon, so ensure_engine runs"),
    )

    cli.main()

    assert calls == ["status", "install", "status", "weekly", "ensure"]  # whose entry it is, then whether it took
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "INSTALLED"
    assert payload["weekly_task"] == {"status": "REMOVED"}
    assert payload["engine"]["pid"] == 4321


@pytest.mark.parametrize("platform", ["linux", "macos"])
def test_engine_install_hands_the_engine_to_the_service_manager(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], platform: str
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install", "--json"], typed="install engine")
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path, platform))
    calls: list[str] = []
    monkeypatch.setattr(
        osplatform, "autostart_install",
        lambda entry, **kwargs: calls.append("install") or {"status": "INSTALLED", "entry": "/u/unit"},
    )
    monkeypatch.setattr(
        runner, "stop_engine",
        lambda home, **kwargs: calls.append("stop") or {"running": True, "stopped": True},
    )
    monkeypatch.setattr(
        runner, "wait_for_engine",
        lambda home, **kwargs: calls.append("wait") or {"pid": 4321, "started": True},
    )
    monkeypatch.setattr(
        runner, "ensure_engine",
        lambda *args, **kwargs: pytest.fail("the service manager starts the Engine on Linux and macOS"),
    )

    cli.main()

    # The unmanaged Engine is stopped before the entry is registered, and the supervised one is waited for.
    assert calls == ["stop", "install", "wait"]
    payload = json.loads(capsys.readouterr().out)
    assert payload["engine"]["pid"] == 4321


def test_engine_install_stops_when_the_running_engine_will_not_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install"], typed="install engine")
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path, "linux"))
    monkeypatch.setattr(runner, "stop_engine", lambda home, **kwargs: {"running": True, "stopped": False})
    monkeypatch.setattr(osplatform, "autostart_install",
                        lambda *args, **kwargs: pytest.fail("a running Engine must be stopped first"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.ERROR == 1
    assert "did not stop within the timeout" in capsys.readouterr().err


@pytest.mark.parametrize("outcome", ["unsupported", "failed"])
def test_engine_install_puts_the_engine_back_when_the_install_does_not_happen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], outcome: str
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install"], typed="install engine")
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path, "linux"))
    monkeypatch.setattr(runner, "stop_engine", lambda home, **kwargs: {"running": True, "stopped": True})
    if outcome == "unsupported":
        monkeypatch.setattr(
            osplatform, "autostart_install",
            lambda entry, **kwargs: {"status": "UNSUPPORTED", "reason": "no user systemd instance"},
        )
        expected = cli_exit.REFUSED
    else:
        def failing_install(entry: Any, **kwargs: Any) -> Any:
            raise RuntimeError("systemctl --user enable failed: access denied")

        monkeypatch.setattr(osplatform, "autostart_install", failing_install)
        expected = cli_exit.ERROR
    restarted: list[str] = []
    monkeypatch.setattr(
        runner, "ensure_engine",
        lambda home, **kwargs: restarted.append("ensure") or {"pid": 7, "started": True},
    )

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == expected
    assert restarted == ["ensure"]  # the Engine was stopped for an install that did not happen
    err = capsys.readouterr().err
    assert ("no user systemd instance" if outcome == "unsupported" else "access denied") in err


def test_engine_install_keeps_the_weekly_task_when_the_install_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install"], typed="install engine")
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path))

    def failing_install(entry: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Register-ScheduledTask failed: access denied")

    monkeypatch.setattr(osplatform, "autostart_install", failing_install)
    monkeypatch.setattr(weekly_scheduler, "remove",
                        lambda *args, **kwargs: pytest.fail("a failed install must keep the weekly task"))
    monkeypatch.setattr(runner, "ensure_engine",
                        lambda *args, **kwargs: pytest.fail("a failed install starts nothing"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.ERROR == 1
    err = capsys.readouterr().err
    assert "Register-ScheduledTask failed" in err
    assert "left in place" in err


def test_engine_install_keeps_the_weekly_task_when_the_entry_is_not_registered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install", "--json"], typed="install engine")
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path))
    monkeypatch.setattr(
        osplatform, "autostart_install",
        lambda entry, **kwargs: {"status": "INSTALLED", "entry": "\\AGIMaestro\\Engine"},
    )
    monkeypatch.setattr(
        osplatform, "autostart_status",
        lambda entry, **kwargs: {"installed": False, "enabled": False},
    )
    monkeypatch.setattr(weekly_scheduler, "remove",
                        lambda *args, **kwargs: pytest.fail("an unregistered entry must keep the weekly task"))
    monkeypatch.setattr(runner, "ensure_engine", lambda home, **kwargs: {"pid": 1, "started": True})

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["weekly_task"]["status"] == "KEPT"
    assert payload["weekly_task"]["task"] == "\\AGIMaestro\\Weekly"


def test_engine_install_declined_confirmation_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "install"], typed="no")
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path))
    monkeypatch.setattr(osplatform, "autostart_install",
                        lambda *args, **kwargs: pytest.fail("a declined confirmation installs nothing"))
    monkeypatch.setattr(weekly_scheduler, "remove",
                        lambda *args, **kwargs: pytest.fail("a declined confirmation removes nothing"))
    monkeypatch.setattr(runner, "ensure_engine",
                        lambda *args, **kwargs: pytest.fail("a declined confirmation starts nothing"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    assert "nothing changed" in capsys.readouterr().err


def test_engine_uninstall_removes_the_entry_and_stops_the_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "uninstall", "--json"], typed="uninstall engine")
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path, "linux"))
    removed: list[str] = []
    monkeypatch.setattr(
        osplatform, "autostart_uninstall",
        lambda entry, **kwargs: removed.append("uninstall") or {"status": "REMOVED", "entry": "/u/unit"},
    )
    stopped: list[dict[str, Any]] = []
    monkeypatch.setattr(
        runner, "stop_engine",
        lambda home, **kwargs: stopped.append(dict(kwargs)) or {"running": True, "stopped": True},
    )

    cli.main()

    assert removed == ["uninstall"]
    # The terminal's own path waits for the Engine to stop; the GUI's passes `wait_stop=False` instead.
    assert stopped == [{"wait": True}]
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "REMOVED"
    assert payload["engine"]["stopped"] is True


def test_engine_uninstall_exits_1_when_the_engine_does_not_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "uninstall", "--json"], typed="uninstall engine")
    monkeypatch.setattr(osplatform, "autostart_plan", lambda entry, **kwargs: _fake_plan(tmp_path, "linux"))
    monkeypatch.setattr(
        osplatform, "autostart_uninstall",
        lambda entry, **kwargs: {"status": "REMOVED", "entry": "/u/unit"},
    )
    monkeypatch.setattr(runner, "stop_engine", lambda home, **kwargs: {"running": True, "stopped": False})

    with pytest.raises(SystemExit) as raised:
        cli.run()

    # The entry is gone but the Engine still runs: the same exit code `engine stop` uses for a timeout.
    assert raised.value.code == cli_exit.ERROR == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["engine"]["stopped"] is False


def test_engine_uninstall_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "uninstall"], tty=False)
    monkeypatch.setattr(osplatform, "autostart_uninstall",
                        lambda *args, **kwargs: pytest.fail("nothing may be removed without a terminal"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3


def test_engine_status_shows_autostart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "status", "--json"])
    monkeypatch.setattr(
        runner, "_autostart_status",
        lambda home: {"platform": "linux", "installed": True, "enabled": True,
                      "entry": str(tmp_path / "agimaestro-engine.service")},
    )

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["autostart"]["installed"] is True
    assert payload["autostart"]["enabled"] is True
    assert payload["autostart"]["platform"] == "linux"


def test_schedule_install_points_to_engine_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["schedule", "install"])
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda: None)
    monkeypatch.setattr(weekly_scheduler, "install",
                        lambda *args, **kwargs: pytest.fail("no task may be registered"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.REFUSED == 4
    err = capsys.readouterr().err
    assert "The Engine runs the schedules now" in err
    assert "agimaestro engine install" in err


def test_an_env_file_saved_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    # Windows PowerShell 5.1 and Notepad save UTF-8 with a BOM; a hand-edited file must still load.
    env_file = tmp_path / "engine-env.json"
    env_file.write_bytes(b"\xef\xbb\xbf" + b'{"AGI_MAESTRO_HOME": "C:/data"}')
    assert entrypoint.load_env_file(env_file) == {"AGI_MAESTRO_HOME": "C:/data"}


# --- the MSIX redirect probe -----------------------------------------------------------------------------------------

def test_the_redirect_probe_uses_the_data_directory_when_it_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "data"
    home.mkdir()
    monkeypatch.setattr(cli, "APP_HOME", home)
    probed: list[Path] = []
    monkeypatch.setattr(osplatform, "redirected_path", lambda path: probed.append(path) or None)

    assert cli._data_dir_redirect() is None
    assert probed == [home]


def test_the_redirect_probe_uses_the_nearest_existing_ancestor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A fresh machine whose AGI_MAESTRO_DB points elsewhere has no data directory yet.
    home = tmp_path / "AppData" / "Local" / "agi-maestro"
    home.parent.mkdir(parents=True)
    redirected_root = tmp_path / "Packages" / "Claude_abc" / "LocalCache" / "AppData" / "Local"
    monkeypatch.setattr(cli, "APP_HOME", home)
    probed: list[Path] = []

    def fake_redirected(path: Path) -> Path | None:
        probed.append(path)
        return redirected_root if path == home.parent else None

    monkeypatch.setattr(osplatform, "redirected_path", fake_redirected)

    # The data directory would be created inside the redirected folder, so the probe must still refuse the install.
    assert cli._data_dir_redirect() == str(redirected_root / "agi-maestro")
    assert probed == [home.parent]
