"""ADR 0018 §1, §3: the GUI password, its rules, the lock, the sessions and the CLI's `gui` command.

Every test uses a `tmp_path` data directory and an injected clock: nothing sleeps, nothing touches a real
installation, and no test starts a real Engine, opens a browser or creates a real shortcut.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, cli_exit, gui_auth, notifications, osplatform, paths
from agi_maestro.db import connect, initialize

PASSWORD = "mango-tuesday-42"
OTHER = "another-good-one-7"


class Clock:
    """A clock a test moves by hand: no test ever sleeps."""

    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now = self.now + timedelta(**kwargs)


def _events(db_path: Path) -> list[str]:
    """Every event the outbox recorded, oldest first."""
    with connect(db_path) as conn:
        rows = conn.execute("SELECT event FROM notification_outbox ORDER BY notification_id")
        return [str(row["event"]) for row in rows]


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    # cli.main() pins the routing store for the process; keep this test's database out of that global.
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _launcher_entry(tmp_path: Path) -> osplatform.AutostartEntry:
    """The launcher entry `engine install` builds, with an environment to carry."""
    return osplatform.gui_launcher_entry(
        tmp_path,
        env={"AGI_MAESTRO_HOME": str(tmp_path), "PYTHONPATH": str(tmp_path / "src")},
        user_home=tmp_path / "user",
    )


# --- the rules -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("password", "rule"),
    [
        ("short", gui_auth.TOO_SHORT),
        ("1234567", gui_auth.TOO_SHORT),
        ("", gui_auth.TOO_SHORT),
        ("aaaaaaaa", gui_auth.REPEATED),
        ("11111111", gui_auth.REPEATED),
        ("12345678", gui_auth.RUN),
        ("abcdefgh", gui_auth.RUN),
        ("87654321", gui_auth.RUN),
        ("hgfedcba", gui_auth.RUN),
        ("password", gui_auth.COMMON),
        ("PASSWORD", gui_auth.COMMON),
        (PASSWORD, None),
    ],
)
def test_password_rules_report_each_rule(password: str, rule: str | None) -> None:
    assert gui_auth.password_rules(password) == rule


def test_each_rule_has_an_english_message() -> None:
    for code in (gui_auth.TOO_SHORT, gui_auth.REPEATED, gui_auth.RUN, gui_auth.COMMON):
        assert gui_auth.rule_message(code)
    assert gui_auth.rule_message("unknown")


def test_the_common_list_is_package_data() -> None:
    entries = gui_auth.common_passwords()

    assert len(entries) == 100
    assert all(entry == entry.lower() for entry in entries)
    assert "password" in entries


# --- the password file ------------------------------------------------------------------------------------------------

def test_the_password_is_set_only_once(tmp_path: Path) -> None:
    assert gui_auth.is_set(tmp_path) is False
    assert gui_auth.set_at(tmp_path) is None

    document = gui_auth.set_password(tmp_path, PASSWORD)

    assert document["scheme"] == "scrypt"
    assert (document["n"], document["r"], document["p"]) == (32768, 8, 1)
    assert gui_auth.is_set(tmp_path) is True
    assert gui_auth.set_at(tmp_path) == document["set_at"]
    with pytest.raises(gui_auth.GuiAuthError):
        gui_auth.set_password(tmp_path, OTHER)


def test_a_password_that_breaks_a_rule_is_refused_with_its_code(tmp_path: Path) -> None:
    with pytest.raises(gui_auth.GuiAuthError) as raised:
        gui_auth.set_password(tmp_path, "12345678")

    assert raised.value.rule == gui_auth.RUN
    assert gui_auth.is_set(tmp_path) is False


def test_the_password_file_holds_only_the_hash(tmp_path: Path) -> None:
    gui_auth.set_password(tmp_path, PASSWORD)

    raw = paths.gui_password_path(tmp_path).read_text(encoding="utf-8")

    assert PASSWORD not in raw
    document = json.loads(raw)
    assert set(document) == {"scheme", "n", "r", "p", "salt", "hash", "set_at"}
    assert len(bytes.fromhex(document["salt"])) == 16
    assert len(bytes.fromhex(document["hash"])) == 64


def test_the_first_password_is_created_exclusively(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A first visit that lost the race never replaces the winner's file (ADR 0018 §3)."""
    gui_auth.set_password(tmp_path, PASSWORD)
    before = paths.gui_password_path(tmp_path).read_bytes()
    # The window the check leaves open: `is_set` says no while the file is there.
    monkeypatch.setattr(gui_auth, "is_set", lambda home: False)

    with pytest.raises(gui_auth.GuiAuthError) as raised:
        gui_auth.set_password(tmp_path, OTHER)

    assert raised.value.rule is None
    assert paths.gui_password_path(tmp_path).read_bytes() == before
    assert gui_auth.verify(tmp_path, PASSWORD)["ok"] is True


def test_a_lost_race_writes_no_notification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    gui_auth.set_password(tmp_path, PASSWORD, db_path=db_path)
    monkeypatch.setattr(gui_auth, "is_set", lambda home: False)

    with pytest.raises(gui_auth.GuiAuthError):
        gui_auth.set_password(tmp_path, OTHER, db_path=db_path)

    assert _events(db_path).count(notifications.GUI_PASSWORD_SET) == 1


def test_the_password_file_is_created_with_an_exclusive_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`O_CREAT | O_EXCL` and 0o600: the create is what makes the first visit atomic (ADR 0018 §3)."""
    target = paths.gui_password_path(tmp_path)
    opened: list[tuple[str, int, int]] = []
    real_open = os.open

    def recording_open(path: Any, flags: int, mode: int = 0o777, *args: Any, **kwargs: Any) -> int:
        opened.append((str(path), flags, mode))
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(gui_auth.os, "open", recording_open)

    gui_auth.set_password(tmp_path, PASSWORD)

    created = [entry for entry in opened if entry[0] == str(target)]
    assert len(created) == 1
    _, flags, mode = created[0]
    assert flags & os.O_CREAT and flags & os.O_EXCL
    assert mode == 0o600


@pytest.mark.skipif(osplatform.IS_WINDOWS, reason="Windows decides access with ACLs, not a file mode")
def test_the_password_file_is_readable_by_the_user_only(tmp_path: Path) -> None:
    gui_auth.set_password(tmp_path, PASSWORD)

    assert paths.gui_password_path(tmp_path).stat().st_mode & 0o777 == 0o600


# --- the lock ---------------------------------------------------------------------------------------------------------

def test_verify_accepts_the_password_and_counts_a_wrong_one(tmp_path: Path) -> None:
    clock = Clock()
    gui_auth.set_password(tmp_path, PASSWORD, clock=clock)

    assert gui_auth.verify(tmp_path, PASSWORD, clock=clock)["ok"] is True
    for left in (4, 3, 2, 1):
        result = gui_auth.verify(tmp_path, "wrong-password-1", clock=clock)
        assert result["ok"] is False
        assert result["error"] == "wrong_password"
        assert result["attempts_left"] == left


def test_five_wrong_passwords_lock_for_fifteen_minutes(tmp_path: Path) -> None:
    clock = Clock()
    gui_auth.set_password(tmp_path, PASSWORD, clock=clock)
    for _ in range(4):
        assert gui_auth.verify(tmp_path, "wrong-password-1", clock=clock)["error"] == "wrong_password"

    fifth = gui_auth.verify(tmp_path, "wrong-password-1", clock=clock)

    assert fifth["error"] == "locked"
    assert fifth["locked_until"] == "2026-12-10 09:15:00"
    assert gui_auth.locked_until(tmp_path, clock=clock) == "2026-12-10 09:15:00"
    # Even the right password is refused while the lock is on.
    assert gui_auth.verify(tmp_path, PASSWORD, clock=clock)["error"] == "locked"
    clock.advance(minutes=15, seconds=1)
    assert gui_auth.locked_until(tmp_path, clock=clock) is None
    assert gui_auth.verify(tmp_path, PASSWORD, clock=clock)["ok"] is True


def test_no_scrypt_work_while_locked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    gui_auth.set_password(tmp_path, PASSWORD, clock=clock)
    for _ in range(5):
        gui_auth.verify(tmp_path, "wrong-password-1", clock=clock)

    def refuse(*args: Any, **kwargs: Any) -> bytes:
        raise AssertionError("scrypt ran while the GUI was locked")

    monkeypatch.setattr(hashlib, "scrypt", refuse)

    assert gui_auth.verify(tmp_path, PASSWORD, clock=clock)["error"] == "locked"


def test_the_lock_is_a_file_so_a_restart_keeps_it(tmp_path: Path) -> None:
    clock = Clock()
    gui_auth.set_password(tmp_path, PASSWORD, clock=clock)
    for _ in range(5):
        gui_auth.verify(tmp_path, "wrong-password-1", clock=clock)

    # A new process reads the same file: nothing about the lock lives in memory.
    lock = json.loads(paths.gui_lock_path(tmp_path).read_text(encoding="utf-8"))

    assert lock["attempts"] == 5
    assert lock["locked_until"] == "2026-12-10 09:15:00"
    assert gui_auth.verify(tmp_path, PASSWORD, clock=clock)["error"] == "locked"


def test_a_correct_password_resets_the_counter(tmp_path: Path) -> None:
    clock = Clock()
    gui_auth.set_password(tmp_path, PASSWORD, clock=clock)
    for _ in range(3):
        gui_auth.verify(tmp_path, "wrong-password-1", clock=clock)

    assert gui_auth.verify(tmp_path, PASSWORD, clock=clock)["ok"] is True

    assert gui_auth.attempts_left(tmp_path) == 5
    assert gui_auth.verify(tmp_path, "wrong-password-1", clock=clock)["attempts_left"] == 4


def test_setting_and_locking_raise_notifications(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    clock = Clock()

    gui_auth.set_password(tmp_path, PASSWORD, db_path=db_path, clock=clock)
    for _ in range(5):
        gui_auth.verify(tmp_path, "wrong-password-1", db_path=db_path, clock=clock)

    events = _events(db_path)
    assert notifications.GUI_PASSWORD_SET in events
    assert notifications.GUI_LOCKED in events


# --- changing and resetting -------------------------------------------------------------------------------------------

def test_change_needs_the_current_password_and_bumps_the_epoch(tmp_path: Path) -> None:
    clock = Clock()
    gui_auth.set_password(tmp_path, PASSWORD, clock=clock)
    before = gui_auth.read_epoch(tmp_path)

    wrong = gui_auth.change_password(tmp_path, "not-the-password", OTHER, clock=clock)
    assert wrong["ok"] is False
    assert wrong["error"] == "wrong_password"

    rule = gui_auth.change_password(tmp_path, PASSWORD, "12345678", clock=clock)
    assert rule["error"] == "password_rule"
    assert rule["rule"] == gui_auth.RUN

    changed = gui_auth.change_password(tmp_path, PASSWORD, OTHER, clock=clock)
    assert changed["ok"] is True
    assert gui_auth.read_epoch(tmp_path) == before + 1
    assert gui_auth.verify(tmp_path, OTHER, clock=clock)["ok"] is True
    assert gui_auth.verify(tmp_path, PASSWORD, clock=clock)["ok"] is False


def test_reset_removes_the_password_and_bumps_the_epoch(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    clock = Clock()
    gui_auth.set_password(tmp_path, PASSWORD, db_path=db_path, clock=clock)
    for _ in range(5):
        gui_auth.verify(tmp_path, "wrong-password-1", db_path=db_path, clock=clock)
    before = gui_auth.read_epoch(tmp_path)

    result = gui_auth.reset_password(tmp_path, db_path=db_path, clock=clock)

    assert result["status"] == "RESET"
    assert result["removed"] is True
    assert gui_auth.is_set(tmp_path) is False
    assert paths.gui_lock_path(tmp_path).exists() is False
    assert gui_auth.read_epoch(tmp_path) == before + 1
    assert notifications.GUI_PASSWORD_RESET in _events(db_path)


def test_reset_without_a_password_still_bumps_the_epoch(tmp_path: Path) -> None:
    before = gui_auth.read_epoch(tmp_path)

    result = gui_auth.reset_password(tmp_path)

    assert result["removed"] is False
    assert gui_auth.read_epoch(tmp_path) == before + 1


# --- the sessions -----------------------------------------------------------------------------------------------------

def test_a_session_ends_after_twelve_hours_without_use(tmp_path: Path) -> None:
    clock = Clock()
    store = gui_auth.SessionStore(tmp_path, clock=clock)
    value = store.create()

    assert store.lookup(value) is not None
    # A lookup is a use: it restarts the idle clock.
    clock.advance(hours=11, minutes=59)
    assert store.lookup(value) is not None
    clock.advance(hours=11, minutes=59)
    assert store.lookup(value) is not None
    # Twelve hours and a minute without any use end it.
    clock.advance(hours=12, minutes=1)
    assert store.lookup(value) is None


def test_a_session_ends_after_seven_days(tmp_path: Path) -> None:
    clock = Clock()
    store = gui_auth.SessionStore(tmp_path, clock=clock)
    value = store.create()

    # Every eleven hours the session is used, so the idle limit never fires: only the seven-day cap can end it.
    for _ in range(15):
        clock.advance(hours=11)
        assert store.lookup(value) is not None
    # Fifteen steps of eleven hours are six days and twenty-one hours; four more pass the cap, not the idle limit.
    clock.advance(hours=4)
    assert store.lookup(value) is None


def test_an_older_epoch_ends_a_session(tmp_path: Path) -> None:
    clock = Clock()
    store = gui_auth.SessionStore(tmp_path, clock=clock)
    value = store.create()

    gui_auth.bump_epoch(tmp_path)

    assert store.lookup(value) is None


def test_signing_out_ends_one_session(tmp_path: Path) -> None:
    store = gui_auth.SessionStore(tmp_path, clock=Clock())
    first = store.create()
    second = store.create()

    assert store.end(first) is True
    assert store.lookup(first) is None
    assert store.lookup(second) is not None
    assert store.end(first) is False
    assert store.end_all() == 1
    assert store.count() == 0


def test_the_store_keeps_only_the_digest(tmp_path: Path) -> None:
    store = gui_auth.SessionStore(tmp_path, clock=Clock())

    value = store.create()

    assert list(store._sessions) == [hashlib.sha256(value.encode("utf-8")).hexdigest()]
    assert value not in store._sessions


def test_the_cookie_flags() -> None:
    header = gui_auth.cookie_header("abc")

    assert header == "agm_session=abc; HttpOnly; SameSite=Strict; Path=/"
    assert "Secure" not in header
    assert "Domain" not in header
    assert "Max-Age=0" in gui_auth.clear_cookie_header()
    assert gui_auth.cookie_value("other=1; agm_session=abc; x=2") == "abc"
    assert gui_auth.cookie_value("other=1") is None
    assert gui_auth.cookie_value(None) is None


# --- the CLI ----------------------------------------------------------------------------------------------------------

def test_reset_password_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--reset-password"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    gui_auth.set_password(tmp_path, PASSWORD)

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN
    assert gui_auth.is_set(tmp_path) is True


def test_reset_password_refuses_under_the_advisor_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--reset-password"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    gui_auth.set_password(tmp_path, PASSWORD)

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN
    assert gui_auth.is_set(tmp_path) is True


def test_reset_password_with_the_typed_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--reset-password", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda: "gui reset-password")
    gui_auth.set_password(tmp_path, PASSWORD)

    cli.main()

    assert gui_auth.is_set(tmp_path) is False
    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "RESET"
    assert document["password_path"] == str(paths.gui_password_path(tmp_path))


def test_logout_all_bumps_the_epoch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--logout-all", "--json"])
    before = gui_auth.read_epoch(tmp_path)

    cli.main()

    assert gui_auth.read_epoch(tmp_path) == before + 1
    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "LOGGED_OUT_ALL"
    assert document["epoch"] == before + 1


def test_gui_no_start_refuses_when_the_engine_is_not_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--no-start` keeps the old refusal: the Engine serves the GUI, so nothing can be opened without it."""
    _cli(tmp_path, monkeypatch, ["gui", "--no-browser", "--no-start"])
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda *args, **kwargs: pytest.fail(
        "--no-start must not start the Engine"))
    monkeypatch.setattr("agi_maestro.engine.runner.live_engine_state", lambda home: None)

    with pytest.raises(cli_exit.Refused) as raised:
        cli.main()

    assert raised.value.code == cli_exit.REFUSED


def test_gui_starts_the_engine_and_opens_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`gui` starts the Engine itself: `engine start`, the wait for `engine.json`, then the browser."""
    _cli(tmp_path, monkeypatch, ["gui", "--no-browser", "--json"])
    gui_auth.set_password(tmp_path, PASSWORD)
    monkeypatch.setattr("agi_maestro.engine.runner.live_engine_state", lambda home: None)
    started: list[dict[str, Any]] = []

    def fake_ensure(home: Path, **kwargs: Any) -> dict[str, Any]:
        started.append({"home": str(home), **kwargs})
        return {"pid": os.getpid(), "version": "0.1.0.dev0", "api_port": 43211, "started": True}

    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", fake_ensure)

    cli.main()

    assert started and started[0]["db_path"] == cli.DB_PATH
    document = json.loads(capsys.readouterr().out)
    assert document["url"] == "http://127.0.0.1:43211/ui/"


def test_gui_says_why_the_engine_did_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--no-browser"])
    monkeypatch.setattr("agi_maestro.engine.runner.live_engine_state", lambda home: None)
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("the interpreter is missing")))

    with pytest.raises(cli_exit.Refused) as raised:
        cli.main()

    message = str(raised.value)
    assert "the interpreter is missing" in message
    assert str(paths.engine_logs_dir(tmp_path)) in message


def test_gui_refuses_when_the_api_is_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--no-browser"])
    paths.engine_state_path(tmp_path).write_text(
        json.dumps({"pid": os.getpid(), "api_port": None}), encoding="utf-8"
    )

    with pytest.raises(cli_exit.Refused) as raised:
        cli.main()

    assert raised.value.code == cli_exit.REFUSED


def test_gui_prints_the_url_and_opens_no_browser_with_no_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--no-browser", "--json"])
    paths.engine_state_path(tmp_path).write_text(
        json.dumps({"pid": os.getpid(), "api_port": 43210}), encoding="utf-8"
    )
    # A password is set, so the URL carries no setup fragment: the first visit's token is the new test file's case.
    gui_auth.set_password(tmp_path, PASSWORD)
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url) or True)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["url"] == "http://127.0.0.1:43210/ui/"
    assert document["browser"] is False
    assert opened == []


def test_gui_opens_the_browser(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["gui", "--json"])
    paths.engine_state_path(tmp_path).write_text(
        json.dumps({"pid": os.getpid(), "api_port": 43210}), encoding="utf-8"
    )
    # A password is set, so the URL carries no setup fragment: the first visit's token is the new test file's case.
    gui_auth.set_password(tmp_path, PASSWORD)
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url) or True)

    cli.main()

    assert opened == ["http://127.0.0.1:43210/ui/"]
    assert json.loads(capsys.readouterr().out)["opened"] is True


# --- the launcher -----------------------------------------------------------------------------------------------------

class _Completed:
    """What a faked platform command returns."""

    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_the_windows_launcher_is_a_powershell_shortcut(tmp_path: Path) -> None:
    entry = _launcher_entry(tmp_path)
    calls: list[list[str]] = []

    def runner(argv: list[str], **kwargs: Any) -> _Completed:
        calls.append(list(argv))
        return _Completed()

    result = osplatform.gui_launcher_install(
        entry, platform="windows", env={"APPDATA": str(tmp_path / "appdata")}, runner=runner
    )

    assert result["status"] == "INSTALLED"
    assert len(calls) == 1
    argv = calls[0]
    assert argv[:4] == ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    script = argv[4]
    target = tmp_path / "appdata" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "AGI Maestro.lnk"
    assert str(target) == result["path"]
    assert "WScript.Shell" in script
    assert "CreateShortcut" in script
    assert str(target) in script
    assert osplatform.windowless_python() in script
    assert "-m agi_maestro" in script
    assert "gui" in script
    # The environment the Engine's task keeps travels in the same file, because a shortcut cannot carry one.
    assert "--env-file" in script
    assert str(tmp_path / "engine-env.json") in script


def test_the_windows_script_escapes_a_quote_in_a_path(tmp_path: Path) -> None:
    entry = osplatform.gui_launcher_entry(tmp_path / "o'brien", env={}, user_home=tmp_path)

    script = osplatform._windows_gui_launcher_script(entry, tmp_path / "o'brien" / "AGI Maestro.lnk")

    assert "o''brien" in script


def test_the_windows_launcher_reports_a_failed_script(tmp_path: Path) -> None:
    entry = _launcher_entry(tmp_path)

    def runner(argv: list[str], **kwargs: Any) -> _Completed:
        return _Completed(returncode=1, stderr="denied")

    result = osplatform.gui_launcher_install(
        entry, platform="windows", env={"APPDATA": str(tmp_path / "appdata")}, runner=runner
    )

    assert result["status"] == "ERROR"
    assert "denied" in result["error"]


def test_the_linux_launcher_is_a_desktop_entry(tmp_path: Path) -> None:
    entry = _launcher_entry(tmp_path)
    env = {"XDG_DATA_HOME": str(tmp_path / "data")}

    result = osplatform.gui_launcher_install(entry, platform="linux", env=env)

    target = tmp_path / "data" / "applications" / "agi-maestro.desktop"
    assert result["status"] == "INSTALLED"
    assert result["path"] == str(target)
    text = target.read_text(encoding="utf-8")
    assert text.startswith("[Desktop Entry]")
    assert "Exec=" in text
    assert "-m agi_maestro gui" in text
    assert "AGI_MAESTRO_HOME=" in text
    assert "Terminal=false" in text


def test_macos_creates_nothing_and_names_the_command(tmp_path: Path) -> None:
    entry = _launcher_entry(tmp_path)

    result = osplatform.gui_launcher_install(entry, platform="macos")

    assert result["status"] == "UNSUPPORTED"
    assert result["path"] is None
    assert result["command"][1:] == ["-m", "agi_maestro", "gui"]
    assert "agimaestro gui" in result["reason"]


def test_the_launcher_is_removed_and_a_missing_one_is_not_an_error(tmp_path: Path) -> None:
    entry = _launcher_entry(tmp_path)
    env = {"XDG_DATA_HOME": str(tmp_path / "data")}
    osplatform.gui_launcher_install(entry, platform="linux", env=env)

    removed = osplatform.gui_launcher_uninstall(entry, platform="linux", env=env)
    again = osplatform.gui_launcher_uninstall(entry, platform="linux", env=env)

    assert removed["status"] == "REMOVED"
    assert again["status"] == "NOT_PRESENT"
    assert osplatform.gui_launcher_status(entry, platform="linux", env=env)["installed"] is False
