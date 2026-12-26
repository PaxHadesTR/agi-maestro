"""ADR 0022 §1, ADR 0026 §8: `agimaestro tray` and `agimaestro tray --run`.

No test starts a real icon: `ensure_tray` and the Windows backend are faked, and the platform is a seam
(`tray.core.tray_supported`), so both paths are exercised on every operating system.
"""

from __future__ import annotations

import builtins
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, cli_exit, paths
from agi_maestro.db import initialize
from agi_maestro.engine import runner
from agi_maestro.tray import core as tray_core
from agi_maestro.tray import launch as tray_launch


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


class FakeTray:
    """The Windows backend, replaced: it records the core and welcome balloon it was given and returns at once."""

    instances: list["FakeTray"] = []

    def __init__(
        self,
        core: tray_core.TrayCore,
        *,
        api: Any = None,
        monotonic: Any = None,
        welcome: tuple[str, str] | None = None,
        on_ready: Any = None,
    ) -> None:
        self.on_ready = on_ready
        self.core = core
        self.welcome = welcome
        self.balloons: list[tuple[str, str]] = []
        self.changes: list[tray_core.TrayState] = []
        self.quit_calls = 0
        self.ran = 0
        FakeTray.instances.append(self)

    def run(self) -> int:
        self.ran += 1
        if self.on_ready is not None:
            self.on_ready()
        return 0

    def balloon(self, title: str, body: str, *, info: bool = False) -> None:
        self.balloons.append((title, body))

    def state_changed(self, state: tray_core.TrayState) -> None:
        self.changes.append(state)

    def request_quit(self) -> None:
        self.quit_calls += 1


@pytest.fixture()
def fake_backend(monkeypatch: pytest.MonkeyPatch) -> type[FakeTray]:
    """The Windows backend and the UI language, both faked: no DLL, no window, no icon."""
    from agi_maestro.tray import windows as tray_windows

    FakeTray.instances = []
    monkeypatch.setattr(tray_windows, "WindowsTray", FakeTray)
    monkeypatch.setattr(tray_windows, "user_ui_language", lambda: 0x041F)  # Turkish
    monkeypatch.setattr("agi_maestro.tray.core.tray_supported", lambda: True)
    return FakeTray


# --- the command line ------------------------------------------------------------------------------------------------

def test_the_parser_has_the_tray_command_with_json_and_hidden_run() -> None:
    parser = cli.build_parser()

    args = parser.parse_args(["tray"])
    assert args.command == "tray"
    assert args.json is False
    assert args.run is False
    assert parser.parse_args(["tray", "--json"]).json is True
    assert parser.parse_args(["tray", "--run"]).run is True

    # `--run` is hidden from --help.
    subparsers = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
    tray_help = subparsers[0].choices["tray"].format_help()
    assert "--run" not in tray_help


# --- `agimaestro tray` (no flag): shows the icon and returns ---------------------------------------------------------

def test_tray_without_flag_calls_ensure_tray_with_force_and_prints_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray"])
    seen: list[dict[str, Any]] = []

    def fake_ensure(home: Path, **kwargs: Any) -> dict[str, Any]:
        seen.append({"home": home, **kwargs})
        return {"status": tray_launch.STATUS_STARTED, "pid": 4321, "reason": None}

    monkeypatch.setattr(tray_launch, "ensure_tray", fake_ensure)

    cli.main()

    assert seen == [{"home": tmp_path, "db_path": tmp_path / "database" / "agi-maestro.db", "force": True}]
    out = capsys.readouterr().out
    assert "The AGI Maestro icon is next to the clock. Windows may keep it behind the ^ arrow." in out


def test_tray_without_flag_prints_running_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray"])
    monkeypatch.setattr(
        tray_launch,
        "ensure_tray",
        lambda home, **kwargs: {"status": tray_launch.STATUS_RUNNING, "pid": 99, "reason": None},
    )

    cli.main()
    assert "The icon is already there: look next to the clock, or behind the ^ arrow." in capsys.readouterr().out

    _cli(tmp_path, monkeypatch, ["tray", "--json"])
    cli.main()
    assert json.loads(capsys.readouterr().out) == {"status": "RUNNING", "pid": 99, "reason": None}


def test_tray_without_flag_exits_1_on_failed_with_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray"])
    monkeypatch.setattr(
        tray_launch,
        "ensure_tray",
        lambda home, **kwargs: {"status": tray_launch.STATUS_FAILED, "pid": None, "reason": "/logs/tray.log"},
    )

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.ERROR == 1
    assert "/logs/tray.log" in capsys.readouterr().err


# --- the refusals (both `tray` and `tray --run`) ---------------------------------------------------------------------

@pytest.mark.parametrize("argv", [["tray"], ["tray", "--run"]])
def test_the_tray_refuses_on_linux_and_macos_and_installs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    _cli(tmp_path, monkeypatch, argv)
    monkeypatch.setattr("agi_maestro.tray.core.tray_supported", lambda: False)
    monkeypatch.setattr(runner, "ensure_engine", lambda *args, **kwargs: pytest.fail("no Engine may be started"))
    monkeypatch.setattr(
        "agi_maestro.tray.windows.WindowsTray",
        lambda *args, **kwargs: pytest.fail("no backend may be created off Windows"),
    )

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.REFUSED == 4
    err = capsys.readouterr().err
    assert "unsupported on this platform" in err
    assert "Nothing was installed" in err
    assert not paths.tray_lock_path(tmp_path).exists()


@pytest.mark.parametrize("argv", [["tray"], ["tray", "--run"]])
def test_the_tray_refuses_under_the_advisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> None:
    _cli(tmp_path, monkeypatch, argv)
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr("agi_maestro.tray.core.tray_supported", lambda: True)
    monkeypatch.setattr(
        "agi_maestro.tray.windows.WindowsTray",
        lambda *args, **kwargs: pytest.fail("the advisor must never show a desktop UI"),
    )

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    err = capsys.readouterr().err
    assert "desktop UI" in err
    assert "AGI_MAESTRO_ROLE=advisor" in err
    assert not paths.tray_lock_path(tmp_path).exists()


# --- `agimaestro tray --run`: the foreground icon process ------------------------------------------------------------

def test_a_second_tray_refuses_with_the_lock_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray", "--run"])
    held = tray_core.TrayLock(tmp_path)
    assert held.acquire() is True
    try:
        with pytest.raises(SystemExit) as raised:
            cli.run()
    finally:
        held.release()

    assert raised.value.code == cli_exit.REFUSED == 4
    assert str(paths.tray_lock_path(tmp_path)) in capsys.readouterr().err
    assert fake_backend.instances == []


def test_the_tray_run_prints_one_document_writes_state_and_shows_first_run_balloon_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray", "--run", "--json"])
    monkeypatch.setattr(runner, "ensure_engine", lambda *args, **kwargs: pytest.fail("the icon starts nothing"))

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "RUNNING"
    assert payload["platform"] == "windows"
    assert payload["language"] == "tr"
    assert payload["poll_seconds"] == tray_core.POLL_SECONDS
    assert payload["lock_path"] == str(paths.tray_lock_path(tmp_path))
    # tray.json is written once the icon is offered and NOT deleted at exit.
    assert paths.tray_state_path(tmp_path).exists()
    assert len(fake_backend.instances) == 1
    assert fake_backend.instances[0].ran == 1
    assert fake_backend.instances[0].welcome == (
        "AGI Maestro çalışıyor",
        "Arayüzü açmak için bu simgeye tıklayın. Motoru durdurmak veya başlatmak için sağ tıklayın.",
    )

    # A second run in the same data directory (tray.json already exists) shows no welcome balloon.
    _cli(tmp_path, monkeypatch, ["tray", "--run", "--json"])
    cli.main()
    capsys.readouterr()
    assert fake_backend.instances[1].welcome is None


def test_the_tray_should_quit_obeys_tray_stop_and_missing_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    home = tmp_path / "inst"
    home.mkdir()
    _cli(home, monkeypatch, ["tray", "--run", "--json"])

    cli.main()
    capsys.readouterr()
    tray = fake_backend.instances[0]

    # Nothing to quit yet.
    tray.core.poll()
    assert tray.quit_calls == 0

    # A request that was meant for an earlier icon is taken away and closes nothing.
    paths.tray_stop_path(home).write_text("1", encoding="utf-8")
    tray.core.poll()
    assert tray.quit_calls == 0 and not paths.tray_stop_path(home).exists()

    # One that names this process triggers on_quit and is taken away too.
    paths.tray_stop_path(home).write_text(str(os.getpid()), encoding="utf-8")
    tray.core.poll()
    assert tray.quit_calls == 1
    assert not paths.tray_stop_path(home).exists()

    # Removing the data directory also triggers on_quit.
    monkeypatch.setattr(Path, "is_dir", lambda self: False if self == home else True)
    tray.core.poll()
    assert tray.quit_calls == 2


def test_the_tray_wires_the_engine_actions_to_the_commands_own_functions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    """Start, Stop and Restart are `ensure_engine`, `stop_engine` and `restart_engine`: no path of the icon's own."""
    _cli(tmp_path, monkeypatch, ["tray", "--run", "--json"])
    calls: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(
        runner, "ensure_engine", lambda home, **kwargs: calls.append(("start", kwargs)) or {"pid": 1}
    )
    monkeypatch.setattr(runner, "stop_engine", lambda home, **kwargs: calls.append(("stop", kwargs)) or {})
    monkeypatch.setattr(
        runner, "restart_engine", lambda home, **kwargs: calls.append(("restart", kwargs)) or {}
    )

    cli.main()

    tray = fake_backend.instances[0]
    assert tray.core.dispatch(tray_core.ACTION_START_ENGINE) is True
    assert tray.core.dispatch(tray_core.ACTION_STOP_ENGINE) is True
    assert tray.core.dispatch(tray_core.ACTION_RESTART_ENGINE) is True
    assert tray.core.wait_idle(5.0) is True

    assert [name for name, _ in calls] == ["start", "stop", "restart"]
    assert calls[0][1] == {"db_path": tmp_path / "database" / "agi-maestro.db"}
    assert calls[1][1] == {}
    assert calls[2][1] == {"db_path": tmp_path / "database" / "agi-maestro.db"}


def test_the_tray_releases_the_lock_when_the_backend_returns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray", "--run", "--json"])

    cli.main()

    assert paths.tray_lock_path(tmp_path).exists()
    again = tray_core.TrayLock(tmp_path)
    assert again.acquire() is True
    again.release()


def test_the_tray_releases_the_lock_when_the_backend_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray", "--run", "--json"])

    class Broken(FakeTray):
        def run(self) -> int:
            raise OSError("RegisterClassW failed")

    monkeypatch.setattr("agi_maestro.tray.windows.WindowsTray", Broken)

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.ERROR == 1
    again = tray_core.TrayLock(tmp_path)
    assert again.acquire() is True
    again.release()


def test_the_tray_run_prints_a_line_without_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray", "--run"])

    cli.main()

    out = capsys.readouterr().out
    assert "notification area" in out
    assert "Quit tray" in out


def test_the_tray_run_never_asks_a_question(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], fake_backend: type[FakeTray]
) -> None:
    _cli(tmp_path, monkeypatch, ["tray", "--run", "--json"])
    monkeypatch.setattr(builtins, "input", lambda prompt="": pytest.fail("the tray asks nothing"))

    cli.main()

    assert json.loads(capsys.readouterr().out)["status"] == "RUNNING"
