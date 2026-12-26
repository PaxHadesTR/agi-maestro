"""ADR 0026 §8: the Startup-folder shortcut is gone; `engine uninstall` cleans up older shortcuts and closes the icon.

No test runs an installer: every seam is a recorder here, so no task, unit, shortcut, tray or Engine is ever created.
"""

from __future__ import annotations

import builtins
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, gui_decisions, osplatform, weekly_scheduler
from agi_maestro.db import initialize
from agi_maestro.engine import runner
from agi_maestro.tray import launch as tray_launch


def _changes(calls: list[str]) -> list[str]:
    """The platform calls that change something: reading whose login entry it is changes nothing."""
    return [call for call in calls if call != "status"]


# --- legacy Startup-folder shortcut removal --------------------------------------------------------------------------

def test_the_uninstall_removes_an_older_shortcut_and_a_missing_one_is_not_present(tmp_path: Path) -> None:
    env = {"APPDATA": str(tmp_path / "appdata")}
    target = osplatform.tray_launcher_path(platform="windows", env=env)
    assert target is not None
    assert target.name == osplatform.TRAY_LAUNCHER_NAME
    target.parent.mkdir(parents=True)
    target.write_text("shortcut", encoding="utf-8")

    removed = osplatform.tray_launcher_uninstall(platform="windows", env=env)
    again = osplatform.tray_launcher_uninstall(platform="windows", env=env)

    assert removed["status"] == "REMOVED"
    assert not target.exists()
    assert again["status"] == "NOT_PRESENT"


def test_the_uninstall_is_unsupported_off_windows() -> None:
    assert osplatform.tray_launcher_path(platform="macos") is None
    assert osplatform.tray_launcher_uninstall(platform="macos")["status"] == "UNSUPPORTED"


def test_the_removed_tray_launcher_creators_are_gone() -> None:
    for name in ("tray_launcher_entry", "tray_launcher_plan", "tray_launcher_install", "tray_launcher_status"):
        assert not hasattr(osplatform, name)


# --- `engine install` and `engine uninstall` -------------------------------------------------------------------------

def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], answers: list[str]) -> Path:
    """A throw-away database, a terminal, and the answers the questions get, in order."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    remaining = list(answers)

    def answer(prompt: str = "") -> str:
        if not remaining:
            raise AssertionError(f"an unexpected question was asked: {prompt!r}")
        return remaining.pop(0)

    monkeypatch.setattr(builtins, "input", answer)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def _platform_fakes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, platform: str = "windows"
) -> list[str]:
    """Every autostart seam a recorder: no task, unit, shortcut, tray or Engine is ever created."""
    calls: list[str] = []
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda home=None: None)
    monkeypatch.setattr(
        osplatform,
        "autostart_plan",
        lambda entry, **kwargs: {
            "platform": platform,
            "entry": "\\AGIMaestro\\Engine" if platform == "windows" else str(tmp_path / "agimaestro-engine.service"),
            "command": ["pythonw.exe", "-m", "agi_maestro", "engine", "run"],
            "home": str(tmp_path),
            "env_file": str(tmp_path / "engine-env.json") if platform == "windows" else None,
        },
    )
    monkeypatch.setattr(
        osplatform,
        "autostart_install",
        lambda entry, **kwargs: calls.append("install") or {"status": "INSTALLED", "entry": "\\AGIMaestro\\Engine"},
    )
    monkeypatch.setattr(
        osplatform,
        "autostart_uninstall",
        lambda entry, **kwargs: calls.append("uninstall") or {"status": "REMOVED", "entry": "\\AGIMaestro\\Engine"},
    )
    monkeypatch.setattr(
        osplatform, "autostart_status", lambda entry, **kwargs: calls.append("status") or {"installed": True}
    )
    monkeypatch.setattr(
        osplatform,
        "gui_launcher_plan",
        lambda entry, **kwargs: {
            "platform": platform,
            "supported": True,
            "path": str(tmp_path / "AGI Maestro.lnk"),
            "command": ["pythonw.exe", "-m", "agi_maestro", "gui"],
            "environment": {},
        },
    )
    monkeypatch.setattr(
        osplatform,
        "gui_launcher_install",
        lambda entry, **kwargs: calls.append("launcher") or {"status": "INSTALLED", "path": str(tmp_path / "gui.lnk")},
    )
    monkeypatch.setattr(
        osplatform,
        "gui_launcher_uninstall",
        lambda entry, **kwargs: calls.append("launcher-remove") or {"status": "REMOVED", "path": str(tmp_path / "gui.lnk")},
    )
    monkeypatch.setattr(
        osplatform,
        "tray_launcher_uninstall",
        lambda **kwargs: calls.append("tray-remove") or {
            "status": "REMOVED",
            "path": str(tmp_path / "Startup" / osplatform.TRAY_LAUNCHER_NAME),
        },
    )
    monkeypatch.setattr(
        tray_launch,
        "stop_tray",
        lambda home, **kwargs: calls.append(f"tray-stop:{kwargs.get('wait')}") or {"running": True, "stopped": False},
    )
    monkeypatch.setattr(
        weekly_scheduler, "remove", lambda home: calls.append("weekly") or {"status": "REMOVED"}
    )
    monkeypatch.setattr(
        runner, "ensure_engine", lambda home, **kwargs: calls.append("ensure") or {"pid": 4321, "started": True}
    )
    monkeypatch.setattr(
        runner, "stop_engine", lambda home, **kwargs: calls.append("stop") or {"running": True, "stopped": True}
    )
    monkeypatch.setattr(
        runner, "wait_for_engine", lambda home, **kwargs: calls.append("wait") or {"pid": 4321, "started": True}
    )
    return calls


def test_engine_install_no_longer_asks_about_the_tray_icon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Only the typed confirmation and the GUI shortcut question are asked."""
    _cli(tmp_path, monkeypatch, ["engine", "install", "--json"], ["install engine", "n"])
    calls = _platform_fakes(monkeypatch, tmp_path)

    cli.main()

    assert _changes(calls) == ["install", "weekly", "ensure"]
    payload = json.loads(capsys.readouterr().out)
    assert "tray_launcher" not in payload
    assert payload["gui_launcher"] is None


def test_engine_uninstall_removes_older_shortcut_and_stops_running_tray(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "uninstall", "--json"], ["uninstall engine"])
    calls = _platform_fakes(monkeypatch, tmp_path)

    cli.main()

    assert _changes(calls) == ["uninstall", "launcher-remove", "tray-remove", "tray-stop:True", "stop"]
    payload = json.loads(capsys.readouterr().out)
    assert payload["tray_launcher"]["status"] == "REMOVED"
    assert payload["tray"] == {"running": True, "stopped": False}


def test_engine_uninstall_leaves_tray_alone_for_other_installation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["engine", "uninstall", "--json"], ["uninstall engine"])
    calls = _platform_fakes(monkeypatch, tmp_path)
    monkeypatch.setattr(
        osplatform,
        "autostart_uninstall",
        lambda entry, **kwargs: calls.append("uninstall") or {
            "status": osplatform.OTHER_INSTALLATION,
            "reason": "belongs to /other",
        },
    )

    cli.main()

    assert _changes(calls) == ["uninstall", "stop"]
    payload = json.loads(capsys.readouterr().out)
    assert payload["tray_launcher"]["status"] == "KEPT"
    assert payload["tray"] is None


# --- the GUI's `engine.install` and `engine.uninstall` families ------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def test_the_gui_install_payload_refuses_tray_as_an_unknown_key() -> None:
    assert gui_decisions._engine_install_payload({"shortcut": True}, Path("unused.db")) == {"shortcut": True}
    assert gui_decisions._engine_install_payload({}, Path("unused.db")) == {"shortcut": False}
    with pytest.raises(gui_decisions.DecisionError):
        gui_decisions._engine_install_payload({"tray": True}, Path("unused.db"))


@pytest.mark.parametrize(("supported", "said"), [(True, "closes"), (False, "none on this platform")])
def test_the_gui_uninstall_preview_says_the_notification_area_icon_closes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, supported: bool, said: str
) -> None:
    monkeypatch.setattr("agi_maestro.tray.core.tray_supported", lambda: supported)
    monkeypatch.setattr(osplatform, "autostart_status", lambda entry, **kwargs: {"installed": True, "enabled": True})
    db = _db(tmp_path)

    _title, items, _warnings, klass = gui_decisions._engine_uninstall_preview(db, {}, home=tmp_path)

    tray = [item for item in items if item["kind"] == "tray"]
    assert [item["id"] for item in tray] == ["tray"]
    assert said in tray[0]["detail"]
    assert tray[0]["after"] == "closed"
    assert klass == gui_decisions.CLASS_OFFMACHINE
