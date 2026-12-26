"""ADR 0026 §8: `tray/launch.py` — `ensure_tray`, `stop_tray`, `TrayKeeper`, `TraySettings` and setup line.

No test starts a real process, a window or an icon: every spawn, lock, clock and platform check uses seams.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import first_start, gui_settings, osplatform, paths
from agi_maestro.db import initialize
from agi_maestro.engine import runner
from agi_maestro.tray import core as tray_core
from agi_maestro.tray import launch


class _FakeClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += timedelta(seconds=float(seconds))


# --- TraySettings & tray_enabled -------------------------------------------------------------------------------------

def test_tray_settings_validation() -> None:
    assert launch.TraySettings.from_config(None) == launch.TraySettings(enabled=True)
    assert launch.TraySettings.from_config({}) == launch.TraySettings(enabled=True)
    assert launch.TraySettings.from_config({"tray": {"enabled": False}}) == launch.TraySettings(enabled=False)

    with pytest.raises(launch.TrayConfigError):
        launch.TraySettings.from_config({"tray": "not-a-table"})
    with pytest.raises(launch.TrayConfigError):
        launch.TraySettings.from_config({"tray": {"unknown": True}})
    with pytest.raises(launch.TrayConfigError):
        launch.TraySettings.from_config({"tray": {"enabled": "yes"}})


def test_tray_enabled_never_raises_on_malformed_config() -> None:
    assert launch.tray_enabled({"tray": {"enabled": False}}) is False
    assert launch.tray_enabled({"tray": {"enabled": "nope"}}) is True
    assert launch.tray_enabled({"tray": 42}) is True
    assert launch.tray_enabled({"tray": {"extra": 1}}) is True


def test_gui_settings_accepts_the_tray_table() -> None:
    doc = gui_settings.settings_document({"tray": {"enabled": False}})
    keys = {entry["key"]: entry for entry in doc["settings"]}
    assert "tray.enabled" in keys
    assert keys["tray.enabled"]["value"] is False
    assert keys["tray.enabled"]["default"] is True
    assert gui_settings.table_loader("tray") is not None


def test_no_tray_env_reaches_child_environment_without_being_a_program_env_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert launch.NO_TRAY_ENV not in paths.PROGRAM_ENV_NAMES
    monkeypatch.setenv(launch.NO_TRAY_ENV, "1")
    env = paths.child_environment(home=tmp_path)
    assert env.get(launch.NO_TRAY_ENV) == "1"


# --- tray.json & live_tray_state -------------------------------------------------------------------------------------

def test_write_and_live_tray_state_checks_pid_and_process_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "process_start", lambda pid: 9999 if pid == os.getpid() else None)

    path = launch.write_tray_state(tmp_path, build="build-1")
    assert path == paths.tray_state_path(tmp_path)

    live = launch.live_tray_state(tmp_path)
    assert live is not None
    assert live["pid"] == os.getpid()
    assert live["process_start"] == 9999
    assert live["build"] == "build-1"

    # A reused PID with a different start time is not live.
    monkeypatch.setattr(osplatform, "process_start", lambda pid: 12345)
    assert launch.live_tray_state(tmp_path) is None

    # A dead PID is not live.
    monkeypatch.setattr(osplatform, "process_start", lambda pid: None)
    assert launch.live_tray_state(tmp_path) is None


# --- stop_tray -------------------------------------------------------------------------------------------------------

def test_stop_tray_writes_only_when_locked_waits_and_cleans_stale_stop_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "process_start", lambda pid: 777)
    launch.write_tray_state(tmp_path, build="b1")
    clock = _FakeClock()
    stop_path = paths.tray_stop_path(tmp_path)

    # Not running: removes any stale stop file and returns stopped.
    stop_path.write_text("stale", encoding="utf-8")
    res = launch.stop_tray(tmp_path, clock=clock, sleep=clock.sleep, lock_held=lambda h: False)
    assert res["running"] is False
    assert res["stopped"] is True
    assert not stop_path.exists()

    # Running and releases lock on second poll: writes stop file, waits, cleans up.
    polls = {"n": 0}

    def held(home: Path) -> bool:
        polls["n"] += 1
        return polls["n"] <= 2

    res2 = launch.stop_tray(tmp_path, clock=clock, sleep=clock.sleep, lock_held=held)
    assert res2["running"] is True
    assert res2["stopped"] is True
    assert not stop_path.exists()

    # Running and times out: removes the unconsumed stop file so the next icon never closes on it.
    res3 = launch.stop_tray(tmp_path, timeout=0.5, clock=clock, sleep=clock.sleep, lock_held=lambda h: True)
    assert res3["running"] is True
    assert res3["stopped"] is False
    assert not stop_path.exists()


def test_a_request_closes_only_the_icon_it_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A request that nobody read used to close the next icon at its start."""
    monkeypatch.setattr(osplatform, "process_start", lambda pid: 777)
    launch.write_tray_state(tmp_path, build="b1")

    assert launch.stop_tray(tmp_path, wait=False, lock_held=lambda h: True)["running"] is True
    assert launch.stop_requested(tmp_path, pid=os.getpid() + 1) is False  # meant for another icon, and taken away
    assert launch.stop_requested(tmp_path) is False

    launch.stop_tray(tmp_path, wait=False, lock_held=lambda h: True)
    assert launch.stop_requested(tmp_path) is True
    assert not paths.tray_stop_path(tmp_path).exists()


def test_an_icon_that_does_not_say_who_it_is_gets_no_request(tmp_path: Path) -> None:
    """An older version reads no request, and one without a name would wait for somebody else's icon."""
    clock = _FakeClock()
    answer = launch.stop_tray(tmp_path, clock=clock, sleep=clock.sleep, lock_held=lambda h: True)
    assert answer["running"] is True and answer["stopped"] is False
    assert not paths.tray_stop_path(tmp_path).exists()


def test_an_icon_that_was_already_asked_to_close_is_replaced_not_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It has not read the request yet, so it still holds the lock: "running" would leave no icon a moment later."""
    monkeypatch.delenv(launch.NO_TRAY_ENV, raising=False)
    monkeypatch.setattr(osplatform, "process_start", lambda pid: 777)
    clock = _FakeClock()
    launch.write_tray_state(tmp_path, build="b1", clock=clock)
    launch.stop_tray(tmp_path, wait=False, lock_held=lambda h: True)
    stopped: list[Path] = []

    def spawn(command: list[str], *, home: Path, **kwargs: Any) -> Any:
        clock.sleep(1)
        launch.write_tray_state(home, build="b1", clock=clock)
        return type("Proc", (), {"poll": lambda self: None})()

    answer = launch.ensure_tray(
        tmp_path, supported=lambda: True, enabled=True, build=lambda: "b1", spawn=spawn, clock=clock,
        sleep=clock.sleep, lock_held=lambda h: True, stop=lambda home, **kw: stopped.append(home) or {"stopped": True},
    )
    assert answer["status"] == launch.STATUS_STARTED and stopped == [tmp_path]


def test_a_damaged_state_file_is_no_state(tmp_path: Path) -> None:
    paths.tray_state_path(tmp_path).write_bytes(b"\xff\xfe{")
    assert launch.read_tray_state(tmp_path) is None and launch.live_tray_state(tmp_path) is None


# --- ensure_tray: every status & build replacement -------------------------------------------------------------------

def test_ensure_tray_refusals_and_off_statuses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(launch.NO_TRAY_ENV, raising=False)

    # Advisor role -> REFUSED even with force=True.
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    assert launch.ensure_tray(tmp_path, force=True, supported=lambda: True)["status"] == launch.STATUS_REFUSED
    monkeypatch.delenv("AGI_MAESTRO_ROLE", raising=False)

    # Unsupported platform -> UNSUPPORTED even with force=True.
    assert launch.ensure_tray(tmp_path, force=True, supported=lambda: False)["status"] == launch.STATUS_UNSUPPORTED

    # NO_TRAY_ENV -> OFF even with force=True.
    monkeypatch.setenv(launch.NO_TRAY_ENV, "1")
    assert launch.ensure_tray(tmp_path, force=True, supported=lambda: True)["status"] == launch.STATUS_OFF
    monkeypatch.delenv(launch.NO_TRAY_ENV, raising=False)

    # [tray] enabled = false -> OFF unless force=True.
    res_off = launch.ensure_tray(tmp_path, supported=lambda: True, enabled=False)
    assert res_off["status"] == launch.STATUS_OFF


def test_ensure_tray_starts_new_process_and_force_ignores_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(launch.NO_TRAY_ENV, raising=False)
    monkeypatch.setattr(osplatform, "process_start", lambda pid: 777)
    clock = _FakeClock()
    spawned: list[dict[str, Any]] = []

    def fake_spawn(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> Any:
        spawned.append({"command": command, "env": env, "log_path": log_path, "home": home})
        launch.write_tray_state(home, build="b1", clock=clock)
        return type("Proc", (), {"poll": lambda self: None})()

    res = launch.ensure_tray(
        tmp_path,
        force=True,
        enabled=False,
        supported=lambda: True,
        build=lambda: "b1",
        spawn=fake_spawn,
        clock=clock,
        sleep=clock.sleep,
        lock_held=lambda h: False,
    )
    assert res == {"status": launch.STATUS_STARTED, "pid": os.getpid(), "reason": None}
    assert spawned[0]["command"][-2:] == ["tray", "--run"]
    assert spawned[0]["log_path"].name.startswith("tray-stdout-")


def test_ensure_tray_same_build_other_build_and_older_tray_without_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(launch.NO_TRAY_ENV, raising=False)
    monkeypatch.setattr(osplatform, "process_start", lambda pid: 777)
    clock = _FakeClock()

    # Older tray holds lock without tray.json -> RUNNING, untouched.
    res_old = launch.ensure_tray(
        tmp_path,
        supported=lambda: True,
        enabled=True,
        build=lambda: "b1",
        spawn=lambda *a, **kw: pytest.fail("must not spawn"),
        lock_held=lambda h: True,
    )
    assert res_old["status"] == launch.STATUS_RUNNING

    # Same build -> RUNNING, untouched.
    launch.write_tray_state(tmp_path, build="b1", clock=clock)
    res_same = launch.ensure_tray(
        tmp_path,
        supported=lambda: True,
        enabled=True,
        build=lambda: "b1",
        spawn=lambda *a, **kw: pytest.fail("must not spawn"),
        lock_held=lambda h: True,
    )
    assert res_same == {"status": launch.STATUS_RUNNING, "pid": os.getpid(), "reason": None}

    # Different build -> stop_tray, then spawn new one.
    stopped_calls: list[Path] = []

    def fake_stop(home: Path, **kw: Any) -> dict[str, Any]:
        stopped_calls.append(home)
        return {"running": True, "stopped": True}

    def fake_spawn(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> Any:
        launch.write_tray_state(home, build="b2", clock=clock)
        return type("Proc", (), {"poll": lambda self: None})()

    res_new = launch.ensure_tray(
        tmp_path,
        supported=lambda: True,
        enabled=True,
        build=lambda: "b2",
        stop=fake_stop,
        spawn=fake_spawn,
        clock=clock,
        sleep=clock.sleep,
        lock_held=lambda h: True,
    )
    assert stopped_calls == [tmp_path]
    assert res_new["status"] == launch.STATUS_STARTED


def test_ensure_tray_timeout_returns_failed_with_log_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(launch.NO_TRAY_ENV, raising=False)
    clock = _FakeClock()

    res = launch.ensure_tray(
        tmp_path,
        supported=lambda: True,
        enabled=True,
        spawn=lambda *a, **kw: type("Proc", (), {"poll": lambda self: None})(),
        clock=clock,
        sleep=clock.sleep,
        lock_held=lambda h: False,
    )
    assert res["status"] == launch.STATUS_FAILED
    assert "tray-stdout-" in str(res["reason"])


# --- TrayKeeper ------------------------------------------------------------------------------------------------------

def test_tray_keeper_start_and_flips_without_restarting_after_quit(tmp_path: Path) -> None:
    events: list[tuple[str, dict[str, Any]]] = []
    actions: list[str] = []
    setting = {"enabled": True}
    now = {"t": 0.0}
    done = threading.Event()

    def fake_ensure(home: Path, **kw: Any) -> dict[str, Any]:
        actions.append("ensure")
        done.set()
        return {"status": launch.STATUS_STARTED, "pid": 1, "reason": None}

    def fake_stop(home: Path, **kw: Any) -> dict[str, Any]:
        actions.append("stop")
        done.set()
        return {"running": True, "stopped": True}

    keeper = launch.TrayKeeper(
        tmp_path,
        log=lambda ev, **kw: events.append((ev, kw)),
        monotonic=lambda: now["t"],
        interval=10.0,
        ensure=fake_ensure,
        stop=fake_stop,
        enabled=lambda: setting["enabled"],
        supported=lambda: True,
    )

    # Start runs ensure once and logs TRAY_ICON.
    assert keeper.start() is True
    assert done.wait(5.0)
    keeper.stop()
    assert actions == ["ensure"]
    assert events[-1] == ("TRAY_ICON", {"status": launch.STATUS_STARTED, "reason": None})

    # Tick while setting is still True (even if the user quit the tray): does nothing.
    now["t"] = 15.0
    assert keeper.tick() is False
    assert actions == ["ensure"]

    # Flip on -> off triggers stop.
    done.clear()
    setting["enabled"] = False
    now["t"] = 30.0
    assert keeper.tick() is True
    assert done.wait(5.0)
    keeper.stop()
    assert actions == ["ensure", "stop"]

    # Flip off -> on triggers ensure.
    done.clear()
    setting["enabled"] = True
    now["t"] = 45.0
    assert keeper.tick() is True
    assert done.wait(5.0)
    keeper.stop()
    assert actions == ["ensure", "stop", "ensure"]


def test_tray_keeper_does_nothing_and_logs_nothing_when_unsupported(tmp_path: Path) -> None:
    events: list[Any] = []
    keeper = launch.TrayKeeper(
        tmp_path,
        log=lambda *a, **kw: events.append(a),
        ensure=lambda *a, **kw: pytest.fail("must not run"),
        stop=lambda *a, **kw: pytest.fail("must not run"),
        supported=lambda: False,
    )
    assert keeper.start() is False
    assert keeper.tick() is False
    assert events == []


# --- Engine runner seam & first_start setup line ---------------------------------------------------------------------

def test_run_engine_calls_tray_keeper_start_and_tick(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    calls: list[str] = []

    class FakeKeeper:
        def start(self) -> None:
            calls.append("start")

        def tick(self) -> None:
            calls.append("tick")

        def stop(self) -> None:
            calls.append("stop")

    result = runner.run_engine(
        db_path=db,
        home=tmp_path,
        stop_after=2,
        sleep=lambda s: None,
        config={"engine": {"api": False}},
        tray_keeper=FakeKeeper(),
    )
    assert result["iterations"] == 2
    assert calls == ["start", "tick", "tick", "stop"]


def test_first_start_step_engine_mentions_tray_icon_when_supported_and_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    wizard = first_start.FirstStart(
        home=tmp_path,
        db_path=db,
        ensure=lambda home, **kw: {"pid": 4242, "version": "1.0.0", "api_port": 8765},
    )
    monkeypatch.setattr(tray_core, "tray_supported", lambda: True)
    monkeypatch.setattr(launch, "tray_enabled", lambda: True)

    wizard.step_engine(first_start.Step(4, "engine", "ENGINE"))
    out = capsys.readouterr().out
    assert "Its icon is next to the clock" in out

    # When disabled or unsupported, the line is omitted.
    monkeypatch.setattr(launch, "tray_enabled", lambda: False)
    wizard.step_engine(first_start.Step(4, "engine", "ENGINE"))
    assert "Its icon is next to the clock" not in capsys.readouterr().out
