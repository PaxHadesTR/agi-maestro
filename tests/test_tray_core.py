"""ADR 0022 §2: the tray icon's core — the state machine, the menu model, the actions and the strings.

Every test here uses fakes: a facts callable, an action mapping, a notification callback and a sleep. No Win32 call is
made, no Engine is started and no icon is created.
"""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import paths
from agi_maestro.tray import core, strings

_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


# --- the facts and the state -----------------------------------------------------------------------------------------

def test_a_live_engine_is_running_and_a_stop_request_is_stopping() -> None:
    running = core.EngineFacts(engine={"pid": 1234, "api_port": 8765})
    stopping = core.EngineFacts(engine={"pid": 1234, "api_port": 8765}, stop_requested=True)

    assert running.state == core.STATE_RUNNING
    assert stopping.state == core.STATE_STOPPING


def test_a_lock_without_a_live_engine_is_starting_and_nothing_at_all_is_stopped() -> None:
    assert core.EngineFacts(starting=True).state == core.STATE_STARTING
    assert core.EngineFacts().state == core.STATE_STOPPED


def test_the_pid_and_the_port_come_from_engine_json_and_a_bad_value_is_no_value() -> None:
    facts = core.EngineFacts(engine={"pid": "1234", "api_port": "8765"})
    assert facts.pid == 1234
    assert facts.api_port == 8765
    assert facts.gui_url == "http://127.0.0.1:8765/ui/"

    broken = core.EngineFacts(engine={"pid": "nope", "api_port": None})
    assert broken.pid is None
    assert broken.api_port is None
    assert broken.gui_url is None


def test_the_gui_is_up_only_while_the_engine_serves_it() -> None:
    """The GUI is served by the Engine (ADR 0018 §1), so no Engine or no API port is a GUI that is down."""
    assert core.EngineFacts(engine={"pid": 1, "api_port": 0}).gui_url is None
    assert core.EngineFacts(engine={"pid": 1}).gui_url is None
    assert core.EngineFacts().gui_url is None


def test_read_facts_reads_the_stop_file_and_the_lock_through_its_seams(tmp_path: Path) -> None:
    live = {"pid": 99, "api_port": 4321}
    facts = core.read_facts(tmp_path, live=lambda home: live, lock_held=lambda home: False)
    assert facts.engine == live
    assert facts.stop_requested is False
    assert facts.state == core.STATE_RUNNING

    paths.engine_stop_path(tmp_path).write_text("now", encoding="utf-8")
    stopping = core.read_facts(tmp_path, live=lambda home: live, lock_held=lambda home: False)
    assert stopping.stop_requested is True
    assert stopping.state == core.STATE_STOPPING

    starting = core.read_facts(tmp_path, live=lambda home: None, lock_held=lambda home: True)
    assert starting.state == core.STATE_STARTING


# --- the tooltip -----------------------------------------------------------------------------------------------------

def test_the_tooltip_names_the_engine_its_pid_and_the_gui_port() -> None:
    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="en")

    tooltip = tray._tooltip(core.EngineFacts(engine={"pid": 1234, "api_port": 8765}))

    assert tooltip == "AGI Maestro — Engine: running (pid 1234) · GUI: up on 127.0.0.1:8765"


def test_the_tooltip_says_the_gui_is_down_and_omits_a_missing_pid() -> None:
    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="en")

    assert tray._tooltip(core.EngineFacts()) == "AGI Maestro — Engine: stopped · GUI: down"
    assert tray._tooltip(core.EngineFacts(engine={"api_port": 8765})) == (
        "AGI Maestro — Engine: running · GUI: up on 127.0.0.1:8765"
    )


def test_the_tooltip_is_turkish_when_the_language_is() -> None:
    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="tr")

    tooltip = tray._tooltip(core.EngineFacts(engine={"pid": 1234, "api_port": 8765}))

    assert tooltip == "AGI Maestro — Motor: çalışıyor (pid 1234) · Arayüz: 127.0.0.1:8765 üzerinde açık"


# --- the menu model --------------------------------------------------------------------------------------------------

def _menu_ids(tray: core.TrayCore) -> list[str]:
    return [item.id for item in tray.menu()]


def _enabled(tray: core.TrayCore) -> dict[str, bool]:
    return {item.id: item.enabled for item in tray.menu() if not item.separator}


def test_the_menu_is_header_open_gui_the_three_engine_actions_a_separator_and_quit() -> None:
    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="en")

    menu = tray.menu()

    assert [item.id for item in menu] == [
        "",
        "",
        core.ACTION_OPEN_GUI,
        core.ACTION_START_ENGINE,
        core.ACTION_STOP_ENGINE,
        core.ACTION_RESTART_ENGINE,
        "",
        core.ACTION_QUIT,
    ]
    assert [item.separator for item in menu] == [False, True, False, False, False, False, True, False]
    assert [item.label for item in menu] == [
        "AGI Maestro",
        "",
        "Open GUI",
        "Start Engine",
        "Stop Engine",
        "Restart Engine",
        "",
        "Quit tray",
    ]
    assert menu[0].enabled is False


def test_the_menu_header_names_a_non_default_data_directory(tmp_path: Path) -> None:
    default_home = tmp_path / "default"
    other_home = tmp_path / "second"

    assert core.menu_header(default_home, default_home=default_home) == "AGI Maestro"
    assert core.menu_header(other_home, default_home=default_home) == f"AGI Maestro ({other_home})"


def test_the_engine_items_are_enabled_by_state() -> None:
    stopped = core.TrayCore(facts=lambda: core.EngineFacts(), language="en")
    stopped.poll()
    assert _enabled(stopped) == {
        "": False,
        core.ACTION_OPEN_GUI: True,
        core.ACTION_START_ENGINE: True,
        core.ACTION_STOP_ENGINE: False,
        core.ACTION_RESTART_ENGINE: False,
        core.ACTION_QUIT: True,
    }

    running = core.TrayCore(
        facts=lambda: core.EngineFacts(engine={"pid": 1, "api_port": 8765}), language="en"
    )
    running.poll()
    assert _enabled(running) == {
        "": False,
        core.ACTION_OPEN_GUI: True,
        core.ACTION_START_ENGINE: False,
        core.ACTION_STOP_ENGINE: True,
        core.ACTION_RESTART_ENGINE: True,
        core.ACTION_QUIT: True,
    }

    no_api = core.TrayCore(facts=lambda: core.EngineFacts(engine={"pid": 1}), language="en")
    no_api.poll()
    assert _enabled(no_api)[core.ACTION_OPEN_GUI] is False

    starting = core.TrayCore(facts=lambda: core.EngineFacts(starting=True), language="en")
    starting.poll()
    assert _enabled(starting)[core.ACTION_OPEN_GUI] is False
    assert _enabled(starting)[core.ACTION_START_ENGINE] is False
    assert _enabled(starting)[core.ACTION_STOP_ENGINE] is False

    stopping = core.TrayCore(
        facts=lambda: core.EngineFacts(engine={"pid": 1, "api_port": 8765}, stop_requested=True), language="en"
    )
    stopping.poll()
    assert _enabled(stopping)[core.ACTION_OPEN_GUI] is False
    assert _enabled(stopping)[core.ACTION_STOP_ENGINE] is False
    assert _enabled(stopping)[core.ACTION_RESTART_ENGINE] is False


def test_the_menu_is_turkish_when_the_language_is() -> None:
    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="tr")

    labels = [item.label for item in tray.menu()]

    assert labels[0] == "AGI Maestro"
    assert labels[2] == "Arayüzü aç"
    assert labels[3] == "Motoru başlat"
    assert labels[7] == "Tepsi simgesini kapat"


# --- polling ---------------------------------------------------------------------------------------------------------

def test_poll_tells_the_backend_only_when_the_state_changed() -> None:
    """The backend draws the first icon from `state`; `on_change` is for the redraws after it."""
    seen: list[core.TrayState] = []
    facts = {"value": core.EngineFacts()}
    tray = core.TrayCore(facts=lambda: facts["value"], language="en", on_change=seen.append)

    assert tray.poll().state == core.STATE_STOPPED
    tray.poll()
    assert seen == []  # nothing changed: no redraw

    facts["value"] = core.EngineFacts(engine={"pid": 7, "api_port": 9000})
    tray.poll()
    assert [state.state for state in seen] == [core.STATE_RUNNING]
    assert tray.state.pid == 7
    assert tray.state.gui_url == "http://127.0.0.1:9000/ui/"


def test_a_poll_that_fails_keeps_the_last_state() -> None:
    def broken() -> core.EngineFacts:
        raise OSError("engine.json is unreadable")

    tray = core.TrayCore(facts=broken, language="en")

    assert tray.poll().state == core.STATE_STOPPED


def test_run_polls_on_a_sleep_and_returns_when_stopped() -> None:
    """No busy loop: one poll per `poll_seconds`, and `stop()` ends it."""
    sleeps: list[float] = []
    holder: dict[str, core.TrayCore] = {}

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) >= 3:
            holder["tray"].stop()

    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="en", poll_seconds=2.5, sleep=sleep)
    holder["tray"] = tray

    tray.run()

    assert sleeps == [2.5, 2.5, 2.5]


# --- the actions -----------------------------------------------------------------------------------------------------

def test_an_action_runs_on_a_worker_thread_and_the_state_is_refreshed_after_it() -> None:
    ran: list[str] = []
    facts = {"value": core.EngineFacts()}

    def start() -> None:
        ran.append("start")
        facts["value"] = core.EngineFacts(engine={"pid": 42, "api_port": 8080})

    tray = core.TrayCore(
        facts=lambda: facts["value"],
        actions={core.ACTION_START_ENGINE: start},
        language="en",
    )

    assert tray.dispatch(core.ACTION_START_ENGINE) is True
    assert tray.wait_idle(5.0) is True

    assert ran == ["start"]
    assert tray.state.state == core.STATE_RUNNING
    assert tray.state.pid == 42


def test_an_unknown_action_is_refused() -> None:
    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="en")

    assert tray.dispatch("nope") is False
    assert tray.dispatch(core.ACTION_QUIT) is False  # no `on_quit`: nothing to end


def test_a_failed_action_shows_a_balloon_with_the_reason() -> None:
    balloons: list[tuple[str, str]] = []

    def stop() -> None:
        raise RuntimeError("the Engine did not stop within the timeout")

    tray = core.TrayCore(
        facts=lambda: core.EngineFacts(),
        actions={core.ACTION_STOP_ENGINE: stop},
        notify=lambda title, body: balloons.append((title, body)),
        language="en",
    )

    tray.dispatch(core.ACTION_STOP_ENGINE)
    assert tray.wait_idle(5.0) is True

    assert balloons == [
        ("AGI Maestro: the action failed", "RuntimeError: the Engine did not stop within the timeout")
    ]


def test_a_failed_action_never_kills_the_worker_and_the_next_action_still_runs() -> None:
    ran: list[str] = []

    def stop() -> None:
        raise RuntimeError("nope")

    tray = core.TrayCore(
        facts=lambda: core.EngineFacts(),
        actions={core.ACTION_STOP_ENGINE: stop, core.ACTION_START_ENGINE: lambda: ran.append("start")},
        notify=lambda title, body: None,
        language="en",
    )

    tray.dispatch(core.ACTION_STOP_ENGINE)
    tray.dispatch(core.ACTION_START_ENGINE)
    assert tray.wait_idle(5.0) is True

    assert ran == ["start"]


def test_quit_runs_the_backends_own_callback() -> None:
    quit_calls: list[str] = []
    tray = core.TrayCore(
        facts=lambda: core.EngineFacts(),
        language="en",
        on_quit=lambda: quit_calls.append("quit"),
    )

    assert tray.dispatch(core.ACTION_QUIT) is True
    assert tray.wait_idle(5.0) is True

    assert quit_calls == ["quit"]


def test_the_actions_run_one_at_a_time() -> None:
    """A Start that waits for `engine.json` must not overlap a Stop: the worker is one thread."""
    order: list[str] = []
    gate = threading.Event()

    def slow() -> None:
        order.append("slow-start")
        gate.wait(5.0)
        order.append("slow-end")

    tray = core.TrayCore(
        facts=lambda: core.EngineFacts(),
        actions={core.ACTION_START_ENGINE: slow, core.ACTION_STOP_ENGINE: lambda: order.append("stop")},
        language="en",
    )

    tray.dispatch(core.ACTION_START_ENGINE)
    tray.dispatch(core.ACTION_STOP_ENGINE)
    gate.set()
    assert tray.wait_idle(5.0) is True

    assert order == ["slow-start", "slow-end", "stop"]


# --- the lock --------------------------------------------------------------------------------------------------------

def test_one_tray_process_per_user(tmp_path: Path) -> None:
    first = core.TrayLock(tmp_path)
    second = core.TrayLock(tmp_path)

    assert first.acquire() is True
    assert second.acquire() is False
    assert first.path == paths.tray_lock_path(tmp_path)
    assert first.path.name == "tray.lock"

    first.release()
    assert second.acquire() is True
    second.release()


def test_releasing_a_lock_that_was_never_taken_is_nothing_to_do(tmp_path: Path) -> None:
    core.TrayLock(tmp_path).release()


# --- opening the GUI -------------------------------------------------------------------------------------------------

def test_open_gui_goes_through_the_same_path_as_the_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The icon signs nobody in: it opens the URL `agimaestro gui` opens, setup token included (ADR 0018 §1)."""
    from agi_maestro import gui_auth

    monkeypatch.setattr(gui_auth, "ensure_setup_token", lambda home: "tok")
    monkeypatch.setattr("agi_maestro.cli._gui_url", lambda home: "http://127.0.0.1:8765/ui/")
    opened: list[str] = []

    document = core.open_gui(tmp_path, open_url=lambda url: opened.append(url) or True)

    assert document == {"url": "http://127.0.0.1:8765/ui/#setup=tok", "opened": True}
    assert opened == ["http://127.0.0.1:8765/ui/#setup=tok"]


def test_open_gui_without_a_setup_token_opens_the_plain_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import gui_auth

    monkeypatch.setattr(gui_auth, "ensure_setup_token", lambda home: None)
    monkeypatch.setattr("agi_maestro.cli._gui_url", lambda home: "http://127.0.0.1:8765/ui/")

    document = core.open_gui(tmp_path, open_url=lambda url: False)

    assert document == {"url": "http://127.0.0.1:8765/ui/", "opened": False}


def test_no_secret_reaches_the_tooltip_or_the_menu() -> None:
    """The API token is never in a menu or a tooltip (ADR 0022 §3), even when `engine.json` carried one."""
    facts = core.EngineFacts(engine={"pid": 1, "api_port": 8765, "token": "agm_engine_secret"})
    tray = core.TrayCore(facts=lambda: facts, language="en")

    tray.poll()

    text = tray.state.tooltip + " " + " ".join(item.label for item in tray.menu())
    assert "agm_engine_" not in text
    assert "secret" not in text


# --- the strings -----------------------------------------------------------------------------------------------------

def test_the_two_catalogs_have_the_same_keys_and_the_same_placeholders() -> None:
    en = strings.STRINGS["en"]
    tr = strings.STRINGS["tr"]

    assert set(en) == set(tr)
    assert len(en) > 0
    for key in en:
        assert en[key].strip(), f"empty English value for {key}"
        assert tr[key].strip(), f"empty Turkish value for {key}"
        assert set(_PLACEHOLDER_RE.findall(en[key])) == set(_PLACEHOLDER_RE.findall(tr[key])), key


def test_every_state_and_every_menu_action_has_a_string() -> None:
    for language in strings.LANGUAGES:
        catalog = strings.catalog(language)
        for state in core.STATES:
            assert f"state.{state}" in catalog
        for action in core.ACTIONS:
            assert f"menu.{action}" in catalog
        for key in ("app.name", "tooltip.line", "tooltip.engine", "tooltip.pid", "tooltip.gui_up",
                    "tooltip.gui_down", "notify.failed_title"):
            assert key in catalog


def test_the_language_is_the_stored_preference_then_the_windows_ui_language() -> None:
    assert strings.resolve_language("tr", 0x0409) == "tr"
    assert strings.resolve_language("tr-TR", None) == "tr"
    assert strings.resolve_language("EN", 0x041F) == "en"
    assert strings.resolve_language(None, 0x041F) == "tr"  # Turkish, Turkish-Turkey
    assert strings.resolve_language(None, 0x042C) == "en"  # Azerbaijani is not Turkish
    assert strings.resolve_language(None, 0x0409) == "en"
    assert strings.resolve_language(None, None) == "en"
    assert strings.resolve_language("de", 0x041F) == "tr"  # an unsupported preference falls through
    assert strings.language_preference() is None  # neither the GUI nor the CLI stores one today


def test_an_unknown_language_answers_the_default_catalog_and_a_missing_key_answers_the_key() -> None:
    assert strings.catalog("de") is strings.STRINGS["en"]
    assert strings.text("en", "no.such.key") == "no.such.key"
    assert strings.text("en", "tooltip.pid", pid=7) == " (pid 7)"
    assert strings.text("en", "tooltip.pid") == " (pid {pid})"  # a missing value never raises


def test_should_quit_stops_polling_and_calls_on_quit() -> None:
    quits: list[str] = []
    flag = {"quit": False}
    tray = core.TrayCore(
        facts=lambda: core.EngineFacts(),
        on_quit=lambda: quits.append("quit"),
        should_quit=lambda: flag["quit"],
        language="en",
    )

    tray.poll()
    assert quits == []

    flag["quit"] = True
    tray.poll()
    assert quits == ["quit"]


def test_open_gui_while_stopped_starts_the_engine_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro.engine import runner

    order: list[str] = []
    monkeypatch.setattr(runner, "live_engine_state", lambda home: None)
    monkeypatch.setattr(runner, "ensure_engine", lambda home, **kw: order.append("ensure") or {"pid": 1})
    monkeypatch.setattr(core, "open_gui", lambda home, **kw: order.append("open") or {"url": "u", "opened": True})

    tray = core.build_core(tmp_path, language="en")
    assert tray.dispatch(core.ACTION_OPEN_GUI) is True
    assert tray.wait_idle(5.0) is True
    assert order == ["ensure", "open"]


def test_the_core_normalizes_an_unknown_language() -> None:
    tray = core.TrayCore(facts=lambda: core.EngineFacts(), language="de")

    assert tray.language == "en"
    assert tray.menu()[2].label == "Open GUI"


def test_a_start_asks_a_few_times_before_it_believes_in_another_icon(tmp_path: Path) -> None:
    """A look at whether an icon runs takes the lock for an instant, and the icon that started then gave up."""
    held = core.TrayLock(tmp_path)
    assert held.acquire()
    lock = core.TrayLock(tmp_path)
    assert lock.acquire(attempts=3, sleep=lambda seconds: None) is False
    assert lock.acquire(attempts=3, sleep=lambda seconds: held.release()) is True
    lock.release()


def test_the_core_is_busy_while_an_action_runs() -> None:
    begun, finish = threading.Event(), threading.Event()
    icon = core.TrayCore(facts=lambda: core.EngineFacts(),
                          actions={core.ACTION_OPEN_GUI: lambda: begun.set() or finish.wait(5)})
    assert icon.busy is False
    icon.dispatch(core.ACTION_OPEN_GUI)
    assert begun.wait(5) and icon.busy is True
    finish.set()
    assert icon.wait_idle() and icon.busy is False
    icon.stop()
