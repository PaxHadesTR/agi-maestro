"""The platform-neutral core of the notification-area icon (ADR 0022 §2).

Everything here is testable with fakes: the facts come from a callable, the actions from a mapping, the notification
from a callback and the clock from a seam. No Win32 call, no thread of the platform's own and no file of the data
directory is touched unless the caller passes the real functions.

The core owns three things:

- **the state:** ``running``, ``starting``, ``stopping`` or ``stopped``, from the same facts `agimaestro engine status`
  and `agimaestro gui` read — ``runner.live_engine_state`` (``engine.json``, checked against the process's start time),
  the API port in it, the Engine's stop file and the Engine's lock;
- **the menu model:** "Open GUI", "Start Engine", "Stop Engine", "Restart Engine", a separator and "Quit tray", each
  enabled by the state;
- **the actions:** run one at a time on a worker thread, so the message loop never blocks, and a failure becomes a
  balloon with the reason.
"""

from __future__ import annotations

import os
import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Callable, Mapping

from agi_maestro import osplatform, paths, redaction
from agi_maestro.tray import strings

# The four states the icon shows (ADR 0022 §2).
STATE_RUNNING = "running"
STATE_STARTING = "starting"
STATE_STOPPING = "stopping"
STATE_STOPPED = "stopped"
STATES: tuple[str, ...] = (STATE_RUNNING, STATE_STARTING, STATE_STOPPING, STATE_STOPPED)

# One poll every few seconds: the icon is a glance, not a monitor, and a sleep is never a busy loop.
POLL_SECONDS = 3.0

# The menu's actions. `quit` is the core's own: it ends the message loop through `on_quit`.
ACTION_OPEN_GUI = "open_gui"
ACTION_START_ENGINE = "start_engine"
ACTION_STOP_ENGINE = "stop_engine"
ACTION_RESTART_ENGINE = "restart_engine"
ACTION_QUIT = "quit"
ACTIONS: tuple[str, ...] = (
    ACTION_OPEN_GUI,
    ACTION_START_ENGINE,
    ACTION_STOP_ENGINE,
    ACTION_RESTART_ENGINE,
    ACTION_QUIT,
)


@dataclass(frozen=True)
class EngineFacts:
    """What the icon reads: the live Engine, its API port, a stop request and a starting Engine.

    ``engine`` is ``runner.live_engine_state``'s document (``None`` when no Engine runs), ``stop_requested`` whether
    ``engine.stop`` exists and ``starting`` whether a process holds ``locks/engine.lock`` without a live Engine yet.
    """

    engine: Mapping[str, Any] | None = None
    stop_requested: bool = False
    starting: bool = False

    @property
    def state(self) -> str:
        """The state the icon shows: a live Engine is running or stopping, a lock without one is starting."""
        if self.engine is not None:
            return STATE_STOPPING if self.stop_requested else STATE_RUNNING
        return STATE_STARTING if self.starting else STATE_STOPPED

    @property
    def pid(self) -> int | None:
        """The Engine's pid, when it runs."""
        if self.engine is None:
            return None
        try:
            return int(self.engine.get("pid") or 0) or None
        except (TypeError, ValueError):
            return None

    @property
    def api_port(self) -> int | None:
        """The local HTTP API's port from ``engine.json``, or ``None`` when the API is off."""
        if self.engine is None:
            return None
        try:
            port = int(self.engine.get("api_port") or 0)
        except (TypeError, ValueError):
            return None
        return port if port > 0 else None

    @property
    def gui_url(self) -> str | None:
        """The GUI's address: the Engine serves it, so a live Engine with an API port is a GUI that is up."""
        port = self.api_port
        if port is None:
            return None
        return f"http://127.0.0.1:{port}/ui/"


@dataclass(frozen=True)
class MenuItem:
    """One row of the menu: an action, its label, whether it is enabled, or a separator."""

    id: str
    label: str
    enabled: bool = True
    separator: bool = False


@dataclass(frozen=True)
class TrayState:
    """The state the icon shows, and the tooltip that says it in words."""

    state: str
    pid: int | None
    api_port: int | None
    gui_url: str | None
    tooltip: str


def tray_supported() -> bool:
    """Whether this platform has a tray backend (ADR 0022 §1): Windows only for now.

    A seam of its own, so a test can exercise the Windows path on any operating system without also switching
    ``osplatform.IS_WINDOWS``, which the file locks and every other platform branch read.
    """
    return bool(osplatform.IS_WINDOWS)


def read_facts(
    home: Path | str,
    *,
    live: Callable[[Path], Mapping[str, Any] | None] | None = None,
    lock_held: Callable[[Path], bool] | None = None,
) -> EngineFacts:
    """The facts of one data directory, from the files `engine status` and `gui` read (ADR 0022 §2).

    ``live`` and ``lock_held`` are the seams a test fakes: the real ones are ``runner.live_engine_state`` and the
    Engine's own lock probe, so the icon and the commands can never disagree about whether the Engine runs.
    """
    from agi_maestro.engine import runner

    home_path = Path(home)
    engine = (live or runner.live_engine_state)(home_path)
    stop_requested = paths.engine_stop_path(home_path).exists()
    starting = engine is None and bool((lock_held or runner._engine_lock_held)(home_path))
    return EngineFacts(engine=engine, stop_requested=stop_requested, starting=starting)


def gui_url(home: Path | str) -> str:
    """The GUI's address, exactly as `agimaestro gui` computes it: `engine.json`'s port, or a refusal (exit 4)."""
    from agi_maestro import cli

    return cli._gui_url(Path(home))


def open_gui(home: Path | str, *, open_url: Callable[[str], Any] | None = None) -> dict[str, Any]:
    """Open the GUI the way `agimaestro gui` does, the one-time setup token included (ADR 0018 §1, ADR 0022 §3).

    The icon signs nobody in: it opens the same URL the command opens, so the first visit still sets the password and
    a later one still asks for it. ``open_url`` is the browser seam (``webbrowser.open``).
    """
    from agi_maestro import gui_auth

    url = gui_url(home)
    token = gui_auth.ensure_setup_token(Path(home))
    if token:
        url = f"{url}#setup={token}"
    opener = open_url
    if opener is None:
        import webbrowser

        opener = webbrowser.open
    return {"url": url, "opened": bool(opener(url))}


class TrayLock:
    """One tray process per user: an exclusive lock in the data directory, like the Engine's (ADR 0022 §1).

    The lock is an OS file lock, so it is released when the process dies, however it dies. A file system that cannot
    lock at all (some network shares) is not a reason to refuse the icon: the lock is a courtesy, not a gate.
    """

    def __init__(self, home: Path | str) -> None:
        self.path = paths.tray_lock_path(Path(home))
        self._handle: IO[bytes] | None = None

    def acquire(self, *, attempts: int = 1, sleep: Callable[[float], None] | None = None) -> bool:
        """Take the lock; ``False`` when another tray process holds it.

        A look at whether an icon runs takes the lock for an instant (``launch._tray_lock_held``), so the icon's own
        start asks a few times before it believes that another icon is there.
        """
        for attempt in range(max(1, int(attempts))):
            if attempt:
                (sleep or time.sleep)(0.1)
            if self._try_acquire():
                return True
        return False

    def _try_acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.path, "a+b")
        try:
            if not osplatform.lock_exclusive(handle):
                handle.close()
                return False
        except osplatform.LockUnsupported:
            handle.close()
            return True
        self._handle = handle
        return True

    def release(self) -> None:
        """Give the lock back; a lock that was never taken is nothing to do."""
        handle, self._handle = self._handle, None
        if handle is None:
            return
        try:
            osplatform.unlock(handle)
        finally:
            handle.close()


def menu_header(
    home: Path | str | None = None,
    *,
    language: str = strings.DEFAULT_LANGUAGE,
    default_home: Path | None = None,
) -> str:
    """The disabled header row of the tray menu (ADR 0026 §8).

    ``AGI Maestro`` for the default data directory, and ``AGI Maestro (<data directory>)`` for any other, so two
    installations on one computer can be told apart.
    """
    app = strings.text(language, "app.name")
    if home is None:
        return app
    home_path = Path(home)
    default_path = default_home if default_home is not None else paths.default_app_home()
    if os.path.normcase(str(home_path.resolve())) == os.path.normcase(str(default_path.resolve())):
        return app
    return f"{app} ({home_path})"


class TrayCore:
    """The icon's state machine, menu model and action dispatch (ADR 0022 §2).

    ``facts`` answers an :class:`EngineFacts`; ``actions`` maps an action id to the callable that runs it (the same
    functions `engine start`, `engine stop` and the GUI's restart call); ``notify`` shows a balloon; ``on_change`` is
    told when the state changed, which is what the backend redraws the icon from; ``on_quit`` ends the message loop.
    """

    def __init__(
        self,
        *,
        facts: Callable[[], EngineFacts],
        actions: Mapping[str, Callable[[], Any]] | None = None,
        notify: Callable[[str, str], Any] | None = None,
        on_change: Callable[[TrayState], Any] | None = None,
        on_quit: Callable[[], Any] | None = None,
        should_quit: Callable[[], bool] | None = None,
        header: str | None = None,
        language: str = strings.DEFAULT_LANGUAGE,
        poll_seconds: float = POLL_SECONDS,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._facts = facts
        self._actions = dict(actions or {})
        self._notify = notify
        self._on_change = on_change
        self._on_quit = on_quit
        self._should_quit = should_quit
        self._language = strings.normalize_language(language) or strings.DEFAULT_LANGUAGE
        self._header = header if header is not None else strings.text(self._language, "app.name")
        self._poll_seconds = float(poll_seconds)
        self._sleep = sleep or time.sleep
        self._state = TrayState(
            state=STATE_STOPPED,
            pid=None,
            api_port=None,
            gui_url=None,
            tooltip=self._tooltip(EngineFacts()),
        )
        self._stopped = threading.Event()
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._worker: threading.Thread | None = None
        self._worker_lock = threading.Lock()

    # --- the state ------------------------------------------------------------------------------------------------

    @property
    def language(self) -> str:
        """The language the menu and the tooltip are in."""
        return self._language

    @property
    def state(self) -> TrayState:
        """The last state the icon showed."""
        return self._state

    def poll(self) -> TrayState:
        """Read the facts once and update the state; ``on_change`` is told only when it changed.

        Checks ``should_quit`` first: when it answers ``True`` (data directory removed or ``tray.stop`` written),
        polling stops and ``on_quit`` is called. A poll that fails keeps the last state: an unreadable
        ``engine.json`` is a state the icon shows, never a reason for the icon to die.
        """
        if self._should_quit is not None:
            try:
                quit_now = bool(self._should_quit())
            except Exception:  # noqa: BLE001 - a failed quit probe keeps the icon alive
                quit_now = False
            if quit_now:
                self.stop()
                if self._on_quit is not None:
                    self._on_quit()
                return self._state
        try:
            facts = self._facts()
        except Exception:  # noqa: BLE001 - a failed poll keeps the last state
            return self._state
        state = TrayState(
            state=facts.state,
            pid=facts.pid,
            api_port=facts.api_port,
            gui_url=facts.gui_url,
            tooltip=self._tooltip(facts),
        )
        changed = state != self._state
        self._state = state
        if changed and self._on_change is not None:
            self._on_change(state)
        return state

    def _tooltip(self, facts: EngineFacts) -> str:
        """`AGI Maestro — Engine: running (pid 1234) · GUI: up on 127.0.0.1:<port>`, in the icon's language."""
        state = facts.state
        engine = strings.text(self._language, "tooltip.engine", state=strings.text(self._language, f"state.{state}"))
        pid = facts.pid
        if pid is not None:
            engine += strings.text(self._language, "tooltip.pid", pid=pid)
        port = facts.api_port
        gui = (
            strings.text(self._language, "tooltip.gui_up", host=f"127.0.0.1:{port}")
            if port is not None
            else strings.text(self._language, "tooltip.gui_down")
        )
        return strings.text(
            self._language,
            "tooltip.line",
            app=strings.text(self._language, "app.name"),
            engine=engine,
            gui=gui,
        )

    # --- the menu -------------------------------------------------------------------------------------------------

    def menu(self) -> list[MenuItem]:
        """The menu model, enabled by state (ADR 0022 §2, ADR 0026 §8)."""
        state = self._state.state
        running = state == STATE_RUNNING
        open_gui_enabled = (running and self._state.gui_url is not None) or state == STATE_STOPPED
        return [
            MenuItem("", self._header, enabled=False),
            MenuItem("", "", separator=True),
            MenuItem(
                ACTION_OPEN_GUI,
                strings.text(self._language, "menu.open_gui"),
                enabled=open_gui_enabled,
            ),
            MenuItem(
                ACTION_START_ENGINE,
                strings.text(self._language, "menu.start_engine"),
                enabled=state == STATE_STOPPED,
            ),
            MenuItem(
                ACTION_STOP_ENGINE,
                strings.text(self._language, "menu.stop_engine"),
                enabled=running,
            ),
            MenuItem(
                ACTION_RESTART_ENGINE,
                strings.text(self._language, "menu.restart_engine"),
                enabled=running,
            ),
            MenuItem("", "", separator=True),
            MenuItem(ACTION_QUIT, strings.text(self._language, "menu.quit")),
        ]

    # --- the actions ----------------------------------------------------------------------------------------------

    def dispatch(self, action_id: str) -> bool:
        """Queue one action for the worker thread; ``False`` when the action is unknown or has no handler.

        The message loop never runs an action itself: a Start waits for ``engine.json``, and a menu that froze for
        those seconds would look like a hung program.
        """
        if action_id == ACTION_QUIT:
            if self._on_quit is None:
                return False
        elif action_id not in self._actions:
            return False
        self._ensure_worker()
        self._queue.put(action_id)
        return True

    @property
    def busy(self) -> bool:
        """Whether an action is running or waiting: the Engine's start takes a few seconds."""
        return self._queue.unfinished_tasks > 0

    def _ensure_worker(self) -> None:
        with self._worker_lock:
            if self._worker is not None and self._worker.is_alive():
                return
            worker = threading.Thread(target=self._work, name="agi-maestro-tray-actions", daemon=True)
            self._worker = worker
            worker.start()

    def _work(self) -> None:
        while True:
            action_id = self._queue.get()
            try:
                if action_id is None:
                    return
                self._run_action(action_id)
            finally:
                self._queue.task_done()

    def _run_action(self, action_id: str) -> None:
        if action_id == ACTION_QUIT:
            if self._on_quit is not None:
                self._on_quit()
            return
        action = self._actions.get(action_id)
        if action is None:
            return
        try:
            action()
        except Exception as exc:  # noqa: BLE001 - a failed action is a balloon, never a dead icon
            self._show_failure(exc)
            return
        # The action changed the Engine: show the new state at once instead of at the next poll.
        self.poll()

    def _show_failure(self, exc: BaseException) -> None:
        if self._notify is None:
            return
        title = strings.text(self._language, "notify.failed_title")
        try:
            self._notify(title, redaction.sanitize_exception(exc))
        except Exception:  # noqa: BLE001 - a balloon that cannot be shown is not a second failure
            pass

    def wait_idle(self, timeout: float = 5.0) -> bool:
        """Wait until the worker has run every queued action: the process ends with it, and a click may be under way."""
        deadline = time.monotonic() + float(timeout)
        while time.monotonic() < deadline:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.005)
        return self._queue.unfinished_tasks == 0

    # --- the loop -------------------------------------------------------------------------------------------------

    def run(self) -> None:
        """Poll until :meth:`stop`: one poll per ``poll_seconds``, on a sleep, never a busy loop."""
        self.poll()
        while not self._stopped.is_set():
            self._sleep(self._poll_seconds)
            if self._stopped.is_set():
                break
            self.poll()

    def stop(self) -> None:
        """Ask :meth:`run` to return, and end the worker thread."""
        self._stopped.set()
        if self._worker is not None and self._worker.is_alive():
            self._queue.put(None)


def build_core(
    home: Path | str,
    *,
    language: str,
    db_path: Path | str | None = None,
    notify: Callable[[str, str], Any] | None = None,
    on_change: Callable[[TrayState], Any] | None = None,
    on_quit: Callable[[], Any] | None = None,
    should_quit: Callable[[], bool] | None = None,
    header: str | None = None,
    actions: Mapping[str, Callable[[], Any]] | None = None,
) -> TrayCore:
    """The core wired to the real Engine functions: the same ones `engine start|stop` and the GUI's restart call.

    Start is ``runner.ensure_engine``, exactly `agimaestro engine start`; Stop is ``runner.stop_engine``, exactly
    `agimaestro engine stop`; Restart is ``runner.restart_engine``, exactly the GUI's ``engine.restart`` family; and
    Open GUI starts the Engine first when it is stopped, then opens the `agimaestro gui` URL with setup token
    included (ADR 0022 §3, ADR 0026 §8). ``actions`` is the seam a test replaces, and ``db_path`` is the database the
    Engine's start and restart are told about, as `engine start` tells them.
    """
    from agi_maestro.engine import runner

    home_path = Path(home)
    database = Path(db_path) if db_path is not None else paths.database_path(home_path)

    def _open_gui() -> dict[str, Any]:
        if runner.live_engine_state(home_path) is None:
            runner.ensure_engine(home_path, db_path=database)
        return open_gui(home_path)

    wired: dict[str, Callable[[], Any]] = {
        ACTION_OPEN_GUI: _open_gui,
        ACTION_START_ENGINE: lambda: runner.ensure_engine(home_path, db_path=database),
        ACTION_STOP_ENGINE: lambda: runner.stop_engine(home_path),
        ACTION_RESTART_ENGINE: lambda: runner.restart_engine(home_path, db_path=database),
    }
    if actions is not None:
        wired.update(actions)
    return TrayCore(
        facts=lambda: read_facts(home_path),
        actions=wired,
        notify=notify,
        on_change=on_change,
        on_quit=on_quit,
        should_quit=should_quit,
        header=header if header is not None else menu_header(home_path, language=language),
        language=language,
    )
