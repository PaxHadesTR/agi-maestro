# ADR 0022: A notification-area icon for the Engine and the GUI

Status: accepted (2026-12-21). §4 is replaced by [ADR 0026](0026-ready-for-a-first-time-user.md) §8 (2026-12-25): the
Engine starts the icon, and there is no Startup-folder shortcut and no question any more.

## Context

The owner wants to see at a glance that the Engine and the GUI are running, and to stop and start the Engine from the
icon. Today the only way to know is `agimaestro engine status` in a terminal, or the GUI, which the Engine itself
serves: when the Engine is down there is nothing to look at.

[ADR 0018](0018-gui.md) left "a desktop wrapper, a tray icon, OS notifications beyond the existing notification
channels" undecided, and [ADR 0019](0019-full-control-from-the-gui.md) §2.1 made `engine start`, `engine stop` and
`engine restart` Critical operations of the GUI. The icon is the third surface for the same three operations, and it
must not become a fourth implementation of them.

The package has no runtime dependency and keeps none ([ADR 0002](0002-package-layout.md)). A tray icon is the one
desktop facility the standard library does not offer: on Windows it is `Shell_NotifyIconW` in `shell32`, reachable
through `ctypes`; on Linux it is AppIndicator over D-Bus (a `StatusNotifierItem` on the session bus) and on macOS it is
`NSStatusItem` in AppKit, and neither is reachable from a zero-dependency Python package without a binding.

### Owner decisions, 2026-12-21

1. **Windows first.** The owner's machine is Windows, and the Engine's autostart is a Task Scheduler entry there.
2. **No third-party package.** The icon is drawn in memory and the shell is called through `ctypes`.
3. **Linux and macOS later.** They need AppIndicator/D-Bus or AppKit, which a zero-dependency package cannot reach, so
   the command refuses there and installs nothing.
4. **One tray process per user,** like the Engine.
5. **The icon never holds a secret and never signs anybody in.**

## Decision

### 1. One command, one process

- **`agimaestro tray [--json]`** ensures the icon is running and returns; **`agimaestro tray --run`** runs the icon in
  the foreground as a process of its own, never a thread of the Engine, so the icon still shows the Engine when the
  Engine is down (amended by [ADR 0026](0026-ready-for-a-first-time-user.md) §8).
- **One tray process per user:** an exclusive lock, `locks/tray.lock`, taken the way the Engine takes
  `locks/engine.lock` (`osplatform.lock_exclusive`). A second `tray` exits 4 with the lock's path, exactly as a second
  Engine does.
- **Windows only.** On Linux and macOS the command answers "unsupported on this platform", names the reason
  (AppIndicator/D-Bus or AppKit, which a zero-dependency package cannot reach) and exits **4**, the code for "refused
  by policy or a gate" ([docs/cli.md](../cli.md)). It installs nothing, writes no file and starts no process.
- **Never the advisor.** The icon is a desktop UI, so under `AGI_MAESTRO_ROLE=advisor` the command refuses with exit
  **3**, the code every human-only step uses ([ADR 0013](0013-interfaces-and-advisor.md) §1).
- **Under `pythonw`** there is no console: the command writes nothing to stdout or stderr unless `--json` asks for its
  one document, and `telemetry.write_console` already skips a missing stream.

### 2. The core, and the Windows backend

- **`agi_maestro/tray/core.py` is platform-neutral** and holds everything a test can drive with fakes:
  - **The facts.** It reads what `agimaestro engine status` and `agimaestro gui` read: `runner.live_engine_state`
    (`engine.json`, checked against the process's start time), the API port in it, the Engine's stop file and the
    Engine's lock. Nothing else, and never the API token.
  - **The state.** `running` (a live Engine, no stop request), `stopping` (a live Engine with `engine.stop` written),
    `starting` (no live Engine, but a process holds `locks/engine.lock`) or `stopped`.
  - **The tooltip:** `AGI Maestro — Engine: running (pid 1234) · GUI: up on 127.0.0.1:<port>`, from the state, the pid
    and the port. The GUI is served by the Engine ([ADR 0018](0018-gui.md) §1), so "GUI: up" means a live Engine with
    an API port, and "GUI: down" means anything else.
  - **The menu model:** a disabled header row (`AGI Maestro`, or `AGI Maestro (<data directory>)` for a non-default
    data directory), a separator, "Open GUI", "Start Engine", "Stop Engine", "Restart Engine", a separator, "Quit tray".
    Start is enabled when `stopped`, Stop and Restart when `running`, and Open GUI when the GUI is up or the Engine is
    `stopped` (then it starts the Engine first; amended by [ADR 0026](0026-ready-for-a-first-time-user.md) §8).
  - **The polling:** one poll every few seconds (`POLL_SECONDS`, 3 s) on a sleep, never a busy loop, and the backend is
    told only when the state changed.
  - **The actions run on a worker thread,** one at a time, so the message loop never blocks: a Start that waits for
    `engine.json` must not freeze the menu. A failed action shows a balloon with the reason, scrubbed by
    `redaction.sanitize_exception`.
- **`agi_maestro/tray/windows.py` is the Win32 backend,** `ctypes` only:
  - a hidden top-level window (a style without `WS_VISIBLE`, so it never shows and has no taskbar button) whose window
    procedure owns the icon. It is deliberately not a message-only window (`HWND_MESSAGE`): a message-only window never
    receives a broadcast, so `TaskbarCreated` would never arrive;
  - `Shell_NotifyIconW` with `NIM_ADD`, `NIM_MODIFY` and `NIM_DELETE`;
  - three icons drawn in memory — green (running), grey (stopped), amber (starting or stopping) — as the program's
    mark (a rounded square with a white M, the page's own icon too), generated as a 32-bit DIB and turned into an
    `HICON` by `CreateIconIndirect`, so no icon file is needed;
  - `WM_TASKBARCREATED` (the message `RegisterWindowMessageW("TaskbarCreated")` names) re-adds the icon after Explorer
    restarts;
  - a single left-click opens the GUI (with a 2-second guard against double clicks), a right-click shows the menu
    through `TrackPopupMenu`, and "Quit tray" removes the icon and ends the message loop;
  - a failed action shows a balloon (`NIF_INFO`, `NIIF_ERROR`) with the reason.
- **The Win32 layer is thin and untested beyond its shape:** a test imports the module on Windows and checks the
  constants and the struct sizes, and never creates a window, an icon or a message loop.

### 3. What the icon may do

- **It reads, and it starts, stops and restarts the Engine.** Nothing else: no audit, no decision, no setting.
- **The same functions as the commands.** Start is `runner.ensure_engine`, exactly `agimaestro engine start`; Stop is
  `runner.stop_engine`, exactly `agimaestro engine stop`; Restart is `runner.restart_engine`, exactly the GUI's
  `engine.restart` family ([ADR 0019](0019-full-control-from-the-gui.md) §2.1). The icon adds no path of its own.
- **Opening the GUI goes through the same path as `agimaestro gui`:** the URL from `engine.json`, and the one-time
  setup token of [ADR 0018](0018-gui.md) §1 when no password is set yet. The icon signs nobody in: the first visit
  still sets the password, and a later one still asks for it.
- **It never holds the API token.** The token is not in a menu, a tooltip, a balloon or a log: the icon talks to the
  Engine through the same files `engine status` reads, and never over HTTP.
- **It is not a second Engine.** It takes no job, holds no lease and writes no `engine.json`.

### 4. Autostart

- **`engine install` asks one more question,** after the GUI launcher's: "Show the AGI Maestro icon in the notification
  area at login?", **default yes on Windows**. The answer creates a shortcut in the user's Startup folder
  (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`) that runs
  `pythonw.exe -m agi_maestro --env-file <data dir>\engine-env.json tray`, the same interpreter, the same environment
  file and the same import root as the Engine's task, so a data directory or a `PYTHONPATH` the owner set reaches the
  icon too. It is a Startup-folder shortcut and not a second scheduled task because the GUI's launcher is a shortcut
  made the same way (`osplatform.gui_launcher_install`), and a shortcut is what the owner can see and delete.
- **Where the tray is unsupported the question is not asked:** the install prints that the icon is Windows only, and
  nothing is created.
- **`engine uninstall` removes it,** beside the GUI launcher and before the stop.
- **The GUI's `engine.install` family gets the same choice** ([ADR 0019](0019-full-control-from-the-gui.md) §2.1): its
  payload gains `tray`, its preview names the shortcut it creates, and its commit passes the choice to the same
  `cli.install_engine_autostart`. `engine.uninstall` names the shortcut it removes.
- **No test runs an installer:** the platform functions take the platform and the command runner explicitly, and the
  tests inject them, as they already do for the Engine's entry and the GUI's launcher.

### 5. Languages

- **English and Turkish,** from the same catalog shape the GUI uses ([ADR 0018](0018-gui.md) §5): one key set, two
  files' worth of strings in `tray/strings.py`, and a test that the two key sets and their placeholders match.
- **The choice:** the language preference the GUI and the CLI already use, when there is one. The GUI keeps its choice
  in the browser (`localStorage`) and the CLI has none, so there is no stored preference today and the Windows UI
  language decides: `GetUserDefaultUILanguage`, Turkish for the primary language id `0x1F` (`tr`), English otherwise.
  A preference that appears later is honoured first, without a change to the icon.

## Consequences

- **A third surface for three operations,** and no new implementation of them: the icon calls the functions the
  terminal and the GUI call, so a change to `ensure_engine`, `stop_engine` or `restart_engine` reaches all three.
- **The Engine starts the icon on Windows** (amended by [ADR 0026](0026-ready-for-a-first-time-user.md) §8). The
  owner can turn it off with `[tray] enabled = false`. It holds `locks/tray.lock`, writes `tray.json`, and reads
  `engine.json`.
- **No new dependency and no new package data:** the icons are drawn in memory, so the wheel is unchanged.
- **Linux and macOS get a refusal, not a broken icon.** When a backend for them exists it is a new ADR: AppIndicator
  over D-Bus on Linux, AppKit on macOS, and both need a binding the package does not have.
- **The icon is not a notification channel.** It shows a balloon for its own failed action; the program's
  notifications stay in `notification_outbox` and the channels of [ADR 0015](0015-engine.md) §6.

**The platform layer.** `tray/windows.py` is part of the platform layer, next to `osplatform.py`: it is the only
other module allowed to import `ctypes` (`tests/test_osplatform.py`), because the notification area has no other
zero-dependency entry point. Everything else in `tray/` stays platform-neutral.
