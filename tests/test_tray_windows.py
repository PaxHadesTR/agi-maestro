"""ADR 0022 §2: the Win32 layer, checked by its shape only.

The module is imported and its constants and struct sizes are checked; no window, no icon and no message loop is ever
created, so the test never touches the notification area. The drawing is pure Python and is checked here too.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import threading
import types
from pathlib import Path
from typing import Any

import pytest

from agi_maestro.tray import core as tray_core

REPO_ROOT = Path(__file__).resolve().parents[1]
WINDOWS_ONLY = pytest.mark.skipif(sys.platform != "win32", reason="the Win32 backend is Windows only")


@WINDOWS_ONLY
def test_the_module_imports_and_its_constants_are_the_shells() -> None:
    from agi_maestro.tray import windows

    assert windows.WM_APP == 0x8000
    assert windows.WM_TRAY_NOTIFY == windows.WM_APP + 1
    assert windows.WM_TRAY_STATE == windows.WM_APP + 2
    assert windows.WM_COMMAND == 0x0111
    assert windows.WM_LBUTTONUP == 0x0202
    assert windows.WM_RBUTTONUP == 0x0205
    assert windows.WM_DESTROY == 0x0002
    assert (windows.NIM_ADD, windows.NIM_MODIFY, windows.NIM_DELETE) == (0, 1, 2)
    assert windows.NIF_MESSAGE | windows.NIF_ICON | windows.NIF_TIP == 0x0007
    assert windows.NIF_INFO == 0x0010
    assert windows.NIIF_INFO == 0x0001
    assert windows.NIIF_ERROR == 0x0003
    assert windows.CLICK_GUARD_SECONDS == 2.0
    assert windows.MF_SEPARATOR == 0x0800
    assert windows.MF_GRAYED == 0x0001
    assert windows.TPM_RETURNCMD == 0x0100
    assert windows.TPM_RIGHTBUTTON == 0x0002
    assert windows.ICON_SIZE == 32
    assert windows.TOOLTIP_LIMIT == 127  # szTip is 128 WCHARs, and the last one is the terminator
    assert windows.INFO_TITLE_LIMIT == 63
    assert windows.INFO_LIMIT == 255


@WINDOWS_ONLY
def test_the_struct_sizes_are_the_ones_the_shell_expects() -> None:
    """`cbSize` is the struct's own size, so a wrong layout is a shell that ignores the icon."""
    from agi_maestro.tray import windows

    pointer = ctypes.sizeof(ctypes.c_void_p)
    assert ctypes.sizeof(windows.BITMAPINFOHEADER) == 40
    assert ctypes.sizeof(windows.GUID) == 16
    assert ctypes.sizeof(windows.ICONINFO) == (32 if pointer == 8 else 20)
    assert ctypes.sizeof(windows.MSG) == (48 if pointer == 8 else 28)
    assert ctypes.sizeof(windows.WNDCLASSW) == (72 if pointer == 8 else 40)
    assert ctypes.sizeof(windows.NOTIFYICONDATAW) == (976 if pointer == 8 else 956)


@WINDOWS_ONLY
def test_the_notify_data_carries_the_icon_id_the_callback_and_the_tooltip() -> None:
    from agi_maestro.tray import windows

    data = windows.NOTIFYICONDATAW()
    data.cbSize = ctypes.sizeof(windows.NOTIFYICONDATAW)
    data.uFlags = windows.NIF_MESSAGE | windows.NIF_ICON | windows.NIF_TIP
    data.uCallbackMessage = windows.WM_TRAY_NOTIFY
    data.szTip = "AGI Maestro — Engine: running (pid 1) · GUI: up on 127.0.0.1:8765"

    assert data.cbSize == ctypes.sizeof(windows.NOTIFYICONDATAW)
    assert data.uCallbackMessage == windows.WM_TRAY_NOTIFY
    assert data.szTip == "AGI Maestro — Engine: running (pid 1) · GUI: up on 127.0.0.1:8765"
    # The field is 128 WCHARs, so a longer tooltip raises on the way in: that is why the backend truncates it.
    with pytest.raises(ValueError):
        data.szTip = "x" * 200
    data.szTip = "x" * windows.TOOLTIP_LIMIT
    assert len(data.szTip) == windows.TOOLTIP_LIMIT


@WINDOWS_ONLY
def test_the_three_icons_cover_every_state() -> None:
    from agi_maestro.tray import windows

    assert set(windows.ICON_COLORS) == set(tray_core.STATES)
    assert windows.ICON_COLORS[tray_core.STATE_RUNNING] != windows.ICON_COLORS[tray_core.STATE_STOPPED]
    assert windows.ICON_COLORS[tray_core.STATE_STARTING] == windows.ICON_COLORS[tray_core.STATE_STOPPING]


@WINDOWS_ONLY
def test_the_ui_language_is_read_from_windows() -> None:
    from agi_maestro.tray import windows

    language = windows.user_ui_language()

    assert isinstance(language, int)
    assert 0 < language <= 0xFFFF


@WINDOWS_ONLY
def test_importing_the_module_loads_no_dll() -> None:
    """The DLLs are loaded by `_api`, which only a real tray calls: an import must not touch the shell."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    completed = subprocess.run(
        [sys.executable, "-c", "import agi_maestro.tray.windows as w; print(w._API)"],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "None"


# --- the drawing (pure Python, every platform) -----------------------------------------------------------------------

def _pixel(pixels: bytes, size: int, x: int, y: int) -> tuple[int, int, int, int]:
    """One pixel as red, green, blue, alpha (the buffer is BGRA)."""
    blue, green, red, alpha = pixels[(y * size + x) * 4:(y * size + x) * 4 + 4]
    return red, green, blue, alpha


@pytest.mark.parametrize("size", [16, 32])
def test_the_mark_is_a_coloured_square_with_a_white_letter(size: int) -> None:
    from agi_maestro.tray import windows

    pixels = windows.mark_pixels((0x2E, 0x7D, 0x32), size)

    assert len(pixels) == size * size * 4
    assert _pixel(pixels, size, size // 2, size // 8) == (0x2E, 0x7D, 0x32, 255)  # above the letter: the colour
    assert _pixel(pixels, size, size // 4, size // 2) == (255, 255, 255, 255)  # the letter's left stroke
    # The corners are rounded: outside the square nothing is drawn.
    for x, y in ((0, 0), (size - 1, 0), (0, size - 1), (size - 1, size - 1)):
        assert _pixel(pixels, size, x, y)[3] < 128
    # Premultiplied: no channel is ever brighter than the pixel's alpha, or the shell draws a bright rim.
    assert all(max(pixels[i:i + 3]) <= pixels[i + 3] for i in range(0, len(pixels), 4))


def test_the_mask_is_the_and_mask_of_a_32_bit_icon() -> None:
    from agi_maestro.tray import windows

    mask = windows.mask_bytes()

    assert len(mask) == windows.ICON_SIZE * 4  # 32 rows of 4 bytes at one bit per pixel
    assert set(mask) == {0}  # all zero: the colour bitmap's alpha decides every pixel

# --- the window that owns the icon, through a fake Win32 table -----------------------------------------------

class _FakeCore:
    """The platform-neutral core, stubbed: the window never polls an Engine and never dispatches an action."""

    state = types.SimpleNamespace(state=tray_core.STATE_STOPPED, tooltip="AGI Maestro")
    busy = False

    def poll(self) -> None:
        pass

    def run(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def menu(self) -> list[Any]:
        return []

    def dispatch(self, action: str) -> None:
        pass


@WINDOWS_ONLY
def test_the_tray_window_is_a_top_level_window_so_the_shell_can_reach_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`TaskbarCreated` is broadcast, and a message-only window never receives a broadcast (ADR 0022 §2).

    The window is created with no parent and a style without `WS_VISIBLE`, so it never shows and has no taskbar button,
    but Explorer's restart message reaches it and the icon comes back. The whole Win32 table is a fake here: no window
    is created and no icon is added.
    """
    from agi_maestro.tray import windows

    created: list[tuple[Any, ...]] = []
    added: list[int] = []
    taskbar_message = 0xC123

    def create_window_ex(*args: Any) -> int:
        created.append(args)
        return 42

    api: dict[str, Any] = {
        "RegisterWindowMessageW": lambda name: taskbar_message,
        "GetModuleHandleW": lambda name: 1,
        "RegisterClassW": lambda window_class: 1,
        "UnregisterClassW": lambda name, instance: 1,
        "CreateWindowExW": create_window_ex,
        "DestroyWindow": lambda hwnd: 1,
        "GetMessageW": lambda message, hwnd, low, high: 0,  # no message: the loop ends at once
    }
    monkeypatch.setattr(windows.WindowsTray, "_build_icons", lambda self: {})
    monkeypatch.setattr(windows.WindowsTray, "_add_icon", lambda self: added.append(1) or setattr(self, "_added", True))
    monkeypatch.setattr(windows.WindowsTray, "_remove_icon", lambda self: None)
    tray = windows.WindowsTray(_FakeCore(), api=api)  # type: ignore[arg-type]

    assert tray.run() == 0
    assert added == [1]  # the icon was added once at start

    # `CreateWindowExW(dwExStyle, class, name, style, x, y, w, h, parent, menu, instance, param)`: no parent, and the
    # style is 0, so the window is top-level and hidden (a message-only parent would never see the broadcast).
    assert len(created) == 1
    assert not created[0][8], f"the tray window has a parent: {created[0][8]!r}"
    assert created[0][3] == 0

    # Explorer restarted: the shell broadcasts `TaskbarCreated`, and the icon is added again.
    assert tray.handle_message(taskbar_message, 0, 0) == 0
    assert added == [1, 1]


def test_single_left_click_opens_gui_with_two_second_guard_and_respects_disabled() -> None:
    from agi_maestro.tray import windows

    dispatched: list[str] = []
    enabled = {"open": True}
    now = {"t": 10.0}

    class ClickCore(_FakeCore):
        def menu(self) -> list[Any]:
            return [tray_core.MenuItem(tray_core.ACTION_OPEN_GUI, "Open GUI", enabled=enabled["open"])]

        def dispatch(self, action: str) -> None:
            dispatched.append(action)

    tray = windows.WindowsTray(ClickCore(), api={}, monotonic=lambda: now["t"])  # type: ignore[arg-type]

    # Single left click opens the GUI.
    assert tray.handle_message(windows.WM_TRAY_NOTIFY, 0, windows.WM_LBUTTONUP) == 0
    assert dispatched == [tray_core.ACTION_OPEN_GUI]

    # A second click within 2 seconds is ignored (double-click guard).
    now["t"] = 11.5
    assert tray.handle_message(windows.WM_TRAY_NOTIFY, 0, windows.WM_LBUTTONUP) == 0
    assert dispatched == [tray_core.ACTION_OPEN_GUI]

    # After 2 seconds, a click opens the GUI again.
    now["t"] = 12.1
    assert tray.handle_message(windows.WM_TRAY_NOTIFY, 0, windows.WM_LBUTTONUP) == 0
    assert dispatched == [tray_core.ACTION_OPEN_GUI, tray_core.ACTION_OPEN_GUI]

    # While the last click still starts the Engine, another one would open a second page.
    now["t"] = 19.0
    ClickCore.busy = True
    assert tray.handle_message(windows.WM_TRAY_NOTIFY, 0, windows.WM_LBUTTONUP) == 0
    assert dispatched == [tray_core.ACTION_OPEN_GUI, tray_core.ACTION_OPEN_GUI]
    ClickCore.busy = False

    # When Open GUI is disabled (starting/stopping), clicking does nothing.
    enabled["open"] = False
    now["t"] = 20.0
    assert tray.handle_message(windows.WM_TRAY_NOTIFY, 0, windows.WM_LBUTTONUP) == 0
    assert dispatched == [tray_core.ACTION_OPEN_GUI, tray_core.ACTION_OPEN_GUI]


@WINDOWS_ONLY
def test_welcome_balloon_uses_niif_info(monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro.tray import windows

    balloons: list[tuple[str, str, int]] = []

    def notify_icon(message: int, data_ptr: Any) -> int:
        data = data_ptr._obj
        if data.uFlags & windows.NIF_INFO:
            balloons.append((data.szInfoTitle, data.szInfo, data.dwInfoFlags))
        return 1

    api: dict[str, Any] = {
        "RegisterWindowMessageW": lambda name: 0xC123,
        "GetModuleHandleW": lambda name: 1,
        "RegisterClassW": lambda window_class: 1,
        "UnregisterClassW": lambda name, instance: 1,
        "CreateWindowExW": lambda *args: 42,
        "DestroyWindow": lambda hwnd: 1,
        "GetMessageW": lambda *args: 0,
        "Shell_NotifyIconW": notify_icon,
    }
    monkeypatch.setattr(windows.WindowsTray, "_build_icons", lambda self: {})
    tray = windows.WindowsTray(
        _FakeCore(),  # type: ignore[arg-type]
        api=api,
        welcome=("AGI Maestro is running", "Click this icon to open the GUI."),
    )

    assert tray.run() == 0
    assert balloons == [("AGI Maestro is running", "Click this icon to open the GUI.", windows.NIIF_INFO)]


@WINDOWS_ONLY
def test_an_icon_the_shell_refuses_is_offered_until_it_is_taken(monkeypatch: pytest.MonkeyPatch) -> None:
    """At login the Engine can be faster than the taskbar: the icon was offered once and never appeared."""
    from agi_maestro.tray import windows

    monkeypatch.setattr(windows, "ADD_RETRY_SECONDS", 0.01)
    monkeypatch.setattr(windows.WindowsTray, "_build_icons", lambda self: {})
    calls: list[int] = []
    posted = threading.Event()
    ready: list[bool] = []
    answers = {"taken": False}

    def notify_icon(message: int, data_ptr: Any) -> int:
        calls.append(message)
        return int(answers["taken"])

    def get_message(message: Any, *args: Any) -> int:
        # The loop's first message is the one the retry posts; the shell is ready by then.
        if ready == ["loop"]:
            return 0
        assert posted.wait(5)
        ready[:] = ["loop"]
        answers["taken"] = True
        tray.handle_message(windows.WM_TRAY_STATE, 0, 0)
        return 1

    api: dict[str, Any] = {
        "RegisterWindowMessageW": lambda name: 0xC123,
        "GetModuleHandleW": lambda name: 1,
        "RegisterClassW": lambda window_class: 1,
        "UnregisterClassW": lambda name, instance: 1,
        "CreateWindowExW": lambda *args: 42,
        "DestroyWindow": lambda hwnd: 1,
        "GetMessageW": get_message,
        "TranslateMessage": lambda message: 1,
        "DispatchMessageW": lambda message: 0,
        "PostMessageW": lambda hwnd, message, *args: posted.set() if message == windows.WM_TRAY_STATE else None,
        "Shell_NotifyIconW": notify_icon,
    }
    tray = windows.WindowsTray(_FakeCore(), api=api, welcome=("Hello", "Here"),  # type: ignore[arg-type]
                               on_ready=lambda: ready.append(tray._added))

    assert tray.run() == 0

    assert calls[:2] == [windows.NIM_ADD, windows.NIM_MODIFY]  # refused, and it is not there either
    assert calls[2] == windows.NIM_ADD and calls[3] == windows.NIM_MODIFY  # taken; then the greeting, once
    assert calls.count(windows.NIM_MODIFY) == 2 and tray._added


def test_an_icon_that_a_timed_out_call_added_after_all_is_there() -> None:
    from agi_maestro.tray import windows

    tray = windows.WindowsTray(_FakeCore(), api={  # type: ignore[arg-type]
        "Shell_NotifyIconW": lambda message, data: int(message == windows.NIM_MODIFY)})
    tray._icon_for = lambda state: 0  # type: ignore[method-assign]
    tray._add_icon()
    assert tray._added
