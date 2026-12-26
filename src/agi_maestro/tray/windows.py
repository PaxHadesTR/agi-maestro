"""The Windows notification-area backend (ADR 0022 §2): `ctypes` only, no third-party package.

The icon is a hidden top-level window whose window procedure owns a `Shell_NotifyIconW` entry. It is deliberately not a
message-only window: `TaskbarCreated`, the message the shell broadcasts when Explorer restarts, is never delivered to
one, and the icon would be gone for good after an Explorer crash. The three icons are drawn in memory — the
program's mark as a 32-bit DIB, turned into an `HICON` by `CreateIconIndirect` — so the package ships no image file and
`pyproject.toml`'s package data does not change.

Nothing here runs at import time: the DLLs are loaded by :func:`_api`, which only :class:`WindowsTray` calls, so the
module imports on every platform and a test can check the constants and the struct sizes without creating a window.
"""

from __future__ import annotations

import ctypes
import math
import threading
import time
from ctypes import wintypes
from typing import Any, Callable, Mapping

from agi_maestro.tray import core as tray_core

# --- the shell's constants -------------------------------------------------------------------------------------------

WM_NULL = 0x0000
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_LBUTTONUP = 0x0202
WM_RBUTTONUP = 0x0205
WM_CONTEXTMENU = 0x007B
WM_APP = 0x8000
# The icon's callback message, and the one the polling thread posts when the state changed.
WM_TRAY_NOTIFY = WM_APP + 1
WM_TRAY_STATE = WM_APP + 2

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002
NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004
NIF_INFO = 0x00000010
NIIF_INFO = 0x00000001
NIIF_ERROR = 0x00000003
# Ignore a second left click inside this window so a double click does not open two browser tabs (ADR 0026 §8).
CLICK_GUARD_SECONDS = 2.0
# How often an icon the shell did not take is offered again. At login the Engine can be faster than the taskbar.
ADD_RETRY_SECONDS = 2.0

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
MF_GRAYED = 0x00000001
TPM_RETURNCMD = 0x0100
TPM_RIGHTBUTTON = 0x0002
TPM_NONOTIFY = 0x0080

DIB_RGB_COLORS = 0
BI_RGB = 0

# The tray window is an ordinary top-level window that is never shown (`WS_VISIBLE` is not set in its style), and not a
# message-only one: `TaskbarCreated` — the message the shell broadcasts when Explorer restarts — is a broadcast, and a
# message-only window (`HWND_MESSAGE`) never receives one, so the icon could never be added back (ADR 0022 §2).
WINDOW_CLASS = "AGIMaestroTrayWindow"
ICON_ID = 1
ICON_SIZE = 32
# `NOTIFYICONDATAW.szTip` is 128 WCHARs, `szInfoTitle` 64 and `szInfo` 256: the shell truncates, and a longer string
# would raise on the way into the struct.
TOOLTIP_LIMIT = 127
INFO_TITLE_LIMIT = 63
INFO_LIMIT = 255

# The three icons: green while the Engine runs, grey while it is stopped, amber while it starts or stops.
ICON_COLORS: dict[str, tuple[int, int, int]] = {
    tray_core.STATE_RUNNING: (0x2E, 0x7D, 0x32),
    tray_core.STATE_STOPPED: (0x9E, 0x9E, 0x9E),
    tray_core.STATE_STARTING: (0xF9, 0xA8, 0x25),
    tray_core.STATE_STOPPING: (0xF9, 0xA8, 0x25),
}


# --- the structures --------------------------------------------------------------------------------------------------

# `ctypes.wintypes` has no `LRESULT` and no `UINT_PTR` on every Python version: both are the pointer-sized integer.
LRESULT = ctypes.c_ssize_t
UINT_PTR = ctypes.c_size_t


class GUID(ctypes.Structure):
    """`NOTIFYICONDATAW.guidItem`: a GUID, unused by the icon and present because the struct's size depends on it."""

    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    """The Vista-and-later `NOTIFYICONDATAW`: `cbSize` is its own size, which is what the shell checks."""

    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", wintypes.HICON),
    ]


class ICONINFO(ctypes.Structure):
    """`CreateIconIndirect`'s argument: the colour bitmap, its mask and whether it is an icon."""

    _fields_ = [
        ("fIcon", wintypes.BOOL),
        ("xHotspot", wintypes.DWORD),
        ("yHotspot", wintypes.DWORD),
        ("hbmMask", wintypes.HBITMAP),
        ("hbmColor", wintypes.HBITMAP),
    ]


class BITMAPINFOHEADER(ctypes.Structure):
    """The DIB header of the generated icon bitmap: 32 bits per pixel, top-down, no compression."""

    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    """`CreateDIBSection`'s argument: the header and the (unused) colour table of a 32-bit DIB."""

    _fields_ = [
        ("bmiHeader", BITMAPINFOHEADER),
        ("bmiColors", wintypes.DWORD * 3),
    ]


class MSG(ctypes.Structure):
    """One message of the loop."""

    _fields_ = [
        ("hWnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", wintypes.WPARAM),
        ("lParam", wintypes.LPARAM),
        ("time", wintypes.DWORD),
        ("pt", wintypes.POINT),
    ]


# `ctypes.WINFUNCTYPE` exists on Windows only; the fallback keeps the module importable elsewhere, where no window is
# ever created.
if hasattr(ctypes, "WINFUNCTYPE"):  # pragma: no branch - one branch per platform
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
else:  # pragma: no cover - the module is used on Windows only
    WNDPROC = ctypes.CFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    """The window class the hidden window is registered under."""

    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


# --- the DLLs --------------------------------------------------------------------------------------------------------

_API: dict[str, Any] | None = None
# The window procedure must outlive the window: a callback collected by the garbage collector is a crash.
_WNDPROC_REF: Any = None
# One tray per process, but the window procedure finds its instance by handle rather than by a global.
_WINDOWS: dict[int, "WindowsTray"] = {}


def _api() -> dict[str, Any]:
    """The Win32 functions the icon calls, loaded once with their prototypes (Windows only)."""
    global _API
    if _API is not None:
        return _API
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, UINT_PTR, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID,
    ]
    user32.TrackPopupMenu.restype = ctypes.c_int
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.GetMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.CreateIconIndirect.argtypes = [ctypes.POINTER(ICONINFO)]
    user32.CreateIconIndirect.restype = wintypes.HICON
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL

    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    kernel32.GetUserDefaultUILanguage.argtypes = []
    kernel32.GetUserDefaultUILanguage.restype = wintypes.LANGID

    gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC, ctypes.POINTER(BITMAPINFO), wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
    ]
    gdi32.CreateDIBSection.restype = wintypes.HBITMAP
    gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.UINT, wintypes.LPVOID]
    gdi32.CreateBitmap.restype = wintypes.HBITMAP
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL

    _API = {
        "RegisterClassW": user32.RegisterClassW,
        "UnregisterClassW": user32.UnregisterClassW,
        "CreateWindowExW": user32.CreateWindowExW,
        "DestroyWindow": user32.DestroyWindow,
        "DefWindowProcW": user32.DefWindowProcW,
        "RegisterWindowMessageW": user32.RegisterWindowMessageW,
        "CreatePopupMenu": user32.CreatePopupMenu,
        "AppendMenuW": user32.AppendMenuW,
        "TrackPopupMenu": user32.TrackPopupMenu,
        "DestroyMenu": user32.DestroyMenu,
        "SetForegroundWindow": user32.SetForegroundWindow,
        "PostMessageW": user32.PostMessageW,
        "GetMessageW": user32.GetMessageW,
        "TranslateMessage": user32.TranslateMessage,
        "DispatchMessageW": user32.DispatchMessageW,
        "PostQuitMessage": user32.PostQuitMessage,
        "GetCursorPos": user32.GetCursorPos,
        "CreateIconIndirect": user32.CreateIconIndirect,
        "DestroyIcon": user32.DestroyIcon,
        "Shell_NotifyIconW": shell32.Shell_NotifyIconW,
        "GetModuleHandleW": kernel32.GetModuleHandleW,
        "GetUserDefaultUILanguage": kernel32.GetUserDefaultUILanguage,
        "CreateDIBSection": gdi32.CreateDIBSection,
        "CreateBitmap": gdi32.CreateBitmap,
        "DeleteObject": gdi32.DeleteObject,
    }
    return _API


def user_ui_language() -> int | None:
    """`GetUserDefaultUILanguage`: the language Windows itself shows, or ``None`` off Windows (ADR 0022 §5)."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetUserDefaultUILanguage.argtypes = []
        kernel32.GetUserDefaultUILanguage.restype = wintypes.LANGID
        return _as_int(kernel32.GetUserDefaultUILanguage())
    except (AttributeError, OSError, ValueError):
        return None


def _as_int(value: Any) -> int:
    """A ctypes scalar, a handle or a plain int as an int: ``int()`` does not accept a ctypes value."""
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    raw = getattr(value, "value", None)
    if isinstance(raw, int):
        return raw
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


# --- the drawn icon --------------------------------------------------------------------------------------------------

# The mark, in units of the icon's side: a rounded square in the state's colour with a white "M" on it. The same mark is
# the page's own icon (``ui/agi-maestro.svg``), so the two are recognized as one program.
MARK_RADIUS = 0.22
MARK_LETTER: tuple[tuple[float, float], ...] = ((0.25, 0.74), (0.25, 0.28), (0.50, 0.58), (0.75, 0.28), (0.75, 0.74))
MARK_STROKE = 0.13
# Each pixel is the mean of this many samples in each direction: the shell scales the icon to 16x16 on most screens, and
# hard edges would not survive that.
MARK_SAMPLES = 4


def _in_square(x: float, y: float) -> bool:
    """Whether a point of the unit square lies inside the rounded square."""
    dx = max(MARK_RADIUS - x, x - (1.0 - MARK_RADIUS), 0.0)
    dy = max(MARK_RADIUS - y, y - (1.0 - MARK_RADIUS), 0.0)
    return math.hypot(dx, dy) <= MARK_RADIUS


def _in_letter(x: float, y: float) -> bool:
    """Whether a point of the unit square lies on the letter: near enough to one of its strokes."""
    for (ax, ay), (bx, by) in zip(MARK_LETTER, MARK_LETTER[1:]):
        length = (bx - ax) ** 2 + (by - ay) ** 2
        along = max(0.0, min(1.0, ((x - ax) * (bx - ax) + (y - ay) * (by - ay)) / length))
        if math.hypot(x - ax - along * (bx - ax), y - ay - along * (by - ay)) <= MARK_STROKE / 2:
            return True
    return False


def mark_pixels(rgb: tuple[int, int, int], size: int = ICON_SIZE) -> bytes:
    """The mark as 32-bit premultiplied BGRA pixels, top-down: the icon is drawn, never shipped as a file."""
    red, green, blue = (int(part) & 0xFF for part in rgb)
    steps = [(index + 0.5) / MARK_SAMPLES for index in range(MARK_SAMPLES)]
    total = MARK_SAMPLES * MARK_SAMPLES
    pixels = bytearray()
    for row in range(size):
        for column in range(size):
            points = [((column + dx) / size, (row + dy) / size) for dy in steps for dx in steps]
            letter = sum(1 for x, y in points if _in_letter(x, y))
            covered = letter + sum(1 for x, y in points if not _in_letter(x, y) and _in_square(x, y))
            ground = covered - letter
            # The mean of the samples is already premultiplied: an uncovered sample adds nothing.
            pixels += bytes(
                (channel * ground + 255 * letter + total // 2) // total for channel in (blue, green, red)
            )
            pixels.append((255 * covered + total // 2) // total)
    return bytes(pixels)


def mask_bytes(size: int = ICON_SIZE) -> bytes:
    """The AND mask of a 32-bit icon: all zero, so the colour bitmap's alpha decides every pixel."""
    return b"\x00" * (size * (((size + 15) // 16) * 2))


# --- the backend -----------------------------------------------------------------------------------------------------

def _window_proc(hwnd: int, message: int, wparam: int, lparam: int) -> int:
    """The hidden window's procedure: it finds its tray by handle and hands every message to it."""
    tray = _WINDOWS.get(_as_int(hwnd))
    if tray is None:
        return _as_int(_api()["DefWindowProcW"](hwnd, message, wparam, lparam))
    return tray.handle_message(_as_int(message), _as_int(wparam), _as_int(lparam))


class WindowsTray:
    """The Win32 side of the icon: one hidden window, one `Shell_NotifyIconW` entry and one message loop.

    ``core`` is the platform-neutral :class:`agi_maestro.tray.core.TrayCore`; ``api`` is the Win32 function table, a
    seam a test could fake, and by default the real DLLs loaded by :func:`_api`.
    """

    def __init__(
        self,
        core: tray_core.TrayCore,
        *,
        api: Mapping[str, Any] | None = None,
        monotonic: Callable[[], float] | None = None,
        welcome: tuple[str, str] | None = None,
        on_ready: Callable[[], Any] | None = None,
    ) -> None:
        self._core = core
        self._api: dict[str, Any] = dict(api) if api is not None else _api()
        self._monotonic = monotonic or time.monotonic
        self._welcome = welcome
        self._on_ready = on_ready
        self._added = False
        self._closing = threading.Event()
        self._last_click: float | None = None
        self._hwnd: int = 0
        self._icons: dict[str, int] = {}
        self._commands: dict[int, str] = {}
        self._taskbar_created: int = 0
        self._wndproc: Any = None
        self._poller: threading.Thread | None = None

    # --- the loop -------------------------------------------------------------------------------------------------

    def run(self) -> int:
        """Create the hidden window, add the icon and pump messages until "Quit tray" (ADR 0022 §2)."""
        global _WNDPROC_REF

        api = self._api
        self._taskbar_created = _as_int(api["RegisterWindowMessageW"]("TaskbarCreated"))
        instance = api["GetModuleHandleW"](None)
        self._wndproc = WNDPROC(_window_proc)
        _WNDPROC_REF = self._wndproc
        window_class = WNDCLASSW()
        window_class.lpfnWndProc = self._wndproc
        window_class.hInstance = instance
        window_class.lpszClassName = WINDOW_CLASS
        if not api["RegisterClassW"](ctypes.byref(window_class)):
            raise OSError("RegisterClassW failed: the tray window class could not be registered")
        # A top-level window whose style has no `WS_VISIBLE`: it never shows, it has no taskbar button, and it is not
        # message-only, so the `TaskbarCreated` broadcast Explorer sends after a restart reaches it (ADR 0022 §2).
        self._hwnd = _as_int(api["CreateWindowExW"](
            0, WINDOW_CLASS, WINDOW_CLASS, 0, 0, 0, 0, 0, None, None, instance, None,
        ))
        if not self._hwnd:
            api["UnregisterClassW"](WINDOW_CLASS, instance)
            raise OSError("CreateWindowExW failed: the tray window could not be created")
        _WINDOWS[self._hwnd] = self
        try:
            self._icons = self._build_icons()
            self._core.poll()
            self._add_icon()
            if self._on_ready is not None:
                self._on_ready()
            if not self._added:
                threading.Thread(target=self._offer_again, name="agi-maestro-tray-add", daemon=True).start()
            self._poller = threading.Thread(target=self._core.run, name="agi-maestro-tray-poll", daemon=True)
            self._poller.start()
            message = MSG()
            while True:
                result = _as_int(api["GetMessageW"](ctypes.byref(message), None, 0, 0))
                if result in (0, -1):
                    break
                api["TranslateMessage"](ctypes.byref(message))
                api["DispatchMessageW"](ctypes.byref(message))
        finally:
            self._closing.set()
            self._core.stop()
            self._remove_icon()
            _WINDOWS.pop(self._hwnd, None)
            api["DestroyWindow"](self._hwnd)
            for icon in self._icons.values():
                api["DestroyIcon"](icon)
            self._icons = {}
            api["UnregisterClassW"](WINDOW_CLASS, instance)
        return 0

    def request_quit(self) -> None:
        """End the message loop: the window closes, the icon goes and the process exits (ADR 0022 §2)."""
        if self._hwnd:
            self._api["PostMessageW"](self._hwnd, WM_CLOSE, 0, 0)

    def state_changed(self, _state: tray_core.TrayState) -> None:
        """The polling thread's `on_change`: the window redraws the icon on its own thread."""
        if self._hwnd:
            self._api["PostMessageW"](self._hwnd, WM_TRAY_STATE, 0, 0)

    # --- the messages ---------------------------------------------------------------------------------------------

    def handle_message(self, message: int, wparam: int, lparam: int) -> int:
        """One message of the loop: the icon's mouse events, the menu's choice, a state change and the shell."""
        api = self._api
        if message == WM_TRAY_NOTIFY:
            event = lparam & 0xFFFF
            if event == WM_LBUTTONUP:
                self._handle_left_click()
            elif event in (WM_RBUTTONUP, WM_CONTEXTMENU):
                self._show_menu()
            return 0
        if message == WM_COMMAND:
            action = self._commands.get(wparam & 0xFFFF)
            if action is not None:
                self._core.dispatch(action)
            return 0
        if message == WM_TRAY_STATE:
            self._apply_state()
            return 0
        if self._taskbar_created and message == self._taskbar_created:
            # Explorer restarted: the shell forgot every icon, so the icon is added again.
            self._add_icon()
            return 0
        if message == WM_DESTROY:
            api["PostQuitMessage"](0)
            return 0
        return _as_int(api["DefWindowProcW"](self._hwnd, message, wparam, lparam))

    def _handle_left_click(self) -> None:
        """Open the GUI on a single left click, guarded against double clicks and disabled states (ADR 0026 §8)."""
        open_item = next(
            (item for item in self._core.menu() if item.id == tray_core.ACTION_OPEN_GUI),
            None,
        )
        if open_item is None or not open_item.enabled:
            return
        if self._core.busy:
            return  # the last click is still starting the Engine, and a second one would open a second page
        now = self._monotonic()
        if self._last_click is not None and (now - self._last_click) < CLICK_GUARD_SECONDS:
            return
        self._last_click = now
        self._core.dispatch(tray_core.ACTION_OPEN_GUI)

    def _show_menu(self) -> None:
        """`TrackPopupMenu` at the cursor, then dispatch the chosen action (ADR 0022 §2)."""
        api = self._api
        menu = api["CreatePopupMenu"]()
        if not menu:
            return
        self._commands = {}
        chosen = 0
        try:
            for index, item in enumerate(self._core.menu(), start=1):
                if item.separator:
                    api["AppendMenuW"](menu, MF_SEPARATOR, 0, None)
                    continue
                if item.id:
                    self._commands[index] = item.id
                flags = MF_STRING | (0 if item.enabled else MF_GRAYED)
                # In a menu a single "&" underlines the next letter; the header may hold a folder's name with one.
                api["AppendMenuW"](menu, flags, index, item.label.replace("&", "&&"))
            point = wintypes.POINT()
            api["GetCursorPos"](ctypes.byref(point))
            # The documented workaround: without the foreground window the menu stays open when the owner clicks
            # somewhere else, and the trailing WM_NULL closes it.
            api["SetForegroundWindow"](self._hwnd)
            chosen = _as_int(api["TrackPopupMenu"](
                menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, point.x, point.y, 0, self._hwnd, None,
            ))
            api["PostMessageW"](self._hwnd, WM_NULL, 0, 0)
        finally:
            api["DestroyMenu"](menu)
        action = self._commands.get(chosen)
        if action is not None:
            self._core.dispatch(action)

    # --- the icon -------------------------------------------------------------------------------------------------

    def _notify_data(self, flags: int) -> NOTIFYICONDATAW:
        data = NOTIFYICONDATAW()
        data.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        data.hWnd = self._hwnd
        data.uID = ICON_ID
        data.uFlags = flags
        data.uCallbackMessage = WM_TRAY_NOTIFY
        return data

    def _add_icon(self) -> None:
        """Offer the icon to the shell, and greet the person once it is there.

        The shell can refuse or time out while it is busy, and a call that timed out may have added the icon after all:
        then a second add fails and a change succeeds, so the change is the proof.
        """
        state = self._core.state
        data = self._notify_data(NIF_MESSAGE | NIF_ICON | NIF_TIP)
        data.hIcon = self._icon_for(state.state)
        data.szTip = str(state.tooltip)[:TOOLTIP_LIMIT]
        notify = self._api["Shell_NotifyIconW"]
        self._added = bool(notify(NIM_ADD, ctypes.byref(data)) or notify(NIM_MODIFY, ctypes.byref(data)))
        if self._added and self._welcome is not None:
            (title, body), self._welcome = self._welcome, None
            self.balloon(title, body, info=True)

    def _offer_again(self) -> None:
        """Ask the window to offer the icon again until the shell takes it: nothing else would ever add it."""
        while not self._closing.wait(ADD_RETRY_SECONDS) and not self._added:
            self._api["PostMessageW"](self._hwnd, WM_TRAY_STATE, 0, 0)

    def _apply_state(self) -> None:
        if not self._added:
            self._add_icon()
            return
        state = self._core.state
        data = self._notify_data(NIF_ICON | NIF_TIP)
        data.hIcon = self._icon_for(state.state)
        data.szTip = str(state.tooltip)[:TOOLTIP_LIMIT]
        self._api["Shell_NotifyIconW"](NIM_MODIFY, ctypes.byref(data))

    def _remove_icon(self) -> None:
        if not self._hwnd:
            return
        self._api["Shell_NotifyIconW"](NIM_DELETE, ctypes.byref(self._notify_data(0)))

    def balloon(self, title: str, body: str, *, info: bool = False) -> None:
        """Show a shell balloon: informational (``NIIF_INFO``) or error (``NIIF_ERROR``) (ADR 0022 §2, ADR 0026 §8)."""
        if not self._hwnd:
            return
        data = self._notify_data(NIF_INFO)
        data.szInfoTitle = str(title)[:INFO_TITLE_LIMIT]
        data.szInfo = str(body)[:INFO_LIMIT]
        data.dwInfoFlags = NIIF_INFO if info else NIIF_ERROR
        self._api["Shell_NotifyIconW"](NIM_MODIFY, ctypes.byref(data))

    def _icon_for(self, state: str) -> int:
        return int(self._icons.get(state) or self._icons.get(tray_core.STATE_STOPPED) or 0)

    def _build_icons(self) -> dict[str, int]:
        """The three icons, drawn once: green, grey and amber (starting and stopping share the amber one)."""
        icons: dict[str, int] = {}
        by_color: dict[tuple[int, int, int], int] = {}
        for state, rgb in ICON_COLORS.items():
            if rgb not in by_color:
                by_color[rgb] = self._make_icon(rgb)
            icons[state] = by_color[rgb]
        return icons

    def _make_icon(self, rgb: tuple[int, int, int]) -> int:
        """One `HICON` from a generated DIB: `CreateDIBSection`, `CreateBitmap` for the mask, `CreateIconIndirect`."""
        api = self._api
        header = BITMAPINFOHEADER()
        header.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        header.biWidth = ICON_SIZE
        header.biHeight = -ICON_SIZE  # top-down: the first row of the buffer is the top row of the icon
        header.biPlanes = 1
        header.biBitCount = 32
        header.biCompression = BI_RGB
        info = BITMAPINFO()
        info.bmiHeader = header
        bits = ctypes.c_void_p()
        color = api["CreateDIBSection"](None, ctypes.byref(info), DIB_RGB_COLORS, ctypes.byref(bits), None, 0)
        if not color:
            raise OSError("CreateDIBSection failed: the icon bitmap could not be created")
        icon = 0
        try:
            pixels = mark_pixels(rgb)
            ctypes.memmove(bits, pixels, len(pixels))
            mask = api["CreateBitmap"](ICON_SIZE, ICON_SIZE, 1, 1, mask_bytes())
            if not mask:
                raise OSError("CreateBitmap failed: the icon mask could not be created")
            try:
                icon_info = ICONINFO()
                icon_info.fIcon = True
                icon_info.hbmMask = mask
                icon_info.hbmColor = color
                icon = api["CreateIconIndirect"](ctypes.byref(icon_info))
            finally:
                api["DeleteObject"](mask)
        finally:
            api["DeleteObject"](color)
        if not icon:
            raise OSError("CreateIconIndirect failed: the icon could not be created")
        return _as_int(icon)
