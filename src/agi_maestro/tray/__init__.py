"""The notification-area icon (ADR 0022).

- :mod:`agi_maestro.tray.core` is platform-neutral: the state machine, the menu model and the action dispatch, all
  testable with fakes.
- :mod:`agi_maestro.tray.strings` holds the English and Turkish strings.
- :mod:`agi_maestro.tray.windows` is the Win32 backend, `ctypes` only. Linux and macOS have none: `agimaestro tray`
  refuses there and installs nothing, because AppIndicator/D-Bus and AppKit are out of a zero-dependency package's
  reach.

`windows` is not imported here: the module loads the Win32 DLLs only when a tray is actually created, and the CLI
imports it on Windows alone.
"""

from agi_maestro.tray import core, launch, strings

__all__ = ["core", "launch", "strings"]
