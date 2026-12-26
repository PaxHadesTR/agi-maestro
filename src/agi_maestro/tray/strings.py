"""The tray icon's strings, in English and Turkish (ADR 0022 §5).

The catalog has the shape the GUI's has (ADR 0018 §5): one key set, one file per language, and a test that the two
key sets and their placeholders match. The language is the one the GUI and the CLI already use when there is one;
neither stores one today (the GUI keeps its choice in the browser's `localStorage`, the CLI has none), so the Windows
UI language decides, and Turkish is the primary language id `0x1F`.
"""

from __future__ import annotations

from typing import Any, Mapping

LANGUAGES: tuple[str, ...] = ("en", "tr")
DEFAULT_LANGUAGE = "en"
# The primary language id of Turkish in a Windows LANGID (`GetUserDefaultUILanguage`): the low ten bits.
LANG_TURKISH = 0x1F
LANGID_PRIMARY_MASK = 0x3FF

STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "app.name": "AGI Maestro",
        "menu.open_gui": "Open GUI",
        "menu.start_engine": "Start Engine",
        "menu.stop_engine": "Stop Engine",
        "menu.restart_engine": "Restart Engine",
        "menu.quit": "Quit tray",
        "state.running": "running",
        "state.starting": "starting",
        "state.stopping": "stopping",
        "state.stopped": "stopped",
        "tooltip.line": "{app} — {engine} · {gui}",
        "tooltip.engine": "Engine: {state}",
        "tooltip.pid": " (pid {pid})",
        "tooltip.gui_up": "GUI: up on {host}",
        "tooltip.gui_down": "GUI: down",
        "notify.failed_title": "AGI Maestro: the action failed",
        "notify.first_run_title": "AGI Maestro is running",
        "notify.first_run_body": "Click this icon to open the GUI. Right-click it to stop or start the Engine.",
    },
    "tr": {
        "app.name": "AGI Maestro",
        "menu.open_gui": "Arayüzü aç",
        "menu.start_engine": "Motoru başlat",
        "menu.stop_engine": "Motoru durdur",
        "menu.restart_engine": "Motoru yeniden başlat",
        "menu.quit": "Tepsi simgesini kapat",
        "state.running": "çalışıyor",
        "state.starting": "başlıyor",
        "state.stopping": "duruyor",
        "state.stopped": "durdu",
        "tooltip.line": "{app} — {engine} · {gui}",
        "tooltip.engine": "Motor: {state}",
        "tooltip.pid": " (pid {pid})",
        "tooltip.gui_up": "Arayüz: {host} üzerinde açık",
        "tooltip.gui_down": "Arayüz: kapalı",
        "notify.failed_title": "AGI Maestro: işlem başarısız",
        "notify.first_run_title": "AGI Maestro çalışıyor",
        "notify.first_run_body": "Arayüzü açmak için bu simgeye tıklayın. Motoru durdurmak veya başlatmak için sağ tıklayın.",
    },
}


def normalize_language(value: Any) -> str | None:
    """A language tag as one of :data:`LANGUAGES`: ``tr``, ``tr-TR`` and ``TR`` all answer ``tr``; else ``None``."""
    text = str(value or "").strip().lower().replace("_", "-")
    if not text:
        return None
    primary = text.split("-", 1)[0]
    return primary if primary in LANGUAGES else None


def language_from_ui_id(ui_language: Any) -> str:
    """The language a Windows LANGID names: Turkish for the primary id ``0x1F``, English for everything else."""
    if ui_language is None:
        return DEFAULT_LANGUAGE
    try:
        value = int(ui_language)
    except (TypeError, ValueError):
        return DEFAULT_LANGUAGE
    return "tr" if (value & LANGID_PRIMARY_MASK) == LANG_TURKISH else DEFAULT_LANGUAGE


def language_preference() -> str | None:
    """The language the GUI and the CLI already use, when there is one (ADR 0022 §5).

    The GUI keeps its choice in the browser's ``localStorage`` and the CLI has none, so there is no stored preference
    today: this answers ``None`` and :func:`resolve_language` falls back to the Windows UI language. A preference that
    appears later is honoured here, and the icon needs no other change.
    """
    return None


def resolve_language(preference: Any = None, ui_language: Any = None) -> str:
    """The tray's language: the stored preference when there is one, else the Windows UI language."""
    return normalize_language(preference) or language_from_ui_id(ui_language)


def catalog(language: Any) -> Mapping[str, str]:
    """The strings of one language; an unknown language answers the default catalog, never an empty one."""
    return STRINGS[normalize_language(language) or DEFAULT_LANGUAGE]


def text(language: Any, key: str, **values: Any) -> str:
    """One string, formatted with ``values``; a missing key answers the key itself, so a gap is visible, not fatal."""
    template = catalog(language).get(key, key)
    try:
        return template.format(**values)
    except (KeyError, IndexError, ValueError):
        return template
