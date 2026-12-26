"""ADR 0018 gate: the two criteria the live browser gate found and no other test names directly.

- The text colours of the design tokens meet WCAG AA (4.5:1) on the surfaces they are used on, in both themes:
  the muted text on the page, the surface and the subtle background, and the accent text on its own background.
- The language switch's accessible names start with the visible text ("TR", "EN"), so the label-in-name rule holds.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

UI = Path(__file__).resolve().parents[1] / "src" / "agi_maestro" / "ui"
TOKENS = UI / "styles" / "tokens.css"


def _blocks(css: str) -> list[str]:
    """The declaration blocks that define colour tokens: the light `:root` and each dark override."""
    return [match.group(1) for match in re.finditer(r"\{([^{}]*--text-muted[^{}]*)\}", css)]


def _token(block: str, name: str) -> str:
    match = re.search(rf"{re.escape(name)}\s*:\s*(#[0-9a-fA-F]{{6}})\s*;", block)
    assert match, f"{name} is not a #rrggbb colour in a token block"
    return match.group(1)


def _luminance(hex_colour: str) -> float:
    channels = []
    for index in (1, 3, 5):
        value = int(hex_colour[index:index + 2], 16) / 255
        channels.append(value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4)
    red, green, blue = channels
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(first: str, second: str) -> float:
    lighter, darker = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def test_every_theme_block_is_found() -> None:
    # The light theme, the dark theme of the system preference and the explicit dark theme.
    assert len(_blocks(TOKENS.read_text(encoding="utf-8"))) >= 3


@pytest.mark.parametrize("background", ["--bg-page", "--bg-surface", "--bg-subtle"])
def test_muted_text_meets_aa_on_every_surface(background: str) -> None:
    for block in _blocks(TOKENS.read_text(encoding="utf-8")):
        ratio = _contrast(_token(block, "--text-muted"), _token(block, background))
        assert ratio >= 4.5, f"--text-muted on {background}: {ratio:.2f}:1"


def test_accent_text_meets_aa_on_its_background() -> None:
    for block in _blocks(TOKENS.read_text(encoding="utf-8")):
        ratio = _contrast(_token(block, "--accent"), _token(block, "--accent-bg"))
        assert ratio >= 4.5, f"--accent on --accent-bg: {ratio:.2f}:1"


@pytest.mark.parametrize("language", ["tr", "en"])
def test_the_language_switch_names_start_with_the_visible_text(language: str) -> None:
    catalog = json.loads((UI / "i18n" / f"{language}.json").read_text(encoding="utf-8"))

    assert catalog["lang.switchToTr"].startswith("TR")
    assert catalog["lang.switchToEn"].startswith("EN")
