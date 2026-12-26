"""A windowless Engine starts its console children without a window (ADR 0015 §9)."""

from __future__ import annotations

import subprocess
from typing import Any

import pytest

from agi_maestro import osplatform

NO_WINDOW = 0x08000000
NEW_CONSOLE = 0x00000010
DETACHED = 0x00000008


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (0, NO_WINDOW),
        (0x00000200, 0x00000200 | NO_WINDOW),
        (NO_WINDOW, NO_WINDOW),
        (NEW_CONSOLE, NEW_CONSOLE),
        (DETACHED, DETACHED),
        (DETACHED | 0x00000200, DETACHED | 0x00000200),
    ],
)
def test_windowless_creationflags(given: int, expected: int) -> None:
    assert osplatform.windowless_creationflags(given) == expected


@pytest.fixture
def popen_init(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Replace Popen.__init__ with a recorder; monkeypatch restores the real one after the test."""
    calls: list[dict[str, Any]] = []

    def recorder(self: Any, *args: Any, **kwargs: Any) -> None:
        calls.append(kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", recorder)
    return calls


def test_a_windowless_process_hides_every_child_console(
    monkeypatch: pytest.MonkeyPatch, popen_init: list[dict[str, Any]]
) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "_has_console", lambda: False)

    assert osplatform.hide_child_consoles_when_windowless() is True
    assert osplatform.hide_child_consoles_when_windowless() is True  # idempotent: not wrapped twice
    subprocess.Popen.__init__(object(), ["git", "--version"])  # type: ignore[arg-type]
    subprocess.Popen.__init__(object(), ["git"], creationflags=0x00000200)  # type: ignore[arg-type]
    subprocess.Popen.__init__(object(), ["x"], creationflags=NEW_CONSOLE)  # type: ignore[arg-type]

    assert [call["creationflags"] for call in popen_init] == [NO_WINDOW, 0x00000200 | NO_WINDOW, NEW_CONSOLE]


def test_creationflags_passed_by_position_are_changed_not_duplicated(
    monkeypatch: pytest.MonkeyPatch, popen_init: list[dict[str, Any]]
) -> None:
    positional: list[tuple[Any, ...]] = []

    def recorder(self: Any, *args: Any, **kwargs: Any) -> None:
        positional.append(args)
        popen_init.append(kwargs)

    monkeypatch.setattr(subprocess.Popen, "__init__", recorder)
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    monkeypatch.setattr(osplatform, "_has_console", lambda: False)
    assert osplatform.hide_child_consoles_when_windowless() is True

    args = (["git"], -1, None, None, None, None, None, True, False, None, None, None, None, 0x00000200)
    subprocess.Popen.__init__(object(), *args)  # type: ignore[arg-type]

    assert positional[0][13] == 0x00000200 | NO_WINDOW and "creationflags" not in popen_init[0]
    assert len(positional[0]) == len(args)


def test_the_creationflags_index_matches_popen() -> None:
    import inspect

    names = list(inspect.signature(subprocess.Popen.__init__).parameters)[1:]  # without self
    assert names.index("creationflags") == osplatform._POPEN_CREATIONFLAGS_INDEX


@pytest.mark.parametrize(("windows", "console"), [(True, True), (False, False)])
def test_a_process_with_a_console_or_off_windows_is_left_alone(
    monkeypatch: pytest.MonkeyPatch, popen_init: list[dict[str, Any]], windows: bool, console: bool
) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", windows)
    monkeypatch.setattr(osplatform, "_has_console", lambda: console)

    assert osplatform.hide_child_consoles_when_windowless() is False
    subprocess.Popen.__init__(object(), ["git"])  # type: ignore[arg-type]
    assert popen_init == [{}]
