"""The ``[backends.<name>]`` tables of config.toml set each backend's own settings (ADR 0004).

Constructing a backend starts no CLI, so these tests lift only the guard that keeps the suite away from real CLIs.
"""

from __future__ import annotations

from typing import Any

import pytest

from agi_maestro import paths
from agi_maestro.backends import vibe
from agi_maestro.backends.codex import CodexBackend
from agi_maestro.backends.registry import backend_by_name, default_backends
from agi_maestro.backends.settings import backend_settings
from agi_maestro.backends.vibe import VibeBackend


def _built(config: dict[str, Any]) -> dict[str, Any]:
    """Every backend, built from this config (constructing one starts no CLI)."""
    return {backend.name: backend for backend in default_backends(config=config)}


def test_an_absent_table_keeps_todays_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    assert backend_settings({}) == {}
    backend = _built({})["vibe"]
    assert isinstance(backend, VibeBackend)
    assert backend._max_turns == vibe.DEFAULT_MAX_TURNS
    assert backend._max_price_usd == vibe.DEFAULT_MAX_PRICE_USD
    assert backend._default_timeout_seconds == vibe.DEFAULT_TIMEOUT_SECONDS


def test_an_empty_backend_table_keeps_the_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    assert backend_settings({"backends": {"vibe": {}}}) == {"vibe": {}}
    assert _built({"backends": {"vibe": {}}})["vibe"]._max_turns == vibe.DEFAULT_MAX_TURNS


def test_a_valid_vibe_table_reaches_the_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    config = {"backends": {"vibe": {"max_turns": 40, "max_price_usd": 2.5, "timeout_seconds": 120}}}
    assert backend_settings(config) == {
        "vibe": {"max_turns": 40, "max_price_usd": 2.5, "default_timeout_seconds": 120}
    }
    backend = _built(config)["vibe"]
    assert isinstance(backend, VibeBackend)
    assert backend._max_turns == 40
    assert backend._max_price_usd == 2.5
    assert backend._default_timeout_seconds == 120


def test_an_int_is_accepted_where_a_float_is_expected() -> None:
    settings = backend_settings({"backends": {"vibe": {"max_price_usd": 5}}})
    assert settings == {"vibe": {"max_price_usd": 5.0}}
    assert isinstance(settings["vibe"]["max_price_usd"], float)


def test_the_codex_timeout_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    backend = backend_by_name("codex", config={"backends": {"codex": {"timeout_seconds": 90}}})
    assert isinstance(backend, CodexBackend)
    assert backend.timeout_seconds == 90


def test_default_backends_builds_every_backend_with_its_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    built = _built({"backends": {"vibe": {"max_turns": 7}}})
    assert list(built) == ["agy", "vibe", "codex", "ollama", "claude"]
    assert built["vibe"]._max_turns == 7
    assert built["codex"].timeout_seconds == 600  # untouched: the table names only vibe


def test_default_backends_reads_config_toml_when_no_config_is_passed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    monkeypatch.setattr(paths, "load_config", lambda: {"backends": {"vibe": {"max_turns": 11}}})
    built = {backend.name: backend for backend in default_backends()}
    assert built["vibe"]._max_turns == 11


def test_the_skip_guard_comes_before_any_config() -> None:
    # conftest sets AGI_MAESTRO_SKIP_BACKENDS=1: the malformed table is never read, so nothing raises.
    assert default_backends(config={"backends": {"nobody": {"max_turns": 1}}}) == []
    assert backend_by_name("vibe", config={"backends": {"nobody": {}}}) is None


def test_an_unknown_backend_name_raises() -> None:
    with pytest.raises(ValueError, match="nobody"):
        backend_settings({"backends": {"nobody": {"max_turns": 5}}})


def test_an_unknown_key_raises() -> None:
    with pytest.raises(ValueError, match="max_turn"):
        backend_settings({"backends": {"vibe": {"max_turn": 5}}})


def test_a_key_of_a_backend_without_settings_raises() -> None:
    with pytest.raises(ValueError, match="timeout_seconds"):
        backend_settings({"backends": {"claude": {"timeout_seconds": 10}}})


def test_a_wrong_type_raises() -> None:
    with pytest.raises(ValueError, match="max_turns"):
        backend_settings({"backends": {"vibe": {"max_turns": "150"}}})
    with pytest.raises(ValueError, match="max_price_usd"):
        backend_settings({"backends": {"vibe": {"max_price_usd": "5.0"}}})


def test_a_bool_is_not_an_int() -> None:
    with pytest.raises(ValueError, match="max_turns"):
        backend_settings({"backends": {"vibe": {"max_turns": True}}})


def test_zero_turns_raise() -> None:
    with pytest.raises(ValueError, match="max_turns"):
        backend_settings({"backends": {"vibe": {"max_turns": 0}}})


def test_a_non_positive_timeout_raises() -> None:
    with pytest.raises(ValueError, match="timeout_seconds"):
        backend_settings({"backends": {"vibe": {"timeout_seconds": 0}}})
    with pytest.raises(ValueError, match="timeout_seconds"):
        backend_settings({"backends": {"vibe": {"timeout_seconds": -5}}})


def test_a_negative_price_raises() -> None:
    with pytest.raises(ValueError, match="max_price_usd"):
        backend_settings({"backends": {"vibe": {"max_price_usd": -1.0}}})


def test_the_backends_table_must_be_a_table() -> None:
    with pytest.raises(ValueError, match="backends"):
        backend_settings({"backends": []})


def test_default_backends_rejects_a_malformed_table(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGI_MAESTRO_SKIP_BACKENDS", raising=False)
    with pytest.raises(ValueError, match="max_turns"):
        default_backends(config={"backends": {"vibe": {"max_turns": 0}}})


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_a_price_that_is_not_finite_raises(value: float) -> None:
    # TOML allows nan and inf; neither is a usable guard.
    with pytest.raises(ValueError, match="max_price_usd"):
        backend_settings({"backends": {"vibe": {"max_price_usd": value}}})
