"""The ``[backends.<name>]`` tables of config.toml: each backend's own settings (ADR 0004).

A backend declares the keys it accepts in its ``SETTINGS`` class attribute (config key -> (init keyword, type)), so a
key its ``__init__`` does not take cannot be configured. Unknown names, unknown keys and wrong values are errors, like
``[policy]``: a typo must not silently leave a runaway guard at its default.
"""

from __future__ import annotations

import math
from typing import Any, Mapping


def backend_settings(config: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Read ``[backends]``: ``{backend name: {init keyword: value}}``, empty when the table is absent."""
    table = (config or {}).get("backends", {})
    if not isinstance(table, Mapping):
        raise ValueError("[backends] must be a table.")
    known = _known_settings()
    unknown = set(table) - set(known)
    if unknown:
        raise ValueError(f"Unknown [backends] names: {sorted(unknown)}.")
    settings: dict[str, dict[str, Any]] = {}
    for name, values in table.items():
        if not isinstance(values, Mapping):
            raise ValueError(f"[backends.{name}] must be a table.")
        declared = known[name]
        unknown_keys = set(values) - set(declared)
        if unknown_keys:
            raise ValueError(f"Unknown [backends.{name}] keys: {sorted(unknown_keys)}.")
        settings[name] = {
            keyword: _value(f"backends.{name}.{key}", values[key], kind)
            for key, (keyword, kind) in declared.items()
            if key in values
        }
    return settings


def declared_settings() -> dict[str, Mapping[str, tuple[str, type]]]:
    """What each backend class declares: ``{backend name: {config key: (init keyword, type)}}``.

    The Settings screen builds its ``[backends.<name>]`` schema from this, so a key a backend adds appears
    there without a second list to keep in step.
    """
    return _known_settings()


def _known_settings() -> dict[str, Mapping[str, tuple[str, type]]]:
    """What each backend class declares (imported here: the registry imports this module)."""
    from agi_maestro.backends.registry import _BACKEND_TYPES

    return {backend_type.name: backend_type.SETTINGS for backend_type in _BACKEND_TYPES}


def _value(key: str, raw: Any, kind: type) -> Any:
    """One setting as its declared type. ``SETTINGS`` declares ints (a count or a timeout) and floats (a price)."""
    if kind is int:
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise ValueError(f"{key} must be an integer, not {raw!r}.")
        if raw <= 0:
            raise ValueError(f"{key} must be positive, not {raw!r}.")
        return raw
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"{key} must be a number, not {raw!r}.")
    if not math.isfinite(raw):
        raise ValueError(f"{key} must be a finite number, not {raw!r}.")
    if raw < 0:
        raise ValueError(f"{key} must not be negative, not {raw!r}.")
    return float(raw)
