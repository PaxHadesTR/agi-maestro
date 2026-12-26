"""The ``[benchmark]`` section of ``config.toml`` (ADR 0017 §3).

One setting: ``lock_wait_seconds``, how long a job that needs the measurement lock waits for the other running jobs to
finish before it releases the lock and parks ``WAITING``. It defaults to :data:`DEFAULT_LOCK_WAIT_SECONDS` and is
validated like every other section: a value outside :data:`MIN_LOCK_WAIT_SECONDS`..:data:`MAX_LOCK_WAIT_SECONDS`, a
value that is not an integer, and a key the section does not have are all refused with a ``ValueError`` naming the key.
A typo must never silently fall back to the default, exactly as ``[retention]`` refuses one.
"""

from __future__ import annotations

from typing import Any, Mapping

DEFAULT_LOCK_WAIT_SECONDS = 600
MIN_LOCK_WAIT_SECONDS = 30
MAX_LOCK_WAIT_SECONDS = 3600

BENCHMARK_DEFAULTS: dict[str, int] = {"lock_wait_seconds": DEFAULT_LOCK_WAIT_SECONDS}


def _section(config: Mapping[str, Any] | None, name: str) -> Mapping[str, Any]:
    """One ``[section]`` of the configuration, or ``{}`` when it is missing; a non-table is refused."""
    loaded = config if config is not None else {}
    node = loaded.get(name) if isinstance(loaded, Mapping) else None
    if node is None:
        return {}
    if not isinstance(node, Mapping):
        raise ValueError(f"[{name}] must be a table of settings, not {type(node).__name__}.")
    return node


def benchmark_settings(config: Mapping[str, Any] | None = None) -> dict[str, int]:
    """``[benchmark]``: every setting, validated; a key the section does not have is refused."""
    node = _section(config, "benchmark")
    unknown = sorted(str(key) for key in node if str(key) not in BENCHMARK_DEFAULTS)
    if unknown:
        raise ValueError(
            f"[benchmark] has an unknown key: {', '.join(unknown)}; "
            f"known keys: {', '.join(sorted(BENCHMARK_DEFAULTS))}."
        )
    settings: dict[str, int] = {}
    for key, default in BENCHMARK_DEFAULTS.items():
        raw = node.get(key, default)
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise ValueError(f"[benchmark] {key} must be an integer, not {raw!r}.")
        if raw < MIN_LOCK_WAIT_SECONDS or raw > MAX_LOCK_WAIT_SECONDS:
            raise ValueError(
                f"[benchmark] {key} must be {MIN_LOCK_WAIT_SECONDS}..{MAX_LOCK_WAIT_SECONDS}, not {raw!r}."
            )
        settings[key] = int(raw)
    return settings


def lock_wait_seconds(config: Mapping[str, Any] | None = None) -> int:
    """``[benchmark] lock_wait_seconds``, validated."""
    return benchmark_settings(config)["lock_wait_seconds"]


__all__ = [
    "BENCHMARK_DEFAULTS",
    "DEFAULT_LOCK_WAIT_SECONDS",
    "MAX_LOCK_WAIT_SECONDS",
    "MIN_LOCK_WAIT_SECONDS",
    "benchmark_settings",
    "lock_wait_seconds",
]
