"""The ``[repair]`` table of config.toml: the repair loop's limits (ADR 0012 §1, §3, §7; ADR 0014 §3).

Unknown keys, wrong types and out-of-range numbers are errors, like ``[policy]`` and ``[backends]``: a typo must not
silently leave a limit at its default. ``max_changed_files`` and ``max_diff_lines`` are the diff policy before commit,
``max_attempts`` bounds the repair loop (and the E3 repro phase) per candidate model, ``repro_max_candidates`` bounds
how many ranked candidates the E3 repro phase tries (default 2, valid range 1–5), and ``escalate`` decides what happens
when every regular candidate gave up (ADR 0012 §7): ``"never"``, ``"ask"`` (the default) or ``"auto"``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from agi_maestro import paths

DEFAULT_MAX_ATTEMPTS = 2
DEFAULT_MAX_CHANGED_FILES = 5
DEFAULT_MAX_DIFF_LINES = 400
DEFAULT_ESCALATE = "ask"
DEFAULT_REPRO_MAX_CANDIDATES = 2
MIN_REPRO_MAX_CANDIDATES = 1
MAX_REPRO_MAX_CANDIDATES = 5
ESCALATE_MODES = ("ask", "auto", "never")

_KEYS = ("max_attempts", "max_changed_files", "max_diff_lines", "escalate", "repro_max_candidates")


class RepairConfigError(ValueError):
    """The [repair] table of config.toml is malformed."""


@dataclass(frozen=True)
class RepairSettings:
    """The ``[repair]`` table of config.toml. Unknown keys are an error, like ``[policy]``."""

    max_attempts: int = DEFAULT_MAX_ATTEMPTS
    max_changed_files: int = DEFAULT_MAX_CHANGED_FILES
    max_diff_lines: int = DEFAULT_MAX_DIFF_LINES
    escalate: str = DEFAULT_ESCALATE
    repro_max_candidates: int = DEFAULT_REPRO_MAX_CANDIDATES

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> "RepairSettings":
        """Read ``[repair]``. Unknown keys are an error, so a typo cannot silently widen a limit."""
        table = (config or {}).get("repair", {})
        if not isinstance(table, Mapping):
            raise RepairConfigError("[repair] must be a table.")
        unknown = set(table) - set(_KEYS)
        if unknown:
            raise RepairConfigError(f"Unknown [repair] keys: {sorted(unknown)}.")
        escalate = str(table.get("escalate", DEFAULT_ESCALATE)).strip().lower()
        if escalate not in ESCALATE_MODES:
            raise RepairConfigError(f"repair.escalate must be one of {list(ESCALATE_MODES)}, not {escalate!r}.")
        return cls(
            max_attempts=_positive_int(table, "max_attempts", DEFAULT_MAX_ATTEMPTS),
            max_changed_files=_positive_int(table, "max_changed_files", DEFAULT_MAX_CHANGED_FILES),
            max_diff_lines=_positive_int(table, "max_diff_lines", DEFAULT_MAX_DIFF_LINES),
            escalate=escalate,
            repro_max_candidates=_bounded_int(
                table,
                "repro_max_candidates",
                DEFAULT_REPRO_MAX_CANDIDATES,
                MIN_REPRO_MAX_CANDIDATES,
                MAX_REPRO_MAX_CANDIDATES,
            ),
        )


def _positive_int(table: Mapping[str, Any], key: str, default: int) -> int:
    raw = table.get(key, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise RepairConfigError(f"repair.{key} must be an integer, not {raw!r}.")
    if raw <= 0:
        raise RepairConfigError(f"repair.{key} must be positive, not {raw!r}.")
    return raw


def _bounded_int(table: Mapping[str, Any], key: str, default: int, minimum: int, maximum: int) -> int:
    raw = table.get(key, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise RepairConfigError(f"repair.{key} must be an integer, not {raw!r}.")
    if raw < minimum or raw > maximum:
        raise RepairConfigError(f"repair.{key} must be between {minimum} and {maximum}, not {raw!r}.")
    return raw


def repair_settings(config: Mapping[str, Any] | None = None) -> RepairSettings:
    """The ``[repair]`` table of config.toml; the file is read only when the caller passes no config."""
    return RepairSettings.from_config(paths.load_config() if config is None else config)
