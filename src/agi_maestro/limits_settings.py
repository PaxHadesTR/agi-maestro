"""The ``[limits]`` table of ``config.toml``: the time limits of the long model calls (ADR 0025 §2).

Three time limits used to be constants nobody could change: the seconds one primary audit pass may run
(``primary_lenses.PRIMARY_LENS_TIMEOUT_SECONDS``), one verification (``agy_adapter.VERIFICATION_TIMEOUT_SECONDS``) and
one repair attempt (``repair.REPAIR_TIMEOUT_SECONDS``). A large repository whose audit keeps stopping at the limit had
no answer but a new build. Each is a setting here now, so the owner can widen it, and so the program can tune it from
its own results (:mod:`agi_maestro.upkeep.learned`).

- **Strict, like ``[repair]`` and ``[benchmark]``.** An unknown key, a value that is not a whole number and a value
  outside :data:`MIN_SECONDS`..:data:`MAX_SECONDS` (60 seconds to 4 hours) are refused with a ``ValueError`` naming the
  key, so a typo never silently leaves a limit at its default.
- **The default is the code's own constant.** :data:`DEFAULT_SECONDS` repeats the three numbers instead of importing
  the modules that own them: ``agi_maestro.repair`` costs about half a second to import, and this table is read on
  every configuration load (``paths.load_config`` lays the learned values under the file through
  ``upkeep.learned``, which is built from this table). ``tests/test_upkeep_tuning.py`` fails when one of the three
  constants moves, so the repetition cannot drift.
- **Reading never raises.** :func:`limit_seconds` answers the file's value, or the learned one, or the code's own
  constant; a table that cannot be read is the default, because a broken setting must not stop the audit that is
  about to run.
"""

from __future__ import annotations

from typing import Any, Mapping

from agi_maestro import paths

AUDIT_PASS = "audit_pass_seconds"
VERIFICATION = "verification_seconds"
REPAIR_CYCLE = "repair_cycle_seconds"
# The keys of the table, in the order the Settings screen shows them.
KEYS: tuple[str, ...] = (AUDIT_PASS, VERIFICATION, REPAIR_CYCLE)

MIN_SECONDS = 60
MAX_SECONDS = 4 * 3600

# The code's own constant per key: the value the program uses when nothing sets the setting.
DEFAULT_SECONDS: dict[str, int] = {
    AUDIT_PASS: 900,       # primary_lenses.PRIMARY_LENS_TIMEOUT_SECONDS
    VERIFICATION: 1800,    # agy_adapter.VERIFICATION_TIMEOUT_SECONDS
    REPAIR_CYCLE: 1800,    # repair.REPAIR_TIMEOUT_SECONDS
}


class LimitsConfigError(ValueError):
    """``[limits]`` names an unknown key, or a value that is not a whole number of seconds in range."""


def default_seconds(key: str) -> int:
    """The code's own constant for one limit, in seconds; an unknown key raises ``KeyError``."""
    return int(DEFAULT_SECONDS[str(key)])


def limits_from_config(config: Mapping[str, Any] | None = None) -> dict[str, int]:
    """``[limits]``: every limit the table sets, validated. A key it does not set is not in the answer.

    The answer holds only what the file sets, so a reader can tell "the owner chose 1200" from "nothing chose 900":
    :func:`limit_seconds` is the reader that answers the effective value.
    """
    node = config.get("limits") if isinstance(config, Mapping) else None
    if node is None:
        return {}
    if not isinstance(node, Mapping):
        raise LimitsConfigError(f"[limits] must be a table of settings, not {type(node).__name__}.")
    unknown = sorted(str(key) for key in node if str(key) not in KEYS)
    if unknown:
        raise LimitsConfigError(
            f"[limits] has an unknown key: {', '.join(unknown)}; known keys: {', '.join(KEYS)}."
        )
    settings: dict[str, int] = {}
    for key in KEYS:
        if key not in node:
            continue
        raw = node[key]
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise LimitsConfigError(f"[limits] {key} must be a whole number of seconds, not {raw!r}.")
        if raw < MIN_SECONDS or raw > MAX_SECONDS:
            raise LimitsConfigError(
                f"[limits] {key} must be {MIN_SECONDS}..{MAX_SECONDS} seconds, not {raw!r}."
            )
        settings[key] = int(raw)
    return settings


def limit_seconds(key: str, config: Mapping[str, Any] | None = None) -> int:
    """One limit in seconds: ``[limits]`` from ``config`` (read here when it is ``None``), else the code's constant.

    Never raises for a broken configuration: a file that cannot be read and a ``[limits]`` table the program refuses
    both answer the code's own constant. Such a table is refused by the Settings screen and by ``config.set`` long
    before an audit reads it; refusing the read as well would turn a typo into a failed run. A key this module does not
    know is a programming error and raises ``KeyError``.
    """
    name = str(key)
    default = default_seconds(name)
    try:
        loaded = config if config is not None else paths.load_config()
        return limits_from_config(loaded).get(name) or default
    except (OSError, ValueError):
        return default


__all__ = [
    "AUDIT_PASS",
    "DEFAULT_SECONDS",
    "KEYS",
    "MAX_SECONDS",
    "MIN_SECONDS",
    "REPAIR_CYCLE",
    "VERIFICATION",
    "LimitsConfigError",
    "default_seconds",
    "limit_seconds",
    "limits_from_config",
]
