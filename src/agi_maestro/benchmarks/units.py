"""The units a benchmark declares, and the conversions the parsers and the statistics share (ADR 0017 §3).

A metric is measured in one of :data:`UNITS`. The four time units convert into each other; every other unit stands
alone, so a ``B`` metric's budget must be expressed in ``B``. The floor a regression must also exceed is 1 ms for a
time metric and zero otherwise, expressed in the declared unit.
"""

from __future__ import annotations

TIME_UNITS: tuple[str, ...] = ("ns", "us", "ms", "s")
OTHER_UNITS: tuple[str, ...] = ("ops/s", "B", "KB", "MB", "count")
UNITS: tuple[str, ...] = TIME_UNITS + OTHER_UNITS

# How many of each unit one second is: the one table the conversions read.
TIME_FACTORS: dict[str, float] = {"ns": 1e9, "us": 1e6, "ms": 1e3, "s": 1.0}

# The floor a regression must also exceed, in seconds (ADR 0017 §3, rule 3).
FLOOR_SECONDS = 0.001


def is_time(unit: str) -> bool:
    """Whether a unit measures time, and therefore converts into the other time units."""
    return str(unit) in TIME_FACTORS


def same_kind(unit: str, other: str) -> bool:
    """Whether two units are of the same kind: any two time units, or the very same other unit."""
    if is_time(unit) and is_time(other):
        return True
    return str(unit) == str(other)


def convert(value: float, from_unit: str, to_unit: str) -> float:
    """``value`` expressed in ``to_unit``, converting between time units only.

    Raises :class:`ValueError` when the two units are not both time units and are not the same unit: the program never
    guesses what a ``KB`` is next to a ``B``.
    """
    if str(from_unit) == str(to_unit):
        return float(value)
    if is_time(from_unit) and is_time(to_unit):
        return float(value) * TIME_FACTORS[str(to_unit)] / TIME_FACTORS[str(from_unit)]
    raise ValueError(f"{from_unit!r} cannot be converted to {to_unit!r}")


def from_seconds(value: float, unit: str) -> float:
    """A number of seconds expressed in ``unit``; a non-time unit is refused."""
    factor = TIME_FACTORS.get(str(unit))
    if factor is None:
        raise ValueError(f"the value is in seconds, and {unit!r} is not a time unit")
    return float(value) * factor


def floor_for(unit: str) -> float:
    """The regression floor in ``unit``: 1 ms for a time metric, zero otherwise."""
    if not is_time(unit):
        return 0.0
    return from_seconds(FLOOR_SECONDS, unit)


__all__ = [
    "FLOOR_SECONDS",
    "OTHER_UNITS",
    "TIME_FACTORS",
    "TIME_UNITS",
    "UNITS",
    "convert",
    "floor_for",
    "from_seconds",
    "is_time",
    "same_kind",
]
