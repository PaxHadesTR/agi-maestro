"""Cron expressions for the Engine's schedules (ADR 0015 §4).

The standard five fields — minute, hour, day of month, month, day of week — with ``*``, lists, ranges and steps, and
the English names of the months and the days (``jan``-``dec``, ``sun``-``sat``). Both ``0`` and ``7`` mean Sunday.
The classic rule for the two day fields applies: when both are restricted, a day matches when *either* matches; when
only one is restricted, that one decides.

Everything is local time. :func:`next_after` walks the wall clock and resolves each candidate through the zone of the
datetime it is given (or the system's zone for a naive one), so a time that does not exist on a spring-forward day is
skipped and an ambiguous time on a fall-back day runs once, at its first occurrence. The system's zone is read through
``astimezone()`` with no argument; :data:`LOCAL_ZONE` lets a test inject a fixed zone instead, so the gap and the fold
are testable on a platform with no zone database.

:func:`parse` is syntactic. :func:`validate` adds the one check a stored expression needs: that some date can match.
:func:`spec` and :func:`from_spec` are the machine form of the common cases — one time of day on one day or a few —
so a form can edit a schedule without a cron line, and every spec reads back to itself through its expression.

No dependency: the parser is a few dozen lines, and ``zoneinfo`` is in the standard library.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

# How far ahead ``next_after`` looks before it gives up. Eight years is the longest gap a valid expression can have
# (``0 0 29 2 *`` skips 2100, which is not a leap year), so ten years is never reached by a valid one.
MAX_SEARCH_DAYS = 3660

MONTH_NAMES: dict[str, int] = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
DAY_NAMES: dict[str, int] = {
    "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}
MONTH_LABELS: tuple[str, ...] = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)
DAY_LABELS: tuple[str, ...] = (
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
)

ALL_MINUTES: frozenset[int] = frozenset(range(0, 60))
ALL_HOURS: frozenset[int] = frozenset(range(0, 24))
ALL_MONTHS: frozenset[int] = frozenset(range(1, 13))

# The zone the local-time path (``tz=None``) resolves through. ``None`` means the machine's own zone, which Python
# reads through ``astimezone()`` with no argument; a test sets a fixed zone here, so the spring-forward gap and the
# fall-back fold are testable on any platform, including one with no zone database.
LOCAL_ZONE: Any = None


class CronError(ValueError):
    """A cron expression that cannot be parsed, or that never matches."""


# --- parsing ---------------------------------------------------------------------------------------------------------

def _value(text: str, *, names: Mapping[str, int], low: int, high: int, field: str) -> int:
    """One number or name of a field, checked against the field's range."""
    token = str(text).strip().lower()
    if not token:
        raise CronError(f"{field}: an empty value")
    if token in names:
        return names[token]
    if not token.isdigit():
        raise CronError(f"{field}: '{text}' is not a number or a name")
    number = int(token)
    if number < low or number > high:
        raise CronError(f"{field}: {number} is outside {low}-{high}")
    return number


def _parse_field(
    text: str, *, names: Mapping[str, int], low: int, high: int, field: str, implicit_high: int | None = None
) -> frozenset[int]:
    """One field: ``*``, a list, a range, a step, or any combination of them.

    ``implicit_high`` is where ``*`` and ``start/step`` stop when that is not the field's largest value: the day of
    week accepts ``7`` as Sunday, but ``*`` and ``1/2`` stop at Saturday, so a step never folds Sunday onto Monday.
    """
    top = high if implicit_high is None else implicit_high
    values: set[int] = set()
    for item in str(text).split(","):
        piece = item.strip()
        if not piece:
            raise CronError(f"{field}: an empty list item in '{text}'")
        step = 1
        body = piece
        if "/" in piece:
            body, _, step_text = piece.partition("/")
            body = body.strip()
            step_text = step_text.strip()
            if not step_text.isdigit() or int(step_text) < 1:
                raise CronError(f"{field}: '{piece}' has no valid step")
            step = int(step_text)
        if body == "*":
            start, end = low, top
        elif "-" in body:
            first, _, last = body.partition("-")
            start = _value(first, names=names, low=low, high=high, field=field)
            end = _value(last, names=names, low=low, high=high, field=field)
        else:
            start = _value(body, names=names, low=low, high=high, field=field)
            # `5/10` means "from 5 to the end of the field, every 10"; a bare `5` is only 5. A start above the
            # implicit end (the day of week's explicit `7`) is a step of that one value, not a backwards range.
            end = max(top, start) if "/" in piece else start
        if start > end:
            raise CronError(f"{field}: '{piece}' runs backwards ({start} > {end})")
        values.update(range(start, end + 1, step))
    if not values:
        raise CronError(f"{field}: '{text}' matches nothing")
    return frozenset(values)


@dataclass(frozen=True)
class Cron:
    """One parsed expression: the five sets of values, and whether each day field was restricted."""

    expression: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]
    dom_restricted: bool
    dow_restricted: bool

    def matches_date(self, day: date) -> bool:
        """Whether a calendar day matches the month and the two day fields (the classic OR rule)."""
        if day.month not in self.months:
            return False
        dom_ok = day.day in self.days_of_month
        # isoweekday(): Monday is 1 ... Sunday is 7; cron's day of week is Sunday 0 ... Saturday 6.
        dow_ok = (day.isoweekday() % 7) in self.days_of_week
        if self.dom_restricted and self.dow_restricted:
            return dom_ok or dow_ok
        if self.dom_restricted:
            return dom_ok
        if self.dow_restricted:
            return dow_ok
        return True


def parse(expr: str) -> Cron:
    """Parse a five-field expression, or raise :class:`CronError` with the field that is wrong."""
    text = " ".join(str(expr or "").split())
    if not text:
        raise CronError("A cron expression needs five fields: minute hour day-of-month month day-of-week.")
    fields = text.split(" ")
    if len(fields) != 5:
        raise CronError(
            f"'{expr}' has {len(fields)} field(s); a cron expression has five: "
            "minute hour day-of-month month day-of-week."
        )
    minute, hour, dom, month, dow = fields
    minutes = _parse_field(minute, names={}, low=0, high=59, field="minute")
    hours = _parse_field(hour, names={}, low=0, high=23, field="hour")
    days_of_month = _parse_field(dom, names={}, low=1, high=31, field="day of month")
    months = _parse_field(month, names=MONTH_NAMES, low=1, high=12, field="month")
    raw_dow = _parse_field(dow, names=DAY_NAMES, low=0, high=7, implicit_high=6, field="day of week")
    # Both 0 and 7 mean Sunday, so 7 is folded onto 0 after the range check.
    days_of_week = frozenset(0 if value == 7 else value for value in raw_dow)
    return Cron(
        expression=text,
        minutes=minutes,
        hours=hours,
        days_of_month=days_of_month,
        months=months,
        days_of_week=days_of_week,
        dom_restricted=dom.strip() != "*",
        dow_restricted=dow.strip() != "*",
    )


# --- the next occurrence ---------------------------------------------------------------------------------------------

def _instant(wall: datetime, tz: Any) -> datetime | None:
    """The UTC instant of a local wall-clock time, or ``None`` when that time does not exist (a DST gap).

    ``tz`` is the zone of the datetime the caller asked from; ``None`` means the machine's own zone, which Python
    resolves through the platform's local-time rules (``astimezone`` on a naive datetime) unless a test injected one
    in :data:`LOCAL_ZONE`.
    """
    zone = tz if tz is not None else LOCAL_ZONE
    if zone is None:
        # The platform's own rules: `astimezone()` reads the naive wall time as local time, and a wall time the
        # platform moved forward does not come back unchanged from UTC. That is the gap.
        aware = wall.replace(fold=0).astimezone()
        utc = aware.astimezone(timezone.utc)
        if utc.astimezone().replace(tzinfo=None) != wall:
            return None
        return utc
    # fold=0 is the first occurrence of an ambiguous time, which is the one a schedule runs at.
    aware = wall.replace(tzinfo=zone, fold=0)
    utc = aware.astimezone(timezone.utc)
    if utc.astimezone(zone).replace(tzinfo=None) != wall:
        return None  # a gap: the zone has no such wall time
    return utc


def next_after(expr: str | Cron, dt: datetime) -> datetime:
    """The first occurrence strictly after ``dt``, in local time.

    ``dt`` is read as local wall time when it is naive, and in its own zone when it is aware; the answer has the same
    kind (naive for a naive ``dt``, aware in ``dt``'s zone otherwise). A wall time that does not exist is skipped, and
    an ambiguous one runs once: the second occurrence of a fall-back hour is never returned.
    """
    parsed = parse(expr) if isinstance(expr, str) else expr
    if not isinstance(dt, datetime):
        raise CronError("next_after needs a datetime.")
    tz = dt.tzinfo
    start = dt.replace(tzinfo=None).replace(second=0, microsecond=0)
    if tz is None and LOCAL_ZONE is not None:
        # A naive `dt` is read in the zone the candidates are resolved in, which a test may have injected.
        now_instant = start.replace(tzinfo=LOCAL_ZONE).astimezone(timezone.utc)
    else:
        now_instant = dt.astimezone(timezone.utc)
    hours = sorted(parsed.hours)
    minutes = sorted(parsed.minutes)
    day = start.date()
    for _ in range(MAX_SEARCH_DAYS):
        if parsed.matches_date(day):
            for hour in hours:
                for minute in minutes:
                    wall = datetime(day.year, day.month, day.day, hour, minute)
                    if wall < start:
                        continue
                    instant = _instant(wall, tz)
                    if instant is None or instant <= now_instant:
                        continue
                    return instant.astimezone(tz) if tz is not None else wall
        day += timedelta(days=1)
    raise CronError(f"'{parsed.expression}' has no occurrence in the next {MAX_SEARCH_DAYS // 365} years.")


def validate(expr: str, *, now: datetime | None = None) -> Cron:
    """Parse an expression and check that it can fire, or raise :class:`CronError`.

    :func:`parse` is syntactic: it checks each field's range, not whether any calendar date can match, so
    ``0 0 30 2 *`` parses and never fires. A schedule that stored it would sit with ``next_run_at = NULL`` and never
    run, so every command that stores an expression calls this instead. ``now`` is where the search starts (the
    machine's local time by default); the horizon is :data:`MAX_SEARCH_DAYS`, which is longer than the longest gap a
    valid expression can have.
    """
    parsed = parse(expr)
    next_after(parsed, now or datetime.now())
    return parsed


# --- the spec of the common cases ------------------------------------------------------------------------------------

# The kinds the GUI edits without a cron line, and the one it falls back to.
SPEC_DAILY = "daily"
SPEC_WEEKDAYS = "weekdays"
SPEC_WEEKLY = "weekly"
SPEC_MONTHLY = "monthly"
SPEC_CUSTOM = "custom"
# Monday to Friday, the days the "weekdays" kind means. A weekly spec with exactly these days reads back as
# "weekdays", because the two are the same schedule.
WEEKDAY_DAYS: frozenset[int] = frozenset({1, 2, 3, 4, 5})
# The last day of the month every month has: a monthly spec above it runs only in the months that have that day.
LAST_COMMON_DAY = 28


def spec(expr: str | Cron) -> dict[str, Any]:
    """The machine form of a schedule's common cases, so a form can edit it without a cron line.

    ``{"kind": "daily", "time": "04:00"}``, ``{"kind": "weekdays", "time": "04:00"}``,
    ``{"kind": "weekly", "days": [1, 4], "time": "04:00"}`` (0 = Sunday ... 6), ``{"kind": "monthly", "day": 1,
    "time": "04:00"}``, or ``{"kind": "custom"}`` for everything else: two times a day, a step, a month range. A
    weekly spec that names exactly Monday to Friday answers ``weekdays``, which is the same schedule written shorter.
    """
    parsed = parse(expr) if isinstance(expr, str) else expr
    minutes = sorted(parsed.minutes)
    hours = sorted(parsed.hours)
    if len(minutes) != 1 or len(hours) != 1 or parsed.months != ALL_MONTHS:
        return {"kind": SPEC_CUSTOM}
    time_text = f"{hours[0]:02d}:{minutes[0]:02d}"
    days = frozenset(parsed.days_of_week)
    if not parsed.dom_restricted and not parsed.dow_restricted:
        return {"kind": SPEC_DAILY, "time": time_text}
    if not parsed.dom_restricted and parsed.dow_restricted:
        if days == WEEKDAY_DAYS:
            return {"kind": SPEC_WEEKDAYS, "time": time_text}
        return {"kind": SPEC_WEEKLY, "days": sorted(days), "time": time_text}
    if parsed.dom_restricted and not parsed.dow_restricted and len(parsed.days_of_month) == 1:
        return {"kind": SPEC_MONTHLY, "day": sorted(parsed.days_of_month)[0], "time": time_text}
    return {"kind": SPEC_CUSTOM}


def _spec_parts(spec_text: Mapping[str, Any]) -> tuple[int, int]:
    """The minute and the hour of a spec's ``time``; a missing or malformed one raises :class:`CronError`."""
    raw = str(spec_text.get("time") or "").strip()
    hour_text, _, minute_text = raw.partition(":")
    if not (hour_text.isdigit() and minute_text.isdigit()):
        raise CronError(f"'{raw}' is not a time of day (HH:MM).")
    hour, minute = int(hour_text), int(minute_text)
    if hour > 23 or minute > 59:
        raise CronError(f"'{raw}' is not a time of day (00:00-23:59).")
    return minute, hour


def from_spec(spec_text: Mapping[str, Any]) -> str:
    """The cron expression of one :func:`spec` answer, or :class:`CronError` for a kind it cannot express.

    ``custom`` has no expression of its own: the caller keeps the cron line it already has.
    """
    kind = str(spec_text.get("kind") or "").strip().lower()
    if kind == SPEC_CUSTOM:
        raise CronError("A custom schedule has no expression of its own: keep its cron line.")
    if kind not in (SPEC_DAILY, SPEC_WEEKDAYS, SPEC_WEEKLY, SPEC_MONTHLY):
        raise CronError(f"'{kind}' is not a schedule kind (daily, weekdays, weekly, monthly, custom).")
    minute, hour = _spec_parts(spec_text)
    if kind == SPEC_DAILY:
        return f"{minute} {hour} * * *"
    if kind == SPEC_WEEKDAYS:
        return f"{minute} {hour} * * 1-5"
    if kind == SPEC_WEEKLY:
        days = sorted({int(day) for day in (spec_text.get("days") or [])})
        if not days:
            raise CronError("A weekly schedule needs at least one day (0 = Sunday ... 6).")
        for day in days:
            if day < 0 or day > 6:
                raise CronError(f"{day} is not a day of the week (0 = Sunday ... 6).")
        return f"{minute} {hour} * * {','.join(str(day) for day in days)}"
    if kind == SPEC_MONTHLY:
        try:
            day = int(spec_text.get("day"))
        except (TypeError, ValueError) as exc:
            raise CronError("A monthly schedule needs a day of the month (1-31).") from exc
        if day < 1 or day > 31:
            raise CronError(f"{day} is not a day of the month (1-31).")
        return f"{minute} {hour} {day} * *"
    raise CronError(f"'{kind}' is not a schedule kind (daily, weekdays, weekly, monthly, custom).")


# --- the CLI's text --------------------------------------------------------------------------------------------------

def _join(items: Iterable[str]) -> str:
    """``a``, ``a and b``, ``a, b and c``."""
    values = [item for item in items if item]
    if not values:
        return ""
    if len(values) == 1:
        return values[0]
    if len(values) == 2:
        return f"{values[0]} and {values[1]}"
    return ", ".join(values[:-1]) + f" and {values[-1]}"


def _numbers(values: Iterable[int], width: int = 0) -> str:
    return _join(f"{value:0{width}d}" if width else str(value) for value in sorted(values))


def _uniform_step(values: list[int], low: int, high: int) -> int | None:
    """The step of a set that is exactly ``low, low+step, ... high``, or ``None``."""
    if len(values) < 2 or values[0] != low:
        return None
    step = values[1] - values[0]
    if step < 2:
        return None
    return step if values == list(range(low, high + 1, step)) else None


def _time_text(parsed: Cron, minutes: list[int], hours: list[int]) -> str:
    if parsed.minutes == ALL_MINUTES and parsed.hours == ALL_HOURS:
        return "every minute"
    if len(minutes) == 1 and len(hours) == 1:
        return f"at {hours[0]:02d}:{minutes[0]:02d}"
    if len(minutes) == 1 and parsed.hours == ALL_HOURS:
        return f"at minute {minutes[0]} of every hour"
    if parsed.minutes == ALL_MINUTES and len(hours) == 1:
        return f"every minute of hour {hours[0]:02d}"
    if parsed.minutes == ALL_MINUTES:
        return f"every minute of hours {_numbers(hours, 2)}"
    if len(hours) == 1:
        return f"at {_numbers(minutes, 2)} past {hours[0]:02d}"
    return f"at {_numbers(minutes, 2)} past hours {_numbers(hours, 2)}"


def _day_text(parsed: Cron) -> str:
    days = [DAY_LABELS[value] for value in sorted(parsed.days_of_week)]
    if not parsed.dom_restricted and not parsed.dow_restricted:
        return "every day"
    if parsed.dow_restricted and not parsed.dom_restricted:
        return "every " + _join(days)
    if parsed.dom_restricted and not parsed.dow_restricted:
        return f"on day {_numbers(parsed.days_of_month)} of the month"
    return f"on day {_numbers(parsed.days_of_month)} of the month or on {_join(days)}"


def _month_text(parsed: Cron) -> str:
    if parsed.months == ALL_MONTHS:
        return ""
    return "in " + _join(MONTH_LABELS[value - 1] for value in sorted(parsed.months))


def describe(expr: str | Cron) -> str:
    """A short English sentence for the CLI, e.g. ``Every Monday at 04:00``."""
    parsed = parse(expr) if isinstance(expr, str) else expr
    minutes = sorted(parsed.minutes)
    hours = sorted(parsed.hours)
    every_day = not parsed.dom_restricted and not parsed.dow_restricted
    every_month = parsed.months == ALL_MONTHS
    minute_step = _uniform_step(minutes, 0, 59)
    if minute_step is not None and parsed.hours == ALL_HOURS and every_day and every_month:
        return f"Every {minute_step} minutes"
    hour_step = _uniform_step(hours, 0, 23)
    if hour_step is not None and parsed.minutes == frozenset({0}) and every_day and every_month:
        return f"Every {hour_step} hours"
    time_text = _time_text(parsed, minutes, hours)
    day_text = _day_text(parsed)
    if day_text == "every day" and time_text.startswith("every"):
        sentence = time_text  # "every minute" already says it happens every day
    elif day_text == "every day":
        sentence = f"every day {time_text}"
    else:
        sentence = f"{day_text} {time_text}"
    month_text = _month_text(parsed)
    if month_text:
        sentence = f"{sentence} {month_text}"
    if parsed.dom_restricted and not parsed.dow_restricted and max(parsed.days_of_month) > LAST_COMMON_DAY:
        # Day 29, 30 and 31 are allowed: they mean the months that have that day, and the sentence says so.
        sentence = f"{sentence} (only in the months that have such a day)"
    return sentence[:1].upper() + sentence[1:]
