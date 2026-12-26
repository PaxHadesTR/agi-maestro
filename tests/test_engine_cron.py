"""ADR 0015 §4: the cron parser, `next_after` in local time, and the CLI's description.

Nothing here starts anything: `parse`, `validate`, `next_after` and `describe` are pure functions. The DST tests use a
real zone through `zoneinfo`, so the spring-forward gap and the fall-back overlap are the ones a user in that zone
sees; a platform without a zone database (Windows without `tzdata`) skips them with a reason instead of failing. The
local-time path (`tz=None`) is tested through the injected zone of `cron.LOCAL_ZONE`, with a hand-made `tzinfo` when
`zoneinfo` has no zone, so that test runs everywhere.
"""

from __future__ import annotations

from datetime import datetime, timedelta, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from agi_maestro.engine import cron


def _zone(name: str) -> ZoneInfo:
    """A real zone through ``zoneinfo``; a platform with no zone database skips the DST tests."""
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 - ZoneInfoNotFoundError when neither TZPATH nor tzdata has the zone
        pytest.skip(f"this platform has no zone database entry for {name} (install tzdata)")


class _DstZone(tzinfo):
    """A hand-made zone with Europe/Berlin's 2026 transitions, for a platform with no zone database.

    The clock jumps from 02:00 to 03:00 on 2026-03-29 and from 03:00 back to 02:00 on 2026-10-25, so the same gap and
    the same fold the ``zoneinfo`` tests use exist here too, with no dependency.
    """

    STD = timedelta(hours=1)
    DST = timedelta(hours=2)
    SPRING_UTC = datetime(2026, 3, 29, 1, 0)    # 01:00 UTC: 02:00 local becomes 03:00
    FALL_UTC = datetime(2026, 10, 25, 1, 0)     # 01:00 UTC: 03:00 local becomes 02:00
    SPRING_LOCAL = datetime(2026, 3, 29, 2, 0)  # the first wall time that does not exist
    FALL_LOCAL = datetime(2026, 10, 25, 2, 0)   # the first wall time that happens twice

    def utcoffset(self, dt: datetime | None) -> timedelta:
        if dt is None:
            return self.STD
        wall = dt.replace(tzinfo=None)
        if self.SPRING_LOCAL <= wall < self.FALL_LOCAL:
            return self.DST
        if self.FALL_LOCAL <= wall < self.FALL_LOCAL + timedelta(hours=1):
            # The repeated hour: its first occurrence is still summer time, its second is standard time.
            return self.STD if dt.fold else self.DST
        return self.STD

    def dst(self, dt: datetime | None) -> timedelta:
        return self.utcoffset(dt) - self.STD

    def tzname(self, dt: datetime | None) -> str:
        return "CEST" if self.dst(dt) else "CET"

    def fromutc(self, dt: datetime) -> datetime:
        utc = dt.replace(tzinfo=None)
        offset = self.DST if self.SPRING_UTC <= utc < self.FALL_UTC else self.STD
        local = utc + offset
        repeated = offset == self.STD and self.FALL_LOCAL <= local < self.FALL_LOCAL + timedelta(hours=1)
        return local.replace(tzinfo=self, fold=1 if repeated else 0)


def _fixed_zone() -> Any:
    """A zone with a spring-forward gap and a fall-back overlap in 2026.

    ``zoneinfo`` when the platform has a zone database, else the hand-made zone with the same transitions, so the
    local-time path is testable on Windows CI too.
    """
    try:
        return ZoneInfo("Europe/Berlin")
    except Exception:  # noqa: BLE001 - no zone database: the hand-made zone has the same 2026 transitions
        return _DstZone()


# --- parse errors ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("expression", [
    "",
    "   ",
    "* * * *",              # four fields
    "* * * * * *",          # six fields
    "60 * * * *",           # minute out of range
    "* 24 * * *",           # hour out of range
    "* * 0 * *",            # day of month out of range
    "* * 32 * *",           # day of month out of range
    "* * * 13 *",           # month out of range
    "* * * * 8",            # day of week out of range
    "*/0 * * * *",          # a step of zero
    "*/x * * * *",          # a step that is not a number
    "5-1 * * * *",          # a range that runs backwards
    "a * * * *",            # not a number and not a name
    "1,,2 * * * *",         # an empty list item
    "0 0 * * funday",       # not a day name
])
def test_a_bad_expression_is_refused_with_a_clear_error(expression: str) -> None:
    with pytest.raises(cron.CronError) as raised:
        cron.parse(expression)
    assert str(raised.value).strip()
    assert isinstance(raised.value, ValueError)


def test_the_error_names_the_field_that_is_wrong() -> None:
    with pytest.raises(cron.CronError, match="minute"):
        cron.parse("60 * * * *")
    with pytest.raises(cron.CronError, match="day of week"):
        cron.parse("0 0 * * 8")
    with pytest.raises(cron.CronError, match="five"):
        cron.parse("0 4 * *")


# --- the features ----------------------------------------------------------------------------------------------------

def test_a_list_is_every_named_value() -> None:
    parsed = cron.parse("0,15,30,45 * * * *")
    assert parsed.minutes == frozenset({0, 15, 30, 45})
    assert parsed.hours == cron.ALL_HOURS


def test_a_range_is_every_value_between_its_ends() -> None:
    parsed = cron.parse("0 9-17 * * *")
    assert parsed.hours == frozenset(range(9, 18))


def test_a_step_walks_from_its_start_to_the_end_of_the_field() -> None:
    assert cron.parse("*/20 * * * *").minutes == frozenset({0, 20, 40})
    assert cron.parse("5/20 * * * *").minutes == frozenset({5, 25, 45})
    assert cron.parse("0 0-23/6 * * *").hours == frozenset({0, 6, 12, 18})


def test_a_step_applies_to_a_range() -> None:
    assert cron.parse("0 0 * * 1-5/2").days_of_week == frozenset({1, 3, 5})


def test_the_month_and_day_names_are_accepted() -> None:
    parsed = cron.parse("0 0 1 jan,jul *")
    assert parsed.months == frozenset({1, 7})
    assert cron.parse("0 0 * * mon-fri").days_of_week == frozenset({1, 2, 3, 4, 5})
    assert cron.parse("0 0 * * sun").days_of_week == frozenset({0})
    assert cron.parse("0 0 1 DEC *").months == frozenset({12})


def test_both_zero_and_seven_mean_sunday() -> None:
    assert cron.parse("0 0 * * 0").days_of_week == frozenset({0})
    assert cron.parse("0 0 * * 7").days_of_week == frozenset({0})
    assert cron.parse("0 0 * * 0,7").days_of_week == frozenset({0})
    # A range that ends at 7 folds its 7 onto Sunday too.
    assert cron.parse("0 0 * * 5-7").days_of_week == frozenset({5, 6, 0})


def test_a_day_of_week_step_stops_at_saturday() -> None:
    """`1/2` is Monday, Wednesday and Friday: the implicit end of a step is 6, so Sunday is not folded onto Monday."""
    assert cron.parse("0 0 * * 1/2").days_of_week == frozenset({1, 3, 5})
    assert cron.parse("0 0 * * */2").days_of_week == frozenset({0, 2, 4, 6})
    assert cron.parse("0 0 * * 1-5/2").days_of_week == frozenset({1, 3, 5})
    # An explicit 7 is still Sunday, as a value and as a range end.
    assert cron.parse("0 0 * * 7").days_of_week == frozenset({0})
    assert cron.parse("0 0 * * 5-7").days_of_week == frozenset({5, 6, 0})
    assert cron.parse("0 0 * * 7/2").days_of_week == frozenset({0})  # a step from 7 is that one value


def test_whitespace_is_normalized() -> None:
    parsed = cron.parse("  0   4  *  *  1 ")
    assert parsed.expression == "0 4 * * 1"
    assert parsed.minutes == frozenset({0}) and parsed.hours == frozenset({4})


# --- the day-of-month OR day-of-week rule ----------------------------------------------------------------------------

def test_a_restricted_day_of_month_and_day_of_week_match_either_one() -> None:
    parsed = cron.parse("0 0 13 * 5")  # the 13th, or any Friday
    assert parsed.dom_restricted and parsed.dow_restricted
    assert parsed.matches_date(datetime(2026, 11, 13).date()) is True   # the 13th, and a Friday
    assert parsed.matches_date(datetime(2026, 11, 6).date()) is True    # a Friday, not the 13th
    assert parsed.matches_date(datetime(2026, 12, 13).date()) is True   # the 13th, a Sunday
    assert parsed.matches_date(datetime(2026, 11, 14).date()) is False  # neither


def test_only_the_restricted_day_field_decides() -> None:
    thirteenth = cron.parse("0 0 13 * *")
    assert thirteenth.matches_date(datetime(2026, 11, 13).date()) is True
    assert thirteenth.matches_date(datetime(2026, 11, 6).date()) is False
    friday = cron.parse("0 0 * * 5")
    assert friday.matches_date(datetime(2026, 11, 6).date()) is True
    assert friday.matches_date(datetime(2026, 11, 13).date()) is True
    assert friday.matches_date(datetime(2026, 11, 14).date()) is False


def test_neither_day_field_restricted_matches_every_day() -> None:
    parsed = cron.parse("0 4 * * *")
    assert parsed.matches_date(datetime(2026, 11, 14).date()) is True
    assert parsed.matches_date(datetime(2026, 2, 28).date()) is True


def test_the_month_field_still_bounds_the_day() -> None:
    parsed = cron.parse("0 0 13 * 5")
    assert parsed.matches_date(datetime(2026, 11, 6).date()) is True
    assert parsed.matches_date(datetime(2026, 12, 4).date()) is True   # a Friday in December
    january_only = cron.parse("0 0 * jan 5")
    assert january_only.matches_date(datetime(2026, 11, 6).date()) is False


# --- next_after ------------------------------------------------------------------------------------------------------

def test_next_after_is_strictly_after_the_given_time() -> None:
    start = datetime(2026, 11, 2, 4, 0)  # a Monday, exactly on the schedule
    assert cron.next_after("0 4 * * 1", start) == datetime(2026, 11, 9, 4, 0)
    assert cron.next_after("0 4 * * 1", datetime(2026, 11, 2, 3, 59)) == datetime(2026, 11, 2, 4, 0)


def test_next_after_crosses_a_month_end() -> None:
    assert cron.next_after("0 4 1 * *", datetime(2026, 1, 31, 12, 0)) == datetime(2026, 2, 1, 4, 0)
    assert cron.next_after("0 4 31 * *", datetime(2026, 1, 31, 12, 0)) == datetime(2026, 3, 31, 4, 0)


def test_next_after_crosses_a_year_end() -> None:
    assert cron.next_after("30 3 * * 1", datetime(2026, 12, 31, 12, 0)) == datetime(2027, 1, 4, 3, 30)


def test_next_after_finds_the_next_leap_day() -> None:
    assert cron.next_after("0 0 29 2 *", datetime(2026, 3, 1, 0, 0)) == datetime(2028, 2, 29, 0, 0)
    # 2028 is a leap year, so the next one after it is 2032 (2030 is not).
    assert cron.next_after("0 0 29 2 *", datetime(2028, 2, 29, 0, 0)) == datetime(2032, 2, 29, 0, 0)


def test_next_after_keeps_a_naive_datetime_naive() -> None:
    upcoming = cron.next_after("0 4 * * 1", datetime(2026, 11, 2, 12, 0))
    assert upcoming.tzinfo is None
    assert upcoming == datetime(2026, 11, 9, 4, 0)


def test_next_after_keeps_an_aware_datetime_in_its_zone() -> None:
    zone = _zone("Europe/Berlin")
    upcoming = cron.next_after("0 4 * * 1", datetime(2026, 11, 2, 12, 0, tzinfo=zone))
    assert upcoming.tzinfo is zone
    assert upcoming == datetime(2026, 11, 9, 4, 0, tzinfo=zone)


def test_a_spring_forward_gap_is_skipped() -> None:
    """Europe/Berlin jumps from 02:00 to 03:00 on 2026-03-29: 02:30 does not exist that day."""
    zone = _zone("Europe/Berlin")
    upcoming = cron.next_after("30 2 * * *", datetime(2026, 3, 28, 12, 0, tzinfo=zone))
    assert upcoming == datetime(2026, 3, 30, 2, 30, tzinfo=zone)
    assert upcoming.utcoffset() == timedelta(hours=2)  # CEST, the offset after the change


def test_a_fall_back_overlap_runs_once() -> None:
    """Europe/Berlin repeats 02:00-02:59 on 2026-10-25: the schedule runs at the first 02:30 only."""
    zone = _zone("Europe/Berlin")
    first = cron.next_after("30 2 * * *", datetime(2026, 10, 24, 12, 0, tzinfo=zone))
    assert first == datetime(2026, 10, 25, 2, 30, tzinfo=zone)
    assert first.utcoffset() == timedelta(hours=2)  # the first occurrence, still CEST
    # The next occurrence is the next day, never the second 02:30 of the same morning.
    following = cron.next_after("30 2 * * *", first)
    assert following == datetime(2026, 10, 26, 2, 30, tzinfo=zone)
    assert following.utcoffset() == timedelta(hours=1)  # CET


def test_the_second_occurrence_of_an_ambiguous_time_is_not_returned_again() -> None:
    zone = _zone("Europe/Berlin")
    second = datetime(2026, 10, 25, 2, 30, tzinfo=zone, fold=1)
    assert second.utcoffset() == timedelta(hours=1)
    assert cron.next_after("30 2 * * *", second) == datetime(2026, 10, 26, 2, 30, tzinfo=zone)


def test_a_daily_schedule_keeps_its_wall_clock_across_a_dst_change() -> None:
    """04:00 stays 04:00 in local time, so the UTC instant moves by an hour."""
    zone = _zone("America/New_York")
    before = cron.next_after("0 4 * * *", datetime(2026, 3, 6, 12, 0, tzinfo=zone))
    after = cron.next_after("0 4 * * *", before)
    assert before == datetime(2026, 3, 7, 4, 0, tzinfo=zone)
    assert after == datetime(2026, 3, 8, 4, 0, tzinfo=zone)
    assert after.utcoffset() - before.utcoffset() == timedelta(hours=1)


def test_the_local_time_path_skips_a_gap_and_runs_a_fold_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """`tz=None` reads the machine's zone; an injected one makes the gap and the fold testable on any platform."""
    monkeypatch.setattr(cron, "LOCAL_ZONE", _fixed_zone())

    # 2026-03-29 02:30 does not exist in that zone: the schedule runs the next day instead.
    assert cron.next_after("30 2 * * *", datetime(2026, 3, 28, 12, 0)) == datetime(2026, 3, 30, 2, 30)
    # 2026-10-25 02:30 happens twice: the schedule runs at the first one, and the next run is the next day.
    first = cron.next_after("30 2 * * *", datetime(2026, 10, 24, 12, 0))
    assert first == datetime(2026, 10, 25, 2, 30)
    assert cron.next_after("30 2 * * *", first) == datetime(2026, 10, 26, 2, 30)


def test_an_expression_that_never_matches_is_an_error() -> None:
    with pytest.raises(cron.CronError, match="no occurrence"):
        cron.next_after("0 0 30 2 *", datetime(2026, 1, 1, 0, 0))


def test_validate_refuses_an_expression_that_never_matches() -> None:
    """`parse` is syntactic; `validate` is what a command that stores an expression calls."""
    assert cron.validate("0 4 * * 1").expression == "0 4 * * 1"
    assert cron.validate("0 0 29 2 *").expression == "0 0 29 2 *"  # a leap day is reachable
    with pytest.raises(cron.CronError, match="no occurrence"):
        cron.validate("0 0 30 2 *")  # 30 February
    with pytest.raises(cron.CronError, match="no occurrence"):
        cron.validate("0 0 31 4 *")  # 31 April
    with pytest.raises(cron.CronError, match="five"):
        cron.validate("0 4 * *")


# --- describe --------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("expression, text", [
    ("0 4 * * 1", "Every Monday at 04:00"),
    ("30 3 * * 1", "Every Monday at 03:30"),
    ("0 0 * * *", "Every day at 00:00"),
    ("* * * * *", "Every minute"),
    ("*/15 * * * *", "Every 15 minutes"),
    ("0 */6 * * *", "Every 6 hours"),
    ("0 0 1 * *", "On day 1 of the month at 00:00"),
    ("0 9 * * mon-fri", "Every Monday, Tuesday, Wednesday, Thursday and Friday at 09:00"),
    ("0 0 1 jan *", "On day 1 of the month at 00:00 in January"),
    ("0 0 13 * 5", "On day 13 of the month or on Friday at 00:00"),
])
def test_describe_is_one_short_sentence(expression: str, text: str) -> None:
    assert cron.describe(expression) == text


def test_describe_refuses_a_bad_expression_like_parse_does() -> None:
    with pytest.raises(cron.CronError):
        cron.describe("0 4 * *")
