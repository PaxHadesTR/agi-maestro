"""Reservation for scarce models (ADR 0016 §2).

A quota pool can keep a share of its remaining window for the budget kinds that need it most::

    [quota.reserve]
    "Gemini Models" = { percent = 20, for = ["verification", "repair"] }

- **The setting.** ``percent`` is an integer from 1 to 90 and ``for`` names budget kinds (``budget.KINDS``, the kinds
  of ADR 0015 §8). Anything else refuses to load, with the reason (:func:`validate`): the dispatch path, ``usage`` and
  the Engine kinds read the table strictly, so a typo stops the audit, the execution or the measurement with the
  reason instead of silently turning the reserve off.
- **The reading.** The reserve is enforced on the pool's *tightest known window*: the latest ``quota_samples`` row of
  the window with the least left. A sample older than :data:`STALE_SAMPLE_SECONDS`, or one whose ``reset_at`` has
  already passed, is read again first, through the backend that owns the pool (``Backend.read_quota``, the path
  discovery uses), and the new samples are recorded. A pool with no sample at all, or whose re-read produced nothing
  newer, has an unknown quota: the reserve is not enforced and nothing is skipped.
- **The skip.** A candidate of a pool whose remaining window is at or below ``percent`` is skipped for every budget
  kind not in ``for``, with the reason ``QUOTA_RESERVED (<pool> <left>% <= <percent>% reserved for <kinds>)``. The
  dispatcher applies it where ``QUOTA_LOW`` lives (:func:`gate`), and ``budget.reserve_measurement`` applies it to a
  measurement (:class:`ReservePostponed`).
- **The park.** When a reserve skip was the only reason no candidate ran, the job waits instead of failing:
  :func:`park_for_outcome` answers the :class:`ReservePark` a repair worker raises, and :func:`park_not_before` is
  the reset time of the skipped pool(s) when the reader knows it, else :data:`RESERVE_PARK_SECONDS` from now. A
  structural skip (:data:`STRUCTURAL_SKIP_REASONS`, which the dispatcher records before it tries a candidate) is not
  a reason the candidate did not run, so it never turns a reserve park into another failure. A reserve park does not
  count toward ``[engine] max_quota_parks``: the job's payload counts them (:func:`record_reserve_park`), so
  ``wake_count - reserve_parks`` is what the limit bounds.
- **The dashboard.** :func:`reserve_document` is what ``usage.py`` shows per window: the ``percent``, the ``for``
  kinds, and whether the reserve is ``active``, ``enforced`` or ``off`` because the quota is unknown.

Nothing here writes a dispatch, starts an agent CLI or decides which model may run: the routing table and the
eligibility table keep that authority.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agi_maestro import budget, paths

# The prefix of the skip reason, and the one the dispatcher, the pipeline and the repair worker match on.
QUOTA_RESERVED = "QUOTA_RESERVED"

# How long a reserve park waits when the reader knows no reset time (ADR 0016 §2).
RESERVE_PARK_SECONDS = 900
# A sample older than this is read again before the reserve is enforced.
STALE_SAMPLE_SECONDS = 300

# The payload key that counts a job's reserve parks, so they never count toward `[engine] max_quota_parks`.
RESERVE_PARKS_KEY = "reserve_parks"

# The bounds of `percent`, and the two keys of one pool's table.
MIN_PERCENT = 1
MAX_PERCENT = 90
RESERVE_KEYS: tuple[str, ...] = ("percent", "for")

# The configuration section: `[quota.reserve]`.
SECTION = "quota"
TABLE = "reserve"

# The marker of a reserve skip, and the shape of one: `QUOTA_RESERVED (<pool> <left>% <= <percent>% reserved for
# <kinds>)`. A parked queue row keeps the whole message the worker wrote, so the marker is searched for, not anchored.
_MARKER_PATTERN = re.compile(r"QUOTA_[A-Z_]+")
_REASON_PATTERN = re.compile(
    r"QUOTA_RESERVED \((?P<pool>.+?) [0-9.]+% <= [0-9.]+% reserved for [^()]*\)"
)
# The skip reasons the dispatcher records before it tries a candidate: a candidate that is not independent of the
# author, or whose backend is not installed, was never eligible to run, so its skip says nothing about why the
# dispatch did not run (ADR 0016 §2). Every other skip (``QUOTA_LOW``, ``QUOTA_RESERVED``, ``BUDGET_EXHAUSTED``) is a
# reason the candidate did not run.
STRUCTURAL_SKIP_REASONS: tuple[str, ...] = ("NOT_INDEPENDENT", "BACKEND_MISSING")


class ReserveConfigError(paths.ConfigError):
    """``[quota.reserve]`` names a percentage outside 1-90, a ``for`` that is not a list, or an unknown kind."""


@dataclass(frozen=True)
class Reserve:
    """One pool's reserve: the percentage kept, and the budget kinds it is kept for."""

    pool: str
    percent: int
    kinds: tuple[str, ...]

    def covers(self, kind: str) -> bool:
        """Whether ``kind`` may still spend the pool while the reserve is active."""
        return str(kind) in self.kinds

    def to_dict(self) -> dict[str, Any]:
        return {"percent": self.percent, "for": list(self.kinds)}


@dataclass(frozen=True)
class ReserveSettings:
    """``[quota.reserve]``: one reserve per pool."""

    reserves: Mapping[str, Reserve] = field(default_factory=dict)

    def for_pool(self, pool: str | None) -> Reserve | None:
        """The reserve of one pool, or ``None`` when it has none."""
        if not pool:
            return None
        return self.reserves.get(str(pool))

    def pools(self) -> tuple[str, ...]:
        """Every pool that has a reserve, in the order the configuration names them."""
        return tuple(self.reserves)

    def to_dict(self) -> dict[str, dict[str, Any]]:
        return {pool: reserve.to_dict() for pool, reserve in self.reserves.items()}


# --- the settings ----------------------------------------------------------------------------------------------------

def _reserve_node(config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """The ``[quota.reserve]`` table of a parsed ``config.toml``, or ``{}`` when it is missing or not a table."""
    node: Any = config if isinstance(config, Mapping) else {}
    for key in (SECTION, TABLE):
        node = node.get(key) if isinstance(node, Mapping) else None
    return node if isinstance(node, Mapping) else {}


def _percent(value: Any) -> int | None:
    """A percentage from 1 to 90, or ``None`` when the value is not one (a bool is never a percentage)."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if MIN_PERCENT <= value <= MAX_PERCENT else None


def _kinds(value: Any) -> tuple[str, ...] | None:
    """The ``for`` list as budget kinds, or ``None`` when it is not a list of known kinds."""
    if not isinstance(value, (list, tuple)):
        return None
    kinds: list[str] = []
    for raw in value:
        kind = str(raw).strip().lower()
        if kind not in budget.KINDS:
            return None
        if kind not in kinds:
            kinds.append(kind)
    return tuple(kinds)


def settings_from_config(config: Mapping[str, Any] | None = None) -> ReserveSettings:
    """``[quota.reserve]``, strictly: a table that cannot be read raises :class:`ReserveConfigError` with the reason.

    This is the reader of the dispatch path, of ``usage`` and of the Engine kinds, so a typo is never silently turned
    into "no reserve": the audit, the execution or the measurement fails to start with the reason, exactly as another
    configuration error does. ``agimaestro budget show`` reports the same error (``budget.validate``).
    """
    if config is None:
        config = paths.load_config()
    raw_quota = config.get(SECTION) if isinstance(config, Mapping) else None
    if raw_quota is not None and not isinstance(raw_quota, Mapping):
        raise ReserveConfigError(f"[{SECTION}]: expected a table, got {type(raw_quota).__name__}.")
    raw_table = raw_quota.get(TABLE) if isinstance(raw_quota, Mapping) else None
    if raw_table is not None and not isinstance(raw_table, Mapping):
        raise ReserveConfigError(f"[{SECTION}.{TABLE}]: expected a table of pools, got {type(raw_table).__name__}.")
    reserves: dict[str, Reserve] = {}
    for raw_pool, values in _reserve_node(config).items():
        pool = str(raw_pool).strip()
        if not pool:
            raise ReserveConfigError(f"[{SECTION}.{TABLE}]: a pool needs a name.")
        where = f'[{SECTION}.{TABLE}."{pool}"]'
        if not isinstance(values, Mapping):
            raise ReserveConfigError(f"{where}: expected a table, got {type(values).__name__}.")
        unknown = sorted(str(key) for key in values if str(key) not in RESERVE_KEYS)
        if unknown:
            raise ReserveConfigError(
                f"{where}: unknown key(s) {', '.join(unknown)}; the keys are {', '.join(RESERVE_KEYS)}."
            )
        percent = values.get("percent")
        if _percent(percent) is None:
            raise ReserveConfigError(
                f"{where}: percent must be an integer from {MIN_PERCENT} to {MAX_PERCENT}, got {percent!r}."
            )
        raw_for = values.get("for")
        if not isinstance(raw_for, (list, tuple)):
            raise ReserveConfigError(f"{where}: for must be a list of budget kinds, got {type(raw_for).__name__}.")
        kinds = _kinds(raw_for)
        if kinds is None:
            raise ReserveConfigError(
                f"{where}: for names an unknown budget kind; the kinds are {', '.join(budget.KINDS)}."
            )
        reserves[pool] = Reserve(pool=pool, percent=int(percent), kinds=kinds)
    return ReserveSettings(reserves=reserves)


def validate(config: Mapping[str, Any] | None = None) -> ReserveSettings:
    """``[quota.reserve]``, strictly: the same read as :func:`settings_from_config`, named for ``budget show``.

    This is what refuses to load, with the reason: ``percent`` outside 1-90, a ``for`` that is not a list, a kind
    that is not one of ``budget.KINDS``, an unknown key, or a pool with no name.
    """
    return settings_from_config(config)


# --- the reading -----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class WindowReading:
    """The latest sample of one quota window: what the reserve compares against ``percent``."""

    pool: str
    window: str | None
    percent_left: float | None
    reset_at: str | None
    read_at: str | None
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pool": self.pool,
            "window": self.window,
            "percent_left": self.percent_left,
            "reset_at": self.reset_at,
            "read_at": self.read_at,
            "source": self.source,
        }


def _moment(now: Any = None) -> datetime:
    """The clock: the given instant (a datetime or a stored timestamp), or now, always aware UTC."""
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    parsed = _parse_time(now)
    return parsed if parsed is not None else datetime.now(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    """A stored time as an aware UTC datetime, or ``None`` when it is missing or unreadable."""
    from agi_maestro.engine import jobs

    return jobs.parse_timestamp(value)


def _stamp(value: datetime) -> str:
    """A time in the one format the queue compares: UTC, ISO 8601, microseconds (``jobs.stamp``)."""
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _samples(db_path: Path | str | None, pool: str) -> list[dict[str, Any]]:
    """Every recorded sample of one pool, oldest first; a database without the table has none."""
    if db_path is None or not Path(db_path).is_file():
        return []
    try:
        with closing(sqlite3.connect(Path(db_path), timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT pool, window, percent_left, reset_at, read_at, source
                     FROM quota_samples WHERE pool=? ORDER BY read_at ASC, sample_id ASC""",
                (str(pool),),
            ).fetchall()
    except sqlite3.Error:  # a database without the table (never migrated) has no samples
        return []
    return [dict(row) for row in rows]


def latest_window(db_path: Path | str | None, pool: str) -> WindowReading | None:
    """The latest sample of the pool's tightest known window, or ``None`` when no window has a percentage.

    A pool with two windows (Codex's primary and secondary) is never mixed: each window keeps its own latest sample,
    and the tightest one — the least left — is the one the reserve is enforced on. A window whose latest sample
    carries no percentage is not a reading of a window, so it never wins.
    """
    by_window: dict[str, dict[str, Any]] = {}
    for sample in _samples(db_path, pool):
        by_window[str(sample["window"] or "")] = sample
    known = [sample for sample in by_window.values() if sample["percent_left"] is not None]
    if not known:
        return None
    tightest = min(known, key=lambda sample: float(sample["percent_left"]))
    return WindowReading(
        pool=str(tightest["pool"]),
        window=(str(tightest["window"]) if tightest["window"] else None),
        percent_left=float(tightest["percent_left"]),
        reset_at=(str(tightest["reset_at"]) if tightest["reset_at"] else None),
        read_at=(str(tightest["read_at"]) if tightest["read_at"] else None),
        source=str(tightest["source"] or ""),
    )


def backend_for_pool(db_path: Path | str | None, pool: str) -> str | None:
    """The backend that owns a quota pool, from the latest discovery snapshot, or ``None``.

    The snapshot's models carry both the pool and the backend that reported it, so the re-read asks the reader that
    knows the pool instead of guessing one.
    """
    if db_path is None or not Path(db_path).is_file():
        return None
    try:
        from agi_maestro.discovery import latest_snapshot

        snapshot = latest_snapshot(Path(db_path))
    except Exception:  # noqa: BLE001 - a snapshot that cannot be read names no backend
        return None
    for model in (snapshot.models if snapshot is not None else ()):
        if str(model.quota_pool or "").strip() == str(pool):
            return str(model.backend or "").strip() or None
    return None


def read_pool_quota(db_path: Path | str | None, pool: str, *, config: Mapping[str, Any] | None = None) -> int:
    """Read the quota of the backend that owns ``pool`` and record its samples; returns how many were written.

    This is the existing quota reading path (``Backend.read_quota``, the one discovery uses), so a re-read is a
    sample like any other and the dashboard follows it. A pool no snapshot names, a backend that is not installed
    and a reader that raises all answer 0: a re-read never fails the dispatch that asked for it.
    """
    if db_path is None or not Path(db_path).is_file():
        return 0
    backend_name = backend_for_pool(db_path, pool)
    if not backend_name:
        return 0
    try:
        from agi_maestro.backends.registry import backend_by_name

        backend = backend_by_name(backend_name, config)
        if backend is None:
            return 0
        readings = list(backend.read_quota())
    except Exception:  # noqa: BLE001 - a reader that fails leaves the last sample as it is
        return 0
    from agi_maestro.model_quota import record_samples

    return record_samples(Path(db_path), readings)


def window_reading(
    db_path: Path | str | None,
    pool: str,
    *,
    now: Any = None,
    max_age_seconds: int = STALE_SAMPLE_SECONDS,
    reader: Callable[[Path | str | None, str], int] | None = None,
    config: Mapping[str, Any] | None = None,
) -> WindowReading | None:
    """The pool's tightest known window, read again first when its last sample is stale or its window has reset.

    A pool with no sample at all has an unknown quota and is not read here: the reserve is not enforced on a guess
    (ADR 0016 §2). A sample older than ``max_age_seconds``, or one whose ``reset_at`` has already passed, is refreshed
    through ``reader`` (``read_pool_quota`` by default, with ``config``) and the reading is taken again: a job that
    wakes at the window's reset time must see the new window, not the sample it parked on. When the refresh produced
    nothing newer, the quota is unknown and ``None`` is answered, so the reserve is off rather than enforced on an old
    number.
    """
    reading = latest_window(db_path, pool)
    if reading is None:
        return None
    moment = _moment(now)
    read_at = _parse_time(reading.read_at)
    reset_at = _parse_time(reading.reset_at)
    fresh = read_at is not None and (moment - read_at).total_seconds() <= float(max_age_seconds)
    if fresh and (reset_at is None or reset_at > moment):
        return reading
    if reader is None:
        def refresh(target: Path | str | None, name: str) -> int:
            return read_pool_quota(target, name, config=config)
    else:
        refresh = reader
    try:
        refresh(db_path, pool)
    except Exception:  # noqa: BLE001 - a reader that raises is a reader that could not read
        return None
    refreshed = latest_window(db_path, pool)
    if refreshed is None:
        return None
    refreshed_at = _parse_time(refreshed.read_at)
    if refreshed_at is None or (moment - refreshed_at).total_seconds() > float(max_age_seconds):
        return None
    # The re-read must have produced a newer sample: a reader that wrote nothing leaves the pre-reset sample in place,
    # and that sample is not a reading of the window the job woke into (ADR 0016 §2).
    if read_at is not None and refreshed_at <= read_at:
        return None
    # A window whose reset has passed is read again, so the new reading must be a window that has not reset yet: a
    # reader that still reports a reset time that has passed has not read the window the job woke into either. A
    # newer sample without a reset time is a valid reading, exactly as the next call reads it.
    refreshed_reset_at = _parse_time(refreshed.reset_at)
    if refreshed_reset_at is not None and refreshed_reset_at <= moment:
        return None
    return refreshed


# --- the skip --------------------------------------------------------------------------------------------------------

def skip_reason(reserve: Reserve, reading: WindowReading | None) -> str | None:
    """The ``QUOTA_RESERVED`` reason of one candidate, or ``None`` when the reserve does not skip it.

    An unknown reading (no sample, or a sample with no percentage) never skips anything: the reserve is not enforced
    when the quota is unknown.
    """
    if reading is None or reading.percent_left is None:
        return None
    if float(reading.percent_left) > float(reserve.percent):
        return None
    kinds = ", ".join(reserve.kinds)
    return (
        f"{QUOTA_RESERVED} ({reserve.pool} {float(reading.percent_left):g}% <= {reserve.percent}% "
        f"reserved for {kinds})"
    )


def active_skips(
    db_path: Path | str | None,
    kind: str,
    *,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
    reader: Callable[[Path | str | None, str], int] | None = None,
) -> dict[str, str]:
    """The pools a reserve skips for ``kind``: ``{pool: reason}``, empty when nothing is reserved for it."""
    settings = settings_from_config(config)
    skips: dict[str, str] = {}
    for pool in settings.pools():
        reserve = settings.for_pool(pool)
        if reserve is None or reserve.covers(kind):
            continue
        reading = window_reading(db_path, pool, now=now, reader=reader, config=config)
        reason = skip_reason(reserve, reading)
        if reason is not None:
            skips[pool] = reason
    return skips


def gate(
    db_path: Path | str | None,
    kind: str | None = None,
    *,
    config: Mapping[str, Any] | None = None,
    reader: Callable[[Path | str | None, str], int] | None = None,
    now: Any = None,
) -> Callable[[Any, Any], str | None]:
    """The pre-dispatch reserve check the dispatcher runs next to its quota skips (ADR 0016 §2).

    It answers the ``QUOTA_RESERVED`` reason of a candidate, or ``None`` when the candidate may run. The kind is the
    dispatch task's own ``budget_kind`` when it carries one, else the kind the gate was built for: there is no
    translation from task types, so the caller's budget kind decides. The settings are read once, when the gate is
    built, so one pass cannot see two different ``[quota.reserve]`` tables — and a table that cannot be read raises
    there, before the pass starts, instead of silently turning the reserve off.
    """
    settings = settings_from_config(config)
    resolved_kind = str(kind) if kind else budget.current_kind()

    def check(task: Any, candidate: Any) -> str | None:
        pool = budget.pool_for_candidate(candidate)
        reserve = settings.for_pool(pool)
        if reserve is None:
            return None
        task_kind = str(getattr(task, "budget_kind", "") or resolved_kind)
        if reserve.covers(task_kind):
            return None
        reading = window_reading(db_path, pool, now=now, reader=reader, config=config)
        return skip_reason(reserve, reading)

    return check


# --- the park --------------------------------------------------------------------------------------------------------

class ReservePark(RuntimeError):
    """A reserve skip was the only reason no candidate ran: the job waits for the window instead of failing.

    The repair worker raises it, the executor lets it through without rolling the finding back, and the ``execution``
    kind turns it into ``waiting(not_before)`` (ADR 0016 §2). ``not_before`` is the window's reset time when the
    reader knows it, else :data:`RESERVE_PARK_SECONDS` from now.
    """

    def __init__(self, reason: str, not_before: str) -> None:
        super().__init__(str(reason))
        self.reason = str(reason)
        self.not_before = str(not_before)


class ReservePostponed(RuntimeError):
    """A measurement the reserve skipped: it is postponed to a later run, never failed (ADR 0016 §2)."""


def _skip_marker(reason: str) -> str:
    """The marker a recorded skip reason starts with: ``NOT_INDEPENDENT``, ``QUOTA_RESERVED``, ... or ``""``."""
    match = re.match(r"[A-Z][A-Z0-9_]*", str(reason or "").strip())
    return match.group(0) if match else ""


def _is_structural_skip(reason: str) -> bool:
    """Whether a recorded skip reason is one the dispatcher records before it tries a candidate."""
    return _skip_marker(reason) in STRUCTURAL_SKIP_REASONS


def _reserve_pools_of(reason: str) -> tuple[str, ...]:
    """The pools one recorded skip reason names, or ``()`` when it is not a reserve skip."""
    raw = str(reason or "")
    if set(_MARKER_PATTERN.findall(raw)) != {QUOTA_RESERVED}:
        return ()
    found = (match.group("pool").strip() for match in _REASON_PATTERN.finditer(raw))
    return tuple(pool for pool in found if pool)


def reserve_pools_in(reasons: Iterable[str]) -> tuple[str, ...]:
    """The pools a set of recorded skip reasons names, or ``()`` when one of them is not a reserve skip.

    A park is a reserve park only when every candidate that was eligible to run was skipped by a reserve: a structural
    skip (:data:`STRUCTURAL_SKIP_REASONS`, which the dispatcher records before it tries a candidate) is ignored,
    because that candidate was never eligible, while a text that names any other quota marker (``QUOTA_LOW``,
    ``QUOTA_EXHAUSTED``) or another reason answers ``()``: the skip is then that other reason, not a park. The pool is
    read back from the reason :func:`skip_reason` wrote, which is the only record a parked queue item keeps — the
    worker stores the whole message, so the marker is searched for, not anchored.
    """
    pools: list[str] = []
    reserved = False
    for reason in reasons:
        raw = str(reason or "")
        if _is_structural_skip(raw):
            continue
        found = _reserve_pools_of(raw)
        if not found:
            return ()
        reserved = True
        for pool in found:
            if pool not in pools:
                pools.append(pool)
    return tuple(pools) if reserved else ()


def sole_reserve_skip(outcome: Any) -> tuple[str, ...]:
    """The pools of a sole-candidate reserve skip, or ``()`` when the outcome is not one.

    A reserve skip is a park only when it was the only reason no candidate ran: every attempt was skipped before
    dispatch, every one of them by a reserve or by a structural skip the dispatcher records before it tries a
    candidate (``NOT_INDEPENDENT``, ``BACKEND_MISSING``), and nothing was dispatched. A skip ranked next to a real
    failure is that failure, and a candidate that ran is not a park at all.
    """
    if bool(getattr(outcome, "ok", False)):
        return ()
    if getattr(outcome, "result", None) is not None:
        return ()
    attempts = tuple(getattr(outcome, "attempts", ()) or ())
    if not attempts:
        return ()
    if any(getattr(attempt, "status", None) is not None for attempt in attempts):
        return ()
    return reserve_pools_in(str(getattr(attempt, "skipped_reason", "") or "") for attempt in attempts)


def no_eligible_candidate(outcome: Any) -> bool:
    """Whether a dispatch offered no candidate that could run: nothing was dispatched and every skip is structural.

    A structural skip (:data:`STRUCTURAL_SKIP_REASONS`) is recorded before the dispatcher tries a candidate, so an
    outcome made only of them — or one with no attempt at all — is a dispatch that had no candidate eligible to run.
    A review's ``LINE`` fallback meets it when the routing table offers only the writer's own line: the ``FAMILY``
    pass's reserve park is then the reason no review ran, and the job waits for the window (ADR 0016 §2).
    """
    if bool(getattr(outcome, "ok", False)) or getattr(outcome, "result", None) is not None:
        return False
    attempts = tuple(getattr(outcome, "attempts", ()) or ())
    if not attempts:
        return True
    return all(
        getattr(attempt, "status", None) is None
        and _is_structural_skip(str(getattr(attempt, "skipped_reason", "") or ""))
        for attempt in attempts
    )


def park_not_before(
    db_path: Path | str | None,
    *,
    pools: Iterable[str] | None = None,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
) -> str:
    """When a reserve-parked job may try again: the skipped window's reset time, else 15 minutes from now.

    ``pools`` are the pools the dispatch actually skipped; without it every reserved pool is considered. The earliest
    reset among the windows that are at or below their reserve is the one that lifts the reserve first, so it is the
    one the job waits for. A reset time that has already passed, or that the reader did not report, is not a time to
    wait for: the park is then :data:`RESERVE_PARK_SECONDS` from now. The recorded samples are what is read: the
    dispatch that parked the job already refreshed them (:func:`window_reading`), so a park never reads a backend.
    """
    moment = _moment(now)
    settings = settings_from_config(config)
    wanted = tuple(str(pool) for pool in pools) if pools is not None else settings.pools()
    resets: list[datetime] = []
    for pool in wanted:
        reserve = settings.for_pool(pool)
        if reserve is None:
            continue
        reading = latest_window(db_path, pool)
        if reading is None or reading.percent_left is None:
            continue
        if float(reading.percent_left) > float(reserve.percent):
            continue
        reset_at = _parse_time(reading.reset_at)
        if reset_at is not None and reset_at > moment:
            resets.append(reset_at)
    target = min(resets) if resets else moment + timedelta(seconds=RESERVE_PARK_SECONDS)
    return _stamp(target)


def park_for_outcome(
    outcome: Any, db_path: Path | str | None, *, now: Any = None, config: Mapping[str, Any] | None = None
) -> ReservePark | None:
    """The park a dispatcher outcome asks for, or ``None`` when the outcome is not a sole-candidate reserve skip.

    The park waits for the reset time of the pools the outcome skipped (:func:`sole_reserve_skip`), never for another
    pool's: a reserve that is active somewhere else is not a reason to park this dispatch. Its reason is the last
    reserve skip the dispatcher recorded, never a structural skip ranked next to it.
    """
    pools = sole_reserve_skip(outcome)
    if not pools:
        return None
    reasons = [
        str(getattr(attempt, "skipped_reason", "") or "")
        for attempt in outcome.attempts
        if _reserve_pools_of(str(getattr(attempt, "skipped_reason", "") or ""))
    ]
    return ReservePark(reasons[-1], park_not_before(db_path, pools=pools, now=now, config=config))


# --- the count -------------------------------------------------------------------------------------------------------

def _payload_of(job: Mapping[str, Any]) -> dict[str, Any]:
    """A job row's payload as a mapping, or ``{}`` when it is missing or not a JSON object."""
    raw = job.get("payload_json")
    if not raw:
        return {}
    try:
        loaded = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def reserve_parks(job: Mapping[str, Any]) -> int:
    """How many reserve parks a job already made: the counter its payload keeps (``reserve_parks``)."""
    try:
        return max(0, int(_payload_of(job).get(RESERVE_PARKS_KEY) or 0))
    except (TypeError, ValueError):
        return 0


def ordinary_parks(job: Mapping[str, Any]) -> int:
    """The parks that count toward ``[engine] max_quota_parks``: every wake but the reserve ones.

    ``wake_count`` counts every wake from a park, a reserve park included, so the reserve parks the job recorded are
    subtracted: an earlier reserve wake never pushes a later ordinary quota park over the limit.
    """
    try:
        wakes = int(job.get("wake_count") or 0)
    except (TypeError, ValueError):
        wakes = 0
    return max(0, wakes - reserve_parks(job))


def record_reserve_park(
    db_path: Path | str | None, job_id: str, *, expected_attempt: int | None = None
) -> bool:
    """Count one reserve park on the job's payload, so it never counts toward ``[engine] max_quota_parks``.

    The write is fenced like every other write of an attempt: a child whose attempt the row no longer holds records
    nothing, and the park it returned is the queue's own write. A payload that cannot be written is not a reason to
    fail the park: the job still waits, and the count is only what bounds the ordinary parks.
    """
    from agi_maestro.engine import jobs

    if db_path is None or not job_id:
        return False
    try:
        current = jobs.get_job(db_path, job_id)
        if current is None:
            return False
        payload = _payload_of(current)
        payload[RESERVE_PARKS_KEY] = reserve_parks(current) + 1
        written = jobs.update_payload(db_path, job_id, payload, expected_attempt=expected_attempt)
    except Exception:  # noqa: BLE001 - the park is the job's outcome; the count is bookkeeping
        return False
    return bool(written) and not written.get("stale")


# --- the dashboard ----------------------------------------------------------------------------------------------------

def reserve_document(reserve: Reserve | None, percent_left: Any) -> dict[str, Any]:
    """One window's reserve, as the dashboard shows it (ADR 0016 §2).

    ``state`` is ``active`` when the window is at or below the reserve (so a kind not in ``for`` is skipped),
    ``enforced`` when the reserve is configured and the quota is known but the window is still above it, and ``off``
    when there is no reserve for the pool or the quota is unknown — with the reason in ``reason``.
    """
    if reserve is None:
        return {"percent": None, "for": [], "state": "off", "reason": "no reserve for this pool"}
    document: dict[str, Any] = {
        "percent": reserve.percent,
        "for": list(reserve.kinds),
        "state": "off",
        "reason": None,
    }
    if percent_left is None:
        document["reason"] = "the quota is unknown, so the reserve is not enforced"
        return document
    try:
        left = float(percent_left)
    except (TypeError, ValueError):
        document["reason"] = "the quota is unknown, so the reserve is not enforced"
        return document
    document["state"] = "active" if left <= float(reserve.percent) else "enforced"
    return document
