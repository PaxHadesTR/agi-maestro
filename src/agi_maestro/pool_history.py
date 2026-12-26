"""What this computer's own CLI records say a quota pool holds (ADR 0026 §3).

A CLI can sell more than one quota pool, and one of them can be a small extra: agy's "Claude and GPT models" pool
holds about a fifteenth of its Gemini pool. A new installation has to know that before it builds its first routing
table, and before it spent anything. The facts are already on the machine: agy keeps the model and the tokens of every
call it made in its own conversation files, also of the calls made outside this program, and ``/usage`` says how much
of the window they used. Tokens used, divided by the share used, is what the whole window holds. Nothing is asked of a
model, and nothing is spent.

- **One row per window instance** (``pool_measurements``, a pool, a window and its reset time). A later read of the same
  window replaces it, because more of the window is used by then and the answer is better.
- **Only a window that was used enough counts** (:data:`MIN_USED_PERCENT`, :data:`MIN_SESSIONS`): ``/usage`` reports
  whole percents, so 1% used says nothing.
- **Work done on another computer is missing from the records**, so a pool can look smaller than it is, never larger.
  The rule that reads the estimate compares pools of one CLI with each other (``quota_capacity.too_small_detail``),
  and the owner can turn it off (``[policy] min_relative_capacity = 0``).

``quota_capacity.estimates`` reads the rows and prefers them to its own estimate from quota samples: those see only
the calls this program made.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from agi_maestro.db import connect

# How many days one instance of a window lasts, by the label the readers print. A label that is not here has no known
# beginning, so it is not measured; the five-hour window is a rate limit, not a capacity (ADR 0023 §3).
WINDOW_DAYS: dict[str, int] = {
    "weekly": 7,
    "weekly limit remaining": 7,
    "30d": 30,
    "monthly": 30,
    "daily": 1,
}
MIN_USED_PERCENT = 5.0
MIN_SESSIONS = 2


@dataclass(frozen=True)
class Measurement:
    """What one instance of a window held, as far as it was used."""

    backend: str
    pool: str
    window: str
    reset_at: str
    percent_used: float
    tokens: int
    calls: int
    sessions: int


def measure(
    db_path: Path | str | None,
    backends: Iterable[Any],
    readings: Iterable[tuple[str, Any]],
    *,
    now: datetime | None = None,
) -> list[Measurement]:
    """Measure every pool the backends' own records can answer for, and store it. Never raises.

    ``readings`` are the quota readings of this moment as ``(backend name, QuotaReading)``. A backend that keeps no
    records answers nothing and costs nothing; ``db_path=None`` measures without storing.
    """
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    by_backend: dict[str, list[Any]] = {}
    for name, reading in readings:
        by_backend.setdefault(str(name).strip().lower(), []).append(reading)
    found: list[Measurement] = []
    for backend in backends:
        name = str(getattr(backend, "name", "")).strip().lower()
        reader = getattr(backend, "local_usage", None)
        windows = _measurable(by_backend.get(name, ()), moment)
        if reader is None or not windows:
            continue
        try:
            usages = {usage.pool: usage for usage in reader({pool: start for pool, (start, _w) in windows.items()})}
        except Exception:  # noqa: BLE001 - records that cannot be read measure nothing
            continue
        for pool, (_start, reading) in windows.items():
            usage = usages.get(pool)
            if usage is None or not usage.complete or usage.tokens <= 0 or usage.sessions < MIN_SESSIONS:
                continue
            found.append(Measurement(
                backend=name, pool=pool, window=str(reading.window), reset_at=str(reading.resets_at),
                percent_used=100.0 - float(reading.percent_left), tokens=int(usage.tokens), calls=int(usage.calls),
                sessions=int(usage.sessions),
            ))
    if db_path is not None and found:
        _store(Path(db_path), found, moment)
    return found


def _measurable(readings: Iterable[Any], moment: datetime) -> dict[str, tuple[datetime, Any]]:
    """Per pool, the longest window that was used enough, and the moment its instance began."""
    chosen: dict[str, tuple[int, datetime, Any]] = {}
    for reading in readings:
        days = WINDOW_DAYS.get(str(getattr(reading, "window", "") or "").strip().lower(), 0)
        reset = _parse(getattr(reading, "resets_at", None))
        left = getattr(reading, "percent_left", None)
        if not days or reset is None or left is None or reset <= moment or 100.0 - float(left) < MIN_USED_PERCENT:
            continue
        pool = str(reading.pool)
        if pool not in chosen or days > chosen[pool][0]:
            chosen[pool] = (days, reset - timedelta(days=days), reading)
    return {pool: (start, reading) for pool, (_days, start, reading) in chosen.items()}


def _store(db_path: Path, rows: Iterable[Measurement], moment: datetime) -> None:
    try:
        with closing(connect(db_path)) as conn:
            conn.executemany(
                """INSERT INTO pool_measurements(backend, pool, window, reset_at, percent_used, tokens, calls,
                                                 sessions, measured_at)
                   VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(pool, window, reset_at) DO UPDATE SET
                       backend=excluded.backend, percent_used=excluded.percent_used, tokens=excluded.tokens,
                       calls=excluded.calls, sessions=excluded.sessions, measured_at=excluded.measured_at""",
                [(row.backend, row.pool, row.window, row.reset_at, row.percent_used, row.tokens, row.calls,
                  row.sessions, moment.isoformat()) for row in rows],
            )
            conn.commit()
    except sqlite3.Error:  # a measurement is never worth failing the discovery that made it
        return


def stored(db_path: Path | str, *, since: datetime) -> list[dict[str, Any]]:
    """The stored measurements whose window ended after ``since``, oldest first."""
    try:
        with closing(connect(Path(db_path))) as conn:
            rows = [dict(row) for row in conn.execute(
                """SELECT backend, pool, window, reset_at, percent_used, tokens, calls, sessions, measured_at
                     FROM pool_measurements ORDER BY reset_at ASC""").fetchall()]
    except sqlite3.Error:
        return []
    return [row for row in rows if (_parse(row["reset_at"]) or since) > since]


def _parse(value: Any) -> datetime | None:
    from agi_maestro.engine import jobs

    return jobs.parse_timestamp(value)
