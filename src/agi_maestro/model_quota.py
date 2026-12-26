"""AGI Maestro — read the account's remaining Antigravity quota (``agy -p /usage``).

Used to decide whether optional model work (measurements) may spend quota now or must wait. Read-only:
``/usage`` reports remaining percentages per quota group and spends nothing. Failure to read the quota is
reported as ``None`` (unknown); callers decide how conservative to be.

The parser keeps everything the CLI prints for a window — its group, its window label, the percentage left and the
reset time — because the usage dashboard follows a window between resets (ADR 0016 §2). ``read_quota`` still answers
the lowest percentage per group, which is what the measurement gate compares; ``read_quota_windows`` answers the
windows themselves, and ``record_samples`` writes one ``quota_samples`` row per window.

Two readers cost nothing and are what a fresh installation lives on: a run's own stream can report the quota while it
works (``record_stream_samples``, which a dispatch or an advisor turn hands over and which never fails it), and a pool
whose CLI has no reader of its own is read back from those samples while their window has not reset
(``stored_readings``/``with_stored_fallback``), so a known reading is never hidden by an unknown one.
"""

from __future__ import annotations

import os
import sqlite3
import subprocess
import tempfile
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from agi_maestro import osplatform
from agi_maestro.backends.base import QuotaReading

GROUP_GEMINI = "Gemini Models"
# How the windows of ``parse_usage`` were read: the source every sample of them records (ADR 0016 §2).
USAGE_SOURCE = "agy /usage"
# The source a reading the CLI reported in its own run stream records: claude prints ``rate_limit_event`` on every
# run, so a pool with no reader of its own still has samples, and the dashboard can follow its windows.
STREAM_SOURCE = "claude stream"

RUN: Callable[..., subprocess.CompletedProcess] = subprocess.run  # test seam


@dataclass(frozen=True)
class QuotaWindow:
    """One window of one quota group, as ``/usage`` reports it.

    ``window`` is the label the CLI prints for the window (``5h``, ``daily``, ...), and ``resets_at`` is the reset
    time it prints, kept as the CLI wrote it: the parser never invents a format, and a caller that needs a time
    parses it with ``jobs.parse_timestamp`` and treats an unreadable one as unknown. ``source`` is how the window was
    read, so a sample recorded from it says where it came from.
    """

    pool: str
    window: str | None
    percent_left: float | None
    resets_at: str | None = None
    source: str = USAGE_SOURCE


def parse_usage(text: str) -> list[QuotaWindow]:
    """``group<TAB>label<TAB>NN%<TAB>reset`` lines; NN% is remaining. One window per line, in the order printed.

    The reset column is optional (a line with three columns is a window whose reset time the CLI did not print), and
    a line that is not a percentage is skipped, and so is a line with no group: a window that belongs to no pool
    cannot be recorded or followed. The same group may appear twice with two windows: both are kept, and nothing is
    merged.
    """
    windows: list[QuotaWindow] = []
    for line in (text or "").splitlines():
        parts = [p.strip() for p in line.split("\t")]
        if len(parts) < 3 or not parts[0] or not parts[2].endswith("%"):
            continue
        try:
            pct = float(parts[2].rstrip("%").replace(",", "."))
        except ValueError:
            continue
        windows.append(
            QuotaWindow(
                pool=parts[0],
                window=parts[1] or None,
                percent_left=pct,
                resets_at=(parts[3] or None) if len(parts) > 3 else None,
            )
        )
    return windows


def percentages(windows: Iterable[QuotaWindow]) -> dict[str, float]:
    """The lowest percentage left per group: what the measurement gate compares against its floor."""
    groups: dict[str, float] = {}
    for window in windows:
        if window.percent_left is None:
            continue
        groups[window.pool] = min(window.percent_left, groups.get(window.pool, 100.0))
    return groups


def read_quota_windows(timeout_seconds: int = 60) -> list[QuotaWindow] | None:
    """Every window ``agy -p /usage`` reports, or ``None`` when the quota cannot be read."""
    from agi_maestro.agy_adapter import AntigravityCliAdapter

    if os.environ.get("AGI_MAESTRO_SKIP_QUOTA") == "1":  # tests: never run the real `agy`
        return None
    exe = AntigravityCliAdapter().discover_executable()
    if exe is None:
        return None
    try:
        with tempfile.TemporaryDirectory(prefix="agimaestro-usage-") as tmp:
            proc = RUN([str(exe), "-p", "/usage"], cwd=tmp, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout_seconds, stdin=subprocess.DEVNULL,
                       **osplatform.no_window_kwargs())
    except (OSError, subprocess.TimeoutExpired):
        return None
    windows = parse_usage(proc.stdout or "")
    return windows or None


def read_quota(timeout_seconds: int = 60, *, db_path: Path | str | None = None) -> dict[str, float] | None:
    """The lowest percentage left per group, or ``None`` when the quota cannot be read.

    With ``db_path``, every window read is also recorded in ``quota_samples`` (ADR 0016 §2), so the dashboard can
    follow a window between resets; a database that cannot be written never fails the read.
    """
    windows = read_quota_windows(timeout_seconds)
    if not windows:
        return None
    if db_path is not None:
        record_samples(db_path, windows)
    return percentages(windows) or None


def record_samples(
    db_path: Path | str,
    readings: Sequence[Any],
    *,
    read_at: datetime | None = None,
) -> int:
    """Write one ``quota_samples`` row per ``(pool, window)`` reading and return how many were written.

    ``readings`` are :class:`QuotaWindow` objects or ``QuotaReading`` objects (the backends' own type): both carry a
    pool, a window, a percentage left, a reset time and a source. A pool with two windows writes two rows, never one
    mixed row. A reading with no percentage is recorded too — the reader ran and reported nothing, which is a fact
    the dashboard shows — and a database that cannot be written returns 0 instead of failing the caller. A reading
    that came from this table in the first place is left out: it keeps the age it has.
    """
    rows = [_sample_row(reading, read_at=read_at) for reading in readings if not getattr(reading, "stored", False)]
    if not rows:
        return 0
    from agi_maestro.db import connect

    try:
        with connect(Path(db_path)) as conn:
            conn.executemany(
                """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
                   VALUES(?, ?, ?, ?, ?, ?)""",
                rows,
            )
            conn.commit()
    except Exception:  # noqa: BLE001 - a sample is a record; it never fails the read that produced it
        return 0
    return len(rows)


def record_stream_samples(
    db_path: Path | str | None,
    readings: Iterable[Any],
    *,
    read_at: datetime | None = None,
) -> int:
    """Store what a run's own stream reported about the quota, and never fail the run that reported it.

    This is the one place a dispatch or an advisor turn hands its stream readings over (claude prints
    ``rate_limit_event`` on every run, so those samples cost nothing): a database that cannot be written, a missing
    table or a malformed reading answers 0 and the run goes on. ``db_path=None`` writes nothing, which is the shape a
    caller without a database (a test, a script) gets.
    """
    if db_path is None:
        return 0
    try:
        found = [reading for reading in readings or ()]
    except Exception:  # noqa: BLE001 - an unreadable collection is nothing to record
        return 0
    if not found:
        return 0
    try:
        return record_samples(db_path, found, read_at=read_at)
    except Exception:  # noqa: BLE001 - a sample is a record; it never fails the run that produced it
        return 0


def stored_readings(
    db_path: Path | str | None,
    pool: str,
    *,
    now: datetime | None = None,
) -> list[QuotaReading]:
    """The newest stored sample of each window of a pool whose reset is still in the future.

    A pool whose CLI has no reader of its own (``claude``) is read from the samples its runs already reported: the
    newest sample per window is the reading, as long as the window it belongs to has not reset yet — after the reset
    the sample says nothing about the new window. The reading's source names the sample's own source and how old it
    is (``claude stream, 12 min``), so the dashboard says where the number came from and no type has to change. One
    reading per window, and nothing when no sample of the pool is still valid.
    """
    if db_path is None or not Path(db_path).is_file():
        return []
    moment = _utc(now) or datetime.now(timezone.utc)
    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT pool, window, percent_left, reset_at, read_at, source
                     FROM quota_samples
                    WHERE pool = ? AND percent_left IS NOT NULL AND reset_at IS NOT NULL AND reset_at <> ''
                    ORDER BY read_at DESC, sample_id DESC""",
                (str(pool),),
            ).fetchall()
    except sqlite3.Error:  # no quota_samples table yet, or a database that cannot be read
        return []
    found: list[QuotaReading] = []
    seen: set[str | None] = set()
    for row in rows:
        window = str(row["window"]) if row["window"] else None
        if window in seen:
            continue
        resets_at = _parse_instant(row["reset_at"])
        if resets_at is None or resets_at <= moment:
            continue
        seen.add(window)
        read_at = _parse_instant(row["read_at"])
        # A sample the fallback itself wrote carries the age it had then; only its base is kept, so an age never
        # stacks on an older age when a discovery records the same reading again.
        source = str(row["source"] or "").split(", ", 1)[0].strip()
        age = _age_text(moment - read_at) if read_at is not None else ""
        found.append(
            QuotaReading(
                pool=str(row["pool"]),
                percent_left=float(row["percent_left"]),
                resets_at=str(row["reset_at"]),
                source=f"{source}, {age}" if source and age else (source or age),
                window=window,
                stored=True,
            )
        )
    # One reading per window, in a stable order: the dashboard shows them apart, and a caller must not depend on which
    # sample of the same moment SQLite returns first.
    found.sort(key=lambda reading: reading.window or "")
    return found


def with_stored_fallback(
    db_path: Path | str | None,
    readings: Sequence[QuotaReading],
    *,
    now: datetime | None = None,
) -> list[QuotaReading]:
    """Replace a pool's unknown reading with its newest stored samples that are still valid.

    A reader with no reader for its pool (``QuotaReading.no_reader``) or one that ran and reported no percentage must
    not hide what the program already knows: when the pool has a sample whose window has not reset, that sample is
    the reading, and the "no reader" answer is only kept when there is nothing valid to show. An unknown sample is
    therefore never written over a known one that is still valid, and a reading that carries a percentage is passed
    through untouched.
    """
    resolved: list[QuotaReading] = []
    for reading in readings:
        if reading.percent_left is not None:
            resolved.append(reading)
            continue
        stored = stored_readings(db_path, reading.pool, now=now)
        resolved.extend(stored if stored else [reading])
    return resolved


def _utc(value: datetime | None) -> datetime | None:
    """A moment as aware UTC; ``None`` stays ``None``."""
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _parse_instant(value: Any) -> datetime | None:
    """A stored timestamp as aware UTC, or ``None`` when it is missing or unreadable."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _age_text(delta: timedelta) -> str:
    """How long ago a sample was read, in the shortest words: ``just now``, ``12 min``, ``3 h``, ``2 d``."""
    seconds = max(0.0, delta.total_seconds())
    if seconds < 90:
        return "just now"
    if seconds < 5400:
        return f"{int(seconds // 60)} min"
    if seconds < 172800:
        return f"{int(seconds // 3600)} h"
    return f"{int(seconds // 86400)} d"


def _sample_row(reading: Any, *, read_at: datetime | None) -> tuple[Any, ...]:
    """One reading as a ``quota_samples`` row: the pool, the window, the percentage, the reset, the time, the source."""
    moment = read_at or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    percent = getattr(reading, "percent_left", None)
    return (
        str(getattr(reading, "pool", "") or ""),
        (str(getattr(reading, "window", "") or "") or None),
        None if percent is None else float(percent),
        (str(getattr(reading, "resets_at", "") or "") or None),
        moment.astimezone(timezone.utc).isoformat(),
        str(getattr(reading, "source", "") or ""),
    )


def latest_reading(db_path: Path | str | None) -> dict[str, float] | None:
    """The newest recorded reading per pool, as :func:`read_quota` would answer it, or ``None`` when none is recorded.

    The GUI's spending previews read this instead of running ``agy -p /usage``: a preview never starts a CLI, and the
    last sample the program recorded is the reading the plan would have used a moment ago. The job reads the live
    quota again when it starts, so a pool that moved between the confirmation and the run is noticed there.
    """
    if db_path is None or not Path(db_path).is_file():
        return None
    import sqlite3
    from contextlib import closing

    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT pool, percent_left FROM quota_samples
                    WHERE percent_left IS NOT NULL
                      AND read_at = (SELECT MAX(read_at) FROM quota_samples newer
                                      WHERE newer.pool = quota_samples.pool)"""
            ).fetchall()
    except sqlite3.Error:  # no quota_samples table yet, or a database that cannot be read
        return None
    groups: dict[str, float] = {}
    for row in rows:
        pool = str(row["pool"])
        groups[pool] = min(float(row["percent_left"]), groups.get(pool, 100.0))
    return groups or None


def remaining_for(model_slug: str, quota: dict[str, float] | None) -> float | None:
    """Remaining percentage of the shared Gemini group, or None when unknown.

    The phase 1 agy reader has one pool for every model it serves, so ``model_slug`` does not select a group; it is
    kept because callers pass it. A model that draws from another pool is gated on that pool's own reading instead
    (``model_benchmarks.measurement_plan``).
    """
    if not quota or GROUP_GEMINI not in quota:
        return None
    return quota[GROUP_GEMINI]


def summary(quota: dict[str, float] | None) -> dict[str, Any]:
    return {"known": bool(quota), "groups": quota or {}}
