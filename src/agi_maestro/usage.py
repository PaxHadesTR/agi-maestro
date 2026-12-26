"""The usage and quota dashboard (ADR 0016 §2).

One document, built from the database alone, that the CLI (``agimaestro usage``), the local HTTP API
(``GET /api/v1/usage``) and the MCP read tool (``agimaestro_usage``) all return: the totals of a period, the same
totals grouped by project, kind, pool or model, and every quota window with its latest reading and its forecast.

- **The totals** are ``model_dispatches`` plus ``advisor_turns``. A dispatch counts only when it really ran: a
  ``SKIPPED`` attempt, a ``BUDGET_EXHAUSTED`` refusal and an in-flight ``PENDING`` reservation sent nothing, so they
  are left out (``budget.NOT_REQUESTS`` and ``budget.PENDING_STATUS``). An advisor turn is one request, with the
  tokens and the cost the CLI reported; it has no project, so under ``project`` it is its own group, ``advisor``.
- **The period** is ``today`` (the calendar day in UTC, the clock every stored timestamp uses), ``7d``, ``30d`` or
  ``month`` (the calendar month to date). A period longer than ``[retention] record_days`` is cut to it — the older
  rows are pruned, so counting them would report a total the database no longer holds — and the document says so in
  ``period.cut_to_days``.
- **The forecast** of a quota window is the time it runs out at the rate measured from ``quota_samples`` since its
  last reset: the samples that share the window's current reset time, first and last. ``seconds_left`` is measured
  from now and is never negative: a run-out time that has passed is a window estimated to be exhausted. With fewer
  than two of them, with no reset time, or with no consumption between them, the forecast is ``"unknown"`` with the
  reason and its stable ``reason_code``. It never guesses, and a pool no reader reports appears as ``unknown`` with
  that reason too.
- **The age of a reading.** Every window carries ``read_at`` and ``stale``: a reading older than two refresh intervals
  (``quota_refresh.STALE_AFTER_SECONDS``), or one no Engine refresh produced at all, is not current and the screen
  says so. A window whose ``reset_at`` has passed is over, so ``percent_left`` is ``None`` — the old percentage
  belongs to the window that ended — with the reason ``"the window has already reset"`` and the old value kept apart
  in ``percent_left_before_reset``.
- **The reserve** of a pool (``[quota.reserve]``, ADR 0016 §2) rides on every window of it: its ``percent``, the
  budget kinds it is kept ``for``, and its ``state`` — ``active`` when the window is at or below the reserve (so a
  kind not in ``for`` is skipped), ``enforced`` when the reserve is configured and the window is still above it, and
  ``off`` when the pool has no reserve or the quota is unknown, with the reason in ``reason``.
- **Who bills a pool** (ADR 0018 §2) is ``provider`` and ``via`` on every window: ``agy``'s pools are the Google
  account's Antigravity quota whatever model names they carry ("Claude and GPT models" included), ``vibe``'s are
  Mistral's, ``claude``'s Anthropic's, ``codex``'s OpenAI's and ``local``'s the local Ollama. A pool whose name names
  none is ``None`` in both, never a guess.
- **The remote embedding provider** (ADR 0021 §5) is ``remote_embeddings``: one entry per provider with a row in the
  period, plus the configured one when it has none yet — its requests, its failures, its daily limit and the last
  reason it failed. A remote embedding request is counted like a model call, and the key is never part of the answer.

The document is read-only: nothing here writes, and no backend CLI is started.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import budget, paths, quota_reserve
from agi_maestro.backends.base import NO_READER_SOURCE
from agi_maestro.db import connect
from agi_maestro.quota_refresh import STALE_AFTER_SECONDS

# The periods the dashboard offers, and the groupings.
PERIODS: tuple[str, ...] = ("today", "7d", "30d", "month")
GROUP_BYS: tuple[str, ...] = ("project", "kind", "pool", "model")
DEFAULT_PERIOD = "today"
DEFAULT_GROUP_BY = "project"

# The group a dispatch with no project counts under: it belongs to no project, and the dashboard says so.
UNATTRIBUTED = "unattributed"
# The group an advisor turn counts under when the grouping is the project: the advisor has no project.
ADVISOR_GROUP = "advisor"
# The group a row with no kind, pool or model counts under.
UNKNOWN = "unknown"

# The dispatch statuses that are not requests: nothing was sent to a provider. The per-job budget counts the same
# two, and the in-flight reservation row is the third (ADR 0015 §8, ADR 0016 §2).
NOT_REQUESTS: tuple[str, ...] = (*budget.NOT_REQUESTS, budget.PENDING_STATUS)

# The SQL that names a dispatch's group, per grouping. A literal per grouping, never a caller's string.
_DISPATCH_KEY_SQL: dict[str, str] = {
    "project": f"COALESCE(NULLIF(project_key, ''), '{UNATTRIBUTED}')",
    "kind": f"COALESCE(NULLIF(budget_kind, ''), '{UNKNOWN}')",
    "pool": f"COALESCE(NULLIF(quota_pool, ''), '{UNKNOWN}')",
    "model": f"COALESCE(NULLIF(requested_model, ''), '{UNKNOWN}')",
}
# The same for an advisor turn: it has no project, so the project grouping is its own group.
_ADVISOR_KEY_SQL: dict[str, str] = {
    "project": f"'{ADVISOR_GROUP}'",
    "kind": f"'{budget.KIND_ADVISOR_REPORT}'",
    "pool": f"COALESCE(NULLIF(quota_pool, ''), '{UNKNOWN}')",
    "model": f"COALESCE(NULLIF(model, ''), '{UNKNOWN}')",
}

# The provider each quota pool is billed to, and the CLI that serves it (ADR 0018 §2). A pool is named by the reader
# that reports it, so the names are the readers' own: `agy` reports "Gemini Models" and "Claude and GPT models", and
# both are billed to the Google account's Antigravity quota whatever model names they carry; `vibe` reports
# "Mistral API"; `claude`, `codex` and `local` report their own name.
PROVIDER_GOOGLE_ANTIGRAVITY = "google-antigravity"
PROVIDER_MISTRAL = "mistral"
PROVIDER_ANTHROPIC = "anthropic"
PROVIDER_OPENAI = "openai"
PROVIDER_LOCAL = "local"
VIA_AGY = "agy"
VIA_VIBE = "vibe"
VIA_CLAUDE = "claude"
VIA_CODEX = "codex"
VIA_OLLAMA = "ollama"

# The pool names the readers report, lower-cased, and the provider each is billed to.
POOL_OWNERS: Mapping[str, tuple[str, str]] = {
    "gemini models": (PROVIDER_GOOGLE_ANTIGRAVITY, VIA_AGY),
    "claude and gpt models": (PROVIDER_GOOGLE_ANTIGRAVITY, VIA_AGY),
    "mistral api": (PROVIDER_MISTRAL, VIA_VIBE),
    "mistral": (PROVIDER_MISTRAL, VIA_VIBE),
    "vibe": (PROVIDER_MISTRAL, VIA_VIBE),
    "claude": (PROVIDER_ANTHROPIC, VIA_CLAUDE),
    "anthropic": (PROVIDER_ANTHROPIC, VIA_CLAUDE),
    "codex": (PROVIDER_OPENAI, VIA_CODEX),
    "openai": (PROVIDER_OPENAI, VIA_CODEX),
    "local": (PROVIDER_LOCAL, VIA_OLLAMA),
    "ollama": (PROVIDER_LOCAL, VIA_OLLAMA),
}
# The backend prefix a pool name may carry (`agy:...`), and the provider it names.
POOL_PREFIX_OWNERS: Mapping[str, tuple[str, str]] = {
    "agy": (PROVIDER_GOOGLE_ANTIGRAVITY, VIA_AGY),
    "vibe": (PROVIDER_MISTRAL, VIA_VIBE),
    "mistral": (PROVIDER_MISTRAL, VIA_VIBE),
    "claude": (PROVIDER_ANTHROPIC, VIA_CLAUDE),
    "codex": (PROVIDER_OPENAI, VIA_CODEX),
    "ollama": (PROVIDER_LOCAL, VIA_OLLAMA),
    "local": (PROVIDER_LOCAL, VIA_OLLAMA),
}
# The words a pool name may carry when it is neither a known name nor a prefixed one. The order matters: a name that
# carries two of them is the first one's, and "Claude and GPT models" is a known name, so it never reaches here.
POOL_OWNER_HINTS: tuple[tuple[tuple[str, ...], tuple[str, str]], ...] = (
    (("antigravity", "gemini"), (PROVIDER_GOOGLE_ANTIGRAVITY, VIA_AGY)),
    (("mistral", "vibe"), (PROVIDER_MISTRAL, VIA_VIBE)),
    (("anthropic", "claude"), (PROVIDER_ANTHROPIC, VIA_CLAUDE)),
    (("openai", "codex", "gpt"), (PROVIDER_OPENAI, VIA_CODEX)),
    (("ollama", "local"), (PROVIDER_LOCAL, VIA_OLLAMA)),
)

# The reasons a forecast is unknown. Each names the fact that is missing, never a guess.
REASON_NO_READER = "no reader for this pool"
REASON_NO_SAMPLE = "no sample recorded yet"
REASON_NO_RESET = "no reset time"
REASON_TOO_FEW = "fewer than two samples since the reset"
REASON_NO_CONSUMPTION = "no consumption since the reset"
REASON_NO_PERCENTAGE = "the reader reported no percentage"
REASON_UNREADABLE_TIME = "the samples carry no readable time"
REASON_ALREADY_RESET = "the window has already reset"

# The stable code of each reason, so the GUI localizes it instead of showing the English text (ADR 0018 §1). The
# English text stays in ``reason`` for the CLI, the API and the advisor, and a code the screen does not know falls back
# to it.
REASON_CODES: Mapping[str, str] = {
    REASON_NO_READER: "no_reader",
    REASON_NO_SAMPLE: "no_sample",
    REASON_NO_RESET: "no_reset",
    REASON_TOO_FEW: "too_few_samples",
    REASON_NO_CONSUMPTION: "no_consumption",
    REASON_NO_PERCENTAGE: "no_percentage",
    REASON_UNREADABLE_TIME: "unreadable_time",
    REASON_ALREADY_RESET: "already_reset",
}


def build_usage(
    db_path: Path | str,
    *,
    period: str = DEFAULT_PERIOD,
    group_by: str = DEFAULT_GROUP_BY,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The usage and quota document of one period and one grouping (ADR 0016 §2).

    ``period`` is one of :data:`PERIODS` and ``group_by`` one of :data:`GROUP_BYS`; anything else is a ``ValueError``
    naming the accepted values, so a surface refuses it instead of answering a document nobody asked for. ``now`` is
    the clock (an aware datetime, or a stored timestamp); ``config`` is the parsed ``config.toml``, read here when it
    is ``None``. A ``[retention]`` table that cannot be read is a ``ValueError`` too: the built-in limit is shorter
    than the one the user may have configured, and cutting a period to it would report a total the user meant to keep.
    """
    if period not in PERIODS:
        raise ValueError(f"Unknown period {period!r}: use one of {', '.join(PERIODS)}.")
    if group_by not in GROUP_BYS:
        raise ValueError(f"Unknown grouping {group_by!r}: use one of {', '.join(GROUP_BYS)}.")
    moment = _moment(now)
    settings = _retention(config)
    record_days = int(settings["record_days"])
    start, end, requested_days, cut_to_days = _period_bounds(period, moment, record_days)
    db_file = Path(db_path)
    with connect(db_file) as conn:
        groups = _groups(conn, start=start, end=end, group_by=group_by)
    totals = _sum_groups(groups)
    return {
        "generated_at": moment.astimezone(timezone.utc).isoformat(),
        "period": {
            "name": period,
            "start": start.astimezone(timezone.utc).isoformat(),
            "end": end.astimezone(timezone.utc).isoformat(),
            "days": round((end - start).total_seconds() / 86400, 2),
            "requested_days": round(requested_days, 2),
            "cut_to_days": cut_to_days,
        },
        "group_by": group_by,
        "totals": totals,
        "groups": groups,
        "quota": _quota_document(
            db_file, now=moment, reserves=quota_reserve.settings_from_config(config)
        ),
        "retention": {"record_days": record_days},
        "remote_embeddings": _remote_embeddings_document(
            db_file, config, moment=moment, start=start, end=end
        ),
    }


def _remote_embeddings_document(
    db_file: Path,
    config: Mapping[str, Any] | None,
    *,
    moment: Any = None,
    start: Any = None,
    end: Any = None,
) -> list[dict[str, Any]]:
    """The remote embedding providers' requests of the period, counted like a model call (ADR 0021 §5).

    One entry per provider with a row in the period, plus the configured one when it has none yet: its name, the
    requests and failures it made, the daily limit it is held to and the last reason it failed. The key is never part
    of it. ``moment`` is the dashboard's clock and ``start``/``end`` its period bounds, so the period the document
    reports is the period it asked for — ``7d``, ``30d`` and ``month`` count every day of it — and never the real
    clock's.
    """
    from agi_maestro import remote_embeddings

    record = remote_embeddings.read_record(config)
    try:
        with connect(db_file) as conn:
            return remote_embeddings.usage_document(
                conn, record, moment=moment, start=start, end=end
            )
    except sqlite3.Error:
        # A database that cannot be read has no usage to report; the rest of the dashboard still answers.
        return []


# --- the period ------------------------------------------------------------------------------------------------------

def _moment(now: Any = None) -> datetime:
    """The dashboard's clock: the given instant, or now, always aware UTC (``jobs.parse_timestamp``).

    An aware ``now`` is converted to UTC before the period's midnights are computed: ``today`` and ``month`` are
    calendar days in UTC, the clock every stored timestamp uses, so a ``+03:00`` clock must not shift them.
    """
    from agi_maestro.engine import jobs

    return (jobs.parse_timestamp(now) or jobs.utcnow()).astimezone(timezone.utc)


def _stamp(value: datetime) -> str:
    """A time in the one format the queue compares: UTC, ISO 8601, microseconds (``jobs.stamp``)."""
    from agi_maestro.engine import jobs

    return str(jobs.stamp(value))


def _retention(config: Mapping[str, Any] | None) -> dict[str, int]:
    """``[retention]``, validated (``maintenance.retention_settings``): the record limit bounds every period."""
    from agi_maestro.maintenance import retention_settings

    return retention_settings(config if config is not None else paths.load_config())


def _period_bounds(
    period: str, now: datetime, record_days: int
) -> tuple[datetime, datetime, float, int | None]:
    """The period's start and end, its length in days, and the limit it was cut to (``None`` when it was not).

    ``today`` is the calendar day in UTC and ``month`` the calendar month to date, both from midnight; ``7d`` and
    ``30d`` are the last seven and thirty days up to now. A period longer than ``record_days`` starts ``record_days``
    before now instead, because the older rows are pruned.
    """
    if period == "today":
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    elif period == "7d":
        start = now - timedelta(days=7)
    elif period == "30d":
        start = now - timedelta(days=30)
    else:  # "month"
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    requested_days = max(0.0, (now - start).total_seconds() / 86400)
    if requested_days > float(record_days):
        return now - timedelta(days=record_days), now, requested_days, int(record_days)
    return start, now, requested_days, None


# --- the totals ------------------------------------------------------------------------------------------------------

def _groups(conn: sqlite3.Connection, *, start: datetime, end: datetime, group_by: str) -> list[dict[str, Any]]:
    """The period's totals per group: the dispatches that ran, plus the advisor's turns."""
    merged: dict[str, dict[str, Any]] = {}
    for row in _dispatch_groups(conn, start=start, end=end, group_by=group_by):
        merged[str(row["group_key"])] = _group_document(str(row["group_key"]), row)
    for row in _advisor_groups(conn, start=start, end=end, group_by=group_by):
        key = str(row["group_key"])
        current = merged.get(key)
        if current is None:
            merged[key] = _group_document(key, row)
            continue
        for field in ("requests", "input_tokens", "output_tokens", "total_tokens"):
            current[field] += int(row[field] or 0)
        current["cost_usd"] = round(current["cost_usd"] + float(row["cost_usd"] or 0.0), 6)
    return sorted(merged.values(), key=lambda group: (-group["requests"], group["key"]))


def _dispatch_groups(
    conn: sqlite3.Connection, *, start: datetime, end: datetime, group_by: str
) -> list[sqlite3.Row]:
    """One row per group of the dispatches that really ran in the period.

    The upper bound is inclusive: ``datetime()`` truncates to whole seconds, so a row written in the same second as
    ``end`` would be dropped by ``<`` even though it is not after the period's end.
    """
    placeholders = ", ".join("?" for _ in NOT_REQUESTS)
    return conn.execute(
        f"""SELECT {_DISPATCH_KEY_SQL[group_by]} AS group_key,
                   COUNT(*) AS requests,
                   COALESCE(SUM(input_tokens), 0) AS input_tokens,
                   COALESCE(SUM(output_tokens), 0) AS output_tokens,
                   COALESCE(SUM(total_tokens), 0) AS total_tokens,
                   COALESCE(SUM(cost_usd), 0) AS cost_usd
              FROM model_dispatches
             WHERE datetime(created_at) >= datetime(?)
               AND datetime(created_at) <= datetime(?)
               AND dispatch_status NOT IN ({placeholders})
             GROUP BY group_key""",
        (_stamp(start), _stamp(end), *NOT_REQUESTS),
    ).fetchall()


def _advisor_groups(
    conn: sqlite3.Connection, *, start: datetime, end: datetime, group_by: str
) -> list[sqlite3.Row]:
    """One row per group of the advisor's turns in the period: one request per turn, its tokens and its cost.

    The upper bound is inclusive, for the reason :func:`_dispatch_groups` gives.
    """
    return conn.execute(
        f"""SELECT {_ADVISOR_KEY_SQL[group_by]} AS group_key,
                   COUNT(*) AS requests,
                   COALESCE(SUM(input_tokens), 0) AS input_tokens,
                   COALESCE(SUM(output_tokens), 0) AS output_tokens,
                   COALESCE(SUM(total_tokens), 0) AS total_tokens,
                   COALESCE(SUM(cost_usd), 0) AS cost_usd
              FROM advisor_turns
             WHERE datetime(created_at) >= datetime(?)
               AND datetime(created_at) <= datetime(?)
             GROUP BY group_key""",
        (_stamp(start), _stamp(end)),
    ).fetchall()


def _group_document(key: str, row: Mapping[str, Any]) -> dict[str, Any]:
    """One group of the document: its key and the five totals."""
    return {
        "key": key,
        "requests": int(row["requests"] or 0),
        "input_tokens": int(row["input_tokens"] or 0),
        "output_tokens": int(row["output_tokens"] or 0),
        "total_tokens": int(row["total_tokens"] or 0),
        "cost_usd": round(float(row["cost_usd"] or 0.0), 6),
    }


def _sum_groups(groups: list[dict[str, Any]]) -> dict[str, Any]:
    """The period's totals: the sum of its groups, so the two can never disagree."""
    totals: dict[str, Any] = {
        "requests": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0.0,
    }
    for group in groups:
        for field in ("requests", "input_tokens", "output_tokens", "total_tokens"):
            totals[field] += int(group[field])
        totals["cost_usd"] = round(totals["cost_usd"] + float(group["cost_usd"]), 6)
    return totals


# --- the quota windows -----------------------------------------------------------------------------------------------

def _quota_document(
    db_path: Path, *, now: datetime, reserves: quota_reserve.ReserveSettings | None = None
) -> dict[str, Any]:
    """Every quota window with its latest sample and its forecast, and the pools no reader reports.

    The windows come from ``quota_samples``; a pool the latest discovery snapshot reports but that has no sample yet
    (a database upgraded a moment ago) shows the snapshot's own reading, and a pool the catalogue's models draw from
    with neither a sample nor a reading is listed as having no reader. A pool whose samples are all its reader's own
    "no reader" answer (``QuotaReading.no_reader``) is listed there too: the reader ran, but it has no reader for the
    pool, so "the reader reported no percentage" would name the wrong fact. Nothing is mixed: a pool with two windows
    is two entries.
    """
    settings = reserves if reserves is not None else quota_reserve.settings_from_config()
    capacity = _capacity_estimates(db_path)
    samples = _read_samples(db_path)
    readings, catalogue_pools = _snapshot_quota(db_path)
    by_pool: dict[str, list[dict[str, Any]]] = {}
    reading_pools: dict[str, list[dict[str, Any]]] = {}
    no_reader_pools: set[str] = set()
    for sample in samples:
        pool = str(sample["pool"])
        if _no_reader(sample["source"]):
            # The reader has no reader for the pool: its answer is not a reading of a window.
            no_reader_pools.add(pool)
            continue
        by_pool.setdefault(pool, []).append(sample)
    for reading in readings:
        pool = str(reading["pool"])
        if _no_reader(reading["source"]):
            no_reader_pools.add(pool)
            continue
        reading_pools.setdefault(pool, []).append(reading)
    windows: list[dict[str, Any]] = []
    without_reader: list[str] = []
    for pool in sorted(set(by_pool) | set(reading_pools) | set(catalogue_pools) | no_reader_pools):
        estimate = capacity.get(pool)
        if pool in by_pool:
            windows.extend(_sample_windows(pool, by_pool[pool], now=now, reserves=settings, capacity=estimate))
        elif pool in reading_pools:
            windows.extend(
                _reading_windows(pool, reading_pools[pool], now=now, reserves=settings, capacity=estimate)
            )
        else:
            without_reader.append(pool)
            windows.append(_window_document(pool=pool, window=None, percent_left=None, reset_at=None,
                                            read_at=None, source="", forecast=_unknown(REASON_NO_READER),
                                            reserves=settings, now=now, capacity=estimate))
    return {"windows": windows, "pools_without_reader": without_reader}


def _no_reader(source: Any) -> bool:
    """Whether a sample or a reading is its reader's own "no reader" answer (``QuotaReading.no_reader``)."""
    return str(source or "").startswith(NO_READER_SOURCE)


def _capacity_estimates(db_path: Path) -> dict[str, Any]:
    """Every pool's measured capacity, or ``{}`` when nothing was measured (ADR 0023 §3).

    A database that cannot be read, or one with no samples yet, leaves every window's capacity unknown: the dashboard
    then says so instead of showing a number nobody measured.
    """
    from agi_maestro import quota_capacity

    try:
        return dict(quota_capacity.estimates(db_path))
    except Exception:  # noqa: BLE001 - an estimate that cannot be read is simply unknown
        return {}


def _capacity_document(capacity: Any, window: str | None) -> dict[str, Any]:
    """This window's estimate as the document shows it: the calls per window, or the fact that it is unknown."""
    from agi_maestro import quota_capacity

    estimate = capacity.for_window(window) if capacity is not None else None
    if estimate is None:
        return {
            "calls_per_window": None,
            "percent_per_call": None,
            "calls": 0,
            "pairs": 0,
            "detail": f"quota capacity unknown: {quota_capacity.REASON_NO_SAMPLE}",
        }
    return estimate.document()


def _read_samples(db_path: Path) -> list[dict[str, Any]]:
    """Every recorded sample, oldest first, so a window's samples are in the order they were read."""
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                """SELECT pool, window, percent_left, reset_at, read_at, source
                     FROM quota_samples ORDER BY read_at ASC, sample_id ASC"""
            ).fetchall()
    except sqlite3.Error:  # a database without the table (never migrated) has no samples
        return []
    return [dict(row) for row in rows]


def _snapshot_quota(db_path: Path) -> tuple[list[dict[str, Any]], set[str]]:
    """The latest discovery snapshot's quota readings, and the pools its catalogue's models draw from."""
    try:
        from agi_maestro.discovery import latest_snapshot

        snapshot = latest_snapshot(db_path)
    except Exception:  # noqa: BLE001 - a snapshot that cannot be read leaves the samples alone
        return [], set()
    if snapshot is None:
        return [], set()
    readings = [
        {
            "pool": reading.pool,
            "window": reading.window,
            "percent_left": reading.percent_left,
            "reset_at": reading.resets_at,
            "source": reading.source,
        }
        for _backend, reading in snapshot.quota
    ]
    pools = {str(model.quota_pool) for model in snapshot.models if model.quota_pool}
    return readings, pools


def _sample_windows(
    pool: str,
    samples: list[dict[str, Any]],
    *,
    now: datetime,
    reserves: quota_reserve.ReserveSettings | None = None,
    capacity: Any = None,
) -> list[dict[str, Any]]:
    """One entry per window of a pool, from its samples: the latest one, and the forecast of its current reset."""
    by_window: dict[str, list[dict[str, Any]]] = {}
    for sample in samples:
        by_window.setdefault(str(sample["window"] or ""), []).append(sample)
    settings = reserves if reserves is not None else quota_reserve.settings_from_config()
    windows: list[dict[str, Any]] = []
    for label in sorted(by_window):
        window_samples = by_window[label]
        latest = window_samples[-1]
        windows.append(
            _window_document(
                pool=pool,
                window=label or None,
                percent_left=_optional_float(latest["percent_left"]),
                reset_at=latest["reset_at"],
                read_at=latest["read_at"],
                source=str(latest["source"] or ""),
                forecast=_forecast(window_samples, now=now),
                reserves=settings,
                now=now,
                capacity=capacity,
            )
        )
    return windows


def _reading_windows(
    pool: str,
    readings: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    reserves: quota_reserve.ReserveSettings | None = None,
    capacity: Any = None,
) -> list[dict[str, Any]]:
    """One entry per window of a pool that has a reading but no sample yet: the reading, and no forecast."""
    settings = reserves if reserves is not None else quota_reserve.settings_from_config()
    windows: list[dict[str, Any]] = []
    for reading in sorted(readings, key=lambda item: str(item["window"] or "")):
        windows.append(
            _window_document(
                pool=pool,
                window=reading["window"],
                percent_left=_optional_float(reading["percent_left"]),
                reset_at=reading["reset_at"],
                read_at=None,
                source=str(reading["source"] or ""),
                forecast=_unknown(REASON_NO_SAMPLE),
                reserves=settings,
                now=now,
                capacity=capacity,
            )
        )
    return windows


def _window_document(
    *,
    pool: str,
    window: str | None,
    percent_left: float | None,
    reset_at: Any,
    read_at: Any,
    source: str,
    forecast: dict[str, Any],
    reserves: quota_reserve.ReserveSettings | None = None,
    now: datetime | None = None,
    capacity: Any = None,
) -> dict[str, Any]:
    """One quota window of the document: the pool, the window, the latest reading, the forecast and the reserve.

    ``provider`` and ``via`` say who bills the pool and which CLI serves it (ADR 0018 §2), so the Usage screen can
    say that "Claude and GPT models" through Antigravity is the Google account's quota and not Anthropic's. A pool
    whose name names neither is ``None`` in both, never a guess.

    ``stale`` says the reading is not current: it is older than two refresh intervals
    (``quota_refresh.STALE_AFTER_SECONDS``), or no Engine refresh produced it at all (a snapshot reading with no
    sample). A window whose ``reset_at`` has passed is over, so ``percent_left`` is ``None`` — the old percentage
    belongs to the window that ended — and ``percent_left_before_reset`` keeps it apart for a caller that wants it.
    The reserve is computed on the percentage that is still current, so a window that reset is not enforced on a
    number that no longer means anything.

    ``capacity`` is the pool's measured estimate (``quota_capacity.PoolEstimate``, ADR 0023 §3): this window's
    ``calls_per_window``, the percentage one call spends and the calls and sample pairs it was measured from, so the
    screen can say "≈35 calls per window" next to the percentage. A window nobody measured carries ``null`` there,
    never a guess.
    """
    moment = now if now is not None else datetime.now(timezone.utc)
    reset_moment = _parse_time(reset_at)
    read_moment = _parse_time(read_at)
    expired = reset_moment is not None and reset_moment <= moment
    current = None if expired else percent_left
    if read_moment is None:
        # No sample carries this reading: no Engine refresh could have produced it, so it is not current either.
        stale = percent_left is not None
    else:
        stale = (moment - read_moment).total_seconds() > STALE_AFTER_SECONDS
    settings = reserves if reserves is not None else quota_reserve.settings_from_config()
    return {
        "pool": pool,
        "window": window,
        "percent_left": current,
        "percent_left_before_reset": percent_left if expired else None,
        "reset_at": None if reset_at is None else str(reset_at),
        "read_at": None if read_at is None else str(read_at),
        "source": source,
        "provider": pool_provider(pool),
        "via": pool_via(pool),
        "stale": stale,
        "expired": expired,
        "forecast": forecast,
        "reserve": quota_reserve.reserve_document(settings.for_pool(pool), current),
        "capacity": _capacity_document(capacity, window),
    }


def pool_provider(pool: str | None) -> str | None:
    """The provider a quota pool is billed to, or ``None`` when its name names none.

    ``agy``'s pools are the Google account's Antigravity quota whatever model names they carry, so "Claude and GPT
    models" is ``google-antigravity`` and not Anthropic's; ``vibe``'s are Mistral's, ``claude``'s Anthropic's,
    ``codex``'s OpenAI's and ``local``'s the local Ollama.
    """
    return _pool_owner(pool)[0]


def pool_via(pool: str | None) -> str | None:
    """The CLI that serves a quota pool (``agy``, ``vibe``, ``claude``, ``codex``, ``ollama``), or ``None``."""
    return _pool_owner(pool)[1]


def _pool_owner(pool: str | None) -> tuple[str | None, str | None]:
    """The provider and the CLI of one pool name: its known name, its backend prefix, or a word it carries."""
    name = str(pool or "").strip()
    if not name:
        return (None, None)
    lowered = name.lower()
    known = POOL_OWNERS.get(lowered)
    if known is not None:
        return known
    prefix, separator, _rest = lowered.partition(":")
    if separator and prefix in POOL_PREFIX_OWNERS:
        return POOL_PREFIX_OWNERS[prefix]
    for words, owner in POOL_OWNER_HINTS:
        if any(word in lowered for word in words):
            return owner
    return (None, None)


def _forecast(samples: list[dict[str, Any]], *, now: datetime) -> dict[str, Any]:
    """When the window runs out, at the rate its samples since the last reset measured.

    The window's current instance is the samples that share the latest sample's reset time. The rate is the
    percentage consumed between the first and the last of them over the time between the two reads, and the run-out
    time is the latest percentage left divided by that rate, after the last read. ``seconds_left`` is measured from
    ``now``, never negative: a run-out time that has already passed is a window estimated to be exhausted
    (``seconds_left: 0``, ``exhausted: true``), and ``runs_out_at`` keeps the time it was estimated at. Fewer than two
    samples with a percentage, no reset time, an unreadable time, no consumption, or a window whose reset has already
    passed leaves the forecast unknown with the reason: a run-out time of a window that is over would be a guess.
    """
    latest = samples[-1]
    if latest["percent_left"] is None:
        return _unknown(REASON_NO_PERCENTAGE)
    reset_at = _parse_time(latest["reset_at"])
    if reset_at is None:
        return _unknown(REASON_NO_RESET)
    if reset_at <= now:
        return _unknown(REASON_ALREADY_RESET)
    current = [
        sample
        for sample in samples
        if _same_reset(sample["reset_at"], latest["reset_at"]) and sample["percent_left"] is not None
    ]
    if len(current) < 2:
        return _unknown(REASON_TOO_FEW, samples=len(current))
    first, last = current[0], current[-1]
    first_at, last_at = _parse_time(first["read_at"]), _parse_time(last["read_at"])
    if first_at is None or last_at is None or last_at <= first_at:
        return _unknown(REASON_UNREADABLE_TIME, samples=len(current))
    consumed = float(first["percent_left"]) - float(last["percent_left"])
    if consumed <= 0:
        return _unknown(REASON_NO_CONSUMPTION, samples=len(current))
    rate_per_second = consumed / (last_at - first_at).total_seconds()
    seconds_left = float(last["percent_left"]) / rate_per_second
    runs_out_at = last_at + timedelta(seconds=seconds_left)
    remaining = (runs_out_at - now).total_seconds()
    exhausted = remaining <= 0
    return {
        "status": "known",
        "reason": None,
        "reason_code": None,
        "runs_out_at": runs_out_at.astimezone(timezone.utc).isoformat(),
        "seconds_left": 0.0 if exhausted else round(remaining, 1),
        "percent_per_hour": round(rate_per_second * 3600, 3),
        "samples": len(current),
        "before_reset": runs_out_at < reset_at,
        "exhausted": exhausted,
    }


def _unknown(reason: str, *, samples: int = 0) -> dict[str, Any]:
    """A forecast that cannot be made, with the fact that is missing and how many samples it had to work with."""
    return {
        "status": "unknown",
        "reason": reason,
        "reason_code": REASON_CODES.get(reason),
        "runs_out_at": None,
        "seconds_left": None,
        "percent_per_hour": None,
        "samples": int(samples),
        "before_reset": None,
        "exhausted": None,
    }


def _parse_time(value: Any) -> datetime | None:
    """A stored time as an aware UTC datetime, or ``None`` when it is missing or unreadable."""
    from agi_maestro.engine import jobs

    return jobs.parse_timestamp(value)


def _same_reset(left: Any, right: Any) -> bool:
    """Whether two stored reset times name the same instant (the raw text when neither can be read)."""
    left_at, right_at = _parse_time(left), _parse_time(right)
    if left_at is not None and right_at is not None:
        return left_at == right_at
    return str(left or "") == str(right or "")


def _optional_float(value: Any) -> float | None:
    """A stored number as a float, or ``None`` when it is missing or not a number."""
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
