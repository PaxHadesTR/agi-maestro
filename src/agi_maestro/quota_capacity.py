"""How many calls a quota window holds, estimated from measurements only (ADR 0023 §3).

A pool that measures far below the largest pool of its own backend is not a worker: the second call of a job would
find it empty. The estimate is what tells such a pool from a real one, and it is decided from measurements, never by
name:

- **The consumption of one call.** The ``quota_samples`` rows of one ``(pool, window)`` pair that share a reset time
  are one instance of the window. Between two consecutive samples of it, the percentage left fell by the calls the
  dispatcher recorded in that pool in between: ``model_dispatches`` rows, which is where the probes, the gate runs, the
  research and evidence calls and the pipeline's own dispatches all end up (``budget.record_measurement``), so a
  measurement call counts exactly like a work call. Percent per call is the total drop over the total calls of every
  pair of the last 30 days.
- **Calls per window** is ``100 / percent per call``: the whole window at the rate the samples measured.
- **Tokens per window** is the same estimate over the tokens those calls used, from the pairs whose calls all recorded
  a token count. Two pools are compared in tokens when both have it: a short measurement call and a full audit are one
  call each, although the audit is twenty times the work, so a comparison in calls made a tiny pool that only ever ran
  short calls look larger than the pool that ran the audits (measured on the owner's data, 2026-12-22).
- **From the CLI's own records, when it keeps them** (``pool_history``, ADR 0026 §3): the tokens every call of this
  computer used in the window, over the share of the window that is gone. It sees the work done outside this program
  too and needs no history of ours, so it is preferred to the estimate above, also on the first day.
- **When it is unknown.** Fewer than :data:`MIN_PAIRS` sample pairs, or fewer than :data:`MIN_CALLS` calls between
  them, leave it unknown: an estimate from one call is a guess, and the rule then excludes nothing.
- **Several windows.** A pool that reports a five-hour window and a weekly one is two estimates, and the pool's
  capacity is the longest kind it reports: weekly, else 30d/monthly, else daily. A five-hour window is a rate limit,
  not a capacity — it says how fast the pool may be spent, not how much a job has to live in (ADR 0023 §3).

The small-pool rule itself is :func:`too_small_detail`: a pool far below the **largest pool of the same backend** is
too small to be a worker, whatever it holds in absolute numbers (ADR 0023 §3).

Nothing here writes, starts a CLI or decides which model may run: eligibility reads
:func:`estimates` through the discovery snapshot, and the usage dashboard shows it next to every window.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from agi_maestro import budget
from agi_maestro.db import connect

# The measurements older than this are not used: a window's rate changes with the account's habits, and a model that
# was expensive to run two months ago is not evidence about today.
LOOKBACK_DAYS = 30
# An estimate needs this many sample pairs and this many calls between them. Below that it is a guess, and a guess
# never excludes a pool.
MIN_PAIRS = 2
MIN_CALLS = 5
# The defaults of the two policy keys the rule reads (``eligibility.UserPolicy``, ADR 0023 §3). The absolute floor is
# off: no pool reaches it on the owner's data, where a heavy call is 20-150k tokens. The relative one is on.
DEFAULT_MIN_CALLS_PER_WINDOW = 0
DEFAULT_MIN_RELATIVE_CAPACITY = 0.5

# The window labels the readers print, and the words the estimate's detail uses. A label that is not here is used as
# the reader wrote it, like the dashboard does: the program never invents a window name.
WINDOW_WORDS: Mapping[str, str] = {
    "5h": "five-hour",
    "five hour limit remaining": "five-hour",
    "daily": "daily",
    "weekly": "weekly",
    "weekly limit remaining": "weekly",
    "30d": "30-day",
    "monthly": "monthly",
}

# How long each window kind is, in the three steps capacity cares about: 3 weekly, 2 30-day/monthly, 1 daily. A label
# that is not here — the five-hour window above all — has no length: a capacity is a week's worth of calls, and a
# five-hour window is a rate limit (ADR 0023 §3).
WINDOW_LENGTHS: Mapping[str, int] = {
    "weekly": 3,
    "weekly limit remaining": 3,
    "30d": 2,
    "monthly": 2,
    "daily": 1,
}

# Why an estimate is unknown, in the words the eligibility detail and the dashboard show.
REASON_TOO_FEW_PAIRS = "fewer than two sample pairs in the same reset period"
REASON_TOO_FEW_CALLS = "fewer than five calls between the samples"
REASON_NO_SAMPLE = "no sample of this window is recorded"
REASON_NO_CONSUMPTION = "the samples measured no consumption"
REASON_NO_LONGER_WINDOW = "the pool reports no window longer than the five-hour one"


@dataclass(frozen=True)
class WindowEstimate:
    """One ``(pool, window)`` pair's measured capacity, or the reason it cannot be estimated."""

    pool: str
    window: str | None
    calls: int = 0                                     # the calls the estimate counted
    pairs: int = 0                                     # the sample pairs it used
    percent_per_call: float | None = None              # the percentage of the window one call spends
    calls_per_window: float | None = None              # 100 / percent_per_call
    tokens_per_window: float | None = None             # the tokens the whole window holds at the measured rate
    reason: str = ""                                   # why it is unknown; empty when it is known
    from_records: bool = False                         # measured from the CLI's own records (pool_history)

    @property
    def known(self) -> bool:
        return self.calls_per_window is not None

    def window_text(self) -> str:
        """The window as the detail says it: ``weekly``, ``five-hour``, or ``window`` when the reader names none."""
        label = (self.window or "").strip().lower()
        return WINDOW_WORDS.get(label, label or "window")

    def detail(self) -> str:
        """One sentence: the estimate, or the reason it cannot be made."""
        if self.calls_per_window is None:
            return f"quota capacity unknown: {self.reason or 'not measured yet'}"
        if self.from_records and self.tokens_per_window is not None:
            return (f"about {_tokens_text(self.tokens_per_window)} tokens ({round(self.calls_per_window)} runs) per "
                    f"{self.window_text()} window")
        return f"about {round(self.calls_per_window)} calls per {self.window_text()} window"

    def document(self) -> dict[str, Any]:
        """The estimate as the usage dashboard and the GUI show it."""
        return {
            "calls_per_window": None if self.calls_per_window is None else round(self.calls_per_window, 1),
            "percent_per_call": None if self.percent_per_call is None else round(self.percent_per_call, 3),
            "calls": int(self.calls),
            "pairs": int(self.pairs),
            "detail": self.detail(),
        }


@dataclass(frozen=True)
class PoolEstimate:
    """Every window of one pool, and the one that says what the pool holds: the longest (ADR 0023 §3)."""

    pool: str
    windows: tuple[WindowEstimate, ...] = ()

    @property
    def capacity_window(self) -> WindowEstimate | None:
        """The longest window kind the pool reports — weekly, else 30d/monthly, else daily — when it was measured.

        The five-hour window is never it (``WINDOW_LENGTHS``): a rate limit says how fast the pool may be spent, not
        how many calls a job has to live in. A pool that reports no longer window, or one whose longest window could
        not be estimated, has no capacity, and nothing is excluded on the strength of a window that is not a capacity.
        """
        longest = _longest(self.windows)
        return longest if longest is not None and longest.calls_per_window is not None else None

    @property
    def calls_per_window(self) -> float | None:
        window = self.capacity_window
        return window.calls_per_window if window is not None else None

    @property
    def tokens_per_window(self) -> float | None:
        window = self.capacity_window
        return window.tokens_per_window if window is not None else None

    def detail(self) -> str:
        """The capacity window's sentence, or the reason the longest window could not be estimated."""
        window = self.capacity_window or _longest(self.windows)
        if window is not None:
            return window.detail()
        if not self.windows:
            return f"quota capacity unknown: {REASON_NO_SAMPLE}"
        return f"quota capacity unknown: {REASON_NO_LONGER_WINDOW}"

    def for_window(self, window: str | None) -> WindowEstimate | None:
        """The estimate of one window label, or ``None`` when the pool has no sample of it."""
        wanted = (window or "").strip().lower()
        for estimate in self.windows:
            if (estimate.window or "").strip().lower() == wanted:
                return estimate
        return None

    def document(self) -> dict[str, Any]:
        window = self.capacity_window
        return {
            "calls_per_window": None if self.calls_per_window is None else round(self.calls_per_window, 1),
            "capacity_window": window.window if window is not None else None,
            "detail": self.detail(),
            "windows": {str(estimate.window or ""): estimate.document() for estimate in self.windows},
        }


def window_length(window: str | None) -> int:
    """How long a window kind is for capacity: 3 weekly, 2 30d/monthly, 1 daily, 0 anything else (the five-hour).

    A label the table does not name has no length: the program never invents a window kind, and a window it does not
    know is never the one a pool is judged by (ADR 0023 §3).
    """
    return WINDOW_LENGTHS.get(str(window or "").strip().lower(), 0)


def _longest(windows: list[WindowEstimate]) -> WindowEstimate | None:
    """The longest of some windows, and of two of one length the smaller capacity: the conservative one.

    A measured window always comes before an unmeasured one of the same length. Two labels of one length are a real
    case — an app update renamed ``weekly`` to ``weekly limit remaining``, and the samples of both are inside the
    30-day lookback for a while — and preferring the unmeasured label would answer "no capacity" for a pool the other
    label measures. Only among measured windows does the smaller capacity win, and the label breaks a tie for a
    stable order.

    A pool that reports no window of a known length answers ``None``, even when one of its estimates is known.
    """
    candidates = [window for window in windows if window_length(window.window) > 0]
    if not candidates:
        return None
    return min(
        candidates,
        key=lambda window: (
            -window_length(window.window),
            window.calls_per_window is None,
            window.calls_per_window or 0.0,
            window.window or "",
        ),
    )


def estimates(
    db_path: Path | str | None,
    *,
    now: datetime | None = None,
    lookback_days: int = LOOKBACK_DAYS,
) -> dict[str, PoolEstimate]:
    """Every pool the samples know, with the measured capacity of each of its windows.

    A database that cannot be read answers ``{}``: no estimate, so nothing is excluded and nothing is shown. ``now``
    and ``lookback_days`` are the seam a test uses; the program always asks for the last 30 days.
    """
    if db_path is None or not Path(db_path).is_file():
        return {}
    moment = now if now is not None else datetime.now(timezone.utc)
    start = moment - timedelta(days=max(1, int(lookback_days)))
    try:
        samples = _samples(Path(db_path), start)
        calls = _calls(Path(db_path), start)
    except sqlite3.Error:  # a database without the tables (never migrated) measures nothing
        return {}
    by_window: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for sample in samples:
        by_window.setdefault((str(sample["pool"]), str(sample["window"] or "")), []).append(sample)
    by_pool: dict[str, list[WindowEstimate]] = {}
    for (pool, window), window_samples in sorted(by_window.items()):
        by_pool.setdefault(pool, []).append(
            _estimate_window(pool, window or None, window_samples, calls.get(pool, []))
        )
    for estimate in _from_records(Path(db_path), start):
        same = str(estimate.window or "").strip().lower()
        others = [known for known in by_pool.get(estimate.pool, ())
                  if str(known.window or "").strip().lower() != same]
        by_pool[estimate.pool] = [*others, estimate]
    return {pool: PoolEstimate(pool=pool, windows=tuple(windows)) for pool, windows in sorted(by_pool.items())}


def _from_records(db_path: Path, start: datetime) -> list[WindowEstimate]:
    """One estimate per pool and window from ``pool_history``'s rows: all its instances of the last 30 days together,
    so a window that was used up counts for more than one that has just begun."""
    from agi_maestro import pool_history

    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in pool_history.stored(db_path, since=start):
        grouped.setdefault((str(row["pool"]), str(row["window"])), []).append(row)
    found: list[WindowEstimate] = []
    for (pool, window), rows in sorted(grouped.items()):
        used = sum(float(row["percent_used"]) for row in rows)
        tokens = sum(int(row["tokens"]) for row in rows)
        sessions = sum(int(row["sessions"]) for row in rows)
        if used <= 0 or tokens <= 0 or sessions <= 0:
            continue
        found.append(WindowEstimate(
            pool=pool, window=window, calls=sessions, pairs=len(rows), percent_per_call=used / sessions,
            calls_per_window=100.0 * sessions / used, tokens_per_window=100.0 * tokens / used, from_records=True,
        ))
    return found


# The model family a CLI's vendor makes itself. Its pool is the CLI's main one; a pool that only sells other makers'
# models is a side pool, and as long as nobody measured it, it is treated as the small extra it usually is.
VENDOR_FAMILIES: Mapping[str, str] = {"agy": "gemini", "claude": "claude", "codex": "gpt", "vibe": "mistral"}


def unmeasured_side_pools(models: Iterable[Any], capacity: Mapping[str, Any]) -> frozenset[tuple[str, str]]:
    """``(backend, pool)`` of every pool that sells only other makers' models and cannot be judged yet (ADR 0026 §3).

    It was never measured, or no pool of the backend's own was, so there is nothing to compare its size with: a small
    pool is used up, and so measured, long before a large one. A backend whose own pool cannot be told, or that has one
    pool, has no side pool. Two measured pools are judged by their size (:func:`too_small_detail`), never by this.
    """
    families: dict[tuple[str, str], set[str]] = {}
    for model in models:
        pool = str(getattr(model, "quota_pool", "") or "").strip()
        if pool:
            key = (str(model.backend).strip().lower(), pool)
            families.setdefault(key, set()).add(str(getattr(model, "family", "") or "").strip().lower())
    side: set[tuple[str, str]] = set()
    for backend in {key[0] for key in families}:
        vendor = VENDOR_FAMILIES.get(backend)
        own = {pool for (name, pool), found in families.items() if name == backend and vendor in found}
        if not own:
            continue
        comparable = largest_capacity(capacity, own) is not None
        for name, pool in families:
            if name != backend or pool in own:
                continue
            estimate = capacity.get(pool)
            if not comparable or estimate is None or estimate.calls_per_window is None:
                side.add((backend, pool))
    return frozenset(side)


def tightest(readings: Iterable[Any], *, now: datetime | None = None) -> Any | None:
    """The reading that limits a pool: the window with the least left (ADR 0026 §3).

    A pool reports several windows. The first of them used to be taken, which is agy's five-hour one: it said 100%
    while the week had 10% left. A window whose reset time has passed is over, so its old percentage counts for
    nothing. ``None`` when no window has a percentage.
    """
    moment = now or datetime.now(timezone.utc)
    known = []
    for reading in readings:
        if getattr(reading, "percent_left", None) is None:
            continue
        reset = _parse_time(getattr(reading, "resets_at", None))
        if reset is not None and reset <= moment:
            continue
        known.append(reading)
    return min(known, key=lambda reading: float(reading.percent_left), default=None)


# The words a quota pool's name uses for a model family. A CLI update can rename a pool ("Gemini Models" ->
# "Google Gemini", "Claude and GPT models" -> "Partner models"); the program reads the name it observes and the names its
# own models carry, and these words are what says which of its pools an observed name means, when one of them says it at
# all (ADR 0023 §3).
FAMILY_HINTS: Mapping[str, tuple[str, ...]] = {
    "gemini": ("gemini", "google", "bard"),
    "claude": ("claude", "anthropic", "opus", "sonnet", "haiku"),
    "gpt": ("gpt", "openai", "codex", "o1", "o3"),
    "glm": ("glm", "zai", "zhipu", "z-ai"),
    "deepseek": ("deepseek",),
    "mistral": ("mistral", "codestral", "devstral"),
    "llama": ("llama", "meta"),
    "qwen": ("qwen", "alibaba", "tongyi"),
    "kimi": ("kimi", "moonshot"),
    "grok": ("grok", "xai", "x-ai"),
}


@dataclass(frozen=True)
class PoolNames:
    """How the pool names a backend's models carry relate to the names its quota reader reports.

    ``mapped`` is one entry per model pool name that the reader spells differently and that only one observed name can
    be: ``{"Gemini Models": "Google Gemini"}``. ``unknown`` is the pairs nobody can match — the model side (the names the
    ``ModelInfo`` rows carry) and the reading side (what ``read_quota`` reported) — which is what the
    ``quota_pool_unknown`` alert names, because a pool the reader spells otherwise is a pool the dispatcher never skips
    and the capacity rule never measures.
    """

    mapped: Mapping[str, str] = field(default_factory=dict)
    unknown: tuple[dict[str, Any], ...] = ()

    @property
    def known(self) -> bool:
        """Whether every model pool name has a reading (or none of them is unmatched)."""
        return not self.unknown


def family_hint(name: str) -> str | None:
    """The model family a pool name points at, or ``None`` when it names no family or more than one.

    "Google Gemini" is ``gemini``; "Claude and GPT models" names two families and answers ``None``, because a name that
    covers two pools can never say which of them an observed rename means.
    """
    words = {word for word in _words(name)}
    found = [family for family, hints in FAMILY_HINTS.items() if words & set(hints)]
    return found[0] if len(found) == 1 else None


def reconcile_pools(models: Iterable[Any], readings: Iterable[Any]) -> PoolNames:
    """Match a backend's model pool names with the names its quota reader reported (ADR 0023 §3).

    The reader and the model list name the same pools independently: ``ModelInfo.quota_pool`` comes from the backend's
    own mapping of a model's family (``backends/agy.py``'s ``QUOTA_POOLS``), and ``read_quota`` reports whatever the CLI
    prints. A CLI update that renames a pool leaves the two sides disagreeing, and then the dispatcher finds no reading
    for a candidate's pool and the capacity rule finds no samples for it. Renaming every model by hand is not a fix a
    program can ask of its owner, so a name that is gone from the readings is matched by its family hint when that
    says one thing and the reader reports one new name for it: "Gemini Models" -> "Google Gemini" is the rename, while
    two new names, or a name covering two families ("Claude and GPT models"), is a question only the owner can answer.

    Nothing here writes, and a side that names nothing to reconcile (no models, no readings) answers empty.
    """
    declared: dict[str, set[str]] = {}
    for model in models or ():
        pool = str(getattr(model, "quota_pool", "") or "").strip()
        if not pool:
            continue
        declared.setdefault(pool, set()).add(str(getattr(model, "family", "") or "").strip().lower())
    observed = [str(getattr(reading, "pool", "") or "").strip() for reading in readings or ()]
    observed_names = list(dict.fromkeys(name for name in observed if name))
    if not declared or not observed_names:
        return PoolNames()
    unmatched_declared = [name for name in declared if name not in observed_names]
    unmatched_observed = [name for name in observed_names if name not in declared]
    mapped: dict[str, str] = {}
    if unmatched_declared and unmatched_observed:
        by_hint: dict[str, list[str]] = {}
        for name in unmatched_observed:
            hint = family_hint(name)
            if hint is not None:
                by_hint.setdefault(hint, []).append(name)
        for declared_name in unmatched_declared:
            families = {family for family in declared[declared_name] if family}
            if len(families) != 1:
                continue  # one name over two families (agy's "Claude and GPT models") points at no single rename
            candidates = by_hint.get(next(iter(families)), [])
            if len(candidates) == 1 and candidates[0] not in mapped.values():
                mapped[declared_name] = candidates[0]
    unknown = [
        {"declared": declared_name, "observed": [name for name in unmatched_observed if name not in mapped.values()]}
        for declared_name in unmatched_declared
        if declared_name not in mapped
    ]
    return PoolNames(mapped=mapped, unknown=tuple(unknown))


def _words(name: str) -> list[str]:
    """The lower-case words of a name, split on everything that is not a letter or a digit."""
    return [word for word in re.split(r"[^0-9a-z]+", str(name or "").lower()) if word]


def calls_per_window(db_path: Path | str | None, pool: str | None) -> float | None:
    """The measured calls per window of one pool (its capacity window), or ``None`` when unknown."""
    name = (pool or "").strip()
    if not name:
        return None
    return estimates(db_path).get(name, PoolEstimate(pool=name)).calls_per_window


def below_threshold(estimate: PoolEstimate | None, threshold: int) -> bool:
    """Whether a pool's measured capacity is below ``threshold`` calls per window (0 turns the rule off).

    An unknown estimate is never below the threshold: a pool nobody measured is not excluded on a guess.
    """
    if threshold <= 0 or estimate is None:
        return False
    capacity = estimate.calls_per_window
    return capacity is not None and capacity < float(threshold)


def largest_capacity(capacity: Mapping[str, Any], pools: Iterable[str]) -> float | None:
    """The biggest measured capacity among ``pools``: the backend's largest pool (ADR 0023 §3).

    A pool the mapping does not name, or one whose samples were too thin to estimate, adds nothing: the largest pool is
    a measurement, never a guess. ``None`` when no pool of the list is measured.
    """
    measured = [
        calls
        for calls in (
            getattr((capacity or {}).get(str(pool).strip()), "calls_per_window", None) for pool in pools
        )
        if calls is not None
    ]
    return max(measured) if measured else None


def _largest_tokens(capacity: Mapping[str, Any], pools: Iterable[str]) -> float | None:
    """The biggest measured capacity among ``pools`` in tokens, or ``None`` when none has a token estimate."""
    measured = [
        tokens
        for tokens in (
            getattr((capacity or {}).get(str(pool).strip()), "tokens_per_window", None) for pool in pools
        )
        if tokens is not None
    ]
    return max(measured) if measured else None


def _tokens_text(tokens: float) -> str:
    """A token count as the detail says it: ``5.2M``, ``850k``, ``900``."""
    if tokens >= 1_000_000:
        return f"{tokens / 1_000_000:.1f}M"
    return f"{tokens / 1000:.0f}k" if tokens >= 1000 else f"{tokens:.0f}"


def too_small_detail(
    estimate: PoolEstimate | None,
    *,
    backend: str,
    other_pools: Iterable[str],
    capacity: Mapping[str, Any],
    min_calls_per_window: int = DEFAULT_MIN_CALLS_PER_WINDOW,
    min_relative_capacity: float = DEFAULT_MIN_RELATIVE_CAPACITY,
) -> str | None:
    """Why a pool is too small to be a worker, or ``None`` (ADR 0023 §3).

    Two rules, the absolute first, both on the pool's capacity window (the longest it reports, never the five-hour):

    - **absolute:** fewer calls per window than ``[policy] min_calls_per_window``. ``0`` turns it off, and it is off by
      default: no pool of the owner's data reaches a hundred heavy calls in a week, so an absolute floor excluded
      every one of them.
    - **relative:** fewer than ``[policy] min_relative_capacity`` of the biggest pool of the **same backend**
      (``other_pools`` are that backend's other pools). ``0`` turns it off. A backend with one pool, or one whose
      other pools are unmeasured, never meets it: the comparison needs a larger pool to compare with, and a backend
      whose only pool is small is a small backend, not a pool to drop. Compared in tokens when both pools have a token
      estimate, else in calls.
    """
    if estimate is None:
        return None
    calls = estimate.calls_per_window
    if calls is None:
        return None
    threshold = int(min_calls_per_window)
    if below_threshold(estimate, threshold):
        return f"{estimate.detail()} (threshold {threshold})"
    fraction = float(min_relative_capacity)
    if fraction <= 0:
        return None
    name = str(backend or "").strip() or "the backend"
    tokens = estimate.tokens_per_window
    largest_tokens = _largest_tokens(capacity, other_pools) if tokens is not None else None
    if tokens is not None and largest_tokens is not None:
        if tokens >= fraction * largest_tokens:
            return None
        window = estimate.capacity_window
        return (
            f"about {_tokens_text(tokens)} tokens per {window.window_text() if window else 'window'} window, "
            f"{_number(fraction * 100)}% of {name}'s largest pool ({_tokens_text(largest_tokens)}) is "
            f"{_tokens_text(fraction * largest_tokens)}"
        )
    largest = largest_capacity(capacity, other_pools)
    if largest is None or largest <= 0:
        return None
    floor = fraction * largest
    if float(calls) >= floor:
        return None
    return (
        f"{estimate.detail()}, {_number(fraction * 100)}% of {name}'s largest pool "
        f"({_number(largest)}) is {_number(floor)}"
    )


def _number(value: float) -> str:
    """A measured number as the detail says it: ``40``, not ``40.0``; ``7.5`` keeps its half."""
    number = float(value)
    whole = round(number)
    return f"{whole}" if abs(number - whole) < 1e-9 else f"{number:.1f}"


def _samples(db_path: Path, start: datetime) -> list[dict[str, Any]]:
    """Every sample with a percentage, oldest first, in the order the readers wrote them."""
    with connect(db_path) as conn:
        rows = conn.execute(
            """SELECT pool, window, percent_left, reset_at, read_at
                 FROM quota_samples
                WHERE percent_left IS NOT NULL
                ORDER BY read_at ASC, sample_id ASC""",
        ).fetchall()
    kept: list[dict[str, Any]] = []
    for row in rows:
        read_at = _parse_time(row["read_at"])
        if read_at is None or read_at < start:
            continue
        kept.append({**dict(row), "read_at_at": read_at})
    return kept


def _calls(db_path: Path, start: datetime) -> dict[str, list[tuple[datetime, int | None]]]:
    """The moment and the tokens of every call recorded per pool, oldest first, since ``start``.

    A row that sent nothing is not a call: a skipped attempt, a budget refusal and an in-flight reservation are left
    out, exactly as the usage dashboard leaves them out of its totals (``budget.NOT_REQUESTS``).

    The date half of ``start`` is the SQL bound and the parsed moment is the real one: the column is written in
    ``CURRENT_TIMESTAMP``'s format (``2026-12-09 11:00:00``) and a comparison against an ISO stamp would compare the
    separator, not the time.
    """
    placeholders = ", ".join("?" for _ in budget.NOT_REQUESTS)
    with connect(db_path) as conn:
        rows = conn.execute(
            f"""SELECT quota_pool, created_at, total_tokens FROM model_dispatches
                 WHERE COALESCE(NULLIF(quota_pool, ''), '') <> ''
                   AND created_at >= ?
                   AND dispatch_status NOT IN ({placeholders})
                   AND dispatch_status <> ?
                 ORDER BY created_at ASC""",
            (start.strftime("%Y-%m-%d"), *budget.NOT_REQUESTS, budget.PENDING_STATUS),
        ).fetchall()
    calls: dict[str, list[tuple[datetime, int | None]]] = {}
    for row in rows:
        moment = _parse_time(row["created_at"])
        if moment is None or moment < start:
            continue
        tokens = row["total_tokens"]
        calls.setdefault(str(row["quota_pool"]), []).append((moment, int(tokens) if tokens else None))
    return calls


def _estimate_window(
    pool: str,
    window: str | None,
    samples: list[dict[str, Any]],
    calls: list[tuple[datetime, int | None]],
) -> WindowEstimate:
    """One window's estimate: the percentage its sample pairs consumed, over the calls recorded between them."""
    if not samples:
        return WindowEstimate(pool=pool, window=window, reason=REASON_NO_SAMPLE)
    drop = 0.0
    counted = 0
    pairs = 0
    token_drop = 0.0
    tokens = 0
    for previous, current in zip(samples, samples[1:]):
        if not _same_reset(previous["reset_at"], current["reset_at"]):
            continue  # a new instance of the window: the drop across a reset says nothing about consumption
        previous_at = previous["read_at_at"]
        current_at = current["read_at_at"]
        if current_at < previous_at:
            continue
        consumed = float(previous["percent_left"]) - float(current["percent_left"])
        if consumed <= 0:
            continue  # nothing was spent, or the window was read again after a reset: not a measurement of a call
        used = [spent for moment, spent in calls if previous_at <= moment <= current_at]
        between = len(used)
        if between <= 0:
            continue  # the calls between two reads were recorded elsewhere (or not at all): no rate from this pair
        pairs += 1
        counted += between
        drop += consumed
        if all(spent is not None for spent in used):  # a call without a count would make the pool look smaller
            token_drop += consumed
            tokens += sum(spent for spent in used if spent is not None)
    if pairs < MIN_PAIRS:
        return WindowEstimate(pool=pool, window=window, calls=counted, pairs=pairs, reason=REASON_TOO_FEW_PAIRS)
    if counted < MIN_CALLS:
        return WindowEstimate(pool=pool, window=window, calls=counted, pairs=pairs, reason=REASON_TOO_FEW_CALLS)
    if drop <= 0:
        return WindowEstimate(pool=pool, window=window, calls=counted, pairs=pairs, reason=REASON_NO_CONSUMPTION)
    per_call = drop / counted
    return WindowEstimate(
        pool=pool,
        window=window,
        calls=counted,
        pairs=pairs,
        percent_per_call=per_call,
        calls_per_window=100.0 / per_call,
        tokens_per_window=100.0 * tokens / token_drop if token_drop > 0 and tokens > 0 else None,
    )


def _same_reset(left: Any, right: Any) -> bool:
    """Whether two stored reset times name the same instant (the raw text when neither can be read)."""
    left_at, right_at = _parse_time(left), _parse_time(right)
    if left_at is not None and right_at is not None:
        return left_at == right_at
    return str(left or "") == str(right or "")


def _parse_time(value: Any) -> datetime | None:
    """A stored time as an aware UTC datetime, or ``None`` when it is missing or unreadable."""
    from agi_maestro.engine import jobs

    return jobs.parse_timestamp(value)
