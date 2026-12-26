"""The settings the program tunes from its own results, and the upkeep review's changes (ADR 0025 §1-§4).

The division of work is the one of ADR 0024, applied to the settings: the program collects facts, a closed rule or the
advisor judges, the program checks against the closed list and the bounds, applies, measures and undoes.

- **:func:`metrics` reads the records and nothing else.** For the kinds of work a setting affects it answers the
  success rate, the median and the ninetieth-percentile duration and how many runs ended at the time limit, from
  ``engine_jobs``, ``model_dispatches`` and the audit's own pass records. No model call, no clock of its own, no
  repository content.
- **One rule today, the ADR's ``time_limit``.** Two of the last five runs of a kind of work ended at its time limit:
  raise that limit by half, rounded up to a minute, up to three times the code's default. When no run of the last five
  ended there and the ninetieth percentile of the last ten is under a third of the value: lower it one step. Nothing
  else moves a limit by itself.
- **:func:`apply` is the only writer of a learned value.** It checks the closed list and the bounds, refuses a key the
  owner set in ``config.toml``, and writes both the learned file and the journal, with the baseline the change will be
  measured against and the operation that undoes it.
- **:func:`settle` measures every change.** After five finished runs of its kinds, or fourteen days, the change is
  KEPT or the old value returns (a ``REVERT`` row for the return). Fewer than three runs after fourteen days is
  "too few runs", and the value is KEPT.
- **One open change per key.** A change is measured before the next one is made, and at least three more runs must be
  finished after it: that is what the ADR's "once per 3 runs" limit means, and it is what keeps a limit from flapping
  between two values on the same data.

Nothing here may raise into the Engine loop. :func:`apply` answers a refusal instead of raising, :func:`run_pending`
catches what a step raises and records it as ``FAILED``, and the one exception that travels is
:class:`agi_maestro.budget.BudgetExhausted`: the review's row already holds the refusal, and the job handler writes it
into the job's document and answers a success, because the review is asked again next week (ADR 0025 §3).
"""

from __future__ import annotations

import math
import sqlite3
import statistics
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from agi_maestro import paths
from agi_maestro.db import connect
from agi_maestro.engine import schedules as engine_schedules
from agi_maestro.model_outcomes import FAILURE_STATUSES, SUCCESS_STATUSES
from agi_maestro.upkeep import journal, learned
from agi_maestro.upkeep import review as upkeep_review

# The codes the journal holds for this module's work: the ADR's rule, an advisor change, the owner's own word in
# `config.toml`, and the review's own row.
TIME_LIMIT = "time_limit"
ADVISOR_TUNE = "advisor_tune"
OWNER = "owner"
REVIEW = "review"
SETTLE = "settle"

# The undo operation of every learned value: ``{"operation": "learned_setting", "key": ..., "value": ...}``.
LEARNED_OPERATION = "learned_setting"

# The rule's numbers, from the ADR's table and §4.
LIMIT_WINDOW = 5          # "at least 2 of the last 5 runs ended at the time limit"
LIMIT_RUNS = 2
MEASURE_RUNS = 5          # "after five more runs"
MEASURE_DAYS = 14         # "or 14 days"
SETTLE_MIN_RUNS = 3       # fewer than three runs after 14 days is "too few runs"
MIN_RUNS_BETWEEN_CHANGES = 3   # "once per 3 runs"
REVERT_SUCCESS_DROP = 0.20     # "the success rate fell by 20 points or more"
REVERT_SLOWNESS = 1.5          # "the work became half as slow again"
REVERT_SUCCESS_TOLERANCE = 0.02  # ... "without more success"
MINUTE = 60

# The work each kind of setting affects, as the program records it: the Engine job kinds, and the task types of the
# dispatches a foreground run records without a job.
WORK_JOB_KINDS: dict[str, tuple[str, ...]] = {
    learned.AUDIT: ("audit",),
    learned.VERIFICATION: ("verification",),
    learned.REPAIR: ("execution",),
    learned.BENCHMARK: ("bench_run",),
}
WORK_TASK_TYPES: dict[str, tuple[str, ...]] = {
    learned.AUDIT: ("PRIMARY_AUDIT",),
    learned.VERIFICATION: ("ROUTINE_VERIFICATION", "CRITICAL_VERIFICATION"),
    learned.REPAIR: ("REPAIR", "REPAIR_WORKER", "DIFF_REVIEW"),
    learned.BENCHMARK: ("MODEL_MEASUREMENT",),
}
# A schedule's hour is measured by the audits it runs.
_WORK_ALIASES: dict[str, str] = {learned.SCHEDULE: learned.AUDIT}

# The texts a record carries when the run ended because its time ran out: a dispatch's status, a job's error, a pass's
# error. A record of another failure is not evidence for a limit.
_TIME_LIMIT_MARKERS: tuple[str, ...] = ("timeout", "timed out", "time budget", "time limit", "timed-out")
# The Engine job kind of a repair cycle, and the dispatches of its writers: `limits.repair_cycle_seconds` is the time
# one writer gets, so a writer's own `TIMEOUT` is the evidence for it. The job's error is whatever the repair met last
# — a `git` call, a test run — and says nothing about that limit.
_REPAIR_JOB_KIND: str = WORK_JOB_KINDS[learned.REPAIR][0]
_REPAIR_WRITERS: tuple[str, ...] = ("REPAIR", "REPAIR_WORKER")

# How many rows a read looks at before the recent ones are taken: a local database answers this at once, and a long
# history is never read whole.
_READ_LIMIT = 400


# --- the records -----------------------------------------------------------------------------------------------------

def _moment(value: Any) -> datetime | None:
    """A stored timestamp as an aware UTC datetime, whichever of the program's two formats it is in."""
    text = str(value or "").strip()
    if not text:
        return None
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _utc(now: Any = None) -> datetime:
    """The clock, aware and in UTC."""
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        return now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    parsed = _moment(now)
    return parsed if parsed is not None else datetime.now(timezone.utc)


def _moment_text(value: Any) -> str:
    """A stored timestamp as the date and the minute, for a sentence; ``unknown`` when it cannot be read."""
    parsed = _moment(value)
    return parsed.strftime("%Y-%m-%d %H:%M UTC") if parsed is not None else "unknown"


def _at_the_limit(text: Any) -> bool:
    """Whether the recorded text says the run ended at its time limit."""
    lowered = str(text or "").lower()
    return any(marker in lowered for marker in _TIME_LIMIT_MARKERS)


def _limit_hit(kind: str, error: Any) -> bool:
    """Whether one finished job's record says it ended at its own time limit.

    A repair cycle's job error is free text from whatever the cycle ran, so it is no evidence: its writers' dispatches
    are (:func:`_repair_timeouts`).
    """
    return kind != _REPAIR_JOB_KIND and _at_the_limit(error)


def _percentile(values: Sequence[float], fraction: float) -> float | None:
    """The nearest-rank percentile of a sequence: the smallest value at or above ``fraction`` of the ranks.

    ``ceil``, not a rounded product: the ninetieth percentile of ten values is the ninth of them, so one slow run
    of ten does not become the answer the ``time_limit`` rule reads.
    """
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    rank = max(1, min(len(ordered), math.ceil(fraction * len(ordered))))
    return ordered[rank - 1]


def _record_kinds(kinds: Iterable[str]) -> list[str]:
    """The kinds of work a setting affects, with the aliases resolved and the unknown ones dropped."""
    found: list[str] = []
    for kind in kinds:
        name = _WORK_ALIASES.get(str(kind), str(kind))
        if name in WORK_JOB_KINDS and name not in found:
            found.append(name)
    return found


def _seconds_between(start: Any, end: Any) -> float | None:
    """The seconds between two stored timestamps, or ``None`` when either is missing or out of order."""
    first, second = _moment(start), _moment(end)
    if first is None or second is None:
        return None
    seconds = (second - first).total_seconds()
    return seconds if seconds >= 0 else None


def _job_runs(
    conn: sqlite3.Connection, kinds: Sequence[str], project: str | None, since: datetime | None
) -> list[dict[str, Any]]:
    """The finished Engine jobs of the kinds, newest first, as the rule reads them."""
    job_kinds = [one for kind in kinds for one in WORK_JOB_KINDS.get(kind, ())]
    if not job_kinds:
        return []
    marks = ", ".join("?" for _ in job_kinds)
    sql = (
        "SELECT job_id, kind, project_key, state, error, started_at, finished_at, updated_at FROM engine_jobs "
        f"WHERE kind IN ({marks}) AND state IN ('SUCCEEDED', 'FAILED', 'CANCELLED', 'NEEDS_ATTENTION')"
    )
    values: list[Any] = list(job_kinds)
    if project:
        sql += " AND project_key=?"
        values.append(str(project))
    sql += " ORDER BY COALESCE(finished_at, updated_at) DESC LIMIT ?"
    values.append(_READ_LIMIT)
    runs: list[dict[str, Any]] = []
    for row in conn.execute(sql, values).fetchall():
        ended = _moment(row["finished_at"] or row["updated_at"])
        if since is not None and (ended is None or ended < since):
            continue
        runs.append(
            {
                "kind": str(row["kind"]),
                "subject": str(row["job_id"]),
                "project": str(row["project_key"] or ""),
                "started_at": _moment(row["started_at"]),
                "ended_at": ended,
                "seconds": _seconds_between(row["started_at"], row["finished_at"]),
                "ok": str(row["state"]) == "SUCCEEDED",
                "at_limit": _limit_hit(str(row["kind"]), row["error"]),
                "error": str(row["error"] or ""),
            }
        )
    return runs


def _audit_timeouts(conn: sqlite3.Connection) -> set[str]:
    """The Engine jobs whose audit recorded a pass or a run that stopped at its time limit.

    The audit's own records say it first: a pass that ended ``TIMEOUT`` records ``PRIMARY_PASS_TIMEOUT``, and a failed
    pass keeps the text in its row. The job's error carries it too when every pass timed out, but a run that timed out
    while another pass succeeded has no such error, and that is exactly the run the rule must see.
    """
    run_ids: set[str] = set()
    try:
        for row in conn.execute(
            "SELECT run_id FROM audit_events WHERE event_type='PRIMARY_PASS_TIMEOUT' "
            "ORDER BY event_id DESC LIMIT ?",
            (_READ_LIMIT,),
        ).fetchall():
            if row["run_id"]:
                run_ids.add(str(row["run_id"]))
        for row in conn.execute(
            "SELECT run_id, error FROM audit_primary_passes WHERE status='FAILED' "
            "ORDER BY finished_at DESC LIMIT ?",
            (_READ_LIMIT,),
        ).fetchall():
            if row["run_id"] and _at_the_limit(row["error"]):
                run_ids.add(str(row["run_id"]))
        if not run_ids:
            return set()
        marks = ", ".join("?" for _ in run_ids)
        jobs: set[str] = set()
        for row in conn.execute(
            f"SELECT engine_job_id FROM audit_runs WHERE run_id IN ({marks})", tuple(run_ids)
        ).fetchall():
            if row["engine_job_id"]:
                jobs.add(str(row["engine_job_id"]))
    except sqlite3.Error:
        return set()
    return jobs


def _repair_timeouts(conn: sqlite3.Connection, runs: Sequence[Mapping[str, Any]]) -> set[str]:
    """The execution jobs in which a repair writer stopped at its time limit.

    The writer's dispatch records it as ``TIMEOUT``. It names no job, so it belongs to the one that ran on the same
    project at that moment.
    """
    marks = ", ".join("?" for _ in _REPAIR_WRITERS)
    try:
        rows = conn.execute(
            f"SELECT project_key, created_at FROM model_dispatches WHERE task_type IN ({marks}) "
            "AND dispatch_status='TIMEOUT' ORDER BY created_at DESC LIMIT ?",
            (*_REPAIR_WRITERS, _READ_LIMIT),
        ).fetchall()
    except sqlite3.Error:
        return set()
    stopped = [(str(row["project_key"] or ""), _moment(row["created_at"])) for row in rows]
    return {
        str(run["subject"])
        for run in runs
        if run["kind"] == _REPAIR_JOB_KIND and run["started_at"] is not None and run["ended_at"] is not None
        and any(moment is not None and project == run["project"] and run["started_at"] <= moment <= run["ended_at"]
                for project, moment in stopped)
    }


def _dispatch_runs(
    conn: sqlite3.Connection, kinds: Sequence[str], project: str | None, since: datetime | None
) -> list[dict[str, Any]]:
    """The finished dispatches of the kinds, newest first: a foreground run's only record of itself."""
    task_types = [one for kind in kinds for one in WORK_TASK_TYPES.get(kind, ())]
    if not task_types:
        return []
    marks = ", ".join("?" for _ in task_types)
    sql = (
        "SELECT dispatch_id, task_type, dispatch_status, error_message, execution_duration, created_at "
        f"FROM model_dispatches WHERE task_type IN ({marks}) AND dispatch_status<>'PENDING'"
    )
    values: list[Any] = list(task_types)
    if project:
        sql += " AND project_key=?"
        values.append(str(project))
    sql += " ORDER BY created_at DESC LIMIT ?"
    values.append(_READ_LIMIT)
    runs: list[dict[str, Any]] = []
    for row in conn.execute(sql, values).fetchall():
        ended = _moment(row["created_at"])
        if since is not None and (ended is None or ended < since):
            continue
        status = str(row["dispatch_status"] or "").strip().upper()
        if status not in SUCCESS_STATUSES and status not in FAILURE_STATUSES:
            continue  # a candidate the quota or the policy skipped did no work, so it says nothing about the work
        duration = float(row["execution_duration"] or 0.0)
        runs.append(
            {
                "kind": str(row["task_type"]),
                "subject": str(row["dispatch_id"]),
                "ended_at": ended,
                "seconds": duration if duration > 0 else None,
                "ok": status in SUCCESS_STATUSES,
                "at_limit": status == "TIMEOUT" or _at_the_limit(row["error_message"]),
                "error": str(row["error_message"] or ""),
            }
        )
    return runs


def metrics(
    db_path: Path | str,
    kinds: Iterable[str],
    project: str | None = None,
    last: int = 10,
    *,
    since: Any = None,
) -> dict[str, Any]:
    """How the last finished runs of these kinds of work went (ADR 0025 §1, §4).

    ``kinds`` are names of :data:`agi_maestro.upkeep.learned.KINDS_OF_WORK` the setting affects; ``project`` limits the
    answer to one project; ``last`` is how many of the newest runs are counted; ``since`` counts only the runs that
    ended after a moment, which is what a change is measured over.

    The answer is ``{"kinds", "runs", "ok", "success_rate", "median_seconds", "p90_seconds", "at_limit", "records"}``,
    where ``records`` names the table the answer was read from. The Engine's jobs are read first: they are what a
    scheduled run leaves. A kind with no job at all — a run started from the terminal — is read from the dispatches it
    recorded instead, so a machine that only ever ran ``audit-now`` still has facts. A database without the tables, or
    without a file at all, answers an empty record: nothing is known, and no rule can fire on nothing.
    """
    db = Path(db_path)
    window = max(1, int(last))
    names = _record_kinds(kinds)
    empty = {
        "kinds": names,
        "runs": 0,
        "ok": 0,
        "success_rate": None,
        "median_seconds": None,
        "p90_seconds": None,
        "at_limit": 0,
        "records": "none",
    }
    if not names or not db.is_file():
        return empty
    moment = _moment(since) if not isinstance(since, datetime) else since
    try:
        with closing(connect(db)) as conn:
            job_runs = _job_runs(conn, names, project, moment)
            dispatch_runs = _dispatch_runs(conn, names, project, moment)
            if learned.AUDIT in names and job_runs:
                timed_out = _audit_timeouts(conn)
                for run in job_runs:
                    if run["kind"] == "audit" and run["subject"] in timed_out:
                        run["at_limit"] = True
            if learned.REPAIR in names and job_runs:
                stopped = _repair_timeouts(conn, job_runs)
                for run in job_runs:
                    if run["subject"] in stopped:
                        run["at_limit"] = True
    except sqlite3.Error:
        return empty
    runs = job_runs if job_runs else dispatch_runs
    records = "engine_jobs" if job_runs else ("model_dispatches" if dispatch_runs else "none")
    if not runs:
        return empty
    runs = runs[:window]
    durations = [run["seconds"] for run in runs if run["seconds"] is not None]
    ok = sum(1 for run in runs if run["ok"])
    return {
        "kinds": names,
        "runs": len(runs),
        "ok": ok,
        "success_rate": round(ok / len(runs), 4),
        "median_seconds": round(float(statistics.median(durations)), 1) if durations else None,
        "p90_seconds": round(float(_percentile(durations, 0.9) or 0.0), 1) if durations else None,
        "at_limit": sum(1 for run in runs if run["at_limit"]),
        "records": records,
    }


def runs_since(db_path: Path | str, kinds: Iterable[str], moment: Any, *, project: str | None = None) -> int:
    """How many finished runs of these kinds ended after ``moment``."""
    return int(metrics(db_path, kinds, project, last=_READ_LIMIT, since=_utc(moment)).get("runs") or 0)


# --- the effective value of one key ----------------------------------------------------------------------------------

def current_value(key: str, config: Mapping[str, Any] | None = None) -> int:
    """The value a setting has now: the owner's file, then the program's own learned value, then the default.

    ``config`` is the effective configuration when the caller already holds it; without it the file and the learned
    document are read here, through ``paths.load_config``, which already lays the learned values under the file.
    """
    entry = learned.tunable(key)
    try:
        loaded = config if config is not None else paths.load_config()
    except (OSError, ValueError):
        return entry.default
    node: Any = loaded
    for segment in entry.key.split("."):
        if not isinstance(node, Mapping) or segment not in node:
            return entry.default
        node = node[segment]
    if isinstance(node, int) and not isinstance(node, bool) and entry.minimum <= node <= entry.maximum:
        return int(node)
    return entry.default


def _step_down(entry: learned.Tunable, value: int) -> int:
    """One step below ``value``, never under the entry's minimum."""
    return max(entry.minimum, min(value, entry.maximum) - max(1, entry.step))


def _round_up_minute(seconds: float) -> int:
    """``seconds`` rounded up to a whole minute."""
    return int(-(-float(seconds) // MINUTE) * MINUTE)


def _limit_keys() -> tuple[str, ...]:
    """The three ``limits.*`` keys, in the closed list's order."""
    return tuple(key for key in learned.KEYS if key.startswith("limits."))


# --- what the journal says about one key -----------------------------------------------------------------------------

def _setting_rows(db_path: Path | str, key: str) -> list[dict[str, Any]]:
    """Every journal row that changed, returned or refused one setting, newest first."""
    rows = journal.recent(db_path, subject=str(key), limit=journal.DEFAULT_LIMIT)
    return [row for row in rows if _names_the_setting(row, key)]


def _names_the_setting(row: Mapping[str, Any], key: str) -> bool:
    """Whether a journal row is about one learned value: its ``after`` or ``before`` names the key and a value."""
    for column in ("after", "before"):
        document = row.get(column)
        if isinstance(document, Mapping) and str(document.get("key") or "") == str(key) and "value" in document:
            return True
    return False


def owner_spoke(db_path: Path | str, key: str) -> bool:
    """Whether the owner has decided about this key: an undo, or the program's own value taken back.

    An ``UNDONE`` row of a learned value is the owner's own word (ADR 0025 §6): the program does not tune that key
    again, and the value it has — the owner's, or the built-in default — is what stays.
    """
    return any(row["status"] == journal.UNDONE for row in _setting_rows(db_path, key))


def open_change(db_path: Path | str, key: str) -> dict[str, Any] | None:
    """The newest change of this key that is still being measured, if there is one."""
    for row in _setting_rows(db_path, key):
        if row["kind"] == journal.TUNE and row["status"] == journal.DONE:
            return row
    return None


def may_change(db_path: Path | str, key: str, *, now: Any = None) -> str | None:
    """Why the program must not change this key now, or ``None`` when it may.

    Three conditions, all of ADR 0025: the owner has not spoken about the key; the previous change of it has been
    measured (none is still ``DONE``); and at least :data:`MIN_RUNS_BETWEEN_CHANGES` runs of its kinds finished after
    the newest change — the ADR's "once per 3 runs", which is also what keeps a value from flapping on the same records.
    """
    entry = learned.tunable(key)
    if owner_spoke(db_path, entry.key):
        return "the owner set this value by hand, so the program does not tune it"
    change = open_change(db_path, entry.key)
    if change is not None:
        return f"the change of {_moment_text(change.get('created_at'))} is still being measured"
    rows = _setting_rows(db_path, entry.key)
    if rows:
        since = _moment(rows[0].get("created_at"))
        if since is not None:
            done = runs_since(db_path, entry.affects, since)
            if done < MIN_RUNS_BETWEEN_CHANGES:
                return (
                    f"only {done} finished run(s) of {', '.join(_record_kinds(entry.affects))} since the last change; "
                    f"{MIN_RUNS_BETWEEN_CHANGES} are needed"
                )
    return None


# --- the closed rule -------------------------------------------------------------------------------------------------

def time_limit_plan(
    db_path: Path | str,
    *,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
) -> list[dict[str, Any]]:
    """What the ``time_limit`` rule would change now, one entry per setting (ADR 0025 §1).

    Each entry is ``{"key", "from", "to", "reason", "metric"}``. Raise by half when two of the last five runs ended at
    the limit, rounded up to a minute and never past three times the default; lower one step when no run of the last
    five ended there, at least :data:`LIMIT_WINDOW` runs of those kinds are recorded, and the ninetieth percentile of
    the last ten is under a third of the value. The run count is the lowering's own guard: one quick — even failed —
    run says nothing about a limit, and a value lowered on it would only be raised again. Bounds hold in both
    directions, and :func:`may_change` has the last word — it is what keeps the rule from acting twice on one record.
    A key the owner set in ``config.toml`` is not planned at all: the file wins (ADR 0025 §2), so :func:`apply` would
    refuse it, and planning it anyway would queue an ``upkeep`` job every hour that could do nothing. Nothing is
    written here: :func:`apply` is the writer.
    """
    plans: list[dict[str, Any]] = []
    for name in _limit_keys():
        entry = learned.tunable(name)
        if _owner_value_in_file(entry.key) is not None:
            continue  # the owner's own value in config.toml: there is nothing for a rule to tune
        if may_change(db_path, entry.key, now=now) is not None:
            continue
        value = current_value(entry.key, config)
        recent = metrics(db_path, entry.affects, last=LIMIT_WINDOW)
        if int(recent.get("at_limit") or 0) >= LIMIT_RUNS:
            target = _round_up_minute(value * 1.5)
            if value < target <= entry.maximum:
                plans.append(
                    {
                        "key": entry.key,
                        "from": value,
                        "to": target,
                        "reason": (
                            f"{recent['at_limit']} of the last {recent['runs']} runs of "
                            f"{', '.join(recent['kinds'])} ended at the limit"
                        ),
                        "metric": recent,
                    }
                )
            continue  # runs still end at the limit: a lowering is not justified, and nothing else is left
        slower = metrics(db_path, entry.affects, last=10)
        p90 = slower.get("p90_seconds")
        if (
            int(slower.get("at_limit") or 0) == 0
            and int(slower.get("runs") or 0) >= LIMIT_WINDOW
            and p90 is not None
            and float(p90) < value / 3
        ):
            target = _step_down(entry, value)
            if target < value:
                plans.append(
                    {
                        "key": entry.key,
                        "from": value,
                        "to": target,
                        "reason": (
                            f"the slowest of the last {slower['runs']} runs took {int(float(p90))} s, "
                            f"under a third of {value} s"
                        ),
                        "metric": slower,
                    }
                )
    return plans


# --- applying one value ----------------------------------------------------------------------------------------------

def _owner_value_in_file(key: str) -> Any:
    """The value ``config.toml`` itself sets for one key, or ``None``: the file alone, never a learned value."""
    try:
        loaded = paths.load_config(paths.config_path())
    except (OSError, ValueError):
        return None
    node: Any = loaded
    for segment in str(key).split("."):
        if not isinstance(node, Mapping) or segment not in node:
            return None
        node = node[segment]
    return node


def apply(
    db_path: Path | str,
    key: str,
    value: Any,
    reason: str,
    *,
    decided_by: str = journal.BY_RULE,
    home: Path | None = None,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """Store one tuned value with its journal row and answer what happened; a refusal is an answer, not a raise.

    A key outside the closed list, a value outside its bounds, and a key the owner set in ``config.toml`` are refused
    with a reason: the owner's value wins (ADR 0025 §2), so there is nothing to tune. The journal row carries the value
    before and after, the records the change will be measured against, and the undo operation
    ``{"operation": "learned_setting", "key": ..., "value": <the value the key had before>}``. The answer is
    ``{"applied": bool, "key", "value", ...}`` in both cases.
    """
    moment = _utc(now)
    try:
        entry = learned.tunable(key)
        number = learned.coerce(entry.key, value)
    except learned.LearnedError as exc:
        return {"applied": False, "key": str(key), "value": value, "refusal": str(exc)}
    if decided_by not in journal.DECIDERS:
        return {"applied": False, "key": entry.key, "value": number, "refusal": f"unknown decider {decided_by!r}"}
    if _owner_value_in_file(entry.key) is not None:
        return {
            "applied": False,
            "key": entry.key,
            "value": number,
            "refusal": f"the owner set {entry.key} in config.toml, and the file wins",
        }
    previous = learned.entry(entry.key, home)
    before = int(previous["value"]) if previous else current_value(entry.key, config)
    baseline = metrics(db_path, entry.affects, last=MEASURE_RUNS)
    code = _code_for(entry.key, decided_by)
    action_id = journal.record(
        db_path,
        kind=journal.TUNE,
        code=code,
        subject=entry.key,
        reason=reason,
        decided_by=decided_by,
        status=journal.DONE,
        before={"key": entry.key, "value": before, "learned": previous is not None},
        after={"key": entry.key, "value": number, "rule": code},
        # Nothing was learned before the change: the undo removes the value, and the default applies again.
        undo={"operation": LEARNED_OPERATION, "key": entry.key,
              "value": int(previous["value"]) if previous else None},
        metric=baseline,
        now=moment,
    )
    stored = learned.set_value(
        home,
        entry.key,
        number,
        reason=reason,
        decided_by=decided_by,
        action_id=action_id,
        now=moment,
    )
    return {
        "applied": True,
        "key": entry.key,
        "value": number,
        "from": before,
        "action_id": action_id,
        "metric": baseline,
        "stored": stored,
        "schedules": _apply_schedule_hour(db_path, entry.key, number, now=moment),
    }


def _code_for(key: str, decided_by: str) -> str:
    """The journal code of one change: the rule that planned it, or the advisor that asked for it."""
    if key in _limit_keys() and decided_by == journal.BY_RULE:
        return TIME_LIMIT
    if decided_by == journal.BY_ADVISOR:
        return ADVISOR_TUNE
    return OWNER


def _apply_schedule_hour(db_path: Path | str, key: str, hour: int, *, now: Any = None) -> list[dict[str, Any]]:
    """Move an audit schedule the program set itself to ``hour`` o'clock (ADR 0025 §2).

    Only an audit schedule the owner did not change is moved, and only one that differs from the program's default in
    the hour alone: one the owner edited is the owner's, whatever the advisor thinks. The row is not marked user-owned,
    so a later change, a return and an undo can move it again. The change is in the journal row of the setting, which
    is what makes it visible and undoable.
    """
    if key != "schedules.audit_hour":
        return []
    changes: list[dict[str, Any]] = []
    for row in engine_schedules.list_schedules(db_path):
        if str(row.get("kind")) != engine_schedules.AUDIT_KIND:
            continue
        if int(row.get("user_owned") or 0):
            continue
        fields = engine_schedules.DEFAULT_AUDIT_CRON.split()
        present = str(row.get("cron") or "").split()
        if len(present) != len(fields) or present[:1] + present[2:] != fields[:1] + fields[2:]:
            continue  # another day or minute: somebody chose this time
        fields[1] = str(int(hour))
        cron_text = " ".join(fields)
        if cron_text == " ".join(present):
            continue
        _set_program_cron(db_path, row, cron_text, _utc(now))
        changes.append({"schedule_id": str(row["schedule_id"]), "cron": cron_text})
    return changes


def _set_program_cron(db_path: Path | str, row: Mapping[str, Any], cron_text: str, moment: datetime) -> None:
    """Write one schedule's cron without marking it the owner's (ADR 0025 §2).

    ``engine_schedules.set_cron`` is the owner's edit: it sets ``user_owned``, which is what keeps a later sync and
    a later tuning away. This is the program's own change, so the flag stays as it was, and only the cron, its next
    occurrence and the project's copy of it move.
    """
    from agi_maestro.engine import jobs as job_queue

    at = job_queue.stamp(moment)
    upcoming = engine_schedules._next_run(cron_text, moment)
    with closing(connect(Path(db_path))) as conn, conn:
        conn.execute(
            "UPDATE engine_schedules SET cron=?, next_run_at=?, updated_at=? WHERE schedule_id=?",
            (cron_text, upcoming, at, str(row["schedule_id"])),
        )
        project_key = str(row.get("project_key") or "")
        if project_key:
            conn.execute(
                "UPDATE projects SET schedule_cron=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                (cron_text, project_key),
            )


# --- settling a change -----------------------------------------------------------------------------------------------

def settle(
    db_path: Path | str,
    *,
    home: Path | None = None,
    now: Any = None,
) -> list[dict[str, Any]]:
    """Measure every change that is due, keep or return it, and answer one entry per change (ADR 0025 §4).

    A change is due after five finished runs of its kinds, or after fourteen days. It returns when the success rate of
    those runs fell by twenty points or more, or when the work became half as slow again without more success: the old
    value goes back, a ``REVERT`` row records the return, and the change is marked ``REVERTED``. Otherwise it is KEPT.
    A change older than fourteen days with fewer than three runs of its kinds since is KEPT as "too few runs": the
    program cannot judge it, and a value that was not measured is not withdrawn on a guess.
    """
    moment = _utc(now)
    answers: list[dict[str, Any]] = []
    for row in journal.recent(db_path, kind=journal.TUNE, limit=100):
        after = row.get("after")
        if row.get("status") != journal.DONE:
            continue
        if not isinstance(after, Mapping) or "key" not in after or "value" not in after:
            continue  # the review's own row, not a changed value
        key = str(after["key"])
        entry = learned.TUNABLE_BY_KEY.get(key)
        if entry is None:
            answers.append({"action_id": row["action_id"], "key": key, "status": "SKIPPED", "reason": "unknown key"})
            continue
        changed_at = _moment(row.get("created_at"))
        if changed_at is None:
            continue
        age = moment - changed_at
        since = metrics(db_path, entry.affects, last=_READ_LIMIT, since=changed_at)
        runs = int(since.get("runs") or 0)
        if runs < MEASURE_RUNS and age < timedelta(days=MEASURE_DAYS):
            continue  # not due yet: nothing to say about it
        if runs < SETTLE_MIN_RUNS:
            answers.append(_keep(db_path, row, entry, "too few runs", since))
            continue
        verdict, why = _verdict(row.get("metric"), since)
        if verdict == journal.KEPT:
            answers.append(_keep(db_path, row, entry, why, since))
            continue
        answers.append(_revert(db_path, row, entry, why, since, home=home, now=moment))
    return answers


def _verdict(baseline: Any, since: Mapping[str, Any]) -> tuple[str, str]:
    """KEEP or REVERT one change by §4's two rules, with the sentence the journal records."""
    if not isinstance(baseline, Mapping):
        return journal.KEPT, "no baseline was recorded, so there is nothing to compare"
    old_rate = baseline.get("success_rate")
    new_rate = since.get("success_rate")
    if old_rate is not None and new_rate is not None and float(new_rate) <= float(old_rate) - REVERT_SUCCESS_DROP:
        return journal.REVERTED, (
            f"the success rate fell from {float(old_rate):.0%} to {float(new_rate):.0%}, twenty points or more"
        )
    old_median = baseline.get("median_seconds")
    new_median = since.get("median_seconds")
    if old_median and new_median and float(new_median) >= float(old_median) * REVERT_SLOWNESS:
        improved = (
            old_rate is not None
            and new_rate is not None
            and float(new_rate) > float(old_rate) + REVERT_SUCCESS_TOLERANCE
        )
        if not improved:
            return journal.REVERTED, (
                f"the work became half as slow again ({int(float(old_median))} s to {int(float(new_median))} s) "
                f"without more success"
            )
    return journal.KEPT, "the work did not get worse"


def _keep(
    db_path: Path | str, row: Mapping[str, Any], entry: learned.Tunable, why: str, metric: Mapping[str, Any]
) -> dict[str, Any]:
    """Mark one change KEPT with what was measured."""
    journal.set_status(db_path, str(row["action_id"]), journal.KEPT, metric={**dict(metric), "why": why})
    return {"action_id": str(row["action_id"]), "key": entry.key, "status": journal.KEPT, "reason": why}


def _revert(
    db_path: Path | str,
    row: Mapping[str, Any],
    entry: learned.Tunable,
    why: str,
    metric: Mapping[str, Any],
    *,
    home: Path | None,
    now: datetime,
) -> dict[str, Any]:
    """Put the value the key had before back, record the return, and mark the change REVERTED."""
    after = row.get("after") if isinstance(row.get("after"), Mapping) else {}
    undo = row.get("undo") if isinstance(row.get("undo"), Mapping) else {}
    changed_to = int(after.get("value") or entry.default)
    previous = undo.get("value")
    if previous is None:
        learned.forget(home, entry.key)  # the default applied before the change, so it applies again
        restored: Any = entry.default
    else:
        restored = learned.set_value(
            home,
            entry.key,
            int(previous),
            reason=f"returned after the change did not help: {why}",
            decided_by=journal.BY_RULE,
            now=now,
        )["value"]
    _apply_schedule_hour(db_path, entry.key, int(restored), now=now)
    journal.record(
        db_path,
        kind=journal.REVERT,
        code=str(row.get("code") or TIME_LIMIT),
        subject=entry.key,
        reason=f"{entry.key} returned to {restored}: {why}",
        decided_by=journal.BY_RULE,
        status=journal.REVERTED,
        before={"key": entry.key, "value": changed_to},
        after={"key": entry.key, "value": restored, "rule": SETTLE},
        metric=metric,
        now=now,
    )
    journal.set_status(db_path, str(row["action_id"]), journal.REVERTED, metric={**dict(metric), "why": why})
    return {
        "action_id": str(row["action_id"]),
        "key": entry.key,
        "status": journal.REVERTED,
        "reason": why,
        "value": restored,
    }


# --- the owner's own word --------------------------------------------------------------------------------------------

def owner_set(
    db_path: Path | str,
    key: str,
    value: Any,
    *,
    home: Path | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """The owner wrote this key in ``config.toml``: drop the learned value, and stop tuning the key.

    A value the owner wrote always wins, so the learned one would only come back the day the owner resets the key. The
    journal keeps an ``UNDONE`` row for the key — the owner's own word, which the program does not repeat (ADR 0025 §6)
    — and an open change of the key is closed the same way, because measuring it is meaningless now.
    """
    moment = _utc(now)
    name = str(key or "").strip()
    if name not in learned.TUNABLE_BY_KEY:
        return {"owner": False, "key": name, "reason": "not a setting the program may tune"}
    previous = learned.entry(name, home)
    removed = learned.forget(home, name)
    closed: list[str] = []
    for row in _setting_rows(db_path, name):
        if row["kind"] == journal.TUNE and row["status"] == journal.DONE:
            if journal.set_status(db_path, str(row["action_id"]), journal.UNDONE, error="the owner set the key"):
                closed.append(str(row["action_id"]))
    journal.record(
        db_path,
        kind=journal.TUNE,
        code=OWNER,
        subject=name,
        reason=f"the owner set {name} in config.toml; the program leaves it alone",
        decided_by=journal.BY_OWNER,
        status=journal.UNDONE,
        before={"key": name, "value": previous["value"] if previous else None},
        after={"key": name, "value": value, "rule": OWNER},
        now=moment,
    )
    return {"owner": True, "key": name, "removed": removed, "undone": closed}


def owner_reset(
    db_path: Path | str,
    key: str,
    *,
    home: Path | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """The owner returned this key to its built-in default: drop the learned value and mark the change ``UNDONE``."""
    moment = _utc(now)
    name = str(key or "").strip()
    if name not in learned.TUNABLE_BY_KEY:
        return {"owner": False, "key": name, "reason": "not a setting the program may tune"}
    previous = learned.entry(name, home)
    removed = learned.forget(home, name)
    _apply_schedule_hour(db_path, name, learned.tunable(name).default, now=moment)
    undone: list[str] = []
    for row in _setting_rows(db_path, name):
        if row["kind"] == journal.TUNE and row["status"] == journal.DONE:
            if journal.set_status(db_path, str(row["action_id"]), journal.UNDONE, error="the owner reset the key"):
                undone.append(str(row["action_id"]))
    journal.record(
        db_path,
        kind=journal.TUNE,
        code=OWNER,
        subject=name,
        reason=f"the owner returned {name} to its default; the program leaves it alone",
        decided_by=journal.BY_OWNER,
        status=journal.UNDONE,
        before={"key": name, "value": previous["value"] if previous else None},
        after={"key": name, "value": learned.tunable(name).default, "rule": OWNER},
        now=moment,
    )
    return {"owner": True, "key": name, "removed": removed, "undone": undone}


def undo(db_path: Path | str, action: Mapping[str, Any], *, home: Path | None = None, now: Any = None) -> dict[str, Any]:
    """Undo one journaled change: the operation of its ``undo`` document, and nothing else (ADR 0025 §6).

    The journal stores the operation and never runs it; this is the module that made the change, so this is where it
    runs. ``learned_setting`` puts back the value the key had before the change — a learned value, or nothing at all
    when the key had none — and marks the action ``UNDONE``, which is the owner's word about that setting. An unknown
    operation is refused, never guessed at.
    """
    document = action.get("undo") if isinstance(action.get("undo"), Mapping) else None
    operation = str((document or {}).get("operation") or "")
    if operation != LEARNED_OPERATION or document is None:
        return {"undone": False, "reason": f"{operation or 'no operation'} is not an undo this module runs"}
    key = str(document.get("key") or "")
    if key not in learned.TUNABLE_BY_KEY:
        return {"undone": False, "reason": f"{key!r} is not a setting the program may tune"}
    value = document.get("value")
    if value is None:
        learned.forget(home, key)
    else:
        learned.set_value(
            home,
            key,
            learned.coerce(key, value),
            reason="the owner undid the change that followed it",
            decided_by=journal.BY_OWNER,
            now=_utc(now),
        )
    _apply_schedule_hour(db_path, key, learned.tunable(key).default if value is None else int(value), now=_utc(now))
    journal.set_status(db_path, str(action.get("action_id") or ""), journal.UNDONE)
    return {"undone": True, "key": key, "value": value}


# --- what the upkeep job calls ---------------------------------------------------------------------------------------

def pending(
    db_path: Path | str,
    home: Path | None = None,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
) -> list[str]:
    """The work this part has due, in the order it runs: ``settle``, ``time_limit``, ``review``.

    The upkeep job (``engine/upkeep.py``) asks this before it runs anything, so an hour with nothing to do costs a few
    reads and no model call. Each name is a step of :func:`run_pending`; a step whose facts are empty is simply absent.
    """
    codes: list[str] = []
    try:
        if settle_due(db_path, now=now):
            codes.append(SETTLE)
    except Exception:  # noqa: BLE001 - one broken step never hides the others
        pass
    try:
        if time_limit_plan(db_path, config=config, now=now):
            codes.append(TIME_LIMIT)
    except Exception:  # noqa: BLE001
        pass
    try:
        if upkeep_review.due(db_path, now=now, config=config):
            codes.append(REVIEW)
    except Exception:  # noqa: BLE001
        pass
    return codes


def settle_due(db_path: Path | str, *, now: Any = None) -> bool:
    """Whether any change is ready to be measured (five runs since, or fourteen days)."""
    moment = _utc(now)
    for row in journal.recent(db_path, kind=journal.TUNE, limit=100):
        after = row.get("after")
        if row.get("status") != journal.DONE or not isinstance(after, Mapping) or "key" not in after:
            continue
        entry = learned.TUNABLE_BY_KEY.get(str(after["key"]))
        if entry is None:
            continue
        changed_at = _moment(row.get("created_at"))
        if changed_at is None:
            continue
        if moment - changed_at >= timedelta(days=MEASURE_DAYS):
            return True
        if runs_since(db_path, entry.affects, changed_at) >= MEASURE_RUNS:
            return True
    return False


def run_pending(
    db_path: Path | str,
    home: Path | None = None,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
) -> list[dict[str, Any]]:
    """Run every step :func:`pending` names and answer one document per step; never raises but for the budget.

    A step that raises is recorded as ``FAILED`` in the journal with the reason, and the next step runs: nothing here
    may stop the Engine's loop (ADR 0025). :class:`agi_maestro.budget.BudgetExhausted` is the one exception that
    travels: the review's row already holds the refusal, and the job writes it into its document and succeeds, because
    the review is asked again next week (ADR 0025 §3).
    """
    moment = _utc(now)
    answers: list[dict[str, Any]] = []
    for code in pending(db_path, home, config, moment):
        if code == SETTLE:
            answers.append(
                _step(db_path, code, lambda: settle(db_path, home=home, now=moment))
            )
        elif code == TIME_LIMIT:
            answers.append(
                _step(
                    db_path,
                    code,
                    lambda: _run_time_limit(db_path, home=home, config=config, now=moment),
                )
            )
        elif code == REVIEW:
            answers.append(
                _step(
                    db_path,
                    code,
                    lambda: [upkeep_review.run(db_path, now=moment, config=config)],
                )
            )
    return answers


def _step(db_path: Path | str, code: str, run: Callable[[], Any]) -> dict[str, Any]:
    """One step's answer: what it did, or why it failed; a failure is recorded and never raised."""
    from agi_maestro import budget

    try:
        actions = run()
    except budget.BudgetExhausted:
        raise
    except Exception as exc:  # noqa: BLE001 - a failing step never stops the others
        reason = f"{type(exc).__name__}: {exc}"
        try:
            journal.record(
                db_path,
                kind=journal.TUNE,
                code=code,
                subject=code,
                reason=reason,
                status=journal.FAILED,
                error=reason,
            )
        except Exception:  # noqa: BLE001 - the record of a failure never becomes one
            pass
        return {"code": code, "status": journal.FAILED, "reason": reason}
    return {"code": code, "status": "done", "actions": list(actions or [])}


def _run_time_limit(
    db_path: Path | str,
    *,
    home: Path | None,
    config: Mapping[str, Any] | None,
    now: datetime,
) -> list[dict[str, Any]]:
    """Apply what the ``time_limit`` rule plans, one change per setting."""
    answers: list[dict[str, Any]] = []
    for plan in time_limit_plan(db_path, config=config, now=now):
        answers.append(
            apply(
                db_path,
                plan["key"],
                plan["to"],
                f"{TIME_LIMIT}: {plan['reason']}",
                decided_by=journal.BY_RULE,
                home=home,
                config=config,
                now=now,
            )
        )
    return answers


def detect(ctx: Any) -> list[str]:
    """What the upkeep job's detection asks: the codes this part has work for, from a job context.

    ``ctx`` is an ``engine.kinds.JobContext``: ``db_path``, ``app_home`` and the job's payload. The context is read
    through its attributes only, so this module needs no import of the Engine and a test can hand it a plain object.
    """
    return pending(Path(ctx.db_path), Path(ctx.app_home), None, _payload_now(ctx))


def run(ctx: Any) -> dict[str, Any]:
    """Run this part's steps for a job context and answer the document the kind stores.

    The answer is ``{"codes": [...], "steps": [...]}``: what was due and what each step did. It never raises but for a
    budget refusal, which the handler writes into the job's document: the review is asked again next week.
    """
    moment = _payload_now(ctx)
    codes = pending(Path(ctx.db_path), Path(ctx.app_home), None, moment)
    steps = run_pending(Path(ctx.db_path), Path(ctx.app_home), None, moment)
    return {"codes": codes, "steps": steps}


def _payload_now(ctx: Any) -> Any:
    """A clock the payload may name (a test's frozen moment), else ``None`` for the real one."""
    payload = getattr(ctx, "payload", None)
    if isinstance(payload, Mapping):
        return payload.get("now")
    return None


__all__ = [
    "ADVISOR_TUNE",
    "LEARNED_OPERATION",
    "OWNER",
    "REVIEW",
    "SETTLE",
    "TIME_LIMIT",
    "apply",
    "current_value",
    "detect",
    "may_change",
    "metrics",
    "open_change",
    "owner_reset",
    "owner_set",
    "owner_spoke",
    "pending",
    "run",
    "run_pending",
    "runs_since",
    "settle",
    "settle_due",
    "time_limit_plan",
    "undo",
]
