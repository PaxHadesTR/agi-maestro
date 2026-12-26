"""The ``audit`` job kind: the audit pipeline as an Engine job (ADR 0015 §3).

The handler runs exactly what ``agimaestro audit-now`` runs, in the job's own child process, and records its step as
it goes: ``primary:<pass>``, then ``verification``, ``finalize`` and ``replan``. On a second or later attempt it
resumes instead of starting over:

- a run this job left in ``PRIMARY_AUDIT_RUNNING`` is resumed: its finished passes are reused and only the rest is
  dispatched (ADR 0015 §3);
- a run this job left in ``PREFLIGHT`` (the process died while the profile's tools ran) is closed ``FAILED`` with
  ``INTERRUPTED_IN_PREFLIGHT``, so the fresh run is not blocked by it;
- a run in a verification state is resumed by the pipeline's own ``_resumable_verification_run`` path;
- otherwise a new run starts, as today.

The job's result follows the pipeline's outcome: a quota park is ``waiting(not_before)``, ``NO_CHANGES`` and the
other non-errors are ``succeeded`` with the status in the result, and a pipeline failure is ``failed(retry=False)``
with the reason. A quota park is not a crash: it does not spend ``max_attempts``, and after
``[engine] max_quota_parks`` parks the job becomes ``NEEDS_ATTENTION`` instead of parking forever.

**The trigger decides the gate (ADR 0015 §4).** A job the schedule enqueued carries ``trigger: "schedule"``, and its
audit runs the schedule's own gate: unchanged code ends ``SKIPPED_NO_CHANGES`` (a success, and the one result the
runtime-watch pull follows), and a report waiting for review is replaced unless the user is acting on it — a running
fix, or a fix approval still in force — which ends ``SKIPPED_AWAITING_REVIEW``, also a success. Every other trigger
(``schedule run-now``, ``mcp``, ``api``, ``cli``) is the user asking now: the report it finds is replaced, and
unchanged code never stops it.

A park the reservation for scarce models caused (``QUOTA_RESERVED``, ADR 0016 §2) is the exception: when the
pipeline's summary says every candidate that did not run was skipped by a reserve, the job waits for the skipped
pool's reset time and the park does not count toward ``max_quota_parks``, so a job is never moved to
``NEEDS_ATTENTION`` before the window resets. A provider quota park, or a reserve that is active on another pool, is
not one: it keeps the ordinary bound.
"""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import paths, redaction
from agi_maestro.db import (
    ACTIVE_AUDIT_RUN_STATUSES,
    SUPERSEDED_BY_MANUAL_AUDIT,
    connect,
    record_event,
    restore_superseded_run,
    superseded_run_info,
)
from agi_maestro.engine import jobs, kinds
from agi_maestro.telemetry import write_console

AUDIT_KIND = "audit"

# The pipeline results that are not errors: the audit did its work, or there was nothing to audit.
SUCCEEDED_RESULTS: tuple[str, ...] = ("FINALIZED", "SKIPPED_NO_CHANGES", "SKIPPED_AWAITING_REVIEW")
# The pipeline results that park the job until the provider's quota comes back.
QUOTA_RESULTS: tuple[str, ...] = ("PRIMARY_WAITING_PROVIDER_QUOTA", "VERIFICATION_WAITING_PROVIDER_QUOTA")
# How long a quota park waits when the provider named no retry-after.
QUOTA_PARK_SECONDS = 900
# How many quota parks a job may make before it waits for the user instead (`[engine] max_quota_parks`).
DEFAULT_MAX_QUOTA_PARKS = 8
MAX_QUOTA_PARKS_LIMIT = 100
# The reason a run this job left in PREFLIGHT is closed with when the job comes back.
INTERRUPTED_IN_PREFLIGHT = "INTERRUPTED_IN_PREFLIGHT"
# The event a cancelled job records for every run it closes, and the error that run keeps.
AUDIT_JOB_CANCELLED = "AUDIT_JOB_CANCELLED"
CANCELLED_RUN_ERROR = "AUDIT_JOB_CANCELLED: the user cancelled the job that owned this run"
# The run states a cancellation never touches: a finished report, or a run that is already closed.
CANCELLED_RUN_KEEPS: tuple[str, ...] = (
    "READY_FOR_REVIEW", "PENDING_APPROVAL", "COMPLETED", "PARTIAL", "FAILED", "STALE", "ARCHIVED",
)
# The verification run states a cancellation leaves alone: a finished verification is not work to release.
CANCELLED_VERIFICATION_KEEPS: tuple[str, ...] = ("FINALIZED", "COMPLETED", "ARCHIVED", "FAILED", "STALE")
# The queue states a cancellation leaves alone: the terminal states of `verification.ALLOWED_QUEUE_STATUSES`. Every
# other state is work the cancelled job still held, so it is failed too: `BLOCKED_CONFIGURATION` (a budget park) and
# `DISPATCH_UNCERTAIN` (a dispatch nobody can confirm) included.
TERMINAL_QUEUE_STATES: tuple[str, ...] = ("COMPLETED", "FAILED")
# The prefix a `VerificationWorker` gives its lease owner: `verifier-worker-<pid>-<hex>` (verification.py).
VERIFIER_WORKER_PREFIX = "verifier-worker-"


def max_quota_parks(config: Mapping[str, Any] | None = None) -> int:
    """``[engine] max_quota_parks``: 8 by default, clamped to 1-100 (ADR 0015 §2).

    A quota park is not a crash, so it does not spend ``max_attempts``; this is the bound that keeps a depleted
    account from parking the job forever.
    """
    if config is None:
        try:
            config = paths.load_config()
        except Exception:  # noqa: BLE001 - a broken config file must not stop the audit
            config = {}
    node = config.get("engine") if isinstance(config, Mapping) else None
    raw = node.get("max_quota_parks") if isinstance(node, Mapping) else None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MAX_QUOTA_PARKS
    return max(1, min(value, MAX_QUOTA_PARKS_LIMIT))


def _attempt(ctx: kinds.JobContext) -> int:
    """The attempt this child runs, so a second attempt knows it may resume."""
    try:
        return int(ctx.job.get("attempts") or 0)
    except (TypeError, ValueError):
        return 0


def _fence(ctx: kinds.JobContext) -> int:
    """The attempt this child runs, which is what fences its payload writes (``ctx.attempt`` when it is known)."""
    if ctx.attempt is not None:
        return int(ctx.attempt)
    return _attempt(ctx)


def _resumable_primary_run(db_path: Path, job_id: str) -> str | None:
    """The run this job left in ``PRIMARY_AUDIT_RUNNING``, or ``None`` (ADR 0015 §3)."""
    if not job_id:
        return None
    try:
        with connect(Path(db_path)) as conn:
            row = conn.execute(
                """SELECT run_id FROM audit_runs
                    WHERE engine_job_id=? AND status='PRIMARY_AUDIT_RUNNING'
                    ORDER BY started_at DESC, rowid DESC LIMIT 1""",
                (job_id,),
            ).fetchone()
    except sqlite3.Error:
        return None
    return str(row["run_id"]) if row else None


def _close_interrupted_preflight(db_path: Path, job_id: str, *, jsonl_path: Path | None = None) -> list[str]:
    """Close the runs this job left in ``PREFLIGHT``, so a fresh run can start (ADR 0015 §3).

    ``dispatch`` inserts the run as ``PREFLIGHT`` and runs the profile's tools before it becomes
    ``PRIMARY_AUDIT_RUNNING``. A process that dies in between leaves a run that the stale passes exempt (its job is
    still held) and that the next attempt would see as the project's active run, so the attempt would skip and the
    job would fail. Closing it here is what lets the attempt start a fresh run for the current code.
    """
    if not job_id:
        return []
    closed: list[str] = []
    try:
        with connect(Path(db_path)) as conn:
            rows = conn.execute(
                """SELECT run_id, project_key FROM audit_runs
                    WHERE engine_job_id=? AND status='PREFLIGHT'
                    ORDER BY started_at ASC, rowid ASC""",
                (job_id,),
            ).fetchall()
            for row in rows:
                run_id = str(row["run_id"])
                conn.execute(
                    """UPDATE audit_runs SET status='FAILED', finished_at=CURRENT_TIMESTAMP, error=?
                        WHERE run_id=?""",
                    (INTERRUPTED_IN_PREFLIGHT, run_id),
                )
                record_event(
                    conn,
                    INTERRUPTED_IN_PREFLIGHT,
                    project_key=str(row["project_key"]),
                    run_id=run_id,
                    level="WARNING",
                    details={"reason": INTERRUPTED_IN_PREFLIGHT, "previous_status": "PREFLIGHT",
                             "engine_job_id": job_id},
                    jsonl_path=jsonl_path,
                )
                closed.append(run_id)
            conn.commit()
    except sqlite3.Error:
        return closed
    return closed


def _own_child_pid(job: Mapping[str, Any]) -> int | None:
    """The pid of the child the cancelled job had, or ``None`` when it had none (ADR 0015 §2).

    ``jobs.request_cancel`` clears the row's ``pid`` when it marks the job ``CANCELLED``, so the runner hands the pid
    of the child it killed in the mapping it passes to the hook. A job that never had a child (a queued, parked or
    recovered one) has none, and then every unexpired lease is another process's.
    """
    try:
        pid = int(job.get("pid") or 0)
    except (TypeError, ValueError):
        return None
    return pid if pid > 0 else None


def _lease_owner_pid(owner: Any) -> int | None:
    """The pid a ``VerificationWorker`` embeds in its lease owner, or ``None`` when it names none.

    The owner is ``verifier-worker-<pid>-<hex>``. A missing owner, another program's owner and an owner whose pid
    cannot be read all answer ``None``, which the caller counts as foreign.
    """
    text = str(owner or "").strip()
    if not text.startswith(VERIFIER_WORKER_PREFIX):
        return None
    head = text[len(VERIFIER_WORKER_PREFIX):].split("-", 1)[0]
    try:
        pid = int(head)
    except (TypeError, ValueError):
        return None
    return pid if pid > 0 else None


def _foreign_lease(conn: sqlite3.Connection, run_id: str, own_pid: int | None) -> bool:
    """Whether a queue item of the run holds an unexpired lease that is not the cancelled job's own child's.

    The cancelled job's child ran the pipeline's verification worker in its own process, so the pid in the lease
    owner is what tells that worker (killed with the child's process tree) from another worker that is still running:
    a lease whose owner names no pid, or another pid, is foreign. An expired lease is nobody's, and the queue hands
    the item out again, so it never blocks the close.
    """
    rows = conn.execute(
        """SELECT lease_owner, lease_expires_at FROM verification_dispatch_queue
            WHERE audit_run_id=? AND lease_owner IS NOT NULL
              AND status IN ('CLAIMED', 'DISPATCHING', 'RUNNING')""",
        (run_id,),
    ).fetchall()
    now = jobs.utcnow()
    for row in rows:
        expires = jobs.parse_timestamp(row["lease_expires_at"])
        if expires is None or expires <= now:
            continue
        if own_pid is None or _lease_owner_pid(row["lease_owner"]) != own_pid:
            return True
    return False


def _attached_conversation(conn: sqlite3.Connection, run_id: str) -> bool:
    """Whether the run's verification was attached to a known conversation (`recover-verification`).

    An attached conversation is a verifier that is already working on the run: the cancelled job's child never
    started it, so closing the run would throw away work another process is doing.
    """
    row = conn.execute(
        """SELECT 1 FROM audit_verification_runs
            WHERE audit_run_id=? AND status='RUNNING'
              AND verifier_conversation_id IS NOT NULL AND TRIM(verifier_conversation_id) != ''
            LIMIT 1""",
        (run_id,),
    ).fetchone()
    return row is not None


def _restorable_superseded(conn: sqlite3.Connection, row: Any, superseded: Mapping[str, Any]) -> bool:
    """Whether the report a cancelled run replaced may be given back (ADR 0015 §3).

    Only while nothing moved on: the report is still archived by the supersede, no other run of the project is
    active, and no run newer than the cancelled one exists. A restore that would collide with a newer run is skipped,
    so the close of the cancelled run always stands.
    """
    report = conn.execute(
        "SELECT status, error FROM audit_runs WHERE run_id=?", (str(superseded["run_id"]),)
    ).fetchone()
    if report is None or str(report["status"]) != "ARCHIVED":
        return False
    if str(report["error"] or "") != SUPERSEDED_BY_MANUAL_AUDIT:
        return False
    newer = conn.execute(
        """SELECT 1 FROM audit_runs
            WHERE project_key=? AND rowid > (SELECT rowid FROM audit_runs WHERE run_id=?) LIMIT 1""",
        (str(row["project_key"]), str(row["run_id"])),
    ).fetchone()
    if newer is not None:
        return False
    active = conn.execute(
        f"""SELECT 1 FROM audit_runs
             WHERE project_key=? AND run_id NOT IN (?, ?)
               AND status IN ({','.join('?' for _ in ACTIVE_AUDIT_RUN_STATUSES)}) LIMIT 1""",
        (str(row["project_key"]), str(row["run_id"]), str(superseded["run_id"]), *ACTIVE_AUDIT_RUN_STATUSES),
    ).fetchone()
    return active is None


def _close_cancelled_run(
    conn: sqlite3.Connection, row: Any, *, jsonl_path: Path | None, own_pid: int | None
) -> bool:
    """Close one run a cancelled job still owned, and release its verification work (ADR 0015 §2).

    A run another worker is still working on is left entirely alone, and nothing is recorded for it: a queue item
    whose unexpired lease names another process (or no process at all) is that worker's, and a verification attached
    to a known conversation is a verifier the cancelled child never started. The ``UPDATE`` is guarded by the job and
    the status this hook read, so a run another writer moved on is left alone too, and the verification tables and
    the event are written only when it changed the row. A run that replaced a report gives that report back, exactly
    as a failed replacing audit does (ADR 0015 §3), but only while nothing moved on, and in a savepoint: a restore
    that collides with a newer run never rolls back the close.
    """
    run_id = str(row["run_id"])
    if _foreign_lease(conn, run_id, own_pid) or _attached_conversation(conn, run_id):
        return False  # another worker still holds this run: it is not the cancelled job's to close
    changed = conn.execute(
        "UPDATE audit_runs SET status='FAILED', finished_at=CURRENT_TIMESTAMP, error=? "
        "WHERE run_id=? AND engine_job_id=? AND status=?",
        (CANCELLED_RUN_ERROR, row["run_id"], row["engine_job_id"], row["status"]),
    ).rowcount
    if changed != 1:
        return False  # another writer moved the run on: it is not this hook's to close
    conn.execute(
        f"""UPDATE audit_verification_runs SET status='STALE'
            WHERE audit_run_id=? AND status NOT IN ({','.join('?' for _ in CANCELLED_VERIFICATION_KEEPS)})""",
        (row["run_id"], *CANCELLED_VERIFICATION_KEEPS),
    )
    conn.execute(
        f"""UPDATE verification_dispatch_queue
            SET status='FAILED', lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL,
                last_error_code=?, last_error_message=?, updated_at=CURRENT_TIMESTAMP
            WHERE audit_run_id=? AND status NOT IN ({','.join('?' for _ in TERMINAL_QUEUE_STATES)})""",
        (AUDIT_JOB_CANCELLED, CANCELLED_RUN_ERROR, row["run_id"], *TERMINAL_QUEUE_STATES),
    )
    record_event(
        conn,
        AUDIT_JOB_CANCELLED,
        project_key=row["project_key"],
        run_id=row["run_id"],
        level="WARNING",
        details={
            "previous_status": row["status"],
            "reason": AUDIT_JOB_CANCELLED,
            "engine_job_id": row["engine_job_id"],
        },
        jsonl_path=jsonl_path,
    )
    superseded = superseded_run_info(row)
    if superseded is not None and _restorable_superseded(conn, row, superseded):
        # The savepoint is what keeps the close: a restore that fails for any reason (a conflict on the active-run
        # index, an unreadable event log) rolls back to it, and the cancelled run stays FAILED.
        conn.execute("SAVEPOINT restore_superseded")
        try:
            restore_superseded_run(conn, str(row["project_key"]), superseded, jsonl_path=jsonl_path)
        except Exception:  # noqa: BLE001 - the close of the cancelled run always stands
            conn.execute("ROLLBACK TO restore_superseded")
        finally:
            conn.execute("RELEASE restore_superseded")
    return True


def audit_on_cancelled(db_path: Path, job: Mapping[str, Any]) -> None:
    """Close the runs a cancelled ``audit`` job still owns, and release their verification work (ADR 0015 §2).

    The job is the run's only owner at this moment: the runner killed its process tree and marked it ``CANCELLED``,
    or the CLI cancelled a job that had no child at all. Nothing will ever come back for those runs, so they are
    closed here, at the cancellation, instead of waiting for the idle timeout of the stale pass, which cannot tell a
    cancelled job's run from one another worker is finishing.

    One ``BEGIN IMMEDIATE`` transaction does the whole close: the run, its verification run, its queue items, the
    report it superseded and the event. A finished report is never touched, a run another writer moved on is left
    alone by the status guard, and a run another worker still holds is skipped before anything is written.

    The hook is idempotent: a second call finds the run ``FAILED`` (which ``CANCELLED_RUN_KEEPS`` exempts), so it
    changes nothing and records nothing. That is what lets the runner, the child and the CLI all call it for the same
    cancellation.
    """
    job_id = str(job.get("job_id") or "")
    if not job_id:
        return
    own_pid = _own_child_pid(job)
    jsonl_path = paths.events_log(paths.app_home())
    with connect(Path(db_path)) as conn:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            rows = conn.execute(
                f"""SELECT * FROM audit_runs
                     WHERE engine_job_id=? AND status NOT IN ({','.join('?' for _ in CANCELLED_RUN_KEEPS)})""",
                (job_id, *CANCELLED_RUN_KEEPS),
            ).fetchall()
            for row in rows:
                _close_cancelled_run(conn, row, jsonl_path=jsonl_path, own_pid=own_pid)
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise


def _retry_at(summary: Mapping[str, Any]) -> str:
    """When a quota-parked job may try again: the provider's retry-after, or a default park."""
    primary = summary.get("primary") or {}
    try:
        seconds = int(primary.get("retry_after_seconds"))
    except (TypeError, ValueError):
        seconds = QUOTA_PARK_SECONDS
    return str(jobs.stamp(jobs.utcnow() + timedelta(seconds=max(60, seconds))))


def _reason(summary: Mapping[str, Any]) -> str:
    """Why the pipeline did not finish, in one line the job row can keep."""
    status = str(summary.get("result") or "the audit pipeline did not finish")
    primary = summary.get("primary") or {}
    if primary.get("error"):
        return f"{status}: {primary['error']}"
    if summary.get("finalize_error"):
        return f"{status}: {summary['finalize_error']}"
    return status


def _enqueue_advisor_report(ctx: kinds.JobContext, result: Mapping[str, Any]) -> None:
    """A finished scheduled audit is followed by the advisor's report (ADR 0015 §4, ADR 0013 §3).

    It runs as the result's follow-up, so the child calls it only after ``complete`` succeeded: a late attempt whose
    write was fenced, or a job the user cancelled, never queues a report for an audit that did not finish.

    A report that cannot be queued never fails the audit: the audit did its work, and the queue is the record of what
    happened. The reason goes to the job's own log (its stderr).
    """
    from agi_maestro.engine import advisor_report

    try:
        advisor_report.enqueue_after_audit(ctx.db_path, ctx.job, result)
    except Exception as exc:  # noqa: BLE001 - a report is never a reason to fail an audit
        write_console(f"advisor_report: the report could not be queued: {redaction.sanitize_exception(exc)}",
                      error=True)


def _reserve_pools(summary: Mapping[str, Any]) -> tuple[str, ...]:
    """The pools a reserve park skipped, from the pipeline's summary, or ``()`` when the park was not a reserve one.

    The pipeline records them where the dispatch outcome was still in hand: the primary pass's refusal, or the
    verification job the queue parked. A park the summary does not attribute is a provider quota park, never a reserve
    one: a reserve that is active on another pool is not a reason to bypass ``max_quota_parks``.
    """
    primary = summary.get("primary") or {}
    recorded: list[Any] = [primary.get("reserve_pools") if isinstance(primary, Mapping) else None]
    for job in reversed(list(summary.get("verification") or ())):
        if isinstance(job, Mapping) and str(job.get("status") or "") == "WAITING_PROVIDER_QUOTA":
            recorded.append(job.get("reserve_pools"))
            break
    recorded.append(summary.get("reserve_pools"))
    for raw in recorded:
        pools = tuple(str(pool) for pool in (raw or ()))
        if pools:
            return pools
    return ()


def _reserve_retry_at(summary: Mapping[str, Any]) -> str | None:
    """The park time the verification queue already recorded for a reserve park, or ``None``.

    A verification reserve park is the queue row's own ``next_attempt_at``: the worker wrote the reserve's exact
    ``park_not_before`` time there and reported it as ``retry_at``. The audit job waits for that same time instead of
    reading the reserve again at its own clock, where the window may already have reset and the park would become the
    15-minute default (ADR 0016 §2).
    """
    if str(summary.get("result") or "") != "VERIFICATION_WAITING_PROVIDER_QUOTA":
        return None
    retry_at = str(summary.get("retry_at") or "").strip()
    if not retry_at or jobs.parse_timestamp(retry_at) is None:
        return None
    return retry_at


def _reserve_park(ctx: kinds.JobContext, summary: Mapping[str, Any]) -> str | None:
    """When a reserve-parked job may try again, or ``None`` when the park was not a reserve park (ADR 0016 §2).

    The park is a reserve park only when the dispatch outcome says every candidate that was eligible to run was
    skipped by a reserve: the summary names the pools the pipeline skipped, and the job waits for their reset time. A
    provider quota park, or a reserve that is active on another pool, is not one: it keeps the ordinary
    ``max_quota_parks`` bound. The reserve park is counted on the job's payload, so it never counts toward that bound
    either.
    """
    from agi_maestro import quota_reserve

    pools = _reserve_pools(summary)
    if not pools:
        return None
    not_before = _reserve_retry_at(summary)
    if not_before is None:
        try:
            not_before = quota_reserve.park_not_before(ctx.db_path, pools=pools)
        except Exception:  # noqa: BLE001 - an unreadable reserve never changes the job's outcome
            return None
    quota_reserve.record_reserve_park(ctx.db_path, ctx.job_id, expected_attempt=_fence(ctx))
    return not_before


def _notify_quota_park(ctx: kinds.JobContext, status: str, summary: Mapping[str, Any]) -> None:
    """Tell the user the audit waits for the provider's quota (ADR 0015 §6).

    The title is the program's own sentence: the provider's error may quote a response body, so it never travels in a
    notification. A notification never changes the job's outcome.
    """
    from agi_maestro import notifications

    primary = summary.get("primary") or {}
    project_key = str(ctx.job.get("project_key") or summary.get("project_key") or "_engine")
    try:
        notifications.notify(
            ctx.db_path,
            event=notifications.QUOTA_PARKED,
            project_key=project_key,
            severity=notifications.INFO,
            title=f"The audit of {project_key} is parked until the provider quota returns",
            ids={"job_id": ctx.job_id, "run_id": summary.get("run_id") or primary.get("run_id")},
            link=None,
        )
    except Exception:  # noqa: BLE001 - the park is recorded on the job either way
        return


def _result(summary: Mapping[str, Any], ctx: kinds.JobContext) -> kinds.HandlerResult:
    """The pipeline's summary as the job's result (ADR 0015 §3)."""
    status = str(summary.get("result") or "")
    primary = summary.get("primary") or {}
    result: dict[str, Any] = {
        "status": status,
        "run_id": summary.get("run_id") or primary.get("run_id"),
        "project_key": summary.get("project_key"),
    }
    # Passes that failed while others finished: the finished work is published and the job still succeeds, and the
    # result names the passes that are missing so the partial coverage is visible (ADR 0015 §3).
    partial_passes = summary.get("partial_passes") or primary.get("partial_passes")
    if partial_passes:
        result["partial_passes"] = list(partial_passes)
    if status in SUCCEEDED_RESULTS:
        return kinds.succeeded(result, follow_up=lambda: _enqueue_advisor_report(ctx, result))
    if status in QUOTA_RESULTS:
        reserve_until = _reserve_park(ctx, summary)
        if reserve_until is not None:
            # The reservation for scarce models parked this job (ADR 0016 §2): it waits for the skipped window's
            # reset time, and the park does not count toward `[engine] max_quota_parks`, so the job is never moved to
            # NEEDS_ATTENTION before the window resets.
            _notify_quota_park(ctx, status, summary)
            return kinds.waiting(
                reserve_until, f"{status}: the pool is reserved for other budget kinds"
            )
        # A quota park is not a crash: it does not spend `max_attempts`, and `wake_count` bounds it instead. After
        # `[engine] max_quota_parks` parks the job waits for the user rather than parking forever. The reserve parks
        # the job already made are subtracted: they never count toward the limit.
        from agi_maestro import quota_reserve

        parks = quota_reserve.ordinary_parks(ctx.job)
        limit = max_quota_parks()
        if parks >= limit:
            return kinds.needs_attention(
                f"{status}: the provider quota is still exhausted after {parks} parks",
                f"agimaestro jobs show {ctx.job_id}",
            )
        _notify_quota_park(ctx, status, summary)
        # The verification queue's `next_attempt_at` is the park the pipeline already recorded; a primary quota
        # refusal has no queue row, so the provider's retry-after decides.
        return kinds.waiting(summary.get("retry_at") or _retry_at(summary), f"{status}: the provider quota is exhausted")
    if status == "FOLLOWUP_VERIFICATION_PENDING":
        # The run is in a verification state: a retry resumes it through `_resumable_verification_run`.
        return kinds.failed(f"{status}: the follow-up verification is still pending", retry=True)
    return kinds.failed(_reason(summary), retry=False)


def audit_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Run the audit pipeline for one project, resuming what a previous attempt left (ADR 0015 §3)."""
    payload = ctx.payload
    project_key = str(payload.get("project_key") or ctx.job.get("project_key") or "").strip()
    if not project_key:
        return kinds.failed("the audit job has no project_key", retry=False)
    profile = str(payload["profile"]) if payload.get("profile") else None
    checks = str(payload["checks"]) if payload.get("checks") else None
    force = bool(payload.get("force"))
    # The trigger says how the audit was asked for (ADR 0015 §4): the schedule's own occurrence is a scheduled audit,
    # which skips unchanged code and never replaces a report the user is acting on; `schedule run-now`, the chat, the
    # GUI and the terminal are the user asking now, and keep the manual rules.
    from agi_maestro.engine import schedules

    scheduled = str(payload.get("trigger") or "").strip() == schedules.SCHEDULE_TRIGGER
    attempt = _attempt(ctx)
    resume_run_id = _resumable_primary_run(ctx.db_path, ctx.job_id) if attempt >= 2 else None

    from agi_maestro import cli, cli_exit
    from agi_maestro import budget

    # The job's database is the one this child writes: the CLI's module globals follow it, so the resume lookup and
    # the pipeline can never disagree about which run they are working on.
    cli.DB_PATH = Path(ctx.db_path)
    if attempt >= 2:
        # A run this job left in PREFLIGHT would be the project's active run and the fresh dispatch would skip it.
        _close_interrupted_preflight(ctx.db_path, ctx.job_id, jsonl_path=cli.JSONL_PATH)
    try:
        summary = cli.scheduled_audit(
            project_key,
            manual=True,
            scheduled=scheduled,
            profile=profile,
            checks=checks,
            force=force,
            resume_run_id=resume_run_id,
            on_step=ctx.set_step,
            engine_job_id=ctx.job_id,
        )
    except cli_exit.Usage as exc:
        return kinds.failed(str(exc), retry=False)
    except budget.BudgetExhausted as exc:
        # The per-job budget refused a pass (ADR 0015 §8): the job waits for the user, naming the setting to raise.
        reason, command = budget.attention_for(exc)
        return kinds.needs_attention(reason, command)
    except Exception as exc:  # noqa: BLE001 - a crashing pipeline is a failed job, never a lost one
        return kinds.failed(redaction.sanitize_exception(exc), retry=False)
    return _result(summary, ctx)


def register_audit_kind() -> kinds.Handler:
    """Register the ``audit`` kind; a second call replaces the same handler."""
    return kinds.register(AUDIT_KIND, audit_handler, on_cancelled=audit_on_cancelled)


register_audit_kind()
