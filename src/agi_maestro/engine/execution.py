"""The ``execution`` job kind: an approved execution as an Engine job (ADR 0015 §3, step 10).

The job carries ``project_key``, ``run_id``, ``approval_id``, ``exec_id`` and ``trigger``. ``exec_id`` is empty until
the execution exists: the first attempt runs today's path (``execute_approved_findings``), and records the ``exec_id``
it started in its own payload and its step. The execution's ownership (``execution_runs.engine_job_id``) is written by
the same transaction that consumes the approval and inserts the row, so this job owns the execution from the moment it
exists, and no other job can ever claim it. Every later attempt therefore resumes that execution instead of starting
another one:

- ``resume_isolated_execution`` reuses the ``execution_runs`` row and its worktree, rolls the finding that was in
  progress back to its checkpoint and continues with the remaining ``PENDING`` findings;
- the approval was consumed when the execution started and is not consumed again. The resume is authorized by the
  execution's own record for ``RESUME_WINDOW_SECONDS`` (24 hours) from the interruption, measured from the later of
  the job's last heartbeat (``payload.last_heartbeat_at``, which this handler writes at every finding boundary and at
  every repair attempt) and the execution's own ``heartbeat_at``. This never reads ``execution_approvals.expires_at``;
- after that window the job becomes ``NEEDS_ATTENTION`` with ``agimaestro approve --exec <exec_id>``, and the user is
  notified by the queue itself. ``approve --exec`` records a new approval bound to that ``exec_id`` and requeues the
  job; the handler accepts that approval instead of the window, and consumes every approval bound to the execution
  once the resume ends;
- a worktree that is gone or damaged is ``NEEDS_ATTENTION`` with the reason: the resume never recreates it;
- a budget refusal (ADR 0015 §8) is ``NEEDS_ATTENTION`` too, and the execution keeps its worktree and its state, so
  ``agimaestro jobs resume`` continues it once the user raised the limit;
- an approval the fresh start cannot use (expired, revoked, consumed or unknown) fails the job without a retry, and
  the reason names what to do: renew the approval with ``agimaestro approve --project <project_key>`` and start again
  with ``agimaestro execute-approved --project <project_key> --background``. A failed job notifies the user and frees
  the project's dedupe key, so a new start is never blocked by it.

Every write this kind depends on is fenced by the attempt the child was started for: an attempt whose payload write
was refused stops with ``this attempt was superseded`` and a non-retry failure, and the queue's own write for it is
fenced too, so a late attempt never records an execution another attempt is running. The fresh start writes its
``starting_at`` stamp before it creates the worktree and consumes the approval, and the start transaction itself
refuses to consume the approval or create the worktree when the job row is no longer ``RUNNING`` at that attempt, so
a superseded attempt starts nothing at all. A superseded attempt never ends the execution: the approvals that
authorized it stay unspent, and the resume approvals are spent by one fenced transaction that first confirms the job
row is still ``RUNNING`` at the attempt that asks.

The job's result follows the execution's outcome: ``succeeded`` with the status (``COMPLETED``, ``PARTIAL``,
``ROLLED_BACK`` or ``QUARANTINED``), or ``failed`` with the reason when the execution could not run at all.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import paths, redaction
from agi_maestro.db import EXECUTION_JOB_CANCELLED, connect
from agi_maestro.engine import jobs, kinds

EXECUTION_KIND = "execution"
# A reboot counts as an attempt, so an execution gets more attempts than the queue's default of 3.
EXECUTION_MAX_ATTEMPTS = 5

# The trigger the GUI's resume records in the job it enqueues: the job vocabulary's `cli`, `mcp` and `api`, plus the
# GUI, which is the surface the request came from (ADR 0018 §3).
GUI_TRIGGER = "gui"

# The window the execution's own record authorizes a resume for, from the interruption (ADR 0015 §3).
RESUME_WINDOW_SECONDS = 24 * 3600

# The payload keys this kind owns. ``exec_id`` is set once the execution exists; ``last_heartbeat_at`` is the job's
# own heartbeat, which is what the window is measured from; ``starting_at`` is the stamp a fresh start writes before
# it creates the worktree, so a fenced attempt stops before anything exists.
EXEC_ID_KEY = "exec_id"
LAST_HEARTBEAT_KEY = "last_heartbeat_at"
STARTING_AT_KEY = "starting_at"

# The statuses an execution is active in: the same three the per-project unique index covers (migration 30).
ACTIVE_EXECUTION_STATUSES: tuple[str, ...] = ("PREFLIGHT", "RUNNING", "VERIFYING")

# What an attempt reports when a fenced write was refused: another attempt holds the job now, so this one stops
# without a retry, and the queue's own write for it is fenced too (ADR 0015 §2, §4).
SUPERSEDED_REASON = "this attempt was superseded"


class _Superseded(Exception):
    """A fenced write this attempt depends on was refused, so the attempt stops where it is (ADR 0015 §2, §4)."""


def approve_command(exec_id: str) -> str:
    """The command that authorizes the rest of an execution past its window (ADR 0015 §3)."""
    return f"agimaestro approve --exec {exec_id}"


def renewal_hint(project_key: str) -> str:
    """What the user does when a fresh start's approval cannot be used (ADR 0015 §3).

    Both halves are needed: the approval is what the fresh start lacks, and the job is finished, so nothing runs it
    again until the user starts a new one.
    """
    return (
        f"Renew the approval with `agimaestro approve --project {project_key}` and start again with "
        f"`agimaestro execute-approved --project {project_key} --background`."
    )


def _attempt(ctx: kinds.JobContext) -> int:
    """The attempt this child runs, so its payload writes are fenced like its step writes.

    The child knows the attempt it was started for (``AGI_MAESTRO_JOB_ATTEMPT``), and that is the one its writes are
    fenced by; the row's own counter is only the fallback for a context built by hand (a test, a tool).
    """
    if ctx.attempt is not None:
        return int(ctx.attempt)
    try:
        return int(ctx.job.get("attempts") or 0)
    except (TypeError, ValueError):
        return 0


def _max_attempts(ctx: kinds.JobContext) -> int:
    """The attempts this job may run, as the queue's own ``fail`` reads them."""
    try:
        return int(ctx.job.get("max_attempts") or jobs.DEFAULT_MAX_ATTEMPTS)
    except (TypeError, ValueError):
        return jobs.DEFAULT_MAX_ATTEMPTS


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


def _write_payload(ctx: kinds.JobContext, **changes: Any) -> bool:
    """Merge ``changes`` into the job's current payload, so a later attempt reads what this one recorded.

    The row is re-read first: ``ctx.job`` is the snapshot the child started with, and the ``exec_id`` this attempt
    wrote is not in it. Returns whether the fenced write succeeded: a write the row no longer accepts (another
    attempt holds it now) is a no-op, and the caller must not act on what it did not record.
    """
    current = jobs.get_job(ctx.db_path, ctx.job_id) or {}
    payload = _payload_of(current)
    payload.update(changes)
    written = jobs.update_payload(ctx.db_path, ctx.job_id, payload, expected_attempt=_attempt(ctx))
    return bool(written) and not written.get("stale")


def _stamp(value: datetime | None = None) -> str:
    """A timestamp in the queue's one format, so the window is a plain comparison."""
    return str(jobs.stamp(value or jobs.utcnow()))


def _parse(value: Any) -> datetime | None:
    return jobs.parse_timestamp(value)


def _set_engine_job_id(db_path: Path, exec_id: str, job_id: str) -> None:
    """Record the job that owns the execution, so the stale passes leave it alone (ADR 0015 §2, §4)."""
    try:
        with connect(db_path) as conn:
            conn.execute(
                "UPDATE execution_runs SET engine_job_id=? WHERE exec_id=?",
                (job_id, exec_id),
            )
            conn.commit()
    except sqlite3.Error:
        return


def _approval_row(db_path: Path, *, project_key: str, approval_id: str) -> dict[str, Any] | None:
    """The approval the job was enqueued for, or ``None`` when it is not this project's.

    A database error is not "no approval": it propagates, so the child retries the attempt instead of failing a job
    whose approval it could not read (ADR 0015 §3).
    """
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM execution_approvals WHERE approval_id=? AND project_key=?",
            (approval_id, project_key),
        ).fetchone()
    return dict(row) if row is not None else None


def _execution_of_approval(
    db_path: Path, *, project_key: str, approval_id: str, job_id: str
) -> str | None:
    """The active execution this job already started from that approval, when its payload lost the ``exec_id``.

    ``start_isolated_execution`` consumes the approval and commits the execution in one transaction, and the handler
    records the ``exec_id`` right after. A process that dies in between leaves a consumed approval and a payload
    without an ``exec_id``; this lookup is what lets the next attempt resume that execution instead of failing.

    Only an execution this job owns is returned: the ownership is written by the same transaction that consumed the
    approval, so an execution without it belongs to a foreground, chat or other job's run, and claiming it here would
    resume work this job never started (ADR 0015 §2, §3).

    A database error is not "no execution": it propagates, so the child retries the attempt instead of failing a job
    whose execution it could not read (ADR 0015 §3).
    """
    with connect(db_path) as conn:
        row = conn.execute(
            """SELECT exec_id FROM execution_runs
                    WHERE project_key=? AND approval_id=?
                      AND status IN ('PREFLIGHT','RUNNING','VERIFYING')
                      AND engine_job_id=?
                    ORDER BY started_at DESC, rowid DESC LIMIT 1""",
            (project_key, approval_id, job_id),
        ).fetchone()
    return str(row["exec_id"]) if row is not None else None


def _execution_row(db_path: Path, exec_id: str) -> dict[str, Any] | None:
    """The execution's row, or ``None`` when there is none.

    A database error is not "no row": it propagates, so the caller never reads an unreadable execution as one that
    authorizes a resume (ADR 0015 §3).
    """
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
    return dict(row) if row is not None else None


def interrupted_at(
    db_path: Path, job: Mapping[str, Any], *, exec_id: str | None = None
) -> datetime | None:
    """When the execution this job owns was interrupted (ADR 0015 §3).

    The reference is the later of the job's own heartbeat (``payload.last_heartbeat_at``, written at every finding
    boundary and at every repair attempt) and the execution's ``heartbeat_at`` (``_touch_execution_heartbeat``, the
    same moments): a long repair attempt refreshes both, so the window is measured from the last finding boundary and
    not from the start of the attempt. A job that never got one falls back to the execution's ``started_at``, which is
    the earliest moment the interruption can have happened.

    ``exec_id`` is the execution to read, and the handler passes the one it is resuming: a payload that lost it must
    not make the interruption look unknown, which would skip the window.

    An execution row that cannot be read raises ``sqlite3.Error`` instead of reading as an execution with no
    heartbeat: the window fails closed, and the handler turns the error into a retryable failure (ADR 0015 §3).
    """
    payload = _payload_of(job)
    if exec_id is None:
        exec_id = str(payload.get(EXEC_ID_KEY) or "").strip()
    else:
        exec_id = str(exec_id).strip()
    row = _execution_row(db_path, exec_id) if exec_id else None
    beats = [
        stamp
        for stamp in (
            _parse(payload.get(LAST_HEARTBEAT_KEY)),
            _parse(row.get("heartbeat_at")) if row is not None else None,
        )
        if stamp is not None
    ]
    if beats:
        return max(beats)
    legacy = _parse(payload.get("interrupted_at"))
    if legacy is not None:
        return legacy
    if row is None:
        return None
    return _parse(row.get("started_at"))


def _resume_approval(db_path: Path, exec_id: str, *, now: datetime) -> str | None:
    """The ``AUTHORIZED`` approval ``approve --exec`` recorded for this execution, if it is still valid."""
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                """SELECT approval_id, expires_at FROM execution_approvals
                    WHERE execution_id=? AND status='AUTHORIZED'
                    ORDER BY created_at DESC, rowid DESC""",
                (exec_id,),
            ).fetchall()
    except sqlite3.Error:
        return None
    for row in rows:
        expires = _parse(row["expires_at"])
        if expires is None or expires > now:
            return str(row["approval_id"])
    return None


def _delivery_stage_only(db_path: Path, exec_id: str) -> bool:
    """Whether the execution is settled and only its delivery stage is left (ADR 0015 §3).

    A crash after ``_finalize_execution`` committed leaves a ``COMPLETED``/``PARTIAL`` execution whose review branch
    exists and whose delivery never ran. That resume repairs nothing: it finishes a stage the original approval already
    covered, so it needs no authorization of its own -- and ``approve --exec`` refuses a ``COMPLETED`` execution, which
    left the delivery stuck for good.
    """
    from agi_maestro.executor import _delivery_pending

    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
        if row is None or str(row["status"]) not in ("COMPLETED", "PARTIAL"):
            return False
        return _delivery_pending(conn, row)


def resume_authorization(
    db_path: Path,
    job: Mapping[str, Any],
    *,
    exec_id: str | None = None,
    now: datetime | None = None,
) -> tuple[bool, str, str | None]:
    """Whether this job may resume its execution now: ``(allowed, reason, approval_id)`` (ADR 0015 §3).

    Within ``RESUME_WINDOW_SECONDS`` of the interruption the execution's own record authorizes the resume, and no
    approval is read at all. After it, only an ``AUTHORIZED`` approval bound to this ``exec_id`` does, which is what
    ``agimaestro approve --exec`` records; ``approval_id`` is then that approval, for the caller to consume. An
    execution that is settled with only its delivery stage left is always allowed: no repair work is authorized there,
    and the stage needs no ``approve --exec`` the tool would refuse.

    ``exec_id`` is the execution to check, and the handler passes the one it is resuming: reading it from the payload
    instead would let an empty payload skip the window for an execution the job does hold. Only ``jobs resume``
    passes nothing, and then the payload is what says whether the job ever started an execution: a job that records
    no ``exec_id`` has nothing to resume, so the requeue is allowed, because the handler's fresh start is idempotent
    and refusing here would leave a job the user cannot requeue at all.

    The window fails closed: an execution row that cannot be read raises ``sqlite3.Error``, which the handler turns
    into a retryable failure, and it is never read as an execution that authorizes the resume. An execution row that
    was read and genuinely has no heartbeat, with no heartbeat in the payload either, is a job interrupted before its
    first boundary: the execution's own record is all there is, and the job holds it, so the resume is allowed.
    """
    if exec_id is None:
        exec_id = str(_payload_of(job).get(EXEC_ID_KEY) or "").strip()
    else:
        exec_id = str(exec_id).strip()
    if not exec_id:
        return True, "", None
    if _delivery_stage_only(db_path, exec_id):
        return True, "", None
    at = now or jobs.utcnow()
    interrupted = interrupted_at(db_path, job, exec_id=exec_id)
    if interrupted is None:
        # Nothing to measure the window from: the execution's own record is all there is, and the job holds it.
        return True, "", None
    elapsed = (at - interrupted).total_seconds()
    if elapsed <= RESUME_WINDOW_SECONDS:
        return True, "", None
    approval_id = _resume_approval(db_path, exec_id, now=at)
    if approval_id is not None:
        return True, "", approval_id
    hours = int(elapsed // 3600)
    return (
        False,
        f"the execution '{exec_id}' was interrupted {hours} hours ago, past the "
        f"{RESUME_WINDOW_SECONDS // 3600}-hour window the original approval covers; "
        f"run `{approve_command(exec_id)}` in a terminal to authorize the rest",
        None,
    )


def _consume_resume_approvals(
    db_path: Path, exec_id: str, *, job_id: str, expected_attempt: int | None
) -> bool:
    """Mark every approval ``approve --exec`` recorded for this execution as used, once the resume finished.

    Every ``AUTHORIZED`` approval bound to the execution is spent, not only the one ``resume_authorization``
    returned: a second one recorded while the first was in use authorizes the same work, and leaving it behind would
    authorize a later resume past the window for free (ADR 0015 §3).

    The spend is fenced like every other write of this kind: one ``BEGIN IMMEDIATE`` transaction first confirms the
    job row is still ``RUNNING`` at ``expected_attempt`` with no cancellation requested, and consumes nothing
    otherwise. A superseded attempt did no work, so the authorization it would spend is the one the attempt that
    holds the job still needs (ADR 0015 §2, §4). Returns whether the approvals were spent.
    """
    try:
        with connect(db_path) as conn:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT state, attempts, cancel_requested FROM engine_jobs WHERE job_id=?",
                    (job_id,),
                ).fetchone()
                if not _holds_attempt(row, expected_attempt):
                    conn.execute("ROLLBACK")
                    return False
                conn.execute(
                    "UPDATE execution_approvals SET status='CONSUMED' WHERE execution_id=? AND status='AUTHORIZED'",
                    (exec_id,),
                )
                conn.execute("COMMIT")
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
    except sqlite3.Error:
        return False
    return True


def _holds_attempt(row: Any, expected_attempt: int | None) -> bool:
    """Whether an ``engine_jobs`` row still belongs to the attempt that is spending the execution's approvals.

    The same fence ``jobs._fenced`` applies to a child's writes: ``None`` is a caller that is not a child (a test, a
    tool) and is not fenced, and a child's row must be ``RUNNING`` at its attempt with no cancellation requested.
    """
    if expected_attempt is None:
        return True
    if row is None:
        return False
    if str(row["state"]) != jobs.RUNNING:
        return False
    try:
        if int(row["cancel_requested"] or 0) != 0:
            return False
        return int(row["attempts"] or 0) == int(expected_attempt)
    except (TypeError, ValueError):
        return False


def _ends_execution(result: kinds.HandlerResult, ctx: kinds.JobContext) -> bool:
    """Whether this attempt's outcome ends the execution, so the approvals that authorized it are spent.

    A park (``NEEDS_ATTENTION``) and a retry that still has an attempt left leave the execution active and its
    authorization unspent: the next attempt still needs it. A retry on the job's last attempt is the end of the
    execution all the same, because the queue turns it into ``FAILED`` and nothing will resume it (ADR 0015 §3).

    A superseded attempt is never an end: it did no work, another attempt holds the job and the execution, and the
    authorization it would spend is the one that attempt still needs.
    """
    if result.outcome == kinds.OUTCOME_SUCCEEDED:
        return True
    if result.outcome != kinds.OUTCOME_FAILED:
        return False
    if str(result.error or "") == SUPERSEDED_REASON:
        return False
    if not result.retry:
        return True
    return _attempt(ctx) >= _max_attempts(ctx)


def execution_on_cancelled(db_path: Path, job: Mapping[str, Any]) -> None:
    """Close the execution a cancelled ``execution`` job still owns, and drop its worktree (ADR 0015 §2, §3).

    Nothing will ever come back for that execution: the runner killed the job's process tree and marked it
    ``CANCELLED``, or the CLI cancelled a job that had no child at all. Its ``execution_runs`` row would otherwise
    stay ``RUNNING`` until the 6-hour idle timeout of the stale pass -- blocking every new execution of the project on
    ``ux_active_execution_per_project`` and keeping ``checkout_sync`` from syncing it -- and its worktree would stay on
    disk. The close itself is :func:`agi_maestro.db.close_execution_for_job`, which saves the unfinished diff and is
    idempotent, so the runner, the child and the CLI can all call this hook for the same cancellation.
    """
    from agi_maestro.db import close_execution_for_job

    job_id = str(job.get("job_id") or "")
    if not job_id:
        return
    close_execution_for_job(
        Path(db_path), job_id, reason=EXECUTION_JOB_CANCELLED, jsonl_path=_events_log()
    )


def _events_log() -> Path | None:
    """The Engine's event log, for the records these paths write (``None`` when the home cannot be read)."""
    try:
        return paths.events_log(paths.app_home())
    except Exception:  # noqa: BLE001 - a record is never a reason to stop closing an execution
        return None


def _repair_factory(
    db_path: Path,
    project_key: str,
    *,
    checkpoints_root: Path | None,
    jsonl_path: Path | None,
) -> Any:
    """The repair worker of a headless execution (ADR 0012 §1), or ``None`` when the project fixes in the chat.

    The same wiring ``execute-approved`` uses: ``fix_mode = "chat"`` keeps the chat flow (the agent edits the worktree
    over MCP), and an unreadable project row leaves the callback unset so the executor reports its own error.
    """
    from agi_maestro.project_settings import get_settings
    from agi_maestro.repair import build_repair_worker

    try:
        with connect(db_path) as conn:
            settings = get_settings(conn, project_key)
    except (RuntimeError, sqlite3.Error):
        return None
    if str(settings.get("fix_mode") or "headless") != "headless":
        return None

    def factory(session: dict[str, Any]) -> Any:
        return build_repair_worker(
            db_path,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            project_key=project_key,
            allow_reserve=bool(settings.get("allow_reserve_models")),
            checkpoints_root=checkpoints_root,
            jsonl_path=jsonl_path,
        )

    return factory


def _result(result: Mapping[str, Any]) -> kinds.HandlerResult:
    """The execution's outcome as the job's result (ADR 0015 §3)."""
    review = result.get("review") or {}
    document: dict[str, Any] = {
        "status": str(result.get("status") or ""),
        "exec_id": result.get("exec_id"),
        "project_key": result.get("project_key"),
        "run_id": result.get("run_id"),
        "verified_finding_ids": list(result.get("verified_finding_ids") or []),
        "rolled_back_finding_ids": list(result.get("rolled_back_finding_ids") or []),
        "skipped_reconciliation_ids": list(result.get("skipped_reconciliation_ids") or []),
        "review_branch": review.get("branch") if isinstance(review, Mapping) else None,
    }
    return kinds.succeeded(document)


def _run(
    ctx: kinds.JobContext,
    *,
    project_key: str,
    exec_id: str | None,
    approval_token: str | None,
) -> kinds.HandlerResult:
    """Run or resume the execution, turning every documented refusal into the job's own outcome."""
    from agi_maestro import budget, quota_reserve
    from agi_maestro.cli_exit import StaleState
    from agi_maestro.executor import (
        ApprovalRefused,
        AttemptSuperseded,
        WorktreeUnavailable,
        execute_approved_findings,
        resume_isolated_execution,
    )

    home = Path(ctx.app_home)
    checkpoints_root = home / "checkpoints"
    jsonl_path = paths.events_log(home)
    # The reservation for scarce models is read strictly (ADR 0016 §2): a bad `[quota.reserve]` table stops the
    # execution with the reason, before a worktree exists, exactly as another configuration error does.
    quota_reserve.settings_from_config()
    factory = _repair_factory(
        ctx.db_path, project_key, checkpoints_root=checkpoints_root, jsonl_path=jsonl_path
    )
    common: dict[str, Any] = {
        "remediation_factory": factory,
        "checkpoints_root": checkpoints_root,
        "quarantine_root": home / "quarantine",
        "reports_root": paths.reports_dir(home),
        "jsonl_path": jsonl_path,
        "on_progress": lambda step: _heartbeat(ctx, step),
    }

    def started(session: dict[str, Any]) -> None:
        _record_started(ctx, session)

    def call(token: str | None) -> dict[str, Any]:
        """Start the execution from ``token``, or resume the one this job owns."""
        if exec_id:
            return resume_isolated_execution(ctx.db_path, exec_id=exec_id, **common)
        return execute_approved_findings(
            ctx.db_path,
            project_key=project_key,
            approval_token=str(token or ""),
            worktrees_root=home / "worktrees",
            on_started=started,
            # The ownership is written by the transaction that consumes the approval and inserts the row, so this
            # job owns the execution from the moment it exists (ADR 0015 §2, §3). The attempt is passed with it, so
            # that transaction refuses to consume the approval or create the worktree when this attempt was
            # superseded (ADR 0015 §4).
            engine_job_id=ctx.job_id,
            expected_attempt=_attempt(ctx),
            **common,
        )

    try:
        result = call(approval_token)
    except _Superseded:
        # A fenced write was refused: another attempt holds the job now, and this one must not act on what it could
        # not record (ADR 0015 §2, §4).
        return kinds.failed(SUPERSEDED_REASON, retry=False)
    except AttemptSuperseded:
        # The start transaction found the job no longer RUNNING at this attempt: nothing was consumed and no
        # worktree exists, so this attempt stops exactly like a refused fenced write (ADR 0015 §2, §4).
        return kinds.failed(SUPERSEDED_REASON, retry=False)
    except ApprovalRefused as exc:
        # Only the fresh start raises this: its approval is expired, revoked, consumed or unknown, and no retry can
        # renew it. The job fails, which notifies the user and frees the project's dedupe key, and the reason says
        # what to do instead (ADR 0015 §3).
        return kinds.failed(f"{exc} {renewal_hint(project_key)}", retry=False)
    except WorktreeUnavailable as exc:
        return kinds.needs_attention(str(exc), f"agimaestro jobs show {ctx.job_id}")
    except budget.BudgetExhausted as exc:
        # The per-job budget refused a dispatch (ADR 0015 §8): the job waits for the user, and the execution keeps
        # its worktree and its state, so `jobs resume` continues it once the limit is raised.
        reason, command = budget.attention_for(exc)
        return kinds.needs_attention(reason, command)
    except quota_reserve.ReservePark as exc:
        # A dispatch the reservation for scarce models skipped (ADR 0016 §2): the job waits for the window's reset
        # time instead of failing, and the execution keeps its worktree, its state and the finding it was on.
        return kinds.waiting(exc.not_before, exc.reason)
    except StaleState as exc:
        # The repository moved on: another attempt would see the same stale snapshot, so it is not a retry.
        return kinds.failed(str(exc), retry=False)
    except PermissionError as exc:
        # The auto-approval policy refused to deliver a fix whose diff review reached only ``LINE`` independence
        # (ADR 0012 §6). No attempt can change that -- every resume finds the same verified findings and the same
        # refusal -- so retrying it would only loop until the attempts ran out while holding the project's execution.
        # The message itself names the human command that unblocks it, and the row is closed when the job ends.
        return kinds.failed(str(exc), retry=False)
    except Exception as exc:  # noqa: BLE001 - a crashing execution is a retry, never a lost one
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    return _result(result)


def _record_started(ctx: kinds.JobContext, session: Mapping[str, Any]) -> None:
    """Record the execution this attempt started, so a later attempt resumes it (ADR 0015 §3).

    The ``exec_id`` is what makes the next attempt resume this execution instead of starting another one, so an
    attempt whose fenced write was refused stops here: it no longer holds the job, and the attempt that does must not
    find an execution nobody recorded (``_Superseded``).
    """
    exec_id = str(session.get("exec_id") or "")
    if not exec_id:
        return
    if not _write_payload(ctx, **{EXEC_ID_KEY: exec_id, LAST_HEARTBEAT_KEY: _stamp()}):
        raise _Superseded(SUPERSEDED_REASON)
    ctx.set_step(f"execution:{exec_id}")
    _set_engine_job_id(ctx.db_path, exec_id, ctx.job_id)


def _heartbeat(ctx: kinds.JobContext, step: str) -> bool:
    """Record the job's own heartbeat at a finding boundary, which is what the 24-hour window is measured from.

    Returns ``False`` when the fenced write was refused, so the executor stops refreshing the execution's heartbeat
    for an attempt that no longer owns the job. A database error is not a fence: a heartbeat is best effort, and the
    work goes on (ADR 0015 §3).
    """
    try:
        ctx.set_step(step)
        return _write_payload(ctx, **{LAST_HEARTBEAT_KEY: _stamp()})
    except sqlite3.Error:
        return True


def _resume(ctx: kinds.JobContext, *, project_key: str, exec_id: str) -> kinds.HandlerResult:
    """Resume the execution this job owns, or park it when the window no longer authorizes the resume.

    The job owns the execution from the moment it takes this path, so ``recover_stale_runs`` spares it even before
    the first finding boundary (ADR 0015 §2, §3). The row is re-read: an attempt that recovered a lost ``exec_id``
    wrote it after the child started, and the window is measured from the payload the row now holds.

    The ownership is claimed only by an attempt that still holds the job: the payload is written first, with the
    ``exec_id`` and no heartbeat, so a fenced attempt stops before it takes an execution another attempt is running.
    """
    if not _write_payload(ctx, **{EXEC_ID_KEY: exec_id}):
        return kinds.failed(SUPERSEDED_REASON, retry=False)
    _set_engine_job_id(ctx.db_path, exec_id, ctx.job_id)
    job = jobs.get_job(ctx.db_path, ctx.job_id) or ctx.job
    allowed, reason, _approval_id = resume_authorization(ctx.db_path, job, exec_id=exec_id)
    if not allowed:
        return kinds.needs_attention(reason, approve_command(exec_id))
    result = _run(ctx, project_key=project_key, exec_id=exec_id, approval_token=None)
    if _ends_execution(result, ctx):
        _consume_resume_approvals(
            ctx.db_path, exec_id, job_id=ctx.job_id, expected_attempt=_attempt(ctx)
        )
    return result


def execution_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Run the approved execution this job owns, or resume the one an interruption left active (ADR 0015 §3).

    A database error while reading the approval or the execution is a retry, never a job that fails for good: the
    lookups let it propagate so it is never mistaken for "not found". A failure that ends the job for good also closes
    the execution's own row (:func:`_close_when_the_job_ends`), so the project's active-execution index is free at
    once instead of after the stale pass's 6-hour idle timeout.
    """
    try:
        result = _handle_execution(ctx)
    except sqlite3.Error as exc:
        result = kinds.failed(f"the database could not be read ({type(exc).__name__}: {exc})", retry=True)
    _close_when_the_job_ends(ctx, result)
    return result


def _close_when_the_job_ends(ctx: kinds.JobContext, result: kinds.HandlerResult) -> None:
    """Close the execution's row when this attempt ends the job for good with a failure (ADR 0015 §2, §3).

    A succeeded attempt has already recorded the execution's own final status, so there is nothing to close. A
    terminal failure -- a stale repository, an approval the fresh start cannot use, an auto-approval limit that only a
    human can lift, or a crash on the job's last attempt -- leaves a ``PREFLIGHT``/``RUNNING``/``VERIFYING`` row behind
    that nothing will ever resume, and it blocks every new execution of the project on
    ``ux_active_execution_per_project`` until the stale pass's idle timeout. Closing it here also tells the user, in
    the row and the event, what the failure was. A park (``NEEDS_ATTENTION``) and a retry that still has an attempt
    left are not the end: the execution stays active for the attempt that resumes it.
    """
    if result.outcome != kinds.OUTCOME_FAILED or not _ends_execution(result, ctx):
        return
    from agi_maestro.db import close_execution_for_job

    reason = f"EXECUTION_JOB_FAILED: {str(result.error or 'the job failed')}"[:500]
    try:
        close_execution_for_job(
            ctx.db_path, ctx.job_id, reason=reason, jsonl_path=_events_log(), app_home=ctx.app_home
        )
    except Exception:  # noqa: BLE001 - the outcome of the job is already decided and must not change
        return


def _handle_execution(ctx: kinds.JobContext) -> kinds.HandlerResult:
    payload = ctx.payload
    project_key = str(payload.get("project_key") or ctx.job.get("project_key") or "").strip()
    if not project_key:
        return kinds.failed("the execution job has no project_key", retry=False)
    exec_id = str(payload.get(EXEC_ID_KEY) or "").strip()
    if exec_id:
        return _resume(ctx, project_key=project_key, exec_id=exec_id)

    approval_id = str(payload.get("approval_id") or "").strip()
    if not approval_id:
        return kinds.failed(
            f"the execution job has no approval_id. {renewal_hint(project_key)}", retry=False
        )
    approval = _approval_row(ctx.db_path, project_key=project_key, approval_id=approval_id)
    if approval is not None and str(approval["status"]) != "AUTHORIZED":
        # The approval was consumed by an execution this job already started, and the payload lost its exec_id: the
        # execution is resumed rather than failed, so a crash between the two writes costs nothing.
        recovered = _execution_of_approval(
            ctx.db_path, project_key=project_key, approval_id=approval_id, job_id=ctx.job_id
        )
        if recovered is not None:
            # The exec_id is recorded without a heartbeat: this attempt has done no work yet, so the window is still
            # measured from the interruption, and the resume is authorized exactly as the exec_id branch authorizes
            # it (ADR 0015 §3). A fenced write stops the attempt: it no longer holds the job.
            if not _write_payload(ctx, **{EXEC_ID_KEY: recovered}):
                return kinds.failed(SUPERSEDED_REASON, retry=False)
            return _resume(ctx, project_key=project_key, exec_id=recovered)
    if approval is None or str(approval["status"]) != "AUTHORIZED":
        # The approval is gone, revoked or consumed elsewhere, and there is no execution to recover: no retry can
        # renew it, so the job fails and the reason says what the user does instead (ADR 0015 §3).
        reason = (
            f"approval '{approval_id}' was not found for project '{project_key}'"
            if approval is None
            else f"approval '{approval_id}' is {approval['status']}, not AUTHORIZED"
        )
        return kinds.failed(f"{reason}. {renewal_hint(project_key)}", retry=False)
    # The fresh start creates the worktree and consumes the approval, so the attempt proves it still holds the job
    # first: a fenced write stops it before anything exists, and the attempt that does hold the job is the one that
    # starts the execution (ADR 0015 §2, §3).
    if not _write_payload(ctx, **{STARTING_AT_KEY: _stamp()}):
        return kinds.failed(SUPERSEDED_REASON, retry=False)
    return _run(
        ctx,
        project_key=project_key,
        exec_id=None,
        approval_token=str(approval["approval_token"]),
    )


def register_execution_kind() -> kinds.Handler:
    """Register the ``execution`` kind; a second call replaces the same handler.

    The kind has a cancellation hook, exactly like ``audit`` (ADR 0015 §2): a cancelled execution is over, so its
    ``execution_runs`` row and its worktree are closed at the cancellation instead of after the idle timeout.
    """
    return kinds.register(EXECUTION_KIND, execution_handler, on_cancelled=execution_on_cancelled)


def _ensure_engine(app_home: Path, db_path: Path, ensure: Any) -> str | None:
    """Start the Engine when it is not running; a failure is reported in the hint, never as a lost job."""
    from agi_maestro.engine import runner

    try:
        (ensure or runner.ensure_engine)(app_home, db_path=db_path)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        return (
            f"The execution job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
            "It runs as soon as the Engine is running: agimaestro engine start."
        )
    return None


def enqueue_execution_job(
    db_path: Path,
    app_home: Path,
    *,
    project_key: str,
    run_id: str,
    approval_id: str,
    trigger: str = "cli",
    exec_id: str | None = None,
    ensure: Any = None,
) -> dict[str, Any]:
    """Enqueue one ``execution`` job and make sure the Engine runs it (ADR 0015 §2, §3).

    ``dedupe_key`` is ``execution:<project_key>``, so a second request while a job is active answers
    ``ALREADY_RUNNING`` with that job instead of queueing another: the per-project rule of ADR 0015 §2 is one active
    execution per project, and the queue is where it is enforced before the worktree exists. ``trigger`` records
    where the request came from: ``cli``, ``mcp``, ``api`` or ``gui``.

    ``exec_id`` is the execution the job resumes, for ``approve --exec`` when no job holds it any more: the payload
    then carries it, so the handler takes the resume path instead of starting a new execution, and the job is
    recorded as the execution's owner at once.
    """
    from agi_maestro.db import record_event
    from agi_maestro.engine import jobs

    payload = {
        "project_key": project_key,
        "run_id": run_id,
        "approval_id": approval_id,
        EXEC_ID_KEY: str(exec_id) if exec_id else None,
        "trigger": str(trigger),
    }

    job = jobs.enqueue(
        db_path,
        EXECUTION_KIND,
        project_key=project_key,
        payload=payload,
        dedupe_key=f"execution:{project_key}",
        max_attempts=EXECUTION_MAX_ATTEMPTS,
    )
    job_id = str(job["job_id"])
    if job.get("deduplicated"):
        result: dict[str, Any] = {
            "status": "ALREADY_RUNNING",
            "project_key": project_key,
            "run_id": run_id,
            "approval_id": approval_id,
            "job_id": job_id,
            "job": jobs.job_document(job, db_path=db_path),
            "hint": "An execution job for this project is already queued or running; check agimaestro_get_status.",
        }
        if str(job.get("state")) in (jobs.QUEUED, jobs.WAITING):
            # The job is waiting for an Engine that may not be running: start it, or the job waits for a manual one.
            failure = _ensure_engine(app_home, db_path, ensure)
            if failure is not None:
                result["hint"] = failure
        return result
    if exec_id:
        # The job owns the execution from the moment it exists, so `recover_stale_runs` spares it even before the
        # handler's first attempt runs (ADR 0015 §2, §3).
        _set_engine_job_id(db_path, str(exec_id), job_id)
    log_path = paths.engine_logs_dir(app_home) / f"job-{job_id}.log"
    with connect(db_path) as conn:
        record_event(
            conn,
            "EXECUTION_JOB_ENQUEUED",
            project_key=project_key,
            run_id=run_id,
            details={
                "job_id": job_id,
                "approval_id": approval_id,
                "trigger": str(trigger),
                "log": str(log_path),
            },
            jsonl_path=paths.events_log(app_home),
        )
        conn.commit()
    result = {
        "status": "STARTED",
        "project_key": project_key,
        "run_id": run_id,
        "approval_id": approval_id,
        "job_id": job_id,
        "job": jobs.job_document(job, db_path=db_path),
        "log_path": str(log_path),
        "hint": (
            "The execution runs as an Engine job. Check agimaestro_get_status, or "
            f"`agimaestro jobs show {job_id}` for its step and its result."
        ),
    }
    failure = _ensure_engine(app_home, db_path, ensure)
    if failure is not None:
        result["hint"] = failure
    return result


register_execution_kind()
