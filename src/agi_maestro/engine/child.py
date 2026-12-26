"""The ``_job`` child: one job, one process (ADR 0015 §2).

``agimaestro _job <job_id>`` is what the Engine starts for every job it claims. It loads the job, refuses one it does
not own (the Engine passes its owner id in ``AGI_MAESTRO_JOB_OWNER`` and its attempt number in
``AGI_MAESTRO_JOB_ATTEMPT``; a child that cannot prove it holds the lease writes nothing), runs the handler of the
job's kind and writes the result with the matching function of :mod:`agi_maestro.engine.jobs`. An exception becomes
``failed(retry=True)`` with the scrubbed message, so a crash is a retry and never a lost job.

Every write carries the attempt this child was started for. A write that the row no longer accepts (another attempt
holds it now) is a no-op, and the child says so on its stderr, which is the job's own log: a late child of attempt 1
can never overwrite the step, the result or the state of attempt 2.

The child never decides that a job is cancelled: the runner kills its process tree and marks the job ``CANCELLED``.
A handler that notices the cancellation first raises :class:`agi_maestro.engine.kinds.Cancelled`, and the child
writes nothing.

A handler's ``follow_up`` runs only after ``complete`` succeeded, so a fenced attempt, a cancelled job or a job
another attempt finished never leaves a follow-up job behind (ADR 0015 §4).
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import paths, redaction
from agi_maestro.engine import jobs, kinds
from agi_maestro.telemetry import write_console

# The Engine's owner id travels in the child's environment, never in its argv: a command line is visible to every
# process of the user, and the owner id is what decides whether this child may write the job. The attempt number
# travels next to it, and it is what fences the writes of a child whose job another attempt has taken over.
JOB_OWNER_ENV = "AGI_MAESTRO_JOB_OWNER"
JOB_ATTEMPT_ENV = "AGI_MAESTRO_JOB_ATTEMPT"
STATUS_SUCCEEDED = "SUCCEEDED"
STATUS_FAILED = "FAILED"
STATUS_WAITING = "WAITING"
STATUS_NEEDS_ATTENTION = "NEEDS_ATTENTION"
STATUS_CANCELLED = "CANCELLED"
STATUS_NOT_FOUND = "NOT_FOUND"
STATUS_NOT_RUNNING = "NOT_RUNNING"
STATUS_NOT_OWNED = "NOT_OWNED"
STATUS_UNKNOWN_KIND = "UNKNOWN_KIND"
# The statuses that mean "this child did not run the job": the CLI reports them as an error.
REFUSED_STATUSES: tuple[str, ...] = (STATUS_NOT_FOUND, STATUS_NOT_RUNNING, STATUS_NOT_OWNED, STATUS_UNKNOWN_KIND)


def _attempt_number(attempt: Any, job: Mapping[str, Any]) -> int:
    """The attempt this child writes for: the one it was started for, else the one the row holds now."""
    if attempt is not None and str(attempt).strip():
        try:
            return int(str(attempt).strip())
        except (TypeError, ValueError):
            pass
    try:
        return int(job.get("attempts") or 0)
    except (TypeError, ValueError):
        return 0


def _note_stale(
    written: Mapping[str, Any] | None, operation: str, job_id: str, expected_attempt: int
) -> bool:
    """Whether a write was refused because the row moved on; the job log (this child's stderr) says so."""
    if not written or not written.get("stale"):
        return False
    write_console(
        f"{operation}: job {job_id} is no longer at attempt {expected_attempt}; the write was ignored",
        error=True,
    )
    return True


def _note_cancelled(db: Path, written: Mapping[str, Any] | None) -> None:
    """The child's own terminal write found the job ``CANCELLED``: the kind closes what the job owned (ADR 0015 §2).

    A cancellation that arrives while the handler finishes is written by ``jobs.complete``/``fail``/``wait``/
    ``needs_attention`` as ``CANCELLED`` instead of the outcome the handler returned. The runner calls the same hook
    when it reaps this child, and the hook is idempotent, so the run is closed exactly once. A hook that raises is
    logged on this child's stderr, which is the job's own log.
    """
    if not written or str(written.get("state")) != jobs.CANCELLED:
        return
    # The cancellation cleared the row's pid; this process is the job's child, and its leases carry this pid.
    kinds.notify_cancelled(db, {**dict(written), "pid": os.getpid()})


def _run_follow_up(result: kinds.HandlerResult, job_id: str) -> None:
    """Run the handler's follow-up now that its job is ``SUCCEEDED``; a follow-up that fails is only logged.

    A handler must not do this itself: a late attempt whose ``complete`` was fenced, or a job the user cancelled,
    would leave the follow-up behind for work that never finished (ADR 0015 §4).
    """
    if result.follow_up is None:
        return
    try:
        result.follow_up()
    except Exception as exc:  # noqa: BLE001 - the job is finished; a follow-up is never a reason to fail it
        write_console(f"follow_up: job {job_id}: {redaction.sanitize_exception(exc)}", error=True)


def run_job(
    db_path: Path | str,
    job_id: str,
    *,
    owner: str | None = None,
    attempt: Any = None,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Run one job in this process and write its result. Returns a small document for the log and the CLI."""
    db = Path(db_path)
    job = jobs.get_job(db, job_id)
    if job is None:
        return {"status": STATUS_NOT_FOUND, "job_id": job_id, "error": f"No job '{job_id}'."}
    if str(job["state"]) != jobs.RUNNING:
        return {
            "status": STATUS_NOT_RUNNING,
            "job_id": job_id,
            "state": job["state"],
            "error": f"Job '{job_id}' is {job['state']}, not {jobs.RUNNING}.",
        }
    if not owner or not job.get("lease_owner") or str(job["lease_owner"]) != str(owner):
        # Fail closed: a child that cannot prove it holds the lease does not write the job. An empty owner matches
        # nothing, not even a row whose lease_owner is empty.
        return {
            "status": STATUS_NOT_OWNED,
            "job_id": job_id,
            "error": f"Job '{job_id}' is held by another owner.",
        }
    handler = kinds.get(str(job["kind"]))
    if handler is None:
        return {
            "status": STATUS_UNKNOWN_KIND,
            "job_id": job_id,
            "kind": job["kind"],
            "error": f"No handler is registered for kind '{job['kind']}'.",
        }
    expected_attempt = _attempt_number(attempt, job)

    # The per-job budget (ADR 0015 §8): this job's scope is its job id, and every dispatch the handler makes counts
    # under the job's kind. Both travel in this process's environment, so a dispatch deep inside a handler (the
    # audit's passes, the verification worker, the measurement plan) reads them without being told.
    from agi_maestro import budget

    os.environ[budget.SCOPE_ENV] = job_id
    os.environ[budget.KIND_ENV] = str(job["kind"])
    budget.clear_pending_reservations(db, scope=job_id)

    def set_step(step: str) -> None:
        _note_stale(
            jobs.set_step(db, job_id, step, expected_attempt=expected_attempt),
            "set_step",
            job_id,
            expected_attempt,
        )

    def is_cancel_requested() -> bool:
        current = jobs.get_job(db, job_id)
        return bool(current and current.get("cancel_requested"))

    ctx = kinds.JobContext(
        job=job,
        db_path=db,
        app_home=paths.app_home(),
        owner=owner,
        attempt=expected_attempt,
        set_step=set_step,
        is_cancel_requested=is_cancel_requested,
        sleep=sleep or time.sleep,
    )
    try:
        result = handler.run(ctx)
    except kinds.Cancelled:
        return {"status": STATUS_CANCELLED, "job_id": job_id, "kind": job["kind"]}
    except budget.BudgetExhausted as exc:
        reason, command = budget.attention_for(exc)
        written = jobs.needs_attention(db, job_id, reason, command, expected_attempt=expected_attempt)
        stale = _note_stale(written, "needs_attention", job_id, expected_attempt)
        _note_cancelled(db, written)
        document: dict[str, Any] = {
            "status": STATUS_NEEDS_ATTENTION,
            "job_id": job_id,
            "kind": job["kind"],
            "outcome": kinds.OUTCOME_NEEDS_ATTENTION,
            "reason": reason,
            "command": command,
        }
        if stale:
            document["stale"] = True
        return document
    except Exception as exc:  # noqa: BLE001 - a crashing handler is a retry, never a lost job
        message = redaction.sanitize_exception(exc)
        written = jobs.fail(db, job_id, message, retry=True, expected_attempt=expected_attempt)
        _note_stale(written, "fail", job_id, expected_attempt)
        _note_cancelled(db, written)
        return {"status": STATUS_FAILED, "job_id": job_id, "kind": job["kind"], "error": message}

    stale = False
    completed = False
    if result.outcome == kinds.OUTCOME_SUCCEEDED:
        written = jobs.complete(db, job_id, result.result, expected_attempt=expected_attempt)
        stale = _note_stale(written, "complete", job_id, expected_attempt)
        _note_cancelled(db, written)
        # Only a write that really ended the job as SUCCEEDED may run the follow-up: a fenced attempt, a job the
        # user cancelled and a job another attempt finished all leave it alone (ADR 0015 §4).
        completed = bool(written) and not stale and str(written.get("state")) == jobs.SUCCEEDED
    elif result.outcome == kinds.OUTCOME_FAILED:
        written = jobs.fail(
            db,
            job_id,
            result.error or "the handler reported a failure",
            retry=result.retry,
            expected_attempt=expected_attempt,
        )
        stale = _note_stale(written, "fail", job_id, expected_attempt)
        _note_cancelled(db, written)
    elif result.outcome == kinds.OUTCOME_WAITING:
        written = jobs.wait(db, job_id, result.not_before, result.reason, expected_attempt=expected_attempt)
        stale = _note_stale(written, "wait", job_id, expected_attempt)
        _note_cancelled(db, written)
    elif result.outcome == kinds.OUTCOME_NEEDS_ATTENTION:
        written = jobs.needs_attention(
            db, job_id, result.reason or "", result.command, expected_attempt=expected_attempt
        )
        stale = _note_stale(written, "needs_attention", job_id, expected_attempt)
        _note_cancelled(db, written)
    else:  # a handler that returns something else is a programming error, and it is not silent
        message = f"the handler of '{job['kind']}' returned an unknown outcome '{result.outcome}'"
        written = jobs.fail(db, job_id, message, retry=False, expected_attempt=expected_attempt)
        _note_stale(written, "fail", job_id, expected_attempt)
        _note_cancelled(db, written)
        return {"status": STATUS_FAILED, "job_id": job_id, "kind": job["kind"], "error": message}

    if completed:
        _run_follow_up(result, job_id)

    current = jobs.get_job(db, job_id) or {}
    document: dict[str, Any] = {
        "status": str(current.get("state") or result.outcome.upper()),
        "job_id": job_id,
        "kind": job["kind"],
        "outcome": result.outcome,
        "step": current.get("step"),
    }
    if stale:
        document["stale"] = True
    return document
