"""The ``verification`` job kind: one worker pass over the verification queue (ADR 0015 §2, §3).

``verification_dispatch_queue`` stays the authoritative lease store: the job claims through the same leases as
``agimaestro verifier-worker``, so the two can never claim the same row. The handler runs ``VerificationWorker``
passes until the queue has no due job for the run it was enqueued for (or for any run when the payload names none),
and then:

- ``succeeded`` with the counts, when nothing is left to do;
- ``waiting(not_before)`` at the earliest ``next_attempt_at``, when a job is parked for quota or a retry backoff. A
  park is not a crash: it spends ``wake_count``, not ``max_attempts``, and ``[engine] max_quota_parks`` bounds it
  (after that the job waits for the user, ``NEEDS_ATTENTION``).

The audit pipeline's own verification loop is unchanged (step 3a): this kind is what ``verifier-worker --background``
enqueues, and what a caller that wants the queue drained without a terminal enqueues.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from agi_maestro.db import connect
from agi_maestro.engine import jobs, kinds

VERIFICATION_KIND = "verification"


def _parked_until(
    db_path: Path, *, project_key: str | None, run_id: str | None
) -> tuple[str, tuple[str, ...]] | None:
    """The earliest ``next_attempt_at`` of a verification job parked for a later attempt, and its reserve pools.

    A parked job is one the queue will hand out again by itself: ``QUEUED`` or ``RETRYABLE_FAILURE`` with attempts
    left and a ``next_attempt_at`` in the future. A job another worker holds (``CLAIMED``, ``DISPATCHING``) is not a
    park, and a job that ran out of attempts is a failure the queue already recorded. The pools are the ones the
    parked row's own skip reason names (``QUOTA_RESERVED``, ADR 0016 §2): a reserve park is not a provider quota park,
    and only the row that recorded it knows which one it was.
    """
    from agi_maestro import quota_reserve

    clauses = ["status IN ('QUEUED', 'RETRYABLE_FAILURE')", "attempt_count < max_attempts",
               "next_attempt_at IS NOT NULL"]
    params: list[Any] = []
    if project_key:
        clauses.append("project_key=?")
        params.append(project_key)
    if run_id:
        clauses.append("audit_run_id=?")
        params.append(run_id)
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                f"SELECT next_attempt_at, last_error_message FROM verification_dispatch_queue "
                f"WHERE {' AND '.join(clauses)}",
                params,
            ).fetchall()
    except Exception:  # noqa: BLE001 - a queue that cannot be read is not a park
        return None
    now = jobs.utcnow()
    due = [
        (at, str(row["last_error_message"] or ""))
        for row in rows
        for at in (jobs.parse_timestamp(row["next_attempt_at"]),)
        if at is not None and at > now
    ]
    if not due:
        return None
    at, message = min(due, key=lambda item: item[0])
    return jobs.stamp(at), quota_reserve.reserve_pools_in([message])


def _fence(ctx: kinds.JobContext) -> int:
    """The attempt this child runs, which is what fences its payload writes (``ctx.attempt`` when it is known)."""
    if ctx.attempt is not None:
        return int(ctx.attempt)
    try:
        return int(ctx.job.get("attempts") or 0)
    except (TypeError, ValueError):
        return 0


def _notify_quota_park(
    ctx: kinds.JobContext, project_key: str | None, run_id: str | None, parked: str
) -> None:
    """Tell the user the verification waits for the provider's quota (ADR 0015 §6).

    The title is the program's own sentence and the park time is the queue's own timestamp; a notification never
    changes the job's outcome.
    """
    from agi_maestro import notifications

    project = str(project_key or ctx.job.get("project_key") or "_engine")
    try:
        notifications.notify(
            ctx.db_path,
            event=notifications.QUOTA_PARKED,
            project_key=project,
            severity=notifications.INFO,
            title=f"The verification of {project} is parked until the provider quota returns",
            ids={"job_id": ctx.job_id, "run_id": run_id},
            link=None,
        )
    except Exception:  # noqa: BLE001 - the park is recorded on the job either way
        return


def verification_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Drain the verification queue for this job's run (or for every run) and report what is left (ADR 0015 §3).

    A parked queue row parks the job, and ``[engine] max_quota_parks`` bounds the parks exactly as it bounds the
    audit's: the worker decrements ``attempt_count`` on a quota refusal, so the queue row alone would park forever. A
    park the reservation for scarce models caused (``QUOTA_RESERVED``, ADR 0016 §2) is the exception: the job waits
    for the skipped window's reset time — the queue row's own ``next_attempt_at`` — and the park does not count toward
    the limit, so a job is never moved to ``NEEDS_ATTENTION`` before the window resets.
    """
    from agi_maestro import quota_reserve
    from agi_maestro.verification import VerificationWorker

    # The reservation for scarce models is read strictly (ADR 0016 §2): a bad `[quota.reserve]` table stops the job
    # with the reason, before a queue item is claimed, exactly as another configuration error does.
    quota_reserve.settings_from_config()
    payload = ctx.payload
    project_key = str(payload.get("project_key") or ctx.job.get("project_key") or "").strip() or None
    run_id = str(payload.get("run_id") or "").strip() or None
    worker = VerificationWorker(
        Path(ctx.db_path),
        project_key=project_key,
        audit_run_id=run_id,
    )
    ctx.set_step("verification")
    processed: list[dict[str, Any]] = []
    while not ctx.is_cancel_requested():
        result = worker.process_one_job()
        if result is None:
            break
        processed.append(result)
        if str(result.get("error_code") or "") == "BUDGET_EXHAUSTED":
            break
    refused = next(
        (item for item in processed if str(item.get("error_code") or "") == "BUDGET_EXHAUSTED"),
        None,
    )
    if refused is not None:
        from agi_maestro import paths

        reason = str(refused.get("error_message") or refused.get("error") or "The verification budget is exhausted.")
        setting = str(refused.get("budget_setting") or "").strip()
        command = (
            f"raise {setting} in {paths.config_path()}"
            if setting
            else f"raise the [budget.verification] limit in {paths.config_path()}"
        )
        return kinds.needs_attention(reason, command)
    statuses = Counter(str(item.get("status") or "") for item in processed)
    result_document: dict[str, Any] = {
        "processed": len(processed),
        "statuses": dict(sorted(statuses.items())),
        "project_key": project_key,
        "run_id": run_id,
    }
    parked = _parked_until(Path(ctx.db_path), project_key=project_key, run_id=run_id)
    if parked is not None:
        from agi_maestro.engine.audit import max_quota_parks

        not_before, reserve_pools = parked
        if reserve_pools:
            # The reservation for scarce models parked this job (ADR 0016 §2): it waits for the skipped window's
            # reset time, and the park does not count toward `[engine] max_quota_parks`.
            quota_reserve.record_reserve_park(ctx.db_path, ctx.job_id, expected_attempt=_fence(ctx))
            _notify_quota_park(ctx, project_key, run_id, not_before)
            return kinds.waiting(not_before, "a verification job is parked: the pool is reserved for other kinds")
        parks = quota_reserve.ordinary_parks(ctx.job)
        if parks >= max_quota_parks():
            return kinds.needs_attention(
                f"a verification job is still parked after {parks} parks",
                f"agimaestro jobs show {ctx.job_id}",
            )
        _notify_quota_park(ctx, project_key, run_id, not_before)
        return kinds.waiting(not_before, "a verification job is parked for a later attempt")
    return kinds.succeeded(result_document)


def register_verification_kind() -> kinds.Handler:
    """Register the ``verification`` kind; a second call replaces the same handler."""
    return kinds.register(VERIFICATION_KIND, verification_handler)


register_verification_kind()
