"""The ``delivery`` job kind: push, pull request and CI as an Engine job (ADR 0015 §3).

A delivery is not a running process while it waits for CI. The job does one step per wake and parks itself between
the polls:

- ``push``: the review branch, the pull request and the merge setup, exactly as ``agimaestro deliver`` did them;
- ``ci``: one poll of the PR's checks, recording its progress on ``execution_runs.delivery_json``
  (``ci_started_at``, whether a green result was seen, the ``gh`` errors), so the overall timeout and the error
  count survive a park.

While CI still runs the job returns ``waiting(not_before = now + 30 s)``; a park is not a crash, so it spends
``wake_count`` and not ``max_attempts``. The delivery's own status stays in ``delivery_json``
(``QUEUED`` -> ``RUNNING`` -> ``PR_OPEN`` / ``PR_CLOSED`` / ``MERGED`` / ``FAILED``), and the pid fields are the
job's. A pull request the user closed without merging ends it ``PR_CLOSED`` at the next poll, and one they merged by
hand ends it ``MERGED`` with the local clean-up.

A delivery that already ended is ``succeeded`` with its status (``failed`` when it ended ``FAILED``), so a second
attempt after a crash never pushes or merges twice: every step is idempotent (the same commit is pushed, the open PR
is reused, CI is read again). A job the user cancelled stops at once and is never restarted.

**A cancelled job closes its delivery** (``delivery_on_cancelled``, ADR 0015 §2): the runner calls the hook once the
job is ``CANCELLED`` and its process tree is gone, so the delivery is marked ``FAILED`` with ``cancelled by the
user`` right away instead of staying ``QUEUED``/``RUNNING`` until the next recovery pass.
"""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import paths, redaction
from agi_maestro.engine import jobs, kinds

DELIVERY_KIND = "delivery"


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


def delivery_on_cancelled(db_path: Path, job: Mapping[str, Any]) -> None:
    """Close the delivery a cancelled ``delivery`` job owned (ADR 0015 §2, §3).

    The job is ``CANCELLED`` when this runs and nothing will ever come back for its delivery: the runner killed the
    child's process tree, or the CLI cancelled a job that had no child at all. Without the hook the delivery keeps
    the ``QUEUED`` or ``RUNNING`` status it had at the cancellation, so ``agimaestro_get_status`` and the GUI keep
    reporting a delivery that will never move, and the retention pass keeps its run.

    A cancellation is final: the delivery is marked ``FAILED`` with ``cancelled by the user`` and never requeued,
    exactly as ``recover_interrupted_deliveries`` marks it. The hook is idempotent (a delivery that already ended is
    left as it is), so the child, the runner and the CLI can all call it for the same cancellation.
    """
    from agi_maestro import auto_delivery

    exec_id = str(_payload_of(job).get("exec_id") or "").strip()
    if not exec_id:
        return
    auto_delivery.mark_delivery_cancelled(
        db_path, exec_id, jsonl_path=paths.events_log(paths.app_home())
    )


def delivery_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Do one step of the delivery this job owns, and park the job while CI still runs (ADR 0015 §3).

    A job the user cancelled stops before it touches the delivery: the runner marks it ``CANCELLED``, and the
    delivery is never restarted (``recover_interrupted_deliveries`` marks it ``FAILED`` with ``cancelled by the
    user``). A delivery that ended ``FAILED`` ends the job ``FAILED`` too, so the queue never reports a failed
    delivery as a success.
    """
    from agi_maestro import auto_delivery

    if ctx.is_cancel_requested():
        raise kinds.Cancelled(f"{ctx.job_id} was cancelled")
    exec_id = str(ctx.payload.get("exec_id") or "").strip()
    if not exec_id:
        return kinds.failed("the delivery job has no exec_id", retry=False)
    try:
        state = auto_delivery.run_delivery_step(
            ctx.db_path, exec_id, sleep=ctx.sleep, job_id=ctx.job_id
        )
    except Exception as exc:  # noqa: BLE001 - a crashing step is a failed job, never a lost delivery
        return kinds.failed(redaction.sanitize_exception(exc), retry=False)
    status = str(state.get("status") or "")
    step = str(state.get("step") or auto_delivery.STEP_CI)
    ctx.set_step(step)
    result: dict[str, Any] = {
        "status": status,
        "exec_id": exec_id,
        "pr_number": state.get("pr_number"),
        "pr_url": state.get("pr_url"),
    }
    if status in auto_delivery.TERMINAL_STATUSES:
        if state.get("reason"):
            result["reason"] = state["reason"]
        if status == auto_delivery.FAILED:
            return kinds.failed(str(state.get("reason") or "the delivery failed"), retry=False)
        return kinds.succeeded(result)
    # Still waiting for CI: the delivery is not a running process, the job is parked until the next poll.
    return kinds.waiting(
        jobs.stamp(jobs.utcnow() + timedelta(seconds=auto_delivery.CI_POLL_SECONDS)),
        f"waiting for CI on PR #{state.get('pr_number')}",
    )


def register_delivery_kind() -> kinds.Handler:
    """Register the ``delivery`` kind; a second call replaces the same handler."""
    return kinds.register(DELIVERY_KIND, delivery_handler, on_cancelled=delivery_on_cancelled)


register_delivery_kind()
