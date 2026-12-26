"""The ``model_task`` job kind: one spending model operation as an Engine job (ADR 0019 §2).

The GUI's ``models.sync``, ``models.measure``, ``models.probe``, ``models.research``, ``models.evidence`` and
``models.propose`` families run the terminal command's own function, and they run it here: those commands run in the
foreground in the terminal, so the GUI runs them as an Engine job instead of inside the request that asked for them.

The payload is ``{"operation": ..., "params": {...}, "trigger": "gui"}``. The operations whose terminal command takes
``locks/models-measure.lock`` — ``measure``, ``evidence`` and ``sync`` with ``--probe``, ``--measure`` or
``--evidence`` — hold it for their whole run, exactly as ``cli._run_models_command`` does: a second measurement parks
instead of spending the same quota twice. ``probe`` and ``research`` spend quota too, but the terminal runs them
without the lock, so the job does as well and never parks a foreground measurement as BUSY.

The job's result is a short document (the operation, its status and what it produced), and its log is the job's own
log: the progress lines go to stdout, which the Engine writes to ``logs/engine/job-<job_id>.log``.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import redaction
from agi_maestro.engine import jobs, kinds

MODEL_TASK_KIND = "model_task"
# How long a job that found another measurement running waits before it looks again.
BUSY_PARK_SECONDS = 300


def _progress(line: str) -> None:
    """One progress line of the operation: the job's stdout, which the Engine writes to the job's log."""
    print(line, flush=True)


def _wakes(ctx: kinds.JobContext) -> int:
    """How many times this job already woke from a park (``wake_count``), so the parks can be bounded."""
    try:
        return int(ctx.job.get("wake_count") or 0)
    except (TypeError, ValueError):
        return 0


def _busy(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Another measurement holds the lock: park instead of spending the same quota twice (ADR 0015 §3)."""
    from agi_maestro.engine.audit import max_quota_parks

    parks = _wakes(ctx)
    if parks >= max_quota_parks():
        return kinds.needs_attention(
            f"another model sync or measurement is still running after {parks} parks",
            f"agimaestro jobs show {ctx.job_id}",
        )
    return kinds.waiting(
        jobs.stamp(jobs.utcnow() + timedelta(seconds=BUSY_PARK_SECONDS)),
        "another model sync or measurement is running (BUSY)",
    )


def _document(operation: str, result: Mapping[str, Any]) -> dict[str, Any]:
    """What the job row keeps of one operation's document: the status and what it produced, never the whole report."""
    document: dict[str, Any] = {"operation": operation, "status": str(result.get("status") or "")}
    if operation == "sync":
        document["table_health"] = (result.get("table_health") or {}).get("status")
        document["proposal"] = (result.get("proposal") or {}).get("status")
    elif operation == "measure":
        document["measured"] = sorted(result.get("measured") or {})
        document["deferred"] = len(result.get("deferred") or [])
    elif operation == "probe":
        document["probed"] = len(result.get("results") or [])
        document["skipped"] = len(result.get("skipped") or [])
    elif operation == "research":
        document["report_id"] = result.get("report_id")
        document["lines"] = len((result.get("report") or {}).get("lines") or [])
    elif operation == "evidence":
        document["report_id"] = result.get("report_id")
        document["accepted"] = result.get("accepted")
    elif operation == "propose":
        document["version_id"] = result.get("version_id")
    elif operation == "review":
        document["review_id"] = result.get("review_id")
        document["review_status"] = result.get("status")
        proposal = result.get("proposal") or {}
        if isinstance(proposal, Mapping):
            document["version_id"] = proposal.get("version_id")
    return document


def _run(ctx: kinds.JobContext, operation: str, params: Mapping[str, Any]) -> kinds.HandlerResult:
    """Run one operation in this job's process, with the budget's own refusal and a crash as a retry."""
    from agi_maestro import budget, model_ops

    try:
        result = model_ops.run_operation(Path(ctx.db_path), operation, params, progress=_progress)
    except budget.BudgetExhausted as exc:
        # The per-job budget refused a call (ADR 0015 §8): the job waits for the user.
        reason, command = budget.attention_for(exc)
        return kinds.needs_attention(reason, command)
    except Exception as exc:  # noqa: BLE001 - a crashing operation is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    document = _document(operation, result)
    if document["status"] == "ERROR":
        # An ERROR document is the operation's own failure, and the same condition `model_sync` retries: the job
        # goes back to the queue instead of ending as a lost run.
        return kinds.failed(str(result.get("error") or f"the model {operation} failed"), retry=True)
    return kinds.succeeded(document)


def model_task_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Run one spending model operation, under the measurement lock where the terminal takes it (ADR 0019 §2)."""
    from agi_maestro import model_lanes, model_ops

    operation = str(ctx.payload.get("operation") or "").strip()
    params = ctx.payload.get("params") or {}
    if operation not in model_ops.OPERATIONS:
        return kinds.failed(
            f"unknown model operation '{operation}': use one of {', '.join(model_ops.OPERATIONS)}"
        )
    if not isinstance(params, Mapping):
        return kinds.failed("the model operation's params must be an object")
    ctx.set_step(operation)
    if not model_ops.takes_measurement_lock(operation, params):
        return _run(ctx, operation, params)
    # The lock lives in the data directory the Engine gave the child (AGI_MAESTRO_HOME), as the foreground `models`
    # commands take it: AGI_MAESTRO_DB may point anywhere.
    with model_lanes.measure_lock(Path(ctx.app_home)) as acquired:
        if not acquired:
            return _busy(ctx)
        return _run(ctx, operation, params)


def register_model_task_kind() -> kinds.Handler:
    """Register the ``model_task`` kind; a second call replaces the same handler."""
    return kinds.register(MODEL_TASK_KIND, model_task_handler)


register_model_task_kind()
