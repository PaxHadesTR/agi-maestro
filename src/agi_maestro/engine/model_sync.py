"""The ``model_sync`` job kind: the old weekly job's first two steps (ADR 0015 §4).

The weekly Windows task ran ``agents --refresh`` and then
``models sync --probe --research-new --evidence --measure --propose`` before it audited anything. That is now one
global schedule, ``model_sync``, which runs before the project audits (``30 3 * * 1`` by default).

The handler calls both steps in process, in that order, and records a step for each (``agents``, then ``models``). It
holds ``locks/models-measure.lock`` for its whole run, the same exclusive lock every spending ``models`` command and
the ``model_measure`` job take: a second measurement answers BUSY (the command) or parks (the job) instead of spending
the same quota twice. A ``BUSY`` lock is ``waiting(not_before = now + 10 min)``, and ``[engine] max_quota_parks``
bounds the parks exactly as it bounds the audit's.

The job's result is the sync's document (its status, the snapshot's size, the table health and the proposal), and its
log is the job's own log: the progress lines go to stdout, which the Engine writes to
``logs/engine/job-<job_id>.log``.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any

from agi_maestro import redaction
from agi_maestro.engine import jobs, kinds
from agi_maestro.engine.schedules import MODEL_SYNC_KIND

# How long a job that found another measurement running waits before it looks again.
BUSY_PARK_SECONDS = 600


def _progress(line: str) -> None:
    """One progress line of the sync: the job's stdout, which the Engine writes to the job's log."""
    print(line, flush=True)


def _wakes(ctx: kinds.JobContext) -> int:
    """How many times this job already woke from a park (``wake_count``), so the parks can be bounded."""
    try:
        return int(ctx.job.get("wake_count") or 0)
    except (TypeError, ValueError):
        return 0


def _busy(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Another measurement holds the lock: park instead of spending the same quota twice (ADR 0015 §4)."""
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


def model_sync_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Run ``agents --refresh`` and then the weekly ``models sync``, in this job's process (ADR 0015 §4)."""
    from agi_maestro import budget, cli, discovery, model_lanes

    db_path = Path(ctx.db_path)
    # The job's database is the one this child writes: the CLI's module globals follow it, so the discovery snapshot
    # and the sync can never disagree about which database they are working on.
    cli.DB_PATH = db_path
    # The lock lives in the data directory the Engine gave the child (AGI_MAESTRO_HOME), not next to the database:
    # AGI_MAESTRO_DB may point anywhere, and the foreground `models` commands lock paths.app_home().
    with model_lanes.measure_lock(Path(ctx.app_home)) as acquired:
        if not acquired:
            return _busy(ctx)
        ctx.set_step("agents")
        try:
            snapshot = discovery.collect(db_path=db_path)
            discovery.save_snapshot(db_path, snapshot)
        except Exception as exc:  # noqa: BLE001 - a crashing discovery is a retry, never a lost job
            return kinds.failed(redaction.sanitize_exception(exc), retry=True)
        ctx.set_step("models")
        try:
            result = cli.run_models_sync(db_path=db_path, progress=_progress)
        except budget.BudgetExhausted as exc:
            # The per-job budget refused a sync call (ADR 0015 §8): the job waits for the user.
            reason, command = budget.attention_for(exc)
            return kinds.needs_attention(reason, command)
        except Exception as exc:  # noqa: BLE001 - a crashing sync is a retry, never a lost job
            return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    status = str(result.get("status") or "")
    document: dict[str, Any] = {
        "status": status,
        "backends": len(snapshot.discoveries),
        "models": len(snapshot.models),
        "table_health": (result.get("table_health") or {}).get("status"),
        "proposal": (result.get("proposal") or {}).get("status"),
        # What the evidence step read, the program's own read of the published index included.
        "evidence": result.get("evidence"),
    }
    if status == "ERROR":
        return kinds.failed(str(result.get("error") or "the model sync failed"), retry=True)
    return kinds.succeeded(document)


def register_model_sync_kind() -> kinds.Handler:
    """Register the ``model_sync`` kind; a second call replaces the same handler."""
    return kinds.register(MODEL_SYNC_KIND, model_sync_handler)


register_model_sync_kind()
