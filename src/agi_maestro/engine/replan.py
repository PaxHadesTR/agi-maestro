"""The ``remediation_replan`` job kind: `replan-remediations` as an Engine job (ADR 0019 §2).

``agimaestro replan-remediations`` runs in the foreground in the terminal: it plans a new fix for the verified
findings whose remediation the verifier rejected, has the plan reviewed on another model line, and stores an accepted
one. The GUI's ``remediations.replan`` family runs the same function here, as a job, so the request that asked for it
does not hold the Engine's HTTP thread for the two model calls.

The payload is ``{"project_key": ..., "run_id": ..., "trigger": "gui"}``. The job's result is a short document (the
status, how many fixes were accepted and rejected), and its log is the job's own log: the progress lines go to
stdout, which the Engine writes to ``logs/engine/job-<job_id>.log``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agi_maestro import redaction
from agi_maestro.engine import kinds

REPLAN_KIND = "remediation_replan"


def _progress(line: str) -> None:
    """One progress line of the replan: the job's stdout, which the Engine writes to the job's log."""
    print(line, flush=True)


def remediation_replan_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Plan and review new remediations for one run's rejected fixes, in this job's process."""
    from agi_maestro import budget, paths, remediation_replan

    project_key = str(ctx.payload.get("project_key") or "").strip()
    run_id = str(ctx.payload.get("run_id") or "").strip()
    if not project_key or not run_id:
        return kinds.failed("the replan needs a project_key and a run_id")
    ctx.set_step("replan")
    try:
        result = remediation_replan.replan_unsafe_remediations(
            Path(ctx.db_path),
            project_key=project_key,
            run_id=run_id,
            jsonl_path=paths.events_log(Path(ctx.app_home)),
        )
    except budget.BudgetExhausted as exc:
        # The per-job budget refused a call (ADR 0015 §8): the job waits for the user.
        reason, command = budget.attention_for(exc)
        return kinds.needs_attention(reason, command)
    except Exception as exc:  # noqa: BLE001 - a crashing replan is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    document: dict[str, Any] = {
        "status": str(result.get("status") or ""),
        "project_key": project_key,
        "run_id": run_id,
        "candidates": len(result.get("candidates") or []),
        "accepted": len(result.get("accepted") or []),
        "rejected": len(result.get("rejected") or []),
        "planner_model": result.get("planner_model"),
        "reviewer_model": result.get("reviewer_model"),
    }
    return kinds.succeeded(document)


def register_remediation_replan_kind() -> kinds.Handler:
    """Register the ``remediation_replan`` kind; a second call replaces the same handler."""
    return kinds.register(REPLAN_KIND, remediation_replan_handler)


register_remediation_replan_kind()
