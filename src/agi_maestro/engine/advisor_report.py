"""The ``advisor_report`` job kind: the advisor's short report after a scheduled audit (ADR 0015 §4, ADR 0013 §3).

ADR 0013 §3: "the user sets the scheduled jobs up; the scheduler runs each job itself; when an advisor is set, it then
asks the advisor for a short report of the result, in ``ask`` mode". So a finished scheduled audit enqueues one
``advisor_report`` job, with ``parent_job_id`` naming the audit job, and nothing is enqueued when no advisor is set.

The report itself is the existing one: :func:`agi_maestro.weekly_scheduler.advisor_report` asks the advisor, stores the
turn in ``advisor_turns``, writes ``reports/scheduled/<stamp>-advisor-report.md`` and records the event. A missing
advisor, a failed turn or ``[advisor] weekly_report = false`` is a ``SKIPPED`` result, never a failed job: the audit
already did its work.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from agi_maestro.engine import jobs, kinds
from agi_maestro.engine.audit import AUDIT_KIND
from agi_maestro.engine.schedules import SCHEDULE_TRIGGER

ADVISOR_REPORT_KIND = "advisor_report"
# Where the report of a scheduled audit is written, under the data directory's reports/.
REPORT_SUBDIR = "scheduled"


def _payload(job: Mapping[str, Any]) -> dict[str, Any]:
    """A job's payload, or ``{}`` when it is missing or not a JSON object."""
    raw = job.get("payload_json")
    if not raw:
        return {}
    try:
        loaded = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def advisor_configured() -> bool:
    """Whether an advisor is set and its report is on (``[advisor] weekly_report``, on by default)."""
    from agi_maestro import paths
    from agi_maestro.advisor_settings import AdvisorSettings

    try:
        settings = AdvisorSettings.from_config(paths.load_config())
    except Exception:  # noqa: BLE001 - an unreadable table means no report, not a failed audit
        return False
    return settings.backend is not None and settings.weekly_report_enabled


def enqueue_after_audit(
    db_path: Path | str, job: Mapping[str, Any], result: Mapping[str, Any] | None = None
) -> dict[str, Any] | None:
    """Enqueue the advisor's report after a finished scheduled audit, or ``None`` when nothing is due.

    Only a scheduled audit is followed by a report: a manual ``audit-now`` already answers the user who asked for it.
    A ``SKIPPED_`` result (``SKIPPED_NO_CHANGES``, ``SKIPPED_AWAITING_REVIEW``) counts as a success but audits nothing
    new: a report on the old run would be the same report again, every scheduled run.
    The dedupe key is the audit job's id, so a retried audit never queues two reports.
    """
    if str(job.get("kind") or "") != AUDIT_KIND:
        return None
    if str(_payload(job).get("trigger") or "") != SCHEDULE_TRIGGER:
        return None
    if str((result or {}).get("status") or "").startswith("SKIPPED_"):
        return None
    if not advisor_configured():
        return None
    job_id = str(job.get("job_id") or "")
    return jobs.enqueue(
        db_path,
        ADVISOR_REPORT_KIND,
        project_key=job.get("project_key"),
        payload={
            "project_key": job.get("project_key"),
            "run_id": (result or {}).get("run_id"),
            "trigger": SCHEDULE_TRIGGER,
        },
        dedupe_key=f"advisor_report:{job_id}" if job_id else None,
        parent_job_id=job_id or None,
    )


def advisor_report_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Ask the advisor for the report on the audit this job follows (ADR 0013 §3)."""
    from agi_maestro import budget, weekly_scheduler

    payload = ctx.payload
    project_key = str(payload.get("project_key") or ctx.job.get("project_key") or "").strip()
    run_id = str(payload.get("run_id") or "").strip() or None
    db_path = Path(ctx.db_path)
    # The data directory is the one the Engine gave the child (AGI_MAESTRO_HOME), not the database's grandparent:
    # AGI_MAESTRO_DB may point anywhere, and the report goes under reports/ in the data directory.
    app_home = Path(ctx.app_home)
    stamp = jobs.utcnow().strftime("%Y%m%dT%H%M%SZ")
    summary = weekly_scheduler.audit_report_summary(
        db_path, project_key=project_key, run_id=run_id, stamp=stamp
    )
    ctx.set_step("report")
    try:
        outcome = weekly_scheduler.advisor_report(
            app_home, db_path, summary, subdir=REPORT_SUBDIR
        )
    except budget.BudgetExhausted as exc:
        # The per-job budget refused the turn (ADR 0015 §8): the job waits for the user, naming the setting.
        reason, command = budget.attention_for(exc)
        return kinds.needs_attention(reason, command)
    status = str(outcome.get("status") or "")
    document: dict[str, Any] = {
        "status": status,
        "project_key": project_key,
        "run_id": run_id,
        "parent_job_id": ctx.job.get("parent_job_id"),
    }
    if status == "REPORTED":
        document["turn_id"] = outcome.get("turn_id")
        document["path"] = outcome.get("path")
    else:
        document["reason"] = outcome.get("reason")
    return kinds.succeeded(document)


def register_advisor_report_kind() -> kinds.Handler:
    """Register the ``advisor_report`` kind; a second call replaces the same handler."""
    return kinds.register(ADVISOR_REPORT_KIND, advisor_report_handler)


register_advisor_report_kind()
