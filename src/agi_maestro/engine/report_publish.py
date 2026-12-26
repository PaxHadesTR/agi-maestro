"""The ``report_publish`` job kind: a run's report into the audited repository (ADR 0020 §6).

A run whose report became final while the project's ``report_publish`` setting was ``on`` is queued by
``report_publish.enqueue_after_finalize``. This job publishes **every** unpublished run of the project — the ones
that finished while an earlier job was parked included — so a push that failed for want of a network or a credential
is retried by the next run's job instead of being lost.

- ``succeeded`` with the runs it published and the commit of each, when every pending run is on the branch;
- ``needs_attention`` with the reason and the command that resumes it, when a publication fails: the run is marked
  ``parked`` (the run screen says so, and the alert names the job), and the next job tries it again. A failure of one
  run's own files parks that run alone and the other runs are still published; a failure of the push stops the job,
  because it would fail for every run;
- ``succeeded`` with nothing published when the owner turned the setting off after a run parked: nothing is marked,
  so the run waits for a job of a project that publishes again.

The pending runs are read again after every batch, so a run that finishes while this job is ``RUNNING`` — whose
finalize deduplicates onto this job's key and queues nothing new — is published by this same job.

The work itself is ``report_publish.publish_run``: the commit is built with git's plumbing on top of
``origin/<branch>`` and pushed without force, so the owner's working tree, index and ``HEAD`` are never touched.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agi_maestro import redaction, report_publish
from agi_maestro.engine import kinds

REPORT_PUBLISH_KIND = "report_publish"


def _progress(line: str) -> None:
    """One progress line of the job: its stdout, which the Engine writes to the job's log."""
    print(line, flush=True)


def report_publish_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Publish every unpublished run of this job's project, or park with the reason the push failed.

    The pending runs are read again after every batch, because a run can finish while this job is ``RUNNING``: its
    finalize deduplicates onto this job's key and queues nothing new, so a job that read the list once would leave
    that run ``pending`` with no job and no alert until a later run finished. A run this job already handled is not
    visited twice, so a row that stays pending for a reason other than a failure cannot spin the loop.
    """
    payload = ctx.payload
    project_key = str(payload.get("project_key") or ctx.job.get("project_key") or "").strip()
    if not project_key:
        return kinds.failed("the publication needs a project_key")
    db_path = Path(ctx.db_path)
    published: list[dict[str, Any]] = []
    broken: dict[str, str] = {}
    seen: set[str] = set()
    while True:
        rows = [
            row
            for row in report_publish.pending_runs(db_path, project_key)
            if str(row.get("run_id") or "") not in seen
        ]
        if not rows:
            break
        for row in rows:
            if ctx.is_cancel_requested():
                raise kinds.Cancelled(f"{ctx.job_id} was cancelled")
            run_id = str(row.get("run_id") or "")
            seen.add(run_id)
            ctx.set_step(f"publish {run_id}")
            _progress(f"publishing the report of {run_id}")
            try:
                document = report_publish.publish_run(
                    db_path, ctx.app_home, project_key, run_id, job_id=ctx.job_id
                )
            except report_publish.ReportPublishDisabled as exc:
                # The owner turned the setting off: nothing is published and nothing is marked, so the run stays
                # pending for a later job and this one is not a failure (ADR 0020 §6).
                reason = redaction.redact_text(str(exc))
                _progress(f"skipped: {reason}")
                return kinds.succeeded(
                    {
                        "project_key": project_key,
                        "published": published,
                        "count": len(published),
                        "skipped": reason,
                    }
                )
            except report_publish.ReportDocumentError as exc:
                # This run's own files are the problem, so the runs behind it are not held back by it.
                broken[run_id] = redaction.redact_text(str(exc))
                report_publish.mark_parked(db_path, run_id, job_id=ctx.job_id, error=broken[run_id])
                _progress(f"parked: {broken[run_id]}")
                continue
            except report_publish.ReportPublishError as exc:
                reason = redaction.redact_text(str(exc))
                report_publish.mark_parked(db_path, run_id, job_id=ctx.job_id, error=reason)
                _progress(f"parked: {reason}")
                return kinds.needs_attention(
                    f"The report of {run_id} could not be published: {reason}",
                    f"agimaestro jobs resume {ctx.job_id}",
                )
            published.append(document)
            _progress(f"published {run_id} on {document['branch']} as {document['commit_sha'][:12]}")
    if broken:
        reasons = "; ".join(f"the report of {run_id}: {reason}" for run_id, reason in broken.items())
        return kinds.needs_attention(
            f"Could not publish {reasons}",
            f"agimaestro jobs resume {ctx.job_id}",
        )
    if not published:
        _progress(f"nothing to publish for {project_key}")
    return kinds.succeeded(
        {"project_key": project_key, "published": published, "count": len(published)}
    )


def register_report_publish_kind() -> kinds.Handler:
    """Register the ``report_publish`` kind; a second call replaces the same handler."""
    return kinds.register(REPORT_PUBLISH_KIND, report_publish_handler)


register_report_publish_kind()
