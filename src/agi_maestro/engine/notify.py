"""The ``notify`` job kind: deliver the notification outbox to the desktop and the webhook (ADR 0015 §6).

One job delivers every due row, so a burst of events costs one job, not one per event. The job is enqueued with
``dedupe_key = "notify"``: while it is queued, running or parked, another event adds its row and the same job picks
it up — a parked job is pulled to now by ``notifications._enqueue_delivery``, and a running one re-reads the outbox
before it finishes, so a row that arrives mid-delivery is never stranded.

- Each row is delivered to each enabled channel, and ``channels_json``, ``attempts``, ``last_error`` and
  ``next_attempt_at`` are written.
- A channel that fails is retried with the backoff of ADR 0015 §6 (1 min, 5 min, 30 min) and becomes ``failed`` after
  the fourth attempt. The backoff belongs to the row, so a row that is not due is never retried early and never holds
  another row back. The job parks at the earliest ``next_attempt_at``; a park spends ``wake_count``, not
  ``max_attempts``.
- A missing desktop facility is ``skipped`` with the reason, never an error, and a row with no webhook set is
  ``skipped`` for that channel too.
- A row that cannot be delivered never fails the job: the next pass tries again, and the outbox keeps the reason.

The handler takes the channels as injectable seams, so a test fakes the PowerShell/``notify-send``/``osascript``
runner and the webhook's opener and DNS resolution without sending anything.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Callable

from agi_maestro import notifications, redaction
from agi_maestro.engine import jobs, kinds
from agi_maestro.telemetry import write_console

NOTIFY_KIND = "notify"


def notify_handler(
    ctx: kinds.JobContext,
    *,
    desktop: Callable[..., dict[str, Any]] | None = None,
    webhook: Callable[..., dict[str, Any]] | None = None,
    settings: notifications.NotificationSettings | None = None,
) -> kinds.HandlerResult:
    """Deliver every due outbox row, then park the job until the earliest retry (ADR 0015 §6).

    The handler keeps going while a due row remains, so a row that arrives while it is ``RUNNING`` is delivered by the
    same job instead of waiting for the next event. It then parks at the earliest ``next_attempt_at`` of the rows that
    still have a pending channel, or succeeds when none is left.

    ``desktop``, ``webhook`` and ``settings`` are the seams a test fakes; the defaults are the real channels and
    ``[notifications]`` of ``config.toml``.
    """
    settings = settings or notifications.settings_from_config()
    delivered = 0
    failed = 0
    skipped = 0
    still_pending = 0
    raised = False
    after = 0
    while True:
        rows = notifications.pending_rows(ctx.db_path, after=after)
        if not rows:
            break
        for row in rows:
            if ctx.is_cancel_requested():
                raise kinds.Cancelled(f"{ctx.job_id} was cancelled")
            # The page walks forward even when a row raises, so one bad row never hides the rows behind it.
            after = max(after, int(row.get("notification_id") or 0))
            try:
                document, _retry_at = notifications.deliver_row(
                    ctx.db_path, row, settings=settings, desktop=desktop, webhook=webhook
                )
            except Exception as exc:  # noqa: BLE001 - one row never stops the others
                raised = True
                write_console(
                    f"notify: row {row.get('notification_id')} could not be delivered: "
                    f"{redaction.sanitize_exception(exc)}",
                    error=True,
                )
                continue
            states = [str(state.get("state") or "") for state in (document.get("channels") or {}).values()]
            if notifications.SENT in states:
                delivered += 1
            if notifications.FAILED in states:
                failed += 1
            if notifications.PENDING in states:
                still_pending += 1
            elif states and all(state == notifications.SKIPPED for state in states):
                skipped += 1
    result: dict[str, Any] = {
        "delivered": delivered,
        "failed": failed,
        "skipped": skipped,
        "pending": still_pending,
    }
    waiting, next_at = notifications.pending_schedule(ctx.db_path)
    if waiting:
        soon = jobs.utcnow() + timedelta(seconds=notifications.BACKOFF_SECONDS[0])
        scheduled = jobs.parse_timestamp(next_at)
        if scheduled is None:
            # A row that is due now: one that arrived after the last page wakes the job at once through
            # `_enqueue_delivery`, and one that raised before it could record its backoff is tried again in a minute.
            scheduled = soon
        elif raised:
            # A row that raised is retried in a minute, never in a hot loop, and never later than the earliest backoff.
            scheduled = min(scheduled, soon)
        return kinds.waiting(jobs.stamp(scheduled), "a notification channel is waiting for its retry")
    return kinds.succeeded(result)


def register_notify_kind() -> kinds.Handler:
    """Register the ``notify`` kind; a second call replaces the same handler."""
    return kinds.register(NOTIFY_KIND, notify_handler)


register_notify_kind()
