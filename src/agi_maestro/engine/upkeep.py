"""The ``upkeep`` job kind: the repairs by rule of ADR 0025 §1 and the tuning of §2-§4, as one Engine job.

The periodic check (:mod:`agi_maestro.upkeep.checker`) queues this job only when a detection found something, with the
dedupe key ``upkeep``; the job then detects again and repairs what is still inside its limits. Two checks can
therefore never queue two jobs, and a condition that went away between the check and the job is simply not there.

- **One job at a time.** ``max_concurrent = 1``: the repairs read the queue and the journal, and a second pass would
  count its own actions against the same limits.
- **One model call a week at most.** The repairs and the rules call no model. The advisor's upkeep review does, when it
  is due and something is unsolved (§3): it shares the `advisor_report` budget, and a budget that is used up is written
  into this job's document and into the review's journal row, and asked again next week. It never parks the job: a
  parked `upkeep` keeps its dedupe key, which would stop every later pass and every rule repair with it.
- **Nothing raises.** ``repairs.run`` records every action in the journal — a repair that failed is a ``FAILED`` row,
  not a failed pass — and this handler answers ``succeeded`` with that document, so a repair that cannot work never
  turns into a retried job that would try it again and again.
- **The owner is told once per pass.** When at least one repair worked, one ``UPKEEP_REPAIRED`` notification (info)
  says how many, localized like every other event (ADR 0025 §1, §6). A repair that worked raises no alert: the alert
  is for what is still wrong.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from agi_maestro import paths, redaction
from agi_maestro.engine import jobs, kinds

UPKEEP_KIND = "upkeep"


def _config() -> tuple[Mapping[str, Any], str | None]:
    """The parsed ``config.toml``, and why it could not be read when it could not be: the defaults then."""
    try:
        return paths.load_config(), None
    except Exception as exc:  # noqa: BLE001 - a broken configuration never stops the repairs
        return {}, f"the configuration could not be read ({redaction.sanitize_exception(exc)})"


def _notify(ctx: kinds.JobContext, count: int, codes: list[str]) -> None:
    """Tell the owner that the program repaired something by itself: one info row, never a failure of the job."""
    from agi_maestro import notifications

    try:
        notifications.notify(
            ctx.db_path,
            event=notifications.UPKEEP_REPAIRED,
            project_key="_engine",
            severity=notifications.INFO,
            title=f"AGI Maestro repaired {count} {'thing' if count == 1 else 'things'} by itself",
            ids={"job_id": ctx.job_id},
            link=None,
            payload={"count": count, "things": "thing" if count == 1 else "things", "codes": list(codes)},
        )
    except Exception:  # noqa: BLE001 - the journal is the record; a notification is best effort
        return


def upkeep_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Repair what a rule may repair now, record each action in the journal, and tell the owner what was done."""
    from agi_maestro.upkeep import checker, repairs

    if ctx.is_cancel_requested():
        raise kinds.Cancelled(f"{ctx.job_id} was cancelled")
    config, note = _config()
    document: dict[str, Any] = {"enabled": True, "repaired": 0, "failed": 0, "errors": [], "stopped": False}
    if note:
        document["errors"].append(note)
    try:
        settings = checker.UpkeepSettings.from_config(config)
    except checker.UpkeepConfigError as exc:
        # A malformed table leaves the pass on, as the default says, and says so on the job's row.
        settings = checker.UpkeepSettings()
        document["errors"].append(str(exc))
    if not settings.enabled:
        document.update(enabled=False, reason="the upkeep pass is turned off in [upkeep]")
        return kinds.succeeded(document)
    context = repairs.Context(
        db_path=Path(ctx.db_path),
        home=Path(ctx.app_home),
        config=config,
        clock=jobs.utcnow,
        job_id=ctx.job_id,
    )
    result = repairs.run(context, should_stop=ctx.is_cancel_requested)
    document.update(
        repaired=int(result.get("count") or 0),
        failed=len(result.get("failed") or []),
        errors=[*document["errors"], *result.get("errors", [])],
        stopped=bool(result.get("stopped")),
        actions=[*result.get("repaired", []), *result.get("failed", [])],
    )
    if result.get("stopped"):
        # The owner cancelled the pass: what it already did stays in the journal, and the job ends here.
        raise kinds.Cancelled(f"{ctx.job_id} was cancelled")
    if document["repaired"]:
        codes = sorted({str(entry.get("code") or "") for entry in result.get("repaired") or []} - {""})
        _notify(ctx, int(document["repaired"]), codes)
    from agi_maestro import budget
    from agi_maestro.upkeep import tuning

    ctx.set_step("tuning")
    try:
        document["tuning"] = tuning.run(ctx)
    except budget.BudgetExhausted as exc:
        # The weekly review asked while the advisor's budget is spent (ADR 0025 §3). That is not the owner's problem
        # to answer today: the review's own journal row already holds the refusal, and it is asked again next week.
        # A job parked here would keep its dedupe key, so every later pass would deduplicate onto it and no rule
        # repair would run until somebody resumed it, which is why this pass ends as a success instead.
        reason, command = budget.attention_for(exc)
        document["tuning"] = {"refused": reason, "command": command}
        document["errors"].append(reason)
    except Exception as exc:  # noqa: BLE001 - the repairs are done and recorded; the next pass tunes again
        document["errors"].append(redaction.sanitize_exception(exc))
    return kinds.succeeded(document)


def register_upkeep_kind() -> kinds.Handler:
    """Register the ``upkeep`` kind; a second call replaces the same handler."""
    return kinds.register(UPKEEP_KIND, upkeep_handler, max_concurrent=1)


register_upkeep_kind()
