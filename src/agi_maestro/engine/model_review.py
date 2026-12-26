"""The ``model_review`` job kind: the advisor's routing-table review (ADR 0024 §2).

The periodic version check (``cli_versions.check_versions``) enqueues this job when ``model_review.due`` returns
reasons and no ``model_check`` job is queued or running. Its dedupe key is ``model_review:<date>``, so at most one
automatic review runs per day.

The handler asks which model every alias is now (``model_identity.resolve_aliases``, which spends nothing), reads the
published index (``model_evidence.run_program_read``; a failure is noted and ignored), runs
``model_ops.run_review`` (which refreshes the eligibility first), and then builds the routing-table proposal via ``model_ops.propose_document``. A review that
failed or was rejected still ends with the proposal, which then uses the earlier accepted plan or the fallback ranking.
``budget.BudgetExhausted`` turns the job into ``NEEDS_ATTENTION``, as in ``advisor_report``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from agi_maestro import redaction
from agi_maestro.engine import jobs, kinds

MODEL_REVIEW_KIND = "model_review"


def _date_key(now: Any = None) -> str:
    if isinstance(now, str) and len(now) == 10 and now[4] == "-" and now[7] == "-":
        return now
    if isinstance(now, datetime):
        dt = now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%d")
    return jobs.utcnow().strftime("%Y-%m-%d")


def model_review_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Read the published index, run one advisor review, and propose the routing table."""
    from agi_maestro import budget, model_evidence, model_identity, model_ops

    db_path = Path(ctx.db_path)
    raw_reasons = ctx.payload.get("reasons")
    reasons = [str(r) for r in raw_reasons] if isinstance(raw_reasons, (list, tuple)) else ["requested"]

    ctx.set_step("index")
    model_identity.resolve_aliases(db_path)
    index_result: dict[str, Any]
    try:
        index_result = dict(model_evidence.run_program_read(db_path) or {})
    except Exception as exc:  # noqa: BLE001 - a failed index read is noted and ignored
        index_result = {"status": "ERROR", "detail": redaction.sanitize_exception(exc)}

    ctx.set_step("review")
    try:
        review_result = model_ops.run_review(db_path, reasons=reasons)
    except budget.BudgetExhausted as exc:
        reason, command = budget.attention_for(exc)
        return kinds.needs_attention(reason, command)
    except Exception as exc:  # noqa: BLE001 - never lose the job on an unexpected error
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)

    ctx.set_step("propose")
    try:
        proposal = model_ops.propose_document(db_path)
    except Exception as exc:  # noqa: BLE001 - a failed proposal is a retryable job failure
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)

    document: dict[str, Any] = {
        # What the review answered, at the top: a job whose result says FAILED or REJECTED is readable without opening
        # its ``review`` block, and the ``model_review_failed`` alert says the same thing from the same row.
        "status": review_result.get("status"),
        "index": index_result,
        "review": {
            "review_id": review_result.get("review_id"),
            "status": review_result.get("status"),
            "reasons": list(review_result.get("reasons") or []),
            "model": review_result.get("model"),
            "error": review_result.get("error"),
        },
        "proposal": {
            "status": proposal.get("status"),
            "version_id": proposal.get("version_id"),
            "auto_approval": proposal.get("auto_approval"),
        },
    }
    return kinds.succeeded(document)


def enqueue_model_review(
    db_path: Path | str,
    *,
    reasons: Sequence[str] = (),
    date: Any = None,
    ensure: Any = None,
) -> dict[str, Any]:
    """Enqueue the ``model_review`` job with ``dedupe_key = "model_review:<date>"``."""
    reason_list = [str(r) for r in reasons] if reasons else ["requested"]
    day = _date_key(date)
    key = f"model_review:{day}"
    job = jobs.enqueue(
        Path(db_path),
        MODEL_REVIEW_KIND,
        payload={"reasons": reason_list},
        dedupe_key=key,
    )
    document: dict[str, Any] = {
        "status": "STARTED",
        "job_id": str(job["job_id"]),
        "deduplicated": bool(job.get("deduplicated")),
        "dedupe_key": key,
        "reasons": reason_list,
    }
    if ensure is not None:
        try:
            ensure(Path(db_path))
        except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
            document["hint"] = (
                f"The review job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
                "It runs as soon as the Engine is running: agimaestro engine start."
            )
    return document


def register_model_review_kind() -> kinds.Handler:
    """Register the ``model_review`` kind; a second call replaces the same handler."""
    return kinds.register(MODEL_REVIEW_KIND, model_review_handler, max_concurrent=1)


register_model_review_kind()
