"""The ``model_dispatch`` job kind: `model-dispatch` as an Engine job (ADR 0019 §2).

``agimaestro model-dispatch`` runs in the foreground in the terminal: the router picks the model, the backend is asked
read-only with a timeout, and the answer is printed. The GUI's ``models.dispatch`` family runs the same function here,
as a job, so the request that asked for it does not hold the Engine's HTTP thread for the whole model call.

The payload is the canonical ``models.dispatch`` payload plus the working directory the GUI resolved from the project:
``{"task_type", "prompt", "severity", "intent", "escalate", "escalate_reason", "timeout_seconds", "project_key",
"cwd", "trigger": "gui"}``. The job's result is the dispatch's own document, shortened: the status, the model, the
answer text and the usage. Its log is the job's own log — the progress lines and the answer go to stdout, which the
Engine writes to ``logs/engine/job-<job_id>.log``.

The job is cancellable like every other: the runner kills the child's process tree, and the backend call is bounded by
the payload's own timeout, so a cancelled dispatch stops with its child.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from agi_maestro import redaction
from agi_maestro.engine import kinds

MODEL_DISPATCH_KIND = "model_dispatch"


def _progress(line: str) -> None:
    """One progress line of the dispatch: the job's stdout, which the Engine writes to the job's log."""
    print(line, flush=True)


def _usage(dispatch_result: Mapping[str, Any]) -> dict[str, Any]:
    """The tokens and the cost of one call, as the backend reported them."""
    return {
        "input_tokens": dispatch_result.get("input_tokens"),
        "output_tokens": dispatch_result.get("output_tokens"),
        "thinking_tokens": dispatch_result.get("thinking_tokens"),
        "total_tokens": dispatch_result.get("total_tokens"),
        "cost_usd": dispatch_result.get("cost_usd"),
        "duration_seconds": dispatch_result.get("execution_duration"),
    }


def _document(result: Mapping[str, Any]) -> dict[str, Any]:
    """What the job row keeps of one dispatch: the status, the model, the answer and the usage.

    A blocked or backend-less dispatch carries no ``dispatch_result``: the document keeps the router's own status and
    reason instead, so the job screen says why nothing was called.
    """
    decision = result.get("decision") or {}
    dispatch_result = result.get("dispatch_result") or {}
    document: dict[str, Any] = {
        "status": str(result.get("status") or ""),
        "ok": bool(result.get("ok")),
        "blocked": bool(result.get("blocked")),
        "model": dispatch_result.get("requested_model") or decision.get("selected_model"),
        "backend": decision.get("backend"),
        "routing_status": decision.get("routing_status"),
        "decision_reason": decision.get("decision_reason"),
    }
    if result.get("blocked_reason"):
        document["blocked_reason"] = str(result.get("blocked_reason"))
    if result.get("error"):
        document["error"] = str(result.get("error"))
    if dispatch_result:
        document["observed_model"] = dispatch_result.get("observed_model")
        document["attestation"] = dispatch_result.get("attestation")
        document["answer"] = str(dispatch_result.get("response_text") or "")
        document["usage"] = _usage(dispatch_result)
    return document


def model_dispatch_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Run one routed model call in this job's process, with the budget's own refusal and a crash as a retry."""
    from agi_maestro import budget, cli

    payload = ctx.payload
    prompt = payload.get("prompt")
    task_type = str(payload.get("task_type") or "").strip()
    if not isinstance(prompt, str) or not prompt.strip():
        return kinds.failed("the dispatch needs a prompt")
    if not task_type:
        return kinds.failed("the dispatch needs a task_type")
    if ctx.is_cancel_requested():
        raise kinds.Cancelled(f"{ctx.job_id} was cancelled")
    cwd = str(payload.get("cwd") or "").strip()
    project_key = str(payload.get("project_key") or "").strip() or None
    timeout = payload.get("timeout_seconds")
    ctx.set_step("dispatch")
    _progress(f"dispatching a {task_type} task" + (f" for {project_key}" if project_key else ""))
    try:
        result = cli.dispatch_routed_task(
            prompt=prompt,
            task_type=task_type,
            cwd=Path(cwd) if cwd else None,
            severity=str(payload.get("severity") or "MEDIUM"),
            execution_intent=str(payload.get("intent") or "ROUTINE_VERIFICATION"),
            explicit_operator_escalation=bool(payload.get("escalate")),
            operator_escalation_reason=payload.get("escalate_reason"),
            db_path=Path(ctx.db_path),
            timeout_seconds=int(timeout) if isinstance(timeout, int) and not isinstance(timeout, bool) else None,
            project_key=project_key,
        )
    except budget.BudgetExhausted as exc:
        # The per-job budget refused the call (ADR 0015 §8): the job waits for the user.
        reason, command = budget.attention_for(exc)
        return kinds.needs_attention(reason, command)
    except Exception as exc:  # noqa: BLE001 - a crashing dispatch is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    document = _document(result)
    _progress(f"status: {document['status']}")
    if document.get("model"):
        _progress(f"model: {document['model']}")
    usage = document.get("usage") or {}
    if usage.get("total_tokens") is not None:
        _progress(f"tokens: {usage.get('total_tokens')}")
    if document.get("answer"):
        _progress(str(document["answer"]))
    if document.get("blocked") or document.get("error"):
        # The router refused the dispatch or no backend is registered: the command answers that as a document, and
        # the job records it as its own failure so the queue shows it instead of a silent success.
        return kinds.failed(
            str(document.get("blocked_reason") or document.get("error") or "the dispatch was refused")
        )
    return kinds.succeeded(document)


def register_model_dispatch_kind() -> kinds.Handler:
    """Register the ``model_dispatch`` kind; a second call replaces the same handler."""
    return kinds.register(MODEL_DISPATCH_KIND, model_dispatch_handler)


register_model_dispatch_kind()
