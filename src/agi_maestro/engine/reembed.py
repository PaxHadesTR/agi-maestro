"""The ``embeddings_reembed`` job kind: a provider or model change re-embeds the stored findings (ADR 0021 §4).

Vectors of different models cannot be compared, so the cache stays keyed by ``(provider, model, text_hash)`` and a
change of either re-embeds what matching will read again: the findings of the open runs and of the runs decided
within :data:`agi_maestro.remote_embeddings.REEMBED_RECENT_DAYS` days. The work can be thousands of texts, so it runs
as an Engine job and the GUI's ``embeddings.provider_set`` family answers the job's id and its log.

The payload is ``{"provider": "remote:<name>", "model": "<model>", "trigger": "gui"}``: the provider and the model the
confirmation named, which the job records in its result so the row says what it re-embedded for. The job runs
``remote_embeddings.reembed`` — the function the preview's plan is built from — so the texts the confirmation counted
are the texts the job sends.

The plan is computed once and handed to the run, every batch is committed as it finishes, and the job checks its
cancellation between batches: a cancelled re-embed keeps the batches it completed and raises ``kinds.Cancelled``, so
the runner marks the job ``CANCELLED`` instead of losing the work. A provider that falls back while it embeds (ADR
0021 §5) wrote the fallback's vectors, not the ones the confirmation named, so the job is ``PARTIAL`` and never
``SUCCEEDED``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agi_maestro import redaction, similarity
from agi_maestro.engine import kinds

EMBEDDINGS_REEMBED_KIND = "embeddings_reembed"


def embeddings_reembed_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Embed the plan's texts through the stored provider and fill the cache, exactly as the preview counted them."""
    from agi_maestro import embedding_settings, remote_embeddings
    from agi_maestro.db import connect

    ctx.set_step("plan")
    try:
        with connect(Path(ctx.db_path)) as conn:
            provider, notice = embedding_settings.provider_for_conn(conn, home=Path(ctx.app_home))
            if str(getattr(provider, "name", "")) == similarity.PROVIDER_DETERMINISTIC:
                # Nothing to re-embed with: the choice is not a model provider, and the job says so instead of
                # writing shingle vectors into a model's cache key.
                return kinds.failed(notice or "matching uses the deterministic method; there is nothing to re-embed")
            plan = remote_embeddings.reembed_plan(conn, provider, data_dir=Path(ctx.app_home))

            def _after_batch() -> None:
                """Keep the batch that just finished, then stop if the job was cancelled while it ran."""
                conn.commit()
                if ctx.is_cancel_requested():
                    raise kinds.Cancelled(f"{ctx.job_id} was cancelled")

            ctx.set_step("embed")
            result = remote_embeddings.reembed(
                conn, provider, data_dir=Path(ctx.app_home), plan=plan, after_batch=_after_batch
            )
            conn.commit()
    except kinds.Cancelled:
        raise
    except Exception as exc:  # noqa: BLE001 - a crashing re-embed is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    document: dict[str, Any] = {
        "status": "REEMBEDDED" if not result["failed"] and not result["notice"] else "PARTIAL",
        "provider": str(result["provider"]),
        "model": str(result["model"]),
        "serving": str(result.get("serving") or result["provider"]),
        "findings": int(result["findings"]),
        "texts": int(result["texts"]),
        "requests": int(result["requests"]),
        "embedded": int(result["embedded"]),
        "failed": int(result["failed"]),
        "planned_texts": int(plan["texts"]),
    }
    if result.get("notice"):
        document["notice"] = str(result["notice"])
    if document["failed"]:
        return kinds.failed(
            f"{document['failed']} of {document['texts']} text(s) could not be embedded by {document['provider']}"
        )
    if document.get("notice"):
        # The provider fell back while it embedded: the vectors it wrote are the fallback's, so the confirmation's
        # promise — this provider's vectors — was not kept, and the job is not a success.
        return kinds.failed(
            f"the provider fell back to {document['serving']} while it re-embedded: {document['notice']}"
        )
    return kinds.succeeded(document)


def register_embeddings_reembed_kind() -> kinds.Handler:
    """Register the ``embeddings_reembed`` kind; a second call replaces the same handler."""
    return kinds.register(EMBEDDINGS_REEMBED_KIND, embeddings_reembed_handler)


register_embeddings_reembed_kind()
