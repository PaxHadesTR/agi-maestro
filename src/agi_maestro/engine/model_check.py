"""The ``model_check`` job kind: the cheap liveness check of the routing table's models after a CLI update (ADR 0016 §2).

The version check (``cli_versions``) notices that an agent CLI updated itself and enqueues this job for that backend
and version (``dedupe_key = "model_check:<backend>:<version>"``, so one update gives one check). The handler runs
``model_check.check_models``: it asks the models of that backend the ACTIVE routing table uses - at most four, the
first-ranked ones first - one tiny read-only question each (``model_liveness.run_liveness``: "Answer with the JSON
{"ok": true}", no repository context), so a check spends a few hundred tokens instead of the 10-30k of a full probe.

**One check at a time, never beside a measurement.** The job holds ``locks/models-measure.lock`` for its whole run,
the same exclusive lock ``model_measure`` and ``model_sync`` take: a check that ran beside a measurement would spend
the same quota twice and make the measurement's numbers meaningless. A ``BUSY`` lock parks the job, and
``[engine] max_quota_parks`` bounds the parks exactly as it bounds the audit's.

**What the job answers.** Every model answered: ``SUCCEEDED``, and the ``cli_updated`` alert says "checked: N
models still work". A model that failed identity attestation (``MODEL_SUBSTITUTED`` or an attestation failure) or any
other failure (an auth error, a timeout, an answer that was not that JSON): ``NEEDS_ATTENTION`` with a reason that
names the models and the new version, so ``jobs show``, the GUI's job screen and the ``job_failed`` alert carry it.
Nothing to check - no ACTIVE table, no model of that backend in it, or every model postponed by the quota reserve - is
``SUCCEEDED`` with the document saying so: a skip is not a failure. The document's ``tokens`` says what the check
spent, so the job's result carries the cost as well as the verdict.

The job's result is the check's document, and its log is the job's own log: the progress lines go to stdout, which the
Engine writes to ``logs/engine/job-<job_id>.log``.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import model_check, redaction
from agi_maestro.engine import jobs, kinds

MODEL_CHECK_KIND = "model_check"
# How long a job that found another measurement running waits before it looks again.
CHECK_BUSY_PARK_SECONDS = 300


def _progress(line: str) -> None:
    """One progress line of the check: the job's stdout, which the Engine writes to the job's log."""
    print(line, flush=True)


def _wakes(ctx: kinds.JobContext) -> int:
    """How many times this job already woke from a park (``wake_count``), so the parks can be bounded."""
    try:
        return int(ctx.job.get("wake_count") or 0)
    except (TypeError, ValueError):
        return 0


def _busy(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Another measurement holds the lock: park instead of spending the same quota twice (ADR 0016 §2)."""
    from agi_maestro.engine.audit import max_quota_parks

    parks = _wakes(ctx)
    if parks >= max_quota_parks():
        return kinds.needs_attention(
            f"another model sync or measurement is still running after {parks} parks",
            f"agimaestro jobs show {ctx.job_id}",
        )
    return kinds.waiting(
        jobs.stamp(jobs.utcnow() + timedelta(seconds=CHECK_BUSY_PARK_SECONDS)),
        "another model sync or measurement is running (BUSY)",
    )


def _reason(document: Mapping[str, Any], backend: str | None, version: str | None) -> str:
    """Why the check needs the owner: the models that no longer work, and the CLI version that changed."""
    from agi_maestro.model_lanes import short_error

    failed = [dict(row) for row in document.get("failed") or []]
    named = ", ".join(
        f"{row['model']} ({short_error(str(row.get('status') or ''), row.get('error')) or row.get('status')})"
        for row in failed
    ) or "no model"
    where = f"the {backend} CLI" if backend else "an agent CLI"
    changed = f" after {where} was updated to {version}" if version else f" after {where} was updated"
    return f"{named} no longer work{changed}"


def model_check_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Check the routing table's models of the updated backend, in this job's process (ADR 0016 §2)."""
    from agi_maestro import budget, cli, model_lanes

    db_path = Path(ctx.db_path)
    # The job's database is the one this child writes: the CLI's module globals follow it, so the check and the
    # record can never disagree about which database they are working on.
    cli.DB_PATH = db_path
    payload = ctx.payload
    backend = str(payload.get("backend") or "").strip() or None
    version = str(payload.get("version") or "").strip() or None
    ctx.set_step("check")
    # The lock lives in the data directory the Engine gave the child (AGI_MAESTRO_HOME), not next to the database.
    with model_lanes.measure_lock(Path(ctx.app_home)) as acquired:
        if not acquired:
            return _busy(ctx)
        try:
            document = model_check.check_models(db_path, backend=backend, progress=_progress)
        except budget.BudgetExhausted as exc:
            # The per-job budget refused a call (ADR 0015 §8): the job waits for the user.
            reason, command = budget.attention_for(exc)
            return kinds.needs_attention(reason, command)
        except Exception as exc:  # noqa: BLE001 - a crashing check is a retry, never a lost job
            return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    try:
        model_check.record_result(db_path, document, job_id=ctx.job_id)
    except Exception:  # noqa: BLE001 - the record is a convenience; the job's own result carries the facts
        pass
    status = str(document.get("status") or "")
    if status in (model_check.FAILED, model_check.NEEDS_ATTENTION):
        return kinds.needs_attention(_reason(document, backend, version), f"agimaestro jobs show {ctx.job_id}")
    return kinds.succeeded(document)


def enqueue_model_check(
    db_path: Path | str,
    *,
    backend: str,
    version: str | None = None,
    ensure: Any = None,
) -> dict[str, Any]:
    """Enqueue the smoke check of one backend's routing-table models (ADR 0016 §2).

    ``dedupe_key`` is ``model_check:<backend>:<version>``, so one update gives one check: a second request for the
    same backend and version answers with the job already queued. The Engine enqueues it from its own version check,
    so nothing here starts the Engine; ``ensure`` is the seam a caller that is not the Engine passes to start it.
    """
    name = str(backend or "").strip().lower()
    if not name:
        raise ValueError("A model check needs a backend.")
    key = f"model_check:{name}:{str(version or '').strip() or 'unknown'}"
    job = jobs.enqueue(
        Path(db_path), MODEL_CHECK_KIND, payload={"backend": name, "version": version}, dedupe_key=key
    )
    document: dict[str, Any] = {
        "status": "STARTED",
        "job_id": str(job["job_id"]),
        "deduplicated": bool(job.get("deduplicated")),
        "backend": name,
        "version": version,
    }
    if ensure is not None:
        try:
            ensure(Path(db_path))
        except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
            document["hint"] = (
                f"The check job is queued, but the Engine did not start ({redaction.sanitize_exception(exc)}). "
                "It runs as soon as the Engine is running: agimaestro engine start."
            )
    return document


def register_model_check_kind() -> kinds.Handler:
    """Register the ``model_check`` kind; a second call replaces the same handler."""
    return kinds.register(MODEL_CHECK_KIND, model_check_handler, max_concurrent=1)


register_model_check_kind()
