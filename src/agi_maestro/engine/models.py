"""The ``model_measure`` job kind: the first-install model measurement as an Engine job (ADR 0015 §3).

``agimaestro setup`` enqueues it (``dedupe_key = "models:measure"``) instead of spawning ``models setup``, and
``agimaestro models setup`` runs the same plan in the foreground. The handler runs exactly that plan: the catalogue
sync, the probes, the research and evidence sessions, the two-call gate per model, the routing proposal and its
auto-approval, and the notices.

**One measurement at a time.** The job holds ``locks/models-measure.lock`` for its whole run, the same exclusive
lock every spending ``models`` command in the foreground takes: a second measurement answers BUSY (the command) or
parks (the job) instead of spending the same quota twice.

**After an interruption** the suites that finished are kept and the interrupted suite runs again: the plan
(``model_benchmarks.measurement_plan``) reads what the database already recorded and plans only the gate suites and
category suites a model is still missing, so a second attempt never re-runs a finished suite.

The job's result is the plan's document (the sync's status, what was measured, what was deferred, the proposal), and
its log is the job's own log: the progress lines go to stdout, which the Engine writes to
``logs/engine/job-<job_id>.log``.

**A measurement that measured nothing is not a success.** When the run leaves no usable model for any backend (no
model has a complete gate, so there is no routing table to build), the job ends ``NEEDS_ATTENTION`` with a reason
that names what happened (``no model passed the measurement: every agy line failed with MODEL_SUBSTITUTED``). The
reason is the job's ``error``, so ``jobs show``, the GUI's job screen and the ``job_failed`` alert all carry it. A
run that leaves at least one usable model — including a run that had nothing to do because every model was already
measured — stays ``SUCCEEDED``.
"""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import redaction
from agi_maestro.engine import jobs, kinds

MODEL_MEASURE_KIND = "model_measure"
# The queue key of the measurement: a filtered run (`models setup --backend vibe`) gets its own key, so it neither
# answers with an unfiltered job's row nor is answered by one; two runs with the same filter still dedupe.
MODEL_MEASURE_DEDUPE_KEY = "models:measure"
# How long a job that found another measurement running waits before it looks again.
MEASURE_BUSY_PARK_SECONDS = 300


def measure_dedupe_key(backends: Any = None) -> str:
    """The ``dedupe_key`` of a measurement: ``models:measure``, plus the filter when the run names one.

    The names are the canonical order ``model_registry.normalize_backends`` gives them, so ``--backend vibe
    --backend ollama`` and ``--backend ollama --backend vibe`` are the same run and dedupe into each other. A
    filtered run and an unfiltered run never do: they measure different models.
    """
    from agi_maestro.model_registry import normalize_backends

    names = normalize_backends(backends)
    return MODEL_MEASURE_DEDUPE_KEY if names is None else f"{MODEL_MEASURE_DEDUPE_KEY}:{'+'.join(names)}"


def _progress(line: str) -> None:
    """One progress line of the measurement: the job's stdout, which the Engine writes to the job's log."""
    print(line, flush=True)


def _wakes(ctx: kinds.JobContext) -> int:
    """How many times this job already woke from a park (``wake_count``), so the parks can be bounded."""
    try:
        return int(ctx.job.get("wake_count") or 0)
    except (TypeError, ValueError):
        return 0


def _usable_models(db_path: Path) -> list[str]:
    """The models with a complete gate (a usable model for routing), read from the job's own database.

    A model is usable when every gate suite has at least one OK run (``model_benchmarks.measurements``), which is
    exactly what the routing proposal needs. The read is the installation's state, not the run's: a run that had
    nothing to do because every model was already measured is not a run that measured nothing.
    """
    from agi_maestro.model_benchmarks import measurements

    return sorted(model for model, entry in measurements(db_path).items() if entry.get("complete"))


def _probe_failures(result: Mapping[str, Any]) -> dict[str, str]:
    """Backend -> what its probes did, for the reason of a run that measured nothing (ADR 0015 §3).

    A probe that passed is not a failure and is left out. The marker is the first part of the error that is not the
    status (``ATTESTATION_FAILED: MODEL_SUBSTITUTED: ...`` -> ``MODEL_SUBSTITUTED``), so the reason names the cause
    the user has to fix instead of only the status.
    """
    from agi_maestro.model_lanes import short_error

    counts: dict[str, Counter[str]] = {}
    for row in (result.get("probes") or {}).get("results") or []:
        status = str(row.get("status") or "").strip()
        if status == "PASSED":
            continue
        backend = str(row.get("backend") or "").strip() or "unknown"
        marker = short_error(status, row.get("error")) or status or "UNKNOWN"
        counts.setdefault(backend, Counter())[marker] += 1
    out: dict[str, str] = {}
    for backend, found in counts.items():
        if len(found) == 1:
            marker, count = next(iter(found.items()))
            out[backend] = (f"every {backend} line failed with {marker}" if count > 1
                            else f"the {backend} line failed with {marker}")
        else:
            out[backend] = f"{backend} failed with " + ", ".join(
                f"{marker} ({count})" for marker, count in found.most_common())
    return out


def _no_usable_model_reason(result: Mapping[str, Any]) -> str:
    """Why a run left no usable model, naming what every backend's models did (ADR 0015 §3).

    The probes are the first gate: a line that failed at line level (``MODEL_SUBSTITUTED``, ``AUTH_REQUIRED``...)
    is inherited by its other efforts and never reaches the gate, so the probe verdicts are the reason a run
    measured nothing. The gate's own failures and the deferred models are named when the probes passed.

    A first setup that built no table at all ran no probe and no gate — no model was ACTIVE, so nothing was
    reached — and its proposal's own detail is the only thing that says why. The probing sentence would hide it
    behind a measurement that never started.
    """
    probes = result.get("probes") or {}
    measurements = result.get("measurements") or {}
    summary = measurements.get("summary") or {}
    deferred = measurements.get("deferred") or []
    if not (probes.get("results") or probes.get("skipped")) and not (summary or deferred):
        proposal = result.get("proposal") or {}
        detail = str(proposal.get("detail") or "").strip() if isinstance(proposal, Mapping) else ""
        if detail:
            return "no routing table could be built: " + detail
        status = str(proposal.get("status") or "").strip() if isinstance(proposal, Mapping) else ""
        return ("no routing table could be built: " + (status or "no proposal was made")
                + "; check `agimaestro agents` for the models the backends offer")
    parts = list(_probe_failures(result).values())
    incomplete = [model for model, entry in sorted(summary.items()) if not (entry or {}).get("complete")]
    if incomplete:
        parts.append("the gate did not complete for " + ", ".join(incomplete))
    if deferred:
        reasons = Counter(str(item.get("reason") or "DEFERRED") for item in deferred)
        parts.append("deferred: " + ", ".join(f"{reason} ({count})" for reason, count in reasons.most_common()))
    if not parts:
        skipped = probes.get("skipped") or []
        reasons = Counter(str(item.get("reason") or "SKIPPED") for item in skipped)
        detail = ", ".join(f"{reason} ({count})" for reason, count in reasons.most_common())
        parts.append("no model was probed" + (f": {detail}" if detail else ""))
    return "no model passed the measurement: " + "; ".join(parts)


def _busy(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Another measurement holds the lock: park instead of spending the same quota twice (ADR 0015 §3).

    A park is not a crash, so it spends ``wake_count`` and not ``max_attempts``; ``[engine] max_quota_parks`` bounds
    it, exactly as it bounds the audit's quota parks.
    """
    from agi_maestro.engine.audit import max_quota_parks

    parks = _wakes(ctx)
    if parks >= max_quota_parks():
        return kinds.needs_attention(
            f"another model sync or measurement is still running after {parks} parks",
            f"agimaestro jobs show {ctx.job_id}",
        )
    return kinds.waiting(
        jobs.stamp(jobs.utcnow() + timedelta(seconds=MEASURE_BUSY_PARK_SECONDS)),
        "another model sync or measurement is running (BUSY)",
    )


def model_measure_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Run the measurement plan ``models setup`` runs, in this job's process (ADR 0015 §3).

    The job holds ``locks/models-measure.lock`` for its whole run, the same lock every spending ``models`` command
    in the foreground takes: a second measurement answers BUSY instead of spending the quota twice.

    The payload's ``backends`` is the ``--backend`` filter of the run that enqueued it (``models setup --backend
    vibe``): the handler hands it to the plan, so only those backends' models are probed and gated and the others'
    quota is not spent. The document says which filter ran, so the owner reads it back from the job.
    """
    from agi_maestro import budget, cli, model_lanes
    from agi_maestro.model_registry import normalize_backends

    db_path = Path(ctx.db_path)
    try:
        backends = normalize_backends(ctx.payload.get("backends"))
    except ValueError as exc:  # a payload naming no known backend never measures everything instead
        return kinds.failed(redaction.sanitize_exception(exc))
    # The job's database is the one this child writes: the CLI's module globals follow it, so the plan and the
    # reporting can never disagree about which database they are working on.
    cli.DB_PATH = db_path
    ctx.set_step("measure")
    # The lock lives in the app home, as the foreground `models` commands take it: AGI_MAESTRO_DB may point anywhere.
    with model_lanes.measure_lock(Path(ctx.app_home)) as acquired:
        if not acquired:
            return _busy(ctx)
        try:
            result = cli.run_models_setup(db_path=db_path, progress=_progress, backends=backends)
        except budget.BudgetExhausted as exc:
            # The per-job budget refused a measurement call (ADR 0015 §8): the job waits for the user.
            reason, command = budget.attention_for(exc)
            return kinds.needs_attention(reason, command)
        except Exception as exc:  # noqa: BLE001 - a crashing measurement is a retry, never a lost job
            return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    status = str(result.get("status") or "")
    measurements = result.get("measurements") or {}
    document: dict[str, Any] = {
        "status": status,
        # The `--backend` filter the run carried, or `None` for a run of every backend.
        "backends": list(backends) if backends is not None else None,
        "table_health": (result.get("table_health") or {}).get("status"),
        "measured": sorted(measurements.get("measured") or {}),
        "deferred": len(measurements.get("deferred") or []),
        "proposal": (result.get("proposal") or {}).get("status"),
        # What the evidence step read, the program's own read of the published index included: the owner reads the
        # job's document, so the numbers the routing table was ranked with are visible without opening the database.
        "evidence": result.get("evidence"),
        # The advisor's review this run asked for, or why it did not run (ADR 0024 §2).
        "review": {key: (result.get("review") or {}).get(key) for key in ("review_id", "status", "reason", "error")},
    }
    if status == "ERROR":
        return kinds.failed(str(result.get("error") or "the model sync failed"), retry=True)
    # A setup run that produced no proposal and left no usable model must not report success (ADR 0015 §3, ADR 0024 §2).
    proposal_info = result.get("proposal") or {}
    proposal_status = str(proposal_info.get("status") or "") if isinstance(proposal_info, Mapping) else ""
    if proposal_status in ("PROPOSAL", "PROPOSED", "APPROVED", "NO_CHANGE"):
        return kinds.succeeded(document)
    try:
        usable = _usable_models(db_path)
    except Exception as exc:  # noqa: BLE001 - a database that cannot be read is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    if not usable:
        return kinds.needs_attention(_no_usable_model_reason(result), f"agimaestro jobs show {ctx.job_id}")
    return kinds.succeeded(document)


def enqueue_measurement_job(
    db_path: Path,
    app_home: Path,
    *,
    trigger: str = "setup",
    backends: Any = None,
    ensure: Any = None,
) -> dict[str, Any]:
    """Enqueue the background model measurement as a ``model_measure`` Engine job (ADR 0015 §3).

    ``dedupe_key`` is ``models:measure`` (``measure_dedupe_key``), so a second request while the job is active
    answers with that job instead of queueing another. A filtered run (``backends``, the ``--backend`` filter) gets
    the filter in its key, so it never dedupes into an unfiltered run and vice versa, while two runs with the same
    filter do. The filter travels in the payload, which the handler reads. The job's own log
    (``logs/engine/job-<job_id>.log``) is what `models progress` shows. ``trigger`` records where the request came
    from: ``setup`` for the first-run wizard, ``gui`` for the GUI's ``models.setup`` family. It is the one function
    both surfaces enqueue through, so they cannot queue different jobs.
    """
    from agi_maestro import paths
    from agi_maestro.engine import jobs, runner
    from agi_maestro.model_registry import normalize_backends

    names = normalize_backends(backends)
    payload: dict[str, Any] = {"trigger": str(trigger)}
    if names is not None:
        # A run of every backend takes no argument: its payload stays exactly what it always was.
        payload["backends"] = list(names)
    job = jobs.enqueue(
        Path(db_path),
        MODEL_MEASURE_KIND,
        payload=payload,
        dedupe_key=measure_dedupe_key(names),
    )
    job_id = str(job["job_id"])
    log_path = paths.engine_logs_dir(Path(app_home)) / f"job-{job_id}.log"
    launched: dict[str, Any] = {
        "status": "STARTED",
        "job_id": job_id,
        "deduplicated": bool(job.get("deduplicated")),
        "log_path": str(log_path),
    }
    if names is not None:
        launched["backends"] = list(names)
    try:
        (ensure or runner.ensure_engine)(Path(app_home), db_path=Path(db_path))
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        launched["hint"] = (
            f"The measurement job is queued, but the Engine did not start "
            f"({redaction.sanitize_exception(exc)}). It runs as soon as the Engine is running: "
            "agimaestro engine start."
        )
    return launched


def register_model_measure_kind() -> kinds.Handler:
    """Register the ``model_measure`` kind; a second call replaces the same handler."""
    return kinds.register(MODEL_MEASURE_KIND, model_measure_handler)


register_model_measure_kind()
