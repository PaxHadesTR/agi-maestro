"""The smoke check of the routing table's models after an agent CLI update (ADR 0016 §2).

An agent CLI that updates itself can change the way it answers: agy went from 1.5.30 to 1.6.1 between 2026-12-14 and
2026-12-21 and changed its conversation records, and every agy model then failed identity attestation. The version
check (``cli_versions``) notices the update and enqueues this check, and ``agimaestro models check`` runs it on
demand.

- **What it checks.** The models of the updated backend that the ACTIVE routing table uses: every tier's assignments,
  distinct, at most :data:`MODEL_CHECK_MAX_MODELS`, the first-ranked ones first (the first candidate of every tier,
  then the second, and so on). Those are the models the next audit would dispatch to, so they are the ones an update
  can break.
- **How cheaply.** One liveness call per model (``model_liveness.run_liveness``): the prompt ``Answer with the JSON
  {"ok": true}``, a JSON schema, no repository context, a short timeout, through the normal backend dispatch so the
  runtime attestation still runs. A probe (``model_probes.run_probe``) sends the whole fixture repository and asks for
  findings — 10-30k tokens per model — which is the wrong price for "can this model still be called". The check
  therefore no longer uses the probe path, and it writes no probe row: the measurement gate and the routing proposal
  read exactly what they read before.
- **What it answers.** ``PASSED`` when every model answered the JSON it was asked for and attested the requested
  line, ``FAILED`` when one of them failed identity attestation (``MODEL_SUBSTITUTED`` or an attestation failure — the
  format-change case the ``attestation_drift`` alert covers), ``NEEDS_ATTENTION`` for any other failure (an auth
  error, a timeout, an answer that was not that JSON), ``SKIPPED`` when the reserve postponed every model,
  ``NO_MODELS`` when the table uses none of that backend's models, and ``NO_TABLE`` when the installation has no
  ACTIVE routing table yet.
- **What it spent.** Every answer carries the tokens the CLI reported, and the document sums them under ``tokens``
  next to each model's own count: a liveness call is a few hundred tokens, so the owner can see that a check is
  cheap.

The result is stored on the backend's ``cli_updates`` row (``cli_versions.record_check_result``), which is what the
``cli_updated`` alert reads: "checked: N models still work".
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from agi_maestro import redaction

# How many of the routing table's models one check calls: the first-ranked ones of every tier. One liveness call each,
# so four is a smoke check, not a measurement.
MODEL_CHECK_MAX_MODELS = 4
# The deadline of one liveness call (``model_liveness.DEFAULT_LIVENESS_TIMEOUT_SECONDS``): a model that cannot answer
# a one-line question in a minute is not live.
MODEL_CHECK_TIMEOUT_SECONDS = 60

# The statuses of one check.
PASSED = "PASSED"
FAILED = "FAILED"
NEEDS_ATTENTION = "NEEDS_ATTENTION"
SKIPPED = "SKIPPED"
NO_MODELS = "NO_MODELS"
NO_TABLE = "NO_TABLE"

ProgressCallback = Callable[[str], None]


def table_models(
    db_path: Path | str, backend: str, *, limit: int = MODEL_CHECK_MAX_MODELS
) -> list[str]:
    """The models of one backend the ACTIVE routing table uses, first-ranked first, distinct, at most ``limit``.

    Every tier's assignments are read, so a model that is only a fallback of one tier is checked too. The order is by
    rank: the first candidate of every tier, then the second of every tier, and so on, so the models the pipeline
    dispatches to first are the ones a check spends its calls on. An installation with no ACTIVE table uses no model,
    and answers ``[]``.

    One model per family of the backend is enough: the check asks whether the CLI still answers and whether its
    records still attest the model, and the efforts of one family share both (agy's Gemini and Claude records differ,
    so each family gets its own call). A live call through an agent CLI costs thousands of tokens of the CLI's own
    system prompt, so three efforts of one line would triple the cost and add nothing.

    Which model an alias means after an update is not this check's question any more: ``model_identity.resolve_aliases``
    asks the CLI without a model call (ADR 0026 §3). One live call of every alias used to cost more than the audit it
    protected.
    """
    from agi_maestro import model_registry

    wanted = str(backend or "").strip().lower()
    if not wanted:
        return []
    db = Path(db_path)
    table = model_registry.load_active_routing_table(db_path=db)
    if table is None:
        return []
    ordered: list[str] = []
    seen: set[str] = set()
    families: set[str] = set()
    ranks = max((len(refs) for refs in table.assignments.values()), default=0)
    for rank in range(ranks):
        for tier in model_registry.RoutingTier:
            refs = table.assignments.get(tier) or ()
            if rank >= len(refs):
                continue
            try:
                ref = model_registry.qualify_model(refs[rank])
                name = model_registry.split_model_ref(ref)[0]
            except model_registry.ModelRefError:
                continue
            if ref in seen:
                continue
            seen.add(ref)
            if name != wanted:
                continue
            family = model_registry.model_family(ref)
            key = family if family and family != "unknown" else ref
            if key in families:
                continue
            families.add(key)
            ordered.append(ref)
            if len(ordered) >= max(1, int(limit)):
                return ordered
    return ordered


def table_backends(db_path: Path | str) -> list[str]:
    """Every backend the ACTIVE routing table uses, in the order its tiers name them."""
    from agi_maestro import model_registry

    table = model_registry.load_active_routing_table(db_path=Path(db_path))
    if table is None:
        return []
    found: list[str] = []
    for tier in model_registry.RoutingTier:
        for ref in table.assignments.get(tier) or ():
            try:
                name = model_registry.split_model_ref(ref)[0]
            except model_registry.ModelRefError:
                continue
            if name not in found:
                found.append(name)
    return found


def check_models(
    db_path: Path | str,
    *,
    backend: str | None = None,
    max_models: int = MODEL_CHECK_MAX_MODELS,
    timeout_seconds: int = MODEL_CHECK_TIMEOUT_SECONDS,
    progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Check that the routing table's models of one backend (or of every backend) still answer, cheaply.

    ``backend`` narrows the check to one backend; without it every backend the ACTIVE table uses is checked. The
    answer is::

        {"status": PASSED|FAILED|NEEDS_ATTENTION|SKIPPED|NO_MODELS|NO_TABLE,
         "backends": [name], "models": [{"backend", "model", "status", "error", "total_tokens"}],
         "checked": n, "passed": n, "failed": [...], "skipped": [{"backend", "model", "reason"}],
         "tokens": {"input": n, "output": n, "thinking": n, "total": n}, "detail": text}

    One liveness call per model (``model_liveness.run_liveness``): a model the reserve postponed is skipped and
    named, never failed (ADR 0016 §2), and a call that raises for another reason is recorded as an ``ERROR`` of that
    model, so one broken model never hides the others.
    """
    from agi_maestro import model_liveness, model_registry, quota_reserve

    db = Path(db_path)
    table = model_registry.load_active_routing_table(db_path=db)
    if table is None:
        # The backend the check was asked for is still named, so its row says the check ran and found no table.
        named = [str(backend).strip().lower()] if backend else []
        return _document(NO_TABLE, named, [], [], [], model_registry.NO_MEASURED_TABLE_MESSAGE)
    names = [str(backend).strip().lower()] if backend else table_backends(db)
    models: list[str] = []
    for name in names:
        for ref in table_models(db, name, limit=max_models):
            if ref not in models:
                models.append(ref)
    if not models:
        detail = (
            f"the active routing table uses no model of {names[0]}" if backend
            else "the active routing table uses no model"
        )
        return _document(NO_MODELS, names, [], [], [], detail)
    results: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for index, ref in enumerate(models, start=1):
        name = _backend_of(ref)
        if progress is not None:
            progress(f"[{index}/{len(models)}] {ref} check ...")
        try:
            outcome = model_liveness.run_liveness(
                db, ref, timeout_seconds=max(int(timeout_seconds), model_liveness.timeout_for(ref))
            )
        except quota_reserve.ReservePostponed as exc:
            # The pool is reserved for other budget kinds (ADR 0016 §2): the model is skipped, never failed.
            skipped.append({"backend": name, "model": ref, "reason": str(exc)})
            if progress is not None:
                progress(f"[{index}/{len(models)}] {ref} check QUOTA_RESERVED")
            continue
        except Exception as exc:  # noqa: BLE001 - one broken model never hides the others
            results.append({"backend": name, "model": ref, "status": "ERROR",
                            "error": redaction.sanitize_exception(exc), **_spent({})})
            if progress is not None:
                progress(f"[{index}/{len(models)}] {ref} check ERROR")
            continue
        results.append({"backend": name, "model": ref, "status": str(outcome.get("status") or ""),
                        "error": outcome.get("error"), **_spent(outcome)})
        if progress is not None:
            progress(f"[{index}/{len(models)}] {ref} check {outcome.get('status')} "
                     f"({int(outcome.get('total_tokens') or 0)} tokens)")
    failed = [row for row in results if str(row["status"]) != PASSED]
    passed = [row for row in results if str(row["status"]) == PASSED]
    if not results:
        status = SKIPPED
        detail = "every model of the routing table was postponed by the quota reserve: " + "; ".join(
            f"{row['model']} ({row['reason']})" for row in skipped
        )
    elif not failed:
        status = PASSED
        detail = f"checked: {len(passed)} models still work"
    elif any(model_liveness.identity_failure(row) for row in failed):
        status = FAILED
        detail = _backend_detail(status, results, len(passed), skipped)
    else:
        status = NEEDS_ATTENTION
        detail = _backend_detail(status, results, len(passed), skipped)
    return _document(status, names, results, failed, skipped, detail)


def _document(
    status: str,
    backends: Sequence[str],
    models: Sequence[Mapping[str, Any]],
    failed: Sequence[Mapping[str, Any]],
    skipped: Sequence[Mapping[str, Any]],
    detail: str,
) -> dict[str, Any]:
    """One check's document, with the counts and the tokens every surface reads."""
    token_keys = {"input": "input_tokens", "output": "output_tokens", "thinking": "thinking_tokens",
                  "total": "total_tokens"}
    return {
        "status": status,
        "backends": list(backends),
        "models": [dict(row) for row in models],
        "checked": len(models),
        "passed": sum(1 for row in models if str(row.get("status")) == PASSED),
        "failed": [dict(row) for row in failed],
        "skipped": [dict(row) for row in skipped],
        # The tokens the liveness calls reported: what one check spent, in the job's document and in the CLI's output.
        "tokens": {name: sum(int(row.get(column) or 0) for row in models)
                   for name, column in token_keys.items()},
        "detail": detail,
    }


def _spent(outcome: Mapping[str, Any]) -> dict[str, int]:
    """The tokens one liveness answer reported, in the shape a model row and the document's total use."""
    return {
        "input_tokens": int(outcome.get("input_tokens") or 0),
        "output_tokens": int(outcome.get("output_tokens") or 0),
        "thinking_tokens": int(outcome.get("thinking_tokens") or 0),
        "total_tokens": int(outcome.get("total_tokens") or 0),
    }


def _marker(row: Mapping[str, Any]) -> str:
    """The short marker of a failed check: the first part of its error that is not the status itself."""
    from agi_maestro.model_lanes import short_error

    status = str(row.get("status") or "").strip()
    return short_error(status, row.get("error")) or status or "UNKNOWN"


def _backend_of(ref: str) -> str:
    """The backend of a model ref, or ``""`` when it cannot be read."""
    from agi_maestro import model_registry

    try:
        return model_registry.split_model_ref(ref)[0]
    except model_registry.ModelRefError:
        return ""


def record_result(
    db_path: Path | str, document: Mapping[str, Any], *, job_id: str | None = None, now: Any = None
) -> None:
    """Store what the check answered on the ``cli_updates`` row of every backend it covered.

    The ``cli_updated`` alert reads it, so the owner learns whether the models still work without opening the job.
    A backend the check did not cover is left alone, and a row that cannot be written never fails the check.
    """
    from agi_maestro import cli_versions

    status = str(document.get("status") or "")
    models = [dict(row) for row in document.get("models") or []]
    skipped = [dict(row) for row in document.get("skipped") or []]
    for backend in document.get("backends") or []:
        name = str(backend)
        mine = [row for row in models if str(row.get("backend")) == name]
        mine_skipped = [row for row in skipped if str(row.get("backend")) == name]
        passed = sum(1 for row in mine if str(row.get("status")) == PASSED)
        detail = _backend_detail(status, mine, passed, mine_skipped)
        try:
            cli_versions.record_check_result(
                db_path, name, status=status, checked=len(mine), detail=detail, job_id=job_id, now=now
            )
        except Exception:  # noqa: BLE001 - the record is a convenience; the job's own result carries the facts
            continue


def _backend_detail(
    status: str, mine: Iterable[Mapping[str, Any]], passed: int, skipped: Sequence[Mapping[str, Any]]
) -> str:
    """One backend's line of the check: what its models did, in the words the alert shows."""
    rows = list(mine)
    if status == PASSED:
        return f"checked: {passed} models still work"
    if status in (NO_TABLE, NO_MODELS):
        return "checked: no model of the routing table to check"
    if status == SKIPPED:
        return "checked: every model was postponed by the quota reserve"
    failed = [row for row in rows if str(row.get("status")) != PASSED]
    detail = f"checked: {passed} of {len(rows)} models still work"
    if failed:
        detail += " (" + ", ".join(f"{row['model']}: {_marker(row)}" for row in failed) + ")"
    if skipped:
        detail += "; skipped: " + ", ".join(f"{row['model']} ({row['reason']})" for row in skipped)
    return detail
