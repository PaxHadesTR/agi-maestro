"""AGI Maestro - a cheap liveness check of one model (ADR 0016 §2, part 2).

The post-update check (``model_check``) used to re-probe the routing table's models with the full probe suite - the
tiny fixture repository and its schema-constrained findings answer, 10-30k tokens per model - just to see whether a
model can still be called after a CLI update. The owner asked for a check that spends a few hundred tokens: this is
it.

- **A tiny read-only prompt with a JSON schema.** ``{"ok": true}`` is the whole answer, asked for with
  :data:`LIVENESS_SCHEMA` and no repository context, so a call costs the prompt and a handful of output tokens.
- **Through the normal backend dispatch.** The call goes through ``Backend.dispatch`` exactly as a probe does, so the
  runtime attestation still runs (agy ``RUNTIME_ATTESTED``, vibe ``CLI_STREAM``, ...) and a CLI that answers with
  another model is still caught: an ``OK`` answer counts only when the attestation counts, the backend reports the
  requested model's line and a known family its hard policy allows (``model_probes.backend_verdict``).
- **What it answers.** ``PASSED`` when the answer is the JSON it was asked for and the backend attested the requested
  model; ``ATTESTATION_FAILED`` (with ``MODEL_SUBSTITUTED`` in the error) when the backend answered with another
  model line or failed attestation; ``SCHEMA_INVALID`` when the answer is not that JSON; ``ERROR`` when the call
  itself failed (a timeout, an auth error, a CLI error). A failure is never a verdict on the model's quality: nothing
  here writes a probe row, so the measurement gate and the routing proposal read exactly what they read before.

The per-job budget and the reserve apply exactly as they do to a probe (a pool below its reserve postpones the model
with ``quota_reserve.ReservePostponed``, and the check names it as skipped, never failed), and the tokens the call
reported are part of the answer, so a check can say what it spent.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any, Mapping

from agi_maestro.backends import registry
from agi_maestro.backends.base import DispatchRequest, DispatchStatus

# The whole prompt: no repository, no fixture, nothing to read.
LIVENESS_PROMPT = 'Answer with the JSON {"ok": true} and nothing else.'
LIVENESS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"ok": {"type": "boolean"}},
    "required": ["ok"],
}
# A liveness call is one tiny answer, but a high reasoning effort still thinks before it answers: on 2026-12-21
# agy's gemini-4-neon-xhigh needed more than 60 s for `{"ok": true}`. The timeout grows with the effort, so a slow
# effort is not reported as a dead CLI.
DEFAULT_LIVENESS_TIMEOUT_SECONDS = 90
EFFORT_TIMEOUT_SECONDS: dict[str, int] = {"low": 90, "medium": 90, "high": 150, "xhigh": 300, "max": 300, "ultra": 300}


def timeout_for(ref: str) -> int:
    """The liveness timeout of one model: by its reasoning effort, the default for a model without one."""
    from agi_maestro.model_registry import ModelRefError, model_effort

    try:
        effort = model_effort(ref)
    except ModelRefError:
        effort = None
    return EFFORT_TIMEOUT_SECONDS.get(str(effort or "").lower(), DEFAULT_LIVENESS_TIMEOUT_SECONDS)

# The statuses of one liveness check.
PASSED = "PASSED"
ATTESTATION_FAILED = "ATTESTATION_FAILED"
SCHEMA_INVALID = "SCHEMA_INVALID"
ERROR = "ERROR"

# The marker of an answer that is not the JSON the prompt asked for: the first part after the status, as
# ``ATTESTATION_FAILED: MODEL_SUBSTITUTED`` names a substitution, so a check can report one short marker per model.
NOT_THE_REQUESTED_JSON = "NOT_THE_REQUESTED_JSON"

# The statuses that mean "the backend did not prove which model answered".
IDENTITY_FAILURES: tuple[str, ...] = (ATTESTATION_FAILED,)
IDENTITY_MARKERS: tuple[str, ...] = ("MODEL_SUBSTITUTED",)


def answers_ok(answer: Any) -> bool:
    """Whether an answer is the JSON the prompt asked for: an object whose ``ok`` is true."""
    return isinstance(answer, Mapping) and answer.get("ok") is True


def run_liveness(
    db_path: Path | str,
    model: str,
    *,
    backend: Any | None = None,
    family: str | None = None,
    timeout_seconds: int = DEFAULT_LIVENESS_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Check that one model still answers, with one tiny schema-constrained call. Never raises for a CLI failure.

    ``backend`` injects the backend object (tests, or a caller that already built one); by default the ref's own
    backend is built from the registry. ``family`` is the family the hard policy is checked with
    (``model_probes.policy_family``), as a probe checks it. The answer is::

        {"status": PASSED|ATTESTATION_FAILED|SCHEMA_INVALID|ERROR, "backend": name, "model": ref,
         "attestation_status": level, "observed_line": line, "error": text|None,
         "input_tokens": n, "output_tokens": n, "thinking_tokens": n, "total_tokens": n,
         "latency_seconds": seconds, "session_id": id|None}

    A model the hard policy denies, or a malformed ref, raises ``ValueError`` like ``model_probes.run_probe``: that is
    a caller's mistake, not a model that failed. A dispatch the budget refuses raises ``budget.BudgetExhausted``, and a
    pool below its reserve raises ``quota_reserve.ReservePostponed`` - the check names both as skipped.
    """
    from agi_maestro import budget, model_probes, model_registry

    db = Path(db_path)
    violation = model_registry.hard_policy_violation(model, family=model_probes.policy_family(db, model, family))
    if violation:
        raise ValueError(f"Model '{model}' may not be checked: {violation}")
    ref_backend, slug = model_registry.split_model_ref(model)
    backend_obj = backend or registry.backend_by_name(ref_backend)
    if backend_obj is None:
        raise ValueError(f"No backend for '{ref_backend}'.")
    ref = model_registry.qualify_model(model)
    expected_line = model_probes.expected_model_line(db, model)
    started = time.monotonic()
    pool, reservation = budget.reserve_measurement(db, backend=ref_backend, model=slug, model_ref=ref)
    try:
        with tempfile.TemporaryDirectory(prefix="agimaestro-liveness-") as tmp:
            result = backend_obj.dispatch(
                DispatchRequest(
                    prompt=LIVENESS_PROMPT,
                    model_ref=ref,
                    cwd=Path(tmp),
                    read_only=True,
                    json_schema=LIVENESS_SCHEMA,
                    timeout_seconds=int(timeout_seconds),
                )
            )
        latency = round(time.monotonic() - started, 3)
        budget.record_measurement(
            db, pool=pool, model_ref=ref, result=result, duration_seconds=latency, reservation=reservation
        )
    finally:
        budget.release(reservation)
    return {
        "status": "",
        "backend": ref_backend,
        "model": ref,
        "model_slug": slug,
        "attestation_status": result.attestation.value,
        "observed_line": result.observed_line or "",
        "error": None,
        "input_tokens": int(result.input_tokens or 0),
        "output_tokens": int(result.output_tokens or 0),
        "thinking_tokens": int(result.thinking_tokens or 0),
        "total_tokens": int(result.total_tokens or 0),
        "latency_seconds": latency,
        "session_id": result.session_id,
        **_verdict(result, expected_line=expected_line, backend=ref_backend),
    }


def _verdict(result: Any, *, expected_line: str, backend: str) -> dict[str, Any]:
    """The status and the error of one dispatch: the identity verdict first, then the schema, then the call."""
    from agi_maestro import model_probes

    if result.status is not DispatchStatus.OK:
        return {"status": ERROR, "error": f"{result.status.value}: {result.error_message or ''}".strip()[:500]}
    verdict = model_probes.backend_verdict(result, expected_line, backend)
    if verdict is not None:
        status, detail = verdict
        return {"status": status, "error": f"{status}: {detail}"[:500]}
    answer = result.structured_output
    if answer is None:
        answer = model_probes.extract_json_object(result.text)
    if not answers_ok(answer):
        return {"status": SCHEMA_INVALID,
                "error": f"{SCHEMA_INVALID}: {NOT_THE_REQUESTED_JSON}: the answer is not the JSON "
                         f"{LIVENESS_PROMPT!r} it was asked for"[:500]}
    return {"status": PASSED, "error": None}


def identity_failure(entry: Mapping[str, Any]) -> bool:
    """Whether a liveness answer means "the backend did not prove which model answered"."""
    if str(entry.get("status") or "") in IDENTITY_FAILURES:
        return True
    text = str(entry.get("error") or "").upper()
    return any(marker in text for marker in IDENTITY_MARKERS)
