"""ADR 0016 §2, part 2: a liveness check that costs a few hundred tokens instead of a probe.

The post-update check (``model_check``) needs to know whether a model can still be called after a CLI update. A probe
sends the whole fixture repository and asks for findings - 10-30k tokens per model - so the check uses this instead:
the prompt ``Answer with the JSON {"ok": true}``, a JSON schema, no repository context, a short timeout, through the
normal backend dispatch so the runtime attestation still runs.

Every test builds a throw-away database and a fake backend: no test starts an agent CLI, the Engine, Docker or the
network, and no test sleeps.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import budget, model_liveness, model_probes, quota_reserve  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
)
from agi_maestro.db import initialize  # noqa: E402

MODEL = "agy:gemini-4-hydrogen-high"


# --- fakes -----------------------------------------------------------------------------------------------------------

class FakeBackend:
    """A backend that answers with one canned ``DispatchResult`` and records the request it received."""

    name = "agy"

    def __init__(self, **spec: Any) -> None:
        self.spec = spec
        self.requests: list[DispatchRequest] = []

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        self.requests.append(request)
        spec = self.spec
        return DispatchResult(
            status=spec.get("status", DispatchStatus.OK),
            requested_model=request.model_ref,
            observed_model=spec.get("observed_model", request.model_ref),
            observed_line=spec.get("observed_line", request.model_ref),
            observed_family=spec.get("observed_family", "gemini"),
            text=spec.get("text", ""),
            structured_output=spec.get("structured"),
            attestation=spec.get("attestation", AttestationLevel.RUNTIME_ATTESTED),
            session_id=spec.get("session_id"),
            error_message=spec.get("error_message", ""),
            input_tokens=spec.get("input_tokens", 120),
            output_tokens=spec.get("output_tokens", 8),
            thinking_tokens=spec.get("thinking_tokens", 0),
        )


def _db(tmp_path: Path) -> Path:
    """A throw-away database with the current schema."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


# --- the answer ------------------------------------------------------------------------------------------------------

def test_a_json_ok_answer_that_attests_the_model_passes(tmp_path: Path) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True})

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.PASSED
    assert answer["error"] is None
    assert answer["attestation_status"] == AttestationLevel.RUNTIME_ATTESTED.value
    # The tokens the call reported are part of the answer, so a check can say what it spent.
    assert (answer["input_tokens"], answer["output_tokens"], answer["total_tokens"]) == (120, 8, 128)
    assert answer["latency_seconds"] >= 0.0


def test_a_json_answer_in_the_text_counts_too(tmp_path: Path) -> None:
    """A CLI without native schema output answers as text: the object is read out of it, as a probe reads it."""
    db = _db(tmp_path)
    backend = FakeBackend(text='Sure: {"ok": true}')

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.PASSED


def test_the_prompt_is_tiny_read_only_and_outside_the_repository(tmp_path: Path) -> None:
    """The whole point: no repository context, a read-only request, a JSON schema and a short deadline."""
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True})

    model_liveness.run_liveness(db, MODEL, backend=backend, timeout_seconds=7)

    request = backend.requests[0]
    assert request.prompt == model_liveness.LIVENESS_PROMPT
    assert request.json_schema == model_liveness.LIVENESS_SCHEMA
    assert request.read_only is True
    assert request.timeout_seconds == 7
    assert request.model_ref == MODEL
    # No repository context: the call runs in a throw-away directory, never in the project.
    assert request.cwd != Path.cwd()
    assert not request.cwd.exists()  # the temporary directory is gone once the call returned
    # A few hundred tokens at most, versus the suite's whole fixture repository.
    assert len(request.prompt) < 100


def test_an_answer_that_is_not_the_json_fails_the_schema(tmp_path: Path) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(text="yes")

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.SCHEMA_INVALID
    assert "ok" in answer["error"]
    assert model_liveness.identity_failure(answer) is False


def test_an_object_without_a_true_ok_fails_the_schema(tmp_path: Path) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": False})

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.SCHEMA_INVALID


# --- identity --------------------------------------------------------------------------------------------------------

def test_a_substituted_model_is_an_attestation_failure_that_names_it(tmp_path: Path) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True}, observed_line="agy:gemini-4-neon-high", observed_family="gemini")

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.ATTESTATION_FAILED
    assert "MODEL_SUBSTITUTED" in answer["error"]
    assert model_liveness.identity_failure(answer) is True
    # The probe module reads the same shape, so the alert and the check agree about a substitution.
    assert model_probes.substituted(answer) is True


def test_an_unattested_answer_is_an_attestation_failure(tmp_path: Path) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True}, attestation=AttestationLevel.REQUESTED_ONLY)

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.ATTESTATION_FAILED
    assert "REQUESTED_ONLY" in answer["error"]
    assert model_liveness.identity_failure(answer) is True


def test_a_family_the_hard_policy_denies_is_an_attestation_failure(tmp_path: Path) -> None:
    """agy may not run a glm model: the backend reporting that family does not prove the requested model."""
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True}, observed_line="agy:gemini-4-hydrogen-high", observed_family="glm")

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.ATTESTATION_FAILED
    assert "hard policy" in answer["error"]


# --- the call itself -------------------------------------------------------------------------------------------------

def test_a_failed_call_is_an_error_and_never_a_verdict(tmp_path: Path) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(status=DispatchStatus.TIMEOUT, error_message="the CLI did not answer in 60 s")

    answer = model_liveness.run_liveness(db, MODEL, backend=backend)

    assert answer["status"] == model_liveness.ERROR
    assert answer["error"].startswith("TIMEOUT")
    assert model_liveness.identity_failure(answer) is False


def test_a_model_the_hard_policy_denies_is_refused_before_the_call(tmp_path: Path) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True})

    with pytest.raises(ValueError, match="may not be checked"):
        model_liveness.run_liveness(db, "agy:deepseek-v4-flash", backend=backend)
    assert backend.requests == []


def test_a_pool_below_its_reserve_postpones_the_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True})

    def postponed(*_args: Any, **_kwargs: Any) -> Any:
        raise quota_reserve.ReservePostponed("QUOTA_RESERVED (Gemini Models 10.0% <= 20.0% reserved)")

    monkeypatch.setattr(budget, "reserve_measurement", postponed)

    with pytest.raises(quota_reserve.ReservePostponed):
        model_liveness.run_liveness(db, MODEL, backend=backend)
    assert backend.requests == []  # nothing was spent


def test_a_budget_refusal_reaches_the_caller(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True})

    def exhausted(*_args: Any, **_kwargs: Any) -> Any:
        raise budget.BudgetExhausted("the per-job budget is spent", command="agimaestro models check")

    monkeypatch.setattr(budget, "reserve_measurement", exhausted)

    with pytest.raises(budget.BudgetExhausted):
        model_liveness.run_liveness(db, MODEL, backend=backend)
    assert backend.requests == []


def test_the_call_is_recorded_as_a_measurement_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A liveness call spends quota, so the budget counts it exactly as a probe's call is counted."""
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True})
    recorded: list[dict[str, Any]] = []

    monkeypatch.setattr(budget, "reserve_measurement", lambda *_a, **k: ("Mistral API", object()))

    def record(db_path: Any, **kwargs: Any) -> None:
        recorded.append({"db_path": db_path, **kwargs})

    monkeypatch.setattr(budget, "record_measurement", record)
    monkeypatch.setattr(budget, "release", lambda reservation: recorded.append({"released": reservation}))

    model_liveness.run_liveness(db, MODEL, backend=backend)

    assert recorded[0]["model_ref"] == MODEL
    assert recorded[0]["pool"] == "Mistral API"
    assert recorded[1]["released"] is not None  # the reservation is always released


def test_a_written_probe_verdict_is_never_touched(tmp_path: Path) -> None:
    """A liveness call is not a verdict: it writes no probe row, so the gate reads what it read before."""
    db = _db(tmp_path)
    backend = FakeBackend(structured={"ok": True})

    model_liveness.run_liveness(db, MODEL, backend=backend)

    from agi_maestro.db import connect

    with connect(db) as conn:
        rows = conn.execute("SELECT COUNT(*) FROM model_probe_runs").fetchone()[0]
    assert rows == 0


def test_the_liveness_timeout_grows_with_the_effort() -> None:
    """A high effort thinks before it answers even `{"ok": true}`: its timeout is longer (2026-12-21, neon-xhigh)."""
    from agi_maestro import model_liveness

    assert model_liveness.timeout_for("agy:gemini-4-neon-medium") == 90
    assert model_liveness.timeout_for("agy:gemini-4-neon-high") == 150
    assert model_liveness.timeout_for("agy:gemini-4-neon-xhigh") == 300
    assert model_liveness.timeout_for("vibe:glm-5-3") == model_liveness.DEFAULT_LIVENESS_TIMEOUT_SECONDS
