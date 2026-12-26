"""Verification through the backend-agnostic dispatcher, with context packs for backends without search.

Phase 2 step 5c, part 2 (ADR 0011 §7). With a discovery snapshot and a v2 routing table the verification worker
dispatches through ``Dispatcher``, so a finding found by agy can be verified by Vibe (and the other way round) with
the same pipeline, gates and records. A backend without read-only search tools receives a context pack instead of
being told to call an MCP tool. Fakes only: no CLI runs.
"""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.dispatch_bridge import (  # noqa: E402
    NO_MEASURED_TABLE_MESSAGE,
    NO_SNAPSHOT_MESSAGE,
    candidates_for_task,
    is_v2_table,
    primary_attested_model,
    quota_by_pool,
    record_attempt,
)
from agi_maestro.discovery import HostFacts, Snapshot, save_snapshot  # noqa: E402
from agi_maestro.dispatcher import Attempt, Candidate, DispatchTask  # noqa: E402
from agi_maestro.model_policy import ModelRoutingRequest, TaskType, route_model  # noqa: E402
from agi_maestro.model_registry import (  # noqa: E402
    RoutingTable,
    RoutingTier,
    current_host_app,
    get_active_routing_table,
)
from agi_maestro.verification import VerificationWorker, submit_verification_results  # noqa: E402
from test_verification_stuck_states import RUN, _one, _seed, _verdict  # noqa: E402

PRIMARY = "gemini-4-hydrogen-high"          # agy, family gemini, line gemini-4-hydrogen
VIBE_VERIFIER = "vibe:glm-5-3"              # vibe, family glm, line glm-5-3
AGY_VERIFIER = "agy:gemini-4-argon-medium"  # agy, family gemini, line gemini-4-argon
SESSION = "11111111-2222-4333-8444-555555555555"

# A v2 table: the CRITICAL tier offers a verifier of another family than the primary audit model.
VIBE_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high", VIBE_VERIFIER],
    "CRITICAL": [AGY_VERIFIER, VIBE_VERIFIER],
    "CATASTROPHIC": ["agy:gemini-4-argon-high", VIBE_VERIFIER],
}
# Every CRITICAL candidate is on the primary's own line: no independent verifier exists.
SAME_LINE_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high"],
    "CRITICAL": [AGY_VERIFIER, "agy:gemini-4-argon-high"],
    "CATASTROPHIC": ["agy:gemini-4-argon-high"],
}
SNAPSHOT_MODELS = [
    ("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-argon-medium", "gemini", "gemini-4-argon"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    (VIBE_VERIFIER, "glm", "glm-5-3"),
]


# --- fakes ------------------------------------------------------------------------------------------------------

class FakeBackend(Backend):
    """Scripted backend: records every request and answers with the next scripted result."""

    def __init__(
        self,
        name: str,
        results: list[DispatchResult] | None = None,
        *,
        read_only_search: bool,
        attestation: AttestationLevel,
        native_schema_output: bool = False,
    ) -> None:
        self.name = name
        self._caps = Capabilities(
            read_only_mode=True,
            native_schema_output=native_schema_output,
            read_only_search=read_only_search,
            attestation=attestation,
        )
        self._results = list(results or [])
        self.requests: list[DispatchRequest] = []

    @property
    def capabilities(self) -> Capabilities:
        return self._caps

    def discover(self) -> Discovery:
        return Discovery(backend=self.name, installed=True)

    def list_models(self) -> list[ModelInfo]:
        return []

    def read_quota(self) -> list[QuotaReading]:
        return []

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        self.requests.append(request)
        if not self._results:
            raise AssertionError(f"FakeBackend {self.name!r} has no scripted answer left.")
        return self._results.pop(0)


def _result(
    ref: str,
    *,
    status: DispatchStatus = DispatchStatus.OK,
    family: str = "glm",
    line: str = "glm-5-3",
    attestation: AttestationLevel = AttestationLevel.CLI_STREAM,
    payload: dict[str, Any] | None = None,
    error_message: str = "",
) -> DispatchResult:
    ok = status is DispatchStatus.OK
    return DispatchResult(
        status=status,
        requested_model=ref,
        observed_model=ref if ok else None,
        observed_family=family,
        observed_line=line,
        attestation=attestation,
        text=json.dumps(payload) if payload is not None else "",
        structured_output=payload,
        input_tokens=10 if ok else 0,
        output_tokens=20 if ok else 0,
        session_id=SESSION if ok else None,
        error_message=error_message,
    )


def _agy_backend(results: list[DispatchResult] | None = None) -> FakeBackend:
    return FakeBackend("agy", results, read_only_search=True,
                       attestation=AttestationLevel.RUNTIME_ATTESTED, native_schema_output=True)


def _vibe_backend(results: list[DispatchResult] | None = None) -> FakeBackend:
    return FakeBackend("vibe", results, read_only_search=False, attestation=AttestationLevel.CLI_STREAM)


# --- fixtures ---------------------------------------------------------------------------------------------------

def _seed_run(tmp_path: Path, *, primary_model: str = PRIMARY) -> Path:
    """A project, an audit run attested on ``primary_model``, one HIGH candidate and its queued verification."""
    db_path = _seed(tmp_path)
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET primary_model=?, primary_model_attestation='RUNTIME_ATTESTED' WHERE run_id=?",
            (primary_model, RUN),
        )
    return db_path


def _add_table(db_path: Path, assignments: dict[str, list[str]], *, engine: str | None = None) -> None:
    """Store one ACTIVE routing table; ``engine`` records the engine that built it in the table's evidence."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by) VALUES('RT-dispatcher', ?, 'ACTIVE', ?, ?, 't', 't', 'tester')""",
            (current_host_app(), json.dumps(assignments), json.dumps({"engine": engine} if engine else {})),
        )


def _add_snapshot(
    db_path: Path,
    models: list[tuple[str, str, str]],
    *,
    reserve: list[tuple[str, str, str]] | None = None,
    quota_pool: str | None = None,
    quota: list[tuple[str, QuotaReading]] | None = None,
) -> None:
    """Store one discovery snapshot of ``(ref, family, line)`` triples: ACTIVE, plus optional RESERVE models."""
    active = [ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line,
                        quota_pool=quota_pool)
              for ref, family, line in models]
    reserved = [ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line,
                          quota_pool=quota_pool)
                for ref, family, line in (reserve or [])]
    save_snapshot(db_path, Snapshot(
        taken_at="2026-11-27T00:00:00.000000Z",
        host=HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        models=active + reserved,
        quota=list(quota or []),
        eligibility=[EligibilityRow(ref=model.ref, state=Eligibility.ACTIVE) for model in active]
        + [EligibilityRow(ref=model.ref, state=Eligibility.RESERVE, reason=EligibilityReason.QUOTA_TOO_SMALL)
           for model in reserved],
    ))


def _worker(db_path: Path, backends: dict[str, Backend]) -> VerificationWorker:
    return VerificationWorker(db_path, backends=backends)


# --- end to end: the dispatcher picks the verifier ---------------------------------------------------------------

def test_verification_goes_to_the_other_family_with_a_context_pack(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    payload = {"verification_results": [_verdict("F-ST-1")]}
    agy = _agy_backend()
    vibe = _vibe_backend([_result(VIBE_VERIFIER, payload=payload)])

    res = _worker(db_path, {"agy": agy, "vibe": vibe}).process_one_job()

    assert res is not None and res["structured_submission"] == "SUBMITTED", res
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    # The family-independent candidate answered first: the agy candidate was never dispatched.
    assert agy.requests == []
    assert [request.model_ref for request in vibe.requests] == [VIBE_VERIFIER]

    prompt = vibe.requests[0].prompt
    assert "--- FILE: src/payment.py" in prompt
    assert "1| def charge(amount: int):" in prompt
    assert "--- MANIFEST" in prompt
    # The MCP context instruction is gone: a headless backend cannot call MCP.
    assert "agimaestro_get_verification_context" not in prompt
    assert "Call MCP tool" not in prompt

    row = _one(db_path, "SELECT verifier_model_id, verifier_model_source, verifier_attestation_status, "
                        "verifier_backend, verifier_family FROM audit_verification_runs")
    assert row == (VIBE_VERIFIER, "DISPATCHER", "CLI_STREAM", "vibe", "glm")
    assert _one(db_path, "SELECT model_independence_level FROM findings") == ("FAMILY",)
    assert _one(db_path, "SELECT independence_level FROM audit_verification_runs") == ("FAMILY",)


def test_quota_exhausted_falls_back_to_the_next_candidate(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    payload = {"verification_results": [_verdict("F-ST-1")]}
    vibe = _vibe_backend([_result(VIBE_VERIFIER, status=DispatchStatus.QUOTA_EXHAUSTED,
                                  error_message="rate limited")])
    agy = _agy_backend([_result(AGY_VERIFIER, family="gemini", line="gemini-4-argon",
                                attestation=AttestationLevel.RUNTIME_ATTESTED, payload=payload)])

    res = _worker(db_path, {"agy": agy, "vibe": vibe}).process_one_job()

    assert res is not None and res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert [request.model_ref for request in vibe.requests] == [VIBE_VERIFIER]
    assert [request.model_ref for request in agy.requests] == [AGY_VERIFIER]
    # agy can search the repository itself: no context pack.
    assert "--- FILE: src/payment.py" not in agy.requests[0].prompt
    row = _one(db_path, "SELECT verifier_model_id, verifier_attestation_status, verifier_backend, verifier_family "
                        "FROM audit_verification_runs")
    assert row == (AGY_VERIFIER, "RUNTIME_ATTESTED", "agy", "gemini")
    assert _one(db_path, "SELECT model_independence_level FROM findings") == ("LINE",)


def test_no_independent_candidate_fails_with_an_independence_message(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path, primary_model="gemini-4-argon-high")
    _add_table(db_path, SAME_LINE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    agy = _agy_backend()

    res = _worker(db_path, {"agy": agy}).process_one_job()

    assert res is not None and res["status"] == "FAILED", res
    assert res["error_code"] == "BLOCKED_ATTESTATION"
    assert "independence" in str(res["error_message"]).lower()
    assert agy.requests == []  # nothing was dispatched, so nothing was accepted
    assert _one(db_path, "SELECT status FROM verification_dispatch_queue") == ("FAILED",)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", RUN) == ("VERIFICATION_FAILED",)
    assert _one(db_path, "SELECT COUNT(*) FROM finding_verification_results") == (0,)


# --- dispatch_bridge --------------------------------------------------------------------------------------------

def _decision(db_path: Path, **overrides: Any) -> Any:
    request = ModelRoutingRequest(
        task_type=overrides.pop("task_type", TaskType.CRITICAL_VERIFICATION),
        severity=overrides.pop("severity", "HIGH"),
        evidence_gate_status=overrides.pop("evidence_gate_status", "PASSED"),
        **overrides,
    )
    return route_model(request, db_path=db_path)


def test_candidates_for_task_without_a_snapshot_is_the_selected_model(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    # The routed model comes from an explicit approved table (ADR 0011 §8): nothing is built in.
    _add_table(db_path, {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": ["agy:gemini-4-hydrogen-high"],
        "CRITICAL": [AGY_VERIFIER],
        "CATASTROPHIC": ["agy:gemini-4-argon-high"],
    })
    decision = _decision(db_path, task_type=TaskType.ROUTINE_VERIFICATION, severity="MEDIUM",
                         evidence_gate_status="UNCHECKED")

    candidates = candidates_for_task(db_path, decision)

    assert [candidate.ref for candidate in candidates] == ["agy:gemini-4-hydrogen-high"]
    assert candidates[0].eligibility is Eligibility.ACTIVE
    assert candidates[0].info.family == "gemini" and candidates[0].info.line == "gemini-4-hydrogen"


def test_candidates_for_task_ranks_the_tier_then_the_reserves(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS, reserve=[("vibe:deepseek-v4-pro", "deepseek", "deepseek-v4-pro")])

    candidates = candidates_for_task(db_path, _decision(db_path))

    assert [candidate.ref for candidate in candidates] == [AGY_VERIFIER, VIBE_VERIFIER, "vibe:deepseek-v4-pro"]
    assert [candidate.eligibility for candidate in candidates] == [
        Eligibility.ACTIVE, Eligibility.ACTIVE, Eligibility.RESERVE,
    ]
    assert candidates[1].info.family == "glm" and candidates[1].info.line == "glm-5-3"


def test_candidates_for_task_drops_a_model_the_snapshot_does_not_offer(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _add_table(db_path, VIBE_TABLE)
    # The snapshot knows the agy candidates only: the vibe candidate is not dispatchable.
    _add_snapshot(db_path, [model for model in SNAPSHOT_MODELS if model[0] != VIBE_VERIFIER])

    candidates = candidates_for_task(db_path, _decision(db_path))

    assert [candidate.ref for candidate in candidates] == [AGY_VERIFIER]


def test_quota_by_pool_keeps_the_lowest_reading() -> None:
    snapshot = Snapshot(
        taken_at="2026-11-27T00:00:00.000000Z",
        host=HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        quota=[
            ("agy", QuotaReading(pool="Gemini Models", percent_left=80.0)),
            ("agy", QuotaReading(pool="Gemini Models", percent_left=12.5)),
            ("vibe", QuotaReading.unknown("Mistral")),
        ],
    )

    readings = quota_by_pool(snapshot)

    assert readings["Gemini Models"].percent_left == 12.5
    assert readings["Mistral"].percent_left is None
    assert quota_by_pool(None) == {}


def test_record_attempt_writes_the_migration_4_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    candidate = Candidate(
        ref=VIBE_VERIFIER,
        info=ModelInfo(ref=VIBE_VERIFIER, provider_model_id="glm-5-3", family="glm", line="glm-5-3"),
        eligibility=Eligibility.ACTIVE,
    )
    task = DispatchTask(task_type=TaskType.ROUTINE_VERIFICATION, prompt="p", cwd=tmp_path, timeout_seconds=60)
    result = _result(VIBE_VERIFIER, payload={"verification_results": []})
    result = dataclasses.replace(result, cost_usd=0.25)
    attempt = Attempt(ref=VIBE_VERIFIER, status=DispatchStatus.OK, independence=None, duration_seconds=1.5)

    dispatch_id = record_attempt(db_path, task=task, candidate=candidate, result=result, attempt=attempt)

    row = _one(db_path, "SELECT backend, family, attestation_level, cost_usd, dispatch_status, requested_model, "
                        "observed_model, conversation_id, total_tokens FROM model_dispatches WHERE dispatch_id=?",
               dispatch_id)
    assert row == ("vibe", "glm", "CLI_STREAM", 0.25, "OK", VIBE_VERIFIER, VIBE_VERIFIER, SESSION, 30)


def test_record_attempt_records_a_skip_without_a_result(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    candidate = Candidate(
        ref=AGY_VERIFIER,
        info=ModelInfo(ref=AGY_VERIFIER, provider_model_id="gemini-4-argon-medium", family="gemini",
                       line="gemini-4-argon"),
        eligibility=Eligibility.ACTIVE,
    )
    task = DispatchTask(task_type=TaskType.ROUTINE_VERIFICATION, prompt="p", cwd=tmp_path, timeout_seconds=60)
    attempt = Attempt(ref=AGY_VERIFIER, status=None, skipped_reason="NOT_INDEPENDENT")

    dispatch_id = record_attempt(db_path, task=task, candidate=candidate, result=None, attempt=attempt)

    row = _one(db_path, "SELECT dispatch_status, fallback_reason, attestation_level, backend "
                        "FROM model_dispatches WHERE dispatch_id=?", dispatch_id)
    assert row == ("SKIPPED", "NOT_INDEPENDENT", None, "agy")


def test_primary_attested_model_reads_the_run_and_the_snapshot(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _add_snapshot(db_path, [(VIBE_VERIFIER, "glm", "glm-5-3")])

    model = primary_attested_model(db_path, {"primary_model": VIBE_VERIFIER,
                                             "primary_model_attestation": "CLI_STREAM"})
    assert model is not None
    assert (model.family, model.line, model.attestation) == ("glm", "glm-5-3", AttestationLevel.CLI_STREAM)

    # Without a snapshot entry the registry's slug prefix decides.
    model = primary_attested_model(db_path, {"primary_model": PRIMARY,
                                             "primary_model_attestation": "RUNTIME_ATTESTED"})
    assert model is not None and (model.family, model.line) == ("gemini", "gemini-4-hydrogen")

    # A missing model is nothing to be independent of; an unknown attestation level fails closed.
    assert primary_attested_model(db_path, {"primary_model": None}) is None
    model = primary_attested_model(db_path, {"primary_model": PRIMARY, "primary_model_attestation": "MAYBE"})
    assert model is not None and model.attestation is AttestationLevel.REQUESTED_ONLY


def test_allow_reserve_models_is_off_by_default_and_readable(tmp_path: Path) -> None:
    from agi_maestro.project_settings import get_settings, set_settings

    db_path = _seed_run(tmp_path)
    with connect(db_path) as conn:
        assert get_settings(conn, "p2")["allow_reserve_models"] is False
        assert set_settings(conn, "p2", allow_reserve_models=True)["allow_reserve_models"] is True
        assert get_settings(conn, "p2")["allow_reserve_models"] is True


# --- review fixes: the context pack never follows the output contract (HIGH 1) -----------------------------------

def _candidate(ref: str, family: str, line: str) -> Candidate:
    return Candidate(
        ref=ref,
        info=ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line),
        eligibility=Eligibility.ACTIVE,
    )


def _prompt_worker(tmp_path: Path) -> VerificationWorker:
    """A worker for the prompt helpers only: no database is read and no backend is dispatched."""
    return VerificationWorker(tmp_path / "database" / "agi-maestro.db", backends={})


def _repo_with_payment(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "payment.py").write_text(
        "def charge(amount: int):\n    if amount < 0:\n        return False\n    return True\n", encoding="utf-8"
    )
    return repo


def test_the_context_pack_is_inserted_before_the_output_contract(tmp_path: Path) -> None:
    repo = _repo_with_payment(tmp_path)
    contract = "REQUIRED RESULT CONTRACT (STRUCTURED OUTPUT - NO MCP TOOLS):\nJSON only.\n"
    prompt = f"PROTOCOL\n1. inspect using `read_file`.\n\nCANDIDATE CLAIMS:\n[]\n\n{contract}"
    claims = [{"affected_file": "src/payment.py", "line_start": 1, "line_end": 2}]

    out = _prompt_worker(tmp_path)._verification_prompt_for_candidate(
        prompt, _candidate(VIBE_VERIFIER, "glm", "glm-5-3"), claims, repo, {},
    )

    assert "--- FILE: src/payment.py" in out
    # The untrusted pack sits before the trusted contract, which still closes the prompt.
    assert out.index("=== END REPOSITORY CONTENT ===") < out.index(contract)
    assert out.endswith(contract)


def test_the_context_pack_is_inserted_before_the_submission_contract_too(tmp_path: Path) -> None:
    repo = _repo_with_payment(tmp_path)
    contract = "REQUIRED SUBMISSION CONTRACT:\nsubmit through the MCP tool.\n"
    prompt = f"PROTOCOL\n1. inspect using `read_file`.\n\nCANDIDATE CLAIMS:\n[]\n\n{contract}"
    claims = [{"affected_file": "src/payment.py", "line_start": 1, "line_end": 2}]

    out = _prompt_worker(tmp_path)._verification_prompt_for_candidate(
        prompt, _candidate(VIBE_VERIFIER, "glm", "glm-5-3"), claims, repo, {},
    )

    assert out.index("=== END REPOSITORY CONTENT ===") < out.index(contract)
    assert out.endswith(contract)


# --- review fixes: a backend without search is told read_file is unavailable (MEDIUM 1) --------------------------

def test_a_backend_without_search_is_told_read_file_is_unavailable(tmp_path: Path) -> None:
    repo = _repo_with_payment(tmp_path)
    prompt = "PROTOCOL\n1. inspect using `read_file`.\n\nREQUIRED SUBMISSION CONTRACT:\nsubmit.\n"
    claims = [{"affected_file": "src/payment.py", "line_start": 1, "line_end": 2}]

    out = _prompt_worker(tmp_path)._verification_prompt_for_candidate(
        prompt, _candidate(VIBE_VERIFIER, "glm", "glm-5-3"), claims, repo, {},
    )

    assert "`read_file` is unavailable here" in out
    assert out.index("`read_file` is unavailable here") < out.index("--- FILE: src/payment.py")


# --- review fixes: a missing or unparseable primary model fails closed (HIGH 2) ----------------------------------

@pytest.mark.parametrize("primary_model", [None, "", "not a model ref!"])
def test_a_run_without_a_usable_primary_model_fails_closed_before_dispatch(
    tmp_path: Path, primary_model: str | None
) -> None:
    db_path = _seed_run(tmp_path, primary_model=primary_model)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    agy = _agy_backend()
    vibe = _vibe_backend()

    res = _worker(db_path, {"agy": agy, "vibe": vibe}).process_one_job()

    assert res is not None and res["status"] == "FAILED", res
    assert res["error_code"] == "BLOCKED_ATTESTATION"
    assert "primary model" in str(res["error_message"])
    # Nothing was dispatched and nothing was recorded as an attempt.
    assert agy.requests == [] and vibe.requests == []
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == (0,)
    assert _one(db_path, "SELECT status FROM verification_dispatch_queue") == ("FAILED",)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", RUN) == ("VERIFICATION_FAILED",)


# --- review fixes: quota parking only when every candidate was quota-blocked (HIGH 3) ---------------------------

def test_every_candidate_skipped_for_low_quota_parks_the_job(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS, quota_pool="Mistral",
                  quota=[("vibe", QuotaReading(pool="Mistral", percent_left=1.0))])
    agy = _agy_backend()
    vibe = _vibe_backend()

    res = _worker(db_path, {"agy": agy, "vibe": vibe}).process_one_job()

    assert res is not None and res["status"] == "WAITING_PROVIDER_QUOTA", res
    assert res["error_code"] == "PROVIDER_QUOTA_EXHAUSTED"
    assert "quota" in str(res["error_message"]).lower()
    assert agy.requests == [] and vibe.requests == []
    # Parked without spending an attempt.
    assert _one(db_path, "SELECT status, attempt_count, last_error_code FROM verification_dispatch_queue") == (
        "RETRYABLE_FAILURE", 0, "PROVIDER_QUOTA_EXHAUSTED",
    )
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", RUN) == ("VERIFICATION_PENDING",)


def test_one_quota_refusal_among_other_failures_is_retried_not_parked(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = _vibe_backend([_result(VIBE_VERIFIER, status=DispatchStatus.UNAVAILABLE,
                                  error_message="connection reset")])
    agy = _agy_backend([_result(AGY_VERIFIER, status=DispatchStatus.QUOTA_EXHAUSTED,
                                error_message="rate limited")])

    res = _worker(db_path, {"agy": agy, "vibe": vibe}).process_one_job()

    assert res is not None and res["status"] == "RETRYABLE_FAILURE", res
    assert res["error_code"] == "QUOTA_EXHAUSTED"
    # The attempt was spent: the job is retried with backoff, not parked on quota.
    assert _one(db_path, "SELECT status, attempt_count, last_error_code FROM verification_dispatch_queue") == (
        "RETRYABLE_FAILURE", 1, "QUOTA_EXHAUSTED",
    )
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", RUN) == ("VERIFICATION_PENDING",)


# --- review fixes: a schema rejection keeps its validation errors (MEDIUM 2) ------------------------------------

def test_a_schema_rejection_records_the_validation_errors(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    # Mark the verifier as proven (not on trial, ADR 0024 §4) so SCHEMA_INVALID stops instead of falling through.
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO model_dispatches (
                dispatch_id, task_type, task_risk, requested_model, observed_model,
                routing_policy_version, dispatch_status, budget_kind
            ) VALUES ('proven-vibe', 'CRITICAL_VERIFICATION', 'NORMAL', ?, ?, 'v2', 'OK', 'verification')""",
            (VIBE_VERIFIER, VIBE_VERIFIER),
        )
    # The vibe backend cannot enforce a schema, so the dispatcher retries once and then rejects the answer.
    vibe = _vibe_backend([_result(VIBE_VERIFIER, payload={"nope": 1}),
                          _result(VIBE_VERIFIER, payload={"nope": 1})])

    res = _worker(db_path, {"agy": _agy_backend(), "vibe": vibe}).process_one_job()

    assert res is not None and res["status"] == "RETRYABLE_FAILURE", res
    assert res["error_code"] == "STRUCTURED_OUTPUT_INVALID"
    assert "missing required property 'verification_results'" in str(res["error_message"])
    row = _one(db_path, "SELECT error_message FROM model_dispatches WHERE dispatch_status='SCHEMA_INVALID'")
    assert "missing required property 'verification_results'" in str(row[0])


def test_record_attempt_falls_back_to_the_schema_errors(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    candidate = _candidate(VIBE_VERIFIER, "glm", "glm-5-3")
    task = DispatchTask(task_type=TaskType.ROUTINE_VERIFICATION, prompt="p", cwd=tmp_path, timeout_seconds=60)
    result = _result(VIBE_VERIFIER, status=DispatchStatus.SCHEMA_INVALID)
    attempt = Attempt(ref=VIBE_VERIFIER, status=DispatchStatus.SCHEMA_INVALID,
                      schema_errors=("$.verification_results: expected array",))

    dispatch_id = record_attempt(db_path, task=task, candidate=candidate, result=result, attempt=attempt)

    assert _one(db_path, "SELECT error_message FROM model_dispatches WHERE dispatch_id=?", dispatch_id) == (
        "$.verification_results: expected array",
    )


# --- review fixes: a single-candidate v2 table still uses the dispatcher (MEDIUM 3) -----------------------------

SINGLE_AGY_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high"],
    "CRITICAL": [AGY_VERIFIER],
    "CATASTROPHIC": ["agy:gemini-4-argon-high"],
}


def _table(assignments: dict[str, list[str]], *, engine: str = "") -> RoutingTable:
    return RoutingTable(
        host=current_host_app(), version="test", source="TEST",
        assignments={RoutingTier(tier): tuple(refs) for tier, refs in assignments.items()},
        engine=engine,
    )


def test_is_v2_table_recognises_the_engine_and_a_non_agy_candidate(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _add_table(db_path, SINGLE_AGY_TABLE, engine="v2")

    stored = get_active_routing_table(db_path=db_path)
    assert stored.engine == "v2"
    assert is_v2_table(stored) is True

    # One agy candidate per tier and no evidence: a phase 1 table, which is not a measured table.
    assert is_v2_table(_table(SINGLE_AGY_TABLE)) is False
    # A single vibe candidate is a v2 table whatever built it: only the v2 engine ranks another backend.
    assert is_v2_table(_table({tier: [VIBE_VERIFIER] for tier in SINGLE_AGY_TABLE})) is True


def test_a_single_candidate_v2_table_still_dispatches_through_the_dispatcher(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, SINGLE_AGY_TABLE, engine="v2")
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    payload = {"verification_results": [_verdict("F-ST-1")]}
    agy = _agy_backend([_result(AGY_VERIFIER, family="gemini", line="gemini-4-argon",
                                attestation=AttestationLevel.RUNTIME_ATTESTED, payload=payload)])
    worker = _worker(db_path, {"agy": agy})

    res = worker.process_one_job()

    assert res is not None and res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert [request.model_ref for request in agy.requests] == [AGY_VERIFIER]
    assert _one(db_path, "SELECT verifier_model_source, verifier_backend FROM audit_verification_runs") == (
        "DISPATCHER", "agy",
    )


# --- review fixes: the context pack reads each path once and skips binary/long files (LOW 1) --------------------

def test_context_pack_slices_reads_each_path_once_and_skips_binary_and_long_files(tmp_path: Path) -> None:
    from agi_maestro.verification import _context_pack_slices, _is_short_text_file

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "payment.py").write_text("line\n" * 10, encoding="utf-8")
    (repo / "src" / "blob.bin").write_bytes(b"\x00\x01\x02")
    (repo / "src" / "long.py").write_text("x\n" * 500, encoding="utf-8")
    claims = [
        {"affected_file": "src/payment.py", "line_start": 1, "line_end": 2},
        {"affected_file": "src/payment.py", "line_start": 5, "line_end": 6},
        {"affected_file": "src/blob.bin", "line_start": 1, "line_end": 1},
        {"affected_file": "src/long.py", "line_start": 1, "line_end": 2},
    ]

    slices = _context_pack_slices(repo, claims)

    # One whole-file slice for the file two claims cite, and none for the binary or the long file.
    assert [s.path for s in slices if s.start is None] == ["src/payment.py"]
    assert [s.path for s in slices if s.start is not None] == [
        "src/payment.py", "src/payment.py", "src/blob.bin", "src/long.py",
    ]
    assert _is_short_text_file(repo / "src" / "payment.py") is True
    assert _is_short_text_file(repo / "src" / "long.py") is False
    assert _is_short_text_file(repo / "src" / "blob.bin") is False


# --- review fixes: the dispatcher's invocation mechanism survives the submission (LOW 2) ------------------------

def test_the_dispatcher_invocation_mechanism_survives_the_submission(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    payload = {"verification_results": [_verdict("F-ST-1")]}
    vibe = _vibe_backend([_result(VIBE_VERIFIER, payload=payload)])

    res = _worker(db_path, {"agy": _agy_backend(), "vibe": vibe}).process_one_job()

    assert res is not None and res["structured_submission"] == "SUBMITTED", res
    assert _one(db_path, "SELECT invocation_mechanism FROM audit_verification_runs") == ("dispatcher",)


# --- review fixes: a dispatcher-attested model is immutable (HIGH 4) --------------------------------------------

def _submittable_run(db_path: Path) -> str:
    """The seeded verification run, with its audit run in the state a dispatch leaves it (submission is allowed)."""
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET status='VERIFICATION_DISPATCHING' WHERE run_id=?", (RUN,))
    return _one(db_path, "SELECT verification_run_id FROM audit_verification_runs")[0]


def test_a_dispatcher_attested_model_cannot_be_overwritten_by_the_caller(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    vrun_id = _submittable_run(db_path)
    with connect(db_path) as conn:
        conn.execute(
            """UPDATE audit_verification_runs
               SET verifier_model_id=?, verifier_model_source='DISPATCHER', verifier_attestation_status='CLI_STREAM'
               WHERE verification_run_id=?""",
            (VIBE_VERIFIER, vrun_id),
        )

    submit_verification_results(
        db_path, audit_run_id=RUN, verification_run_id=vrun_id, verifier_conversation_id=SESSION,
        verifier_metadata={"verifier_model_id": "vibe:evil-model"}, verification_results=[_verdict("F-ST-1")],
    )

    assert _one(db_path, "SELECT verifier_model_id, verifier_model_source, verifier_attestation_status "
                         "FROM audit_verification_runs") == (VIBE_VERIFIER, "DISPATCHER", "CLI_STREAM")


def test_a_caller_claimed_model_is_still_recorded_as_unverified(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    vrun_id = _submittable_run(db_path)

    submit_verification_results(
        db_path, audit_run_id=RUN, verification_run_id=vrun_id, verifier_conversation_id=SESSION,
        verifier_metadata={"verifier_model_id": VIBE_VERIFIER}, verification_results=[_verdict("F-ST-1")],
    )

    assert _one(db_path, "SELECT verifier_model_id, verifier_model_source FROM audit_verification_runs") == (
        VIBE_VERIFIER, "CALLER_CLAIMED_UNVERIFIED",
    )


# --- review fixes: the reserve-model setting has a terminal CLI flag -------------------------------------------

def test_project_settings_cli_sets_allow_reserve_models(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins

    from agi_maestro import cli
    from agi_maestro.project_settings import get_settings

    db_path = _seed_run(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    # cli.main() pins the routing store for the process; keep this test's temporary database out of that global.
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "project-settings", "set", "--project", "p2",
                                      "--allow-reserve-models", "true"])

    # A terminal decision like the other project settings: refused without a TTY.
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 3
    with connect(db_path) as conn:
        assert get_settings(conn, "p2")["allow_reserve_models"] is False

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "y")
    cli.main()
    with connect(db_path) as conn:
        assert get_settings(conn, "p2")["allow_reserve_models"] is True

    monkeypatch.setattr(sys, "argv", ["cli.py", "project-settings", "set", "--project", "p2",
                                      "--allow-reserve-models", "false"])
    cli.main()
    with connect(db_path) as conn:
        assert get_settings(conn, "p2")["allow_reserve_models"] is False


# --- no snapshot / no measured table: the job is kept for a human (ADR 0011 §8) ---------------------------------

# The only verifier candidate is a Vibe model, so a worker without the vibe backend has nothing to dispatch.
VIBE_ONLY_VERIFIER_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high"],
    "CRITICAL": [VIBE_VERIFIER],
    "CATASTROPHIC": [VIBE_VERIFIER],
}


def _assert_blocked_with_manual_prompt(db_path: Path, res: dict[str, Any], error_code: str) -> None:
    """The job is BLOCKED_CONFIGURATION with the manual prompt, and nothing was dispatched."""
    assert res is not None and res["status"] == "BLOCKED_CONFIGURATION", res
    assert res["error_code"] == error_code
    prompt_path = Path(res["manual_prompt_path"])
    assert prompt_path.is_file()
    assert "audit/verifier-protocol.md" in prompt_path.read_text(encoding="utf-8")
    assert _one(db_path, "SELECT status, last_error_code FROM verification_dispatch_queue") == (
        "BLOCKED_CONFIGURATION", error_code,
    )
    assert _one(db_path, "SELECT status, error_code FROM audit_verification_runs") == ("BLOCKED", error_code)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", RUN) == ("VERIFICATION_BLOCKED",)
    assert _one(db_path, "SELECT COUNT(*) FROM audit_events "
                         "WHERE event_type='VERIFICATION_MANUAL_PROMPT_REQUIRED'") == (1,)


def test_without_a_discovery_snapshot_the_job_is_blocked_with_the_manual_prompt(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)  # a v2 table alone is not enough: the snapshot decides the families
    agy = _agy_backend()
    vibe = _vibe_backend()

    res = _worker(db_path, {"agy": agy, "vibe": vibe}).process_one_job()

    _assert_blocked_with_manual_prompt(db_path, res, "DISPATCHER_UNAVAILABLE")
    assert NO_SNAPSHOT_MESSAGE in str(res["error_message"])
    assert agy.requests == [] and vibe.requests == []
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == (0,)


def test_the_manual_prompt_never_goes_into_the_audited_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repository the operating system protects (Controlled Folder Access on Documents) refuses a new directory;
    the prompt goes to the data directory, so the verification is not lost to a worker exception."""
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_TABLE)
    repo = Path(_one(db_path, "SELECT repo_path FROM projects")[0]).resolve()
    real_mkdir = Path.mkdir

    def guarded_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        if self.resolve() == repo or repo in self.resolve().parents:
            raise FileNotFoundError(2, "The system cannot find the file specified", str(self))
        real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", guarded_mkdir)

    res = _worker(db_path, {"agy": _agy_backend(), "vibe": _vibe_backend()}).process_one_job()

    _assert_blocked_with_manual_prompt(db_path, res, "DISPATCHER_UNAVAILABLE")
    prompt_path = Path(res["manual_prompt_path"]).resolve()
    assert repo not in prompt_path.parents
    assert prompt_path.parent.parent.name == "reports"
    assert not (repo / ".agimaestro").exists()


def test_without_a_v2_table_the_job_is_blocked_with_the_manual_prompt(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, SINGLE_AGY_TABLE)  # one agy candidate per tier and no engine evidence: a phase 1 table
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    agy = _agy_backend()

    res = _worker(db_path, {"agy": agy}).process_one_job()

    _assert_blocked_with_manual_prompt(db_path, res, "DISPATCHER_UNAVAILABLE")
    assert NO_MEASURED_TABLE_MESSAGE in str(res["error_message"])
    assert agy.requests == []
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == (0,)


def test_an_invalid_active_table_blocks_the_job_with_the_table_message(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by) VALUES('RT-broken', ?, 'ACTIVE', ?, '{}', 't', 't', 'tester')""",
            (current_host_app(), "{not json"),
        )
        conn.commit()
    agy = _agy_backend()

    res = _worker(db_path, {"agy": agy}).process_one_job()

    _assert_blocked_with_manual_prompt(db_path, res, "DISPATCHER_UNAVAILABLE")
    # The table's own message is part of the error: an invalid table is never silently ignored.
    assert "RT-broken" in str(res["error_message"]) and "malformed" in str(res["error_message"])
    assert agy.requests == []


def test_no_dispatchable_candidate_writes_the_manual_prompt_and_blocks_the_job(tmp_path: Path) -> None:
    db_path = _seed_run(tmp_path)
    _add_table(db_path, VIBE_ONLY_VERIFIER_TABLE, engine="v2")
    _add_snapshot(db_path, SNAPSHOT_MODELS)
    agy = _agy_backend()  # the vibe backend is not registered, so the only candidate cannot be dispatched

    res = _worker(db_path, {"agy": agy}).process_one_job()

    _assert_blocked_with_manual_prompt(db_path, res, "NO_CANDIDATE")
    assert "No candidate could be dispatched" in str(res["error_message"])
    assert agy.requests == []
    assert _one(db_path, "SELECT dispatch_status, fallback_reason FROM model_dispatches WHERE requested_model=?",
                VIBE_VERIFIER) == ("SKIPPED", "BACKEND_MISSING")


# --- the claude candidate of ENTRY and STANDARD is the quota spillover (ADR 0023 §1) ----------------------------

SPILLOVER_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium", "claude:opus"],
    "STANDARD": ["agy:gemini-4-hydrogen-high", "claude:opus", VIBE_VERIFIER],
    "CRITICAL": ["claude:opus", AGY_VERIFIER],
    "CATASTROPHIC": ["claude:opus", "agy:gemini-4-argon-high"],
}
SPILLOVER_MODELS = [
    ("agy:gemini-4-hydrogen-medium", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    ("claude:opus", "claude", "opus"),
    (VIBE_VERIFIER, "glm", "glm-5-3"),
]


def _add_family_table(db_path: Path, assignments: dict[str, list[str]],
                      families: dict[str, str]) -> None:
    """Store one ACTIVE table whose evidence records each candidate's family (a Vibe alias and claude need it)."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by) VALUES('RT-spillover', ?, 'ACTIVE', ?, ?, 't', 't', 'tester')""",
            (current_host_app(), json.dumps(assignments),
             json.dumps({"engine": "v2", "candidates": {ref: {"family": family}
                                                       for ref, family in families.items()}})),
        )


def test_the_claude_candidate_is_a_spillover_in_the_entry_and_standard_tiers(tmp_path: Path) -> None:
    """The dispatcher is told which candidate waits for quota, so a name is never checked in the dispatcher.

    ENTRY and STANDARD mark it; CRITICAL and CATASTROPHIC rank it like every other candidate, so it may run first.
    """
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _add_family_table(db_path, SPILLOVER_TABLE,
                      {ref: family for ref, family, _line in SPILLOVER_MODELS})
    _add_snapshot(db_path, SPILLOVER_MODELS)

    standard = candidates_for_task(db_path, _decision(db_path, task_type=TaskType.PRIMARY_AUDIT))
    by_ref = {candidate.ref: candidate for candidate in standard}
    assert standard[0].ref == "agy:gemini-4-hydrogen-high"
    assert by_ref["claude:opus"].spillover is True
    assert by_ref["agy:gemini-4-hydrogen-high"].spillover is False

    entry = candidates_for_task(db_path, _decision(db_path, task_type=TaskType.FINDING_CLASSIFICATION,
                                                  severity="LOW", evidence_gate_status="UNCHECKED"))
    entry_by_ref = {candidate.ref: candidate for candidate in entry}
    assert entry_by_ref["claude:opus"].spillover is True

    critical = candidates_for_task(db_path, _decision(db_path))
    critical_by_ref = {candidate.ref: candidate for candidate in critical}
    assert critical_by_ref["claude:opus"].spillover is False
