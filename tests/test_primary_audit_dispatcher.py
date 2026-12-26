"""The primary audit through the backend-agnostic dispatcher (ADR 0011 §7/§8).

Every primary audit dispatches every pass (the single pass and every lens pass) through ``Dispatcher``, so a STANDARD
tier that starts with a Vibe model works. Without a discovery snapshot or an active v2 routing table the run fails
before any model call and never falls back to the agy adapter. Fakes only: ``conftest`` sets
``AGI_MAESTRO_SKIP_BACKENDS=1``, so the backends are injected and no CLI runs.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli  # noqa: E402
from agi_maestro import discovery  # noqa: E402
from agi_maestro import primary_lenses  # noqa: E402
from agi_maestro.agy_adapter import PRIMARY_AUDIT_TIMEOUT_SECONDS  # noqa: E402
from agi_maestro.backends.base import AttestationLevel, DispatchStatus  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.dispatch_bridge import (  # noqa: E402
    NO_MEASURED_TABLE_MESSAGE,
    NO_SNAPSHOT_MESSAGE,
    DispatcherUnavailable,
)
from agi_maestro.model_registry import current_host_app  # noqa: E402
from agi_maestro.verification import VerificationWorker  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    DEFAULT_SESSION,
    PromptBackend,
    add_routing_table,
    add_snapshot,
    agy_backend,
    make_result,
    vibe_backend,
)
from test_model_router_phase2 import _seed_db  # noqa: E402
from test_structured_delivery import FINDING  # noqa: E402
from test_verification_stuck_states import _verdict  # noqa: E402

PRIMARY_VIBE = "vibe:deepseek-v4-flash-max"     # vibe, family deepseek, line deepseek-v4-flash-max
AGY_STANDARD = "agy:gemini-4-hydrogen-high"     # agy, family gemini, line gemini-4-hydrogen
AGY_VERIFIER = "agy:gemini-4-argon-medium"      # agy, family gemini, line gemini-4-argon
GLM_VERIFIER = "vibe:glm-5-3"                   # vibe, family glm, line glm-5-3
SESSION = "11111111-2222-4333-8444-555555555555"

# A v2 table whose STANDARD tier starts with a Vibe model: the removed phase 1 adapter path could not dispatch it.
V2_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": [PRIMARY_VIBE, AGY_STANDARD],
    "CRITICAL": [AGY_VERIFIER, GLM_VERIFIER],
    "CATASTROPHIC": ["agy:gemini-4-argon-high", GLM_VERIFIER],
}
# One agy candidate per tier and no engine evidence: a phase 1 table, which is not a measured table.
V1_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": [AGY_STANDARD],
    "CRITICAL": [AGY_VERIFIER],
    "CATASTROPHIC": ["agy:gemini-4-argon-high"],
}
# The only STANDARD candidate is the Vibe model, so a run that cannot use it has nothing left.
VIBE_ONLY_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": [PRIMARY_VIBE],
    "CRITICAL": [AGY_VERIFIER],
    "CATASTROPHIC": ["agy:gemini-4-argon-high"],
}
SNAPSHOT_MODELS = [
    (PRIMARY_VIBE, "deepseek", "deepseek-v4-flash-max"),
    (AGY_STANDARD, "gemini", "gemini-4-hydrogen"),
    (AGY_VERIFIER, "gemini", "gemini-4-argon"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    (GLM_VERIFIER, "glm", "glm-5-3"),
]


# --- fixtures ---------------------------------------------------------------------------------------------------

def _cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project with a git repository and a completed run, wired to the CLI's module globals."""
    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    return db_path


def _one(db_path: Path, sql: str, *args: Any) -> Any:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql, args).fetchone()
    finally:
        conn.close()


def _run_row(db_path: Path) -> Any:
    """The run the dispatch created (the seeded RUN-OLD is not it), as a row addressable by column name."""
    with connect(db_path) as conn:
        return conn.execute(
            "SELECT primary_model, primary_model_attestation, agent_conversation_id, status, error "
            "FROM audit_runs WHERE run_id != 'RUN-OLD'"
        ).fetchone()


def _events(db_path: Path, kind: str) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [json.loads(row[0] or "{}") for row in conn.execute(
            "SELECT details FROM audit_events WHERE event_type=? ORDER BY event_id", (kind,))]


def _past_dispatches(db_path: Path, ref: str, statuses: list[str]) -> None:
    """Record real work of one model, oldest first: what ``model_outcomes`` reads (ADR 0024 §4).

    ``budget_kind='audit'`` is a counted kind, and the timestamps are now, so the rows are inside the 30-day window the
    sliding one reads.
    """
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    with connect(db_path) as conn:
        for index, status in enumerate(statuses):
            conn.execute(
                "INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model, "
                "routing_policy_version, dispatch_status, budget_kind, created_at) "
                "VALUES(?, 'PRIMARY_AUDIT', 'NORMAL', ?, 'v2', ?, 'audit', ?)",
                (f"D-PAST-{index}-{ref}", ref, status,
                 (now - timedelta(minutes=10 - index)).strftime("%Y-%m-%d %H:%M:%S")),
            )
        conn.commit()


def _snapshot_with_backends(db_path: Path) -> None:
    """A fresh snapshot of the two CLIs, with backend rows: the eligibility recompute needs them.

    ``dispatch_fakes.add_snapshot`` stores models and rows alone, and ``eligibility.evaluate`` drops every model whose
    backend discovery did not report — the proposal recomputes the table, so this snapshot carries the ``discoveries``
    too. It is taken now, so the preflight does not try to collect again.
    """
    from datetime import datetime, timezone

    from agi_maestro.backends.base import Discovery, Eligibility, EligibilityRow, ModelInfo

    models = [ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line)
              for ref, family, line in SNAPSHOT_MODELS]
    discovery.save_snapshot(db_path, discovery.Snapshot(
        taken_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        discoveries=[Discovery(backend="vibe", installed=True, logged_in=True),
                     Discovery(backend="agy", installed=True, logged_in=True)],
        models=models,
        eligibility=[EligibilityRow(ref=model.ref, state=Eligibility.ACTIVE) for model in models],
    ))


def test_a_candidate_that_just_broke_is_demoted_right_after_the_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A broken #1 is moved last at once, without the advisor (ADR 0024 §4).

    The tier is ``[PRIMARY_VIBE, AGY_STANDARD]`` and the Vibe model is first. It has one success, so it is no longer on
    trial and the dispatcher stops on its failure instead of falling back — every later pass hit the broken model until
    the six-hourly check, or for a week when no advisor was set. The dispatch's own failure now rebuilds the table
    through the normal proposal path, after the attempt's row is recorded, so the next pass starts with the broken
    model last.
    """
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    _snapshot_with_backends(db_path)
    # One success (not on trial) and two failures: the next counted failure is the third of the last five.
    _past_dispatches(db_path, PRIMARY_VIBE, ["OK", "FAILED", "FAILED"])
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     status=DispatchStatus.FAILED, error_message="the CLI exited 1")])
    agy = agy_backend()
    try:
        cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})
    except RuntimeError:
        pass  # the pass fails on the broken candidate: that is the situation, not the result

    # It broke with this failure, so the reaction ran: one new version, and the broken model is last in its tier.
    with connect(db_path) as conn:
        stored = [dict(row) for row in conn.execute(
            "SELECT version_id, status, assignments_json FROM routing_table_versions ORDER BY rowid"
        ).fetchall()]
    proposed = [row for row in stored if row["version_id"] != "RT-test-v2"]
    assert proposed, "no proposal was made for the model that just broke"
    assignments = json.loads(proposed[-1]["assignments_json"])
    # The table really moved: the candidate that just broke is behind every candidate that did not.
    assert assignments["STANDARD"][-1] == PRIMARY_VIBE
    assert assignments["STANDARD"] != V2_TABLE["STANDARD"]
    # The agy candidate was never asked: the walk stopped at the failure, exactly as before.
    assert agy.requests == []


# --- the dispatcher path ----------------------------------------------------------------------------------------

def test_the_primary_audit_dispatches_to_the_vibe_model(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     payload={"findings": [FINDING]})])
    agy = agy_backend()

    out = cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert out is not None and out["candidate_count"] == 1, out
    # The family-independent candidate answered first: the agy candidate was never dispatched.
    assert agy.requests == []
    assert [request.model_ref for request in vibe.requests] == [PRIMARY_VIBE]

    request = vibe.requests[0]
    assert request.read_only is True
    assert request.json_schema is not None
    assert request.timeout_seconds == PRIMARY_AUDIT_TIMEOUT_SECONDS
    # The precomputed manifest travels in the prompt; Vibe's read-only mode has read_file, so no context pack.
    assert "=== PRECOMPUTED REPOSITORY FILE MANIFEST ===" in request.prompt
    assert "- relative_path: src/payment.py" in request.prompt
    assert "RESULT CONTRACT (STRUCTURED OUTPUT - NO MCP TOOLS)" in request.prompt
    assert "REPOSITORY CONTEXT PROVIDED BY THE CONTROL PLANE" not in request.prompt

    row = _run_row(db_path)
    assert row["primary_model"] == PRIMARY_VIBE
    assert row["primary_model_attestation"] == "CLI_STREAM"
    assert row["agent_conversation_id"] == DEFAULT_SESSION
    assert row["status"] in ("VERIFICATION_PENDING", "READY_FOR_REVIEW")
    # The attempt is recorded with the backend, family and attestation level the dispatcher saw.
    assert _one(db_path, "SELECT backend, family, attestation_level, dispatch_status FROM model_dispatches "
                         "WHERE requested_model=?", PRIMARY_VIBE) == ("vibe", "deepseek", "CLI_STREAM", "OK")


def test_quota_exhausted_falls_back_to_the_agy_candidate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     status=DispatchStatus.QUOTA_EXHAUSTED, error_message="rate limited")])
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   attestation=AttestationLevel.RUNTIME_ATTESTED,
                                   payload={"findings": [FINDING]})])

    cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert [request.model_ref for request in vibe.requests] == [PRIMARY_VIBE]
    assert [request.model_ref for request in agy.requests] == [AGY_STANDARD]
    row = _run_row(db_path)
    assert row["primary_model"] == AGY_STANDARD
    assert row["primary_model_attestation"] == "RUNTIME_ATTESTED"


def test_every_candidate_quota_blocked_parks_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     status=DispatchStatus.QUOTA_EXHAUSTED, error_message="rate limited")])
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota")])

    with pytest.raises(cli.ProviderQuotaExhausted) as exc:
        cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert "provider quota" in str(exc.value).lower()
    row = _run_row(db_path)
    assert row["status"] == "FAILED"
    # ProviderQuotaExhausted prefixes its message, and that prefix is what keeps the run out of the retry limit.
    assert str(row["error"]).startswith("PROVIDER_QUOTA_EXHAUSTED: Every candidate was blocked by provider quota")
    assert _one(db_path, "SELECT COUNT(*) FROM audit_events WHERE event_type='DISPATCH_WAITING_PROVIDER_QUOTA'") == (1,)


def test_authentication_and_policy_failures_are_pass_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     status=DispatchStatus.AUTH_REQUIRED, error_message="not signed in")])
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   status=DispatchStatus.POLICY_DENIED, error_message="policy denied")])

    with pytest.raises(RuntimeError, match="policy denied"):
        cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    # AUTH_REQUIRED falls back to the next candidate; POLICY_DENIED stops the pass.
    assert [request.model_ref for request in vibe.requests] == [PRIMARY_VIBE]
    assert [request.model_ref for request in agy.requests] == [AGY_STANDARD]
    assert _run_row(db_path)["status"] == "FAILED"


def test_lens_mode_dispatches_every_pass_through_the_dispatcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([
        make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                    payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                    payload={"findings": [FINDING]}, session_id="conv-pass-2"),
    ])

    out = cli.dispatch("p2", backends={"vibe": vibe})

    assert out is not None and out["candidate_count"] == 1, out  # the same finding from both passes is merged
    assert len(vibe.requests) == 2
    assert all("MULTI-PASS AUDIT" in request.prompt for request in vibe.requests)
    assert all(request.timeout_seconds == primary_lenses.PRIMARY_LENS_TIMEOUT_SECONDS for request in vibe.requests)
    events = _events(db_path, "PRIMARY_PASS_FINISHED")
    assert [event["lens"] for event in events] == ["security", "reliability"]
    # Every pass model is reported the way lens passes are reported today: the pass event's "model".
    assert {event["model"] for event in events} == {PRIMARY_VIBE}
    assert _run_row(db_path)["primary_model"] == PRIMARY_VIBE


def test_lens_passes_accepted_by_different_models_record_each_pass_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    # Pass 1 is accepted by the Vibe model; pass 2's Vibe candidate is quota-blocked, so the agy candidate answers.
    vibe = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                status=DispatchStatus.QUOTA_EXHAUSTED, error_message="rate limited"),
    }, read_only_search=False, attestation=AttestationLevel.CLI_STREAM, native_schema_output=False)
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   attestation=AttestationLevel.RUNTIME_ATTESTED,
                                   payload={"findings": [FINDING]}, session_id="conv-pass-2")])

    out = cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert out is not None and out["candidate_count"] == 1, out  # the same finding from both passes is merged
    events = _events(db_path, "PRIMARY_PASS_FINISHED")
    # Each pass event records the model that answered that pass, not the run's model.
    assert [(event["lens"], event["model"]) for event in events] == [
        ("security", PRIMARY_VIBE), ("reliability", AGY_STANDARD),
    ]
    # The run records the first accepted pass's model.
    assert _run_row(db_path)["primary_model"] == PRIMARY_VIBE


def test_a_backend_without_read_only_mode_is_skipped_with_a_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([], read_only_mode=False)
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   attestation=AttestationLevel.RUNTIME_ATTESTED,
                                   payload={"findings": [FINDING]})])

    cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert vibe.requests == []  # never dispatched: the primary audit is read-only by contract
    assert [request.model_ref for request in agy.requests] == [AGY_STANDARD]
    assert _one(db_path, "SELECT dispatch_status, fallback_reason FROM model_dispatches WHERE requested_model=?",
                PRIMARY_VIBE) == ("SKIPPED", "READ_ONLY_UNSUPPORTED")
    assert _run_row(db_path)["primary_model"] == AGY_STANDARD


def test_a_run_with_no_read_only_candidate_fails_with_a_clear_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, VIBE_ONLY_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([], read_only_mode=False)

    with pytest.raises(RuntimeError, match="read-only"):
        cli.dispatch("p2", backends={"vibe": vibe})

    assert vibe.requests == []
    row = _run_row(db_path)
    assert row["status"] == "FAILED"
    assert "READ_ONLY_UNSUPPORTED" in str(row["error"])


def test_a_schema_invalid_answer_fails_the_single_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V1_TABLE)  # engine v2: the dispatcher path, with the agy candidate as the only STANDARD one
    add_snapshot(db_path, SNAPSHOT_MODELS)
    # agy enforces the schema itself, so an invalid answer is SCHEMA_INVALID without a retry.
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   attestation=AttestationLevel.RUNTIME_ATTESTED,
                                   payload={"findings": [{"finding_id": "F-BAD"}]})])

    with pytest.raises(RuntimeError, match="missing required property"):
        cli.dispatch("p2", backends={"agy": agy})

    assert [request.model_ref for request in agy.requests] == [AGY_STANDARD]
    row = _run_row(db_path)
    assert row["status"] == "FAILED"
    assert "missing required property" in str(row["error"])
    assert _one(db_path, "SELECT dispatch_status FROM model_dispatches WHERE requested_model=?",
                AGY_STANDARD) == ("SCHEMA_INVALID",)


def test_a_schema_invalid_lens_pass_is_a_pass_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    # The Vibe fake claims native schema output, so the invalid answer of pass 2 is SCHEMA_INVALID without a retry.
    vibe = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [{"finding_id": "F-BAD"}]}, session_id="conv-pass-2"),
    }, read_only_search=False, attestation=AttestationLevel.CLI_STREAM, native_schema_output=True)

    out = cli.dispatch("p2", backends={"vibe": vibe})

    assert out is not None and out["candidate_count"] == 1, out  # the valid pass still publishes its finding
    assert [event["lens"] for event in _events(db_path, "PRIMARY_PASS_FINISHED")] == ["security"]
    failed = _events(db_path, "PRIMARY_PASS_FAILED")
    assert failed and failed[0]["errors"][0].startswith("reliability:")
    assert "missing required property" in failed[0]["errors"][0]
    assert _run_row(db_path)["primary_model"] == PRIMARY_VIBE


def test_reserve_models_are_not_candidates_when_the_project_disallows_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, VIBE_ONLY_TABLE)
    add_snapshot(db_path, [(PRIMARY_VIBE, "deepseek", "deepseek-v4-flash-max")],
                 reserve=[(AGY_STANDARD, "gemini", "gemini-4-hydrogen")])
    vibe = vibe_backend([], read_only_mode=False)
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   attestation=AttestationLevel.RUNTIME_ATTESTED,
                                   payload={"findings": [FINDING]})])

    with pytest.raises(RuntimeError, match="READ_ONLY_UNSUPPORTED"):
        cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    # allow_reserve_models defaults to false: the RESERVE model is not a candidate, so it is never dispatched.
    assert agy.requests == []
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches WHERE requested_model=?",
                AGY_STANDARD) == (0,)
    assert _run_row(db_path)["status"] == "FAILED"


def test_reserve_models_are_used_when_the_project_allows_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, VIBE_ONLY_TABLE)
    add_snapshot(db_path, [(PRIMARY_VIBE, "deepseek", "deepseek-v4-flash-max")],
                 reserve=[(AGY_STANDARD, "gemini", "gemini-4-hydrogen")])
    with connect(db_path) as conn:
        conn.execute("UPDATE projects SET allow_reserve_models=1 WHERE project_key='p2'")
        conn.commit()
    vibe = vibe_backend([], read_only_mode=False)
    agy = agy_backend([make_result(AGY_STANDARD, family="gemini", line="gemini-4-hydrogen",
                                   attestation=AttestationLevel.RUNTIME_ATTESTED,
                                   payload={"findings": [FINDING]})])

    out = cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert out is not None and out["candidate_count"] == 1, out
    assert [request.model_ref for request in agy.requests] == [AGY_STANDARD]
    assert _run_row(db_path)["primary_model"] == AGY_STANDARD


# --- no snapshot / no measured table: the run fails before any model call (ADR 0011 §8) -------------------------

def test_without_a_discovery_snapshot_the_run_fails_before_any_model_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)  # a v2 table alone is not enough: the snapshot decides the families
    vibe = vibe_backend()
    agy = agy_backend()

    with pytest.raises(DispatcherUnavailable, match="No discovery snapshot"):
        cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert vibe.requests == [] and agy.requests == []
    row = _run_row(db_path)
    assert row["status"] == "FAILED"
    assert str(row["error"]) == NO_SNAPSHOT_MESSAGE
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == (0,)


def test_without_a_v2_table_the_run_fails_before_any_model_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V1_TABLE, engine=None)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend()
    agy = agy_backend()

    with pytest.raises(DispatcherUnavailable, match="No measured routing table is active"):
        cli.dispatch("p2", backends={"vibe": vibe, "agy": agy})

    assert vibe.requests == [] and agy.requests == []
    row = _run_row(db_path)
    assert row["status"] == "FAILED"
    assert str(row["error"]) == NO_MEASURED_TABLE_MESSAGE
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == (0,)


def test_an_invalid_active_table_fails_the_run_with_the_table_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by) VALUES('RT-broken', ?, 'ACTIVE', ?, '{}', 't', 't', 'tester')""",
            (current_host_app(), "{not json"),
        )
        conn.commit()
    vibe = vibe_backend()

    # The dispatcher preflight runs before routing: the run stops before any model call with a message that says what
    # to run, and the handler records it as the run's error like every preflight failure.
    with pytest.raises(DispatcherUnavailable, match="No measured routing table is active") as exc:
        cli.dispatch("p2", backends={"vibe": vibe})

    # The table's own message is part of the error: an invalid table is never silently ignored.
    assert "models setup" in str(exc.value)
    assert "RT-broken" in str(exc.value) and "malformed" in str(exc.value)
    assert vibe.requests == []
    row = _run_row(db_path)
    assert row["status"] == "FAILED"
    assert "RT-broken" in str(row["error"]) and "malformed" in str(row["error"])
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == (0,)


# --- end to end: primary on Vibe, verification on another family ------------------------------------------------

def test_end_to_end_primary_on_vibe_then_verification_on_another_family(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     payload={"findings": [FINDING]})])

    cli.dispatch("p2", backends={"vibe": vibe})
    assert _run_row(db_path)["primary_model"] == PRIMARY_VIBE

    # The verifier must run in its own conversation: the program rejects a verdict from the primary's conversation.
    agy_verifier = agy_backend([make_result(AGY_VERIFIER, family="gemini", line="gemini-4-argon",
                                            attestation=AttestationLevel.RUNTIME_ATTESTED,
                                            session_id="99999999-8888-4777-8666-555555555555",
                                            payload={"verification_results": [_verdict("F-SD-1")]})])
    worker = VerificationWorker(db_path, backends={"agy": agy_verifier, "vibe": vibe_backend()})

    res = worker.process_one_job()

    assert res is not None and res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert [request.model_ref for request in agy_verifier.requests] == [AGY_VERIFIER]
    assert _one(db_path, "SELECT verifier_model_id, verifier_model_source FROM audit_verification_runs") == (
        AGY_VERIFIER, "DISPATCHER",
    )
    assert _one(db_path, "SELECT model_independence_level FROM findings") == ("FAMILY",)
    assert _one(db_path, "SELECT independence_level FROM audit_verification_runs") == ("FAMILY",)


# --- a run resumed after every pass finished keeps its model's attestation ---------------------------------------

PASS_CONVERSATION = "44444444-5555-4666-8777-888888888888"
RESUMED_RUN = "RUN-RESUMED-ALL-PASSES"


def _interrupted_run_with_every_pass_finished(db_path: Path) -> str:
    """The state a crash leaves when both passes finished before ``audit_runs`` was written (ADR 0015 §3).

    Each ``audit_primary_passes`` row keeps the model that answered it, its attestation and its conversation
    (migration 54); ``audit_runs`` still has NULL in the two columns the publish step writes, and the run is
    ``PRIMARY_AUDIT_RUNNING`` so the next attempt resumes it.
    """
    from agi_maestro.audit_catalog import canonical_profile_json, resolve_profile

    with connect(db_path) as conn:
        project = conn.execute("SELECT * FROM projects WHERE project_key='p2'").fetchone()
        repo = Path(str(project["repo_path"]))
        conn.execute(
            """INSERT INTO audit_runs(
                   run_id, project_key, status, base_commit, working_tree_hash, profile, profile_json,
                   budget_seconds, scope, scope_json
               ) VALUES(?, 'p2', 'PRIMARY_AUDIT_RUNNING', ?, ?, 'standard', ?, 1800, 'full', '{}')""",
            (RESUMED_RUN, cli.git_value(repo, "rev-parse", "HEAD"), cli.working_tree_hash(repo),
             canonical_profile_json(resolve_profile("standard"))),
        )
        for pass_name in ("security", "reliability"):
            conn.execute(
                """INSERT INTO audit_primary_passes(
                       run_id, pass_name, status, model, candidates_json, attestation_status, conversation_id
                   ) VALUES(?, ?, 'FINISHED', ?, ?, 'CLI_STREAM', ?)""",
                (RESUMED_RUN, pass_name, PRIMARY_VIBE, json.dumps([FINDING]), PASS_CONVERSATION),
            )
        conn.commit()
    return RESUMED_RUN


def test_a_resume_after_every_pass_finished_restores_the_pass_attestation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No pass is dispatched, so the run's columns come from the pass row, never from a new (missing) dispatch."""
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    _interrupted_run_with_every_pass_finished(db_path)
    vibe = vibe_backend([])

    out = cli.dispatch("p2", resume_run_id=RESUMED_RUN, backends={"vibe": vibe})

    assert out is not None and out["run_id"] == RESUMED_RUN, out
    assert out["candidate_count"] == 1  # the same finding from both passes is merged
    assert vibe.requests == []  # both passes were reused
    row = _one(db_path, "SELECT primary_model, primary_model_attestation, agent_conversation_id "
                         "FROM audit_runs WHERE run_id=?", RESUMED_RUN)
    assert tuple(row) == (PRIMARY_VIBE, AttestationLevel.CLI_STREAM.value, PASS_CONVERSATION)
    # The restored attestation is what verification's independence check anchors on: without it the run is
    # REQUESTED_ONLY and every verifier candidate is skipped as NOT_INDEPENDENT (BLOCKED_ATTESTATION).
    from agi_maestro.dispatch_bridge import primary_attested_model

    with connect(db_path) as conn:
        attested = primary_attested_model(db_path, conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=?", (RESUMED_RUN,)).fetchone())
    assert attested is not None and attested.attestation is AttestationLevel.CLI_STREAM

    agy_verifier = agy_backend([make_result(AGY_VERIFIER, family="gemini", line="gemini-4-argon",
                                            attestation=AttestationLevel.RUNTIME_ATTESTED,
                                            session_id="99999999-8888-4777-8666-555555555555",
                                            payload={"verification_results": [_verdict("F-SD-1")]})])
    res = VerificationWorker(db_path, backends={"agy": agy_verifier, "vibe": vibe_backend()}).process_one_job()

    assert res is not None and res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert [request.model_ref for request in agy_verifier.requests] == [AGY_VERIFIER]


# --- the snapshot is the state the run started on ----------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def test_a_commit_during_the_primary_audit_reruns_the_tools_on_the_new_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The snapshot belongs to the run's start, never to whatever the repository holds when the passes finish.

    The preflight tool hits and the diff scope were computed on the start state. A commit that lands while the
    passes run replaces the snapshot (the suite is not published yet, so nothing refers to the old one), the free
    deterministic tools run again on the new state, and the report's scope names the change instead of absorbing it.
    """
    from agi_maestro.review import generate_review_report

    db_path = _cli_env(tmp_path, monkeypatch)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    with connect(db_path) as conn:
        repo = Path(str(conn.execute("SELECT repo_path FROM projects WHERE project_key='p2'").fetchone()[0]))
    start_commit = _git(repo, "rev-parse", "HEAD")
    seen: dict[str, Any] = {}

    def commit_during_the_pass(_request: Any) -> Any:
        # The user commits a fix while the primary pass runs: the run must keep auditing the state it started on.
        with connect(db_path) as conn:
            snapshot = conn.execute(
                "SELECT base_commit_sha FROM audit_snapshots WHERE run_id != 'RUN-OLD'").fetchone()
        seen["snapshot_commit"] = str(snapshot["base_commit_sha"]) if snapshot is not None else None
        (repo / "src" / "extra.py").write_text("VALUE = 1\n", encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "a fix committed during the audit")
        seen["head_at_pass"] = _git(repo, "rev-parse", "HEAD")
        return make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                           payload={"findings": [FINDING]})

    vibe = PromptBackend("vibe", {"READ-ONLY PRIMARY": commit_during_the_pass}, read_only_search=False,
                         attestation=AttestationLevel.CLI_STREAM, native_schema_output=False)

    out = cli.dispatch("p2", backends={"vibe": vibe})

    # The snapshot existed before the pass and held the start commit; the commit landed while the pass ran.
    assert seen["snapshot_commit"] == start_commit, seen
    assert seen["head_at_pass"] != start_commit, seen
    assert out is not None and out["status"] == "VERIFICATION_PENDING", out
    events = _events(db_path, "AUDIT_REPO_CHANGED")
    assert len(events) == 1, events
    assert events[0]["previous_commit"] == start_commit
    assert events[0]["current_commit"] == seen["head_at_pass"]
    assert events[0]["code"] == "STALE_COMMIT_SHA"
    # The run's snapshot and commit follow the new state, so verification compares against the code it audited.
    snapshot_commit = _one(db_path, "SELECT base_commit_sha FROM audit_snapshots WHERE run_id=?", out["run_id"])[0]
    assert snapshot_commit == seen["head_at_pass"]
    # The report says so, next to the scope: the diff (or its absence) was decided on the earlier state.
    text = generate_review_report(db_path, project_key="p2", run_id=out["run_id"])
    assert "Repository Changed During the Primary Audit" in text
