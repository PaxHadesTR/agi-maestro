"""Second-pass verification must not run on the primary auditor's model line when the routing table offers
another line: routine/critical verification that routed to such a model moves to the CRITICAL tier."""

from __future__ import annotations

import sys
from pathlib import Path
from types import MappingProxyType

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import model_registry as reg  # noqa: E402
from agi_maestro.agy_adapter import AntigravityCliAdapter  # noqa: E402
from agi_maestro.backends.base import DispatchStatus  # noqa: E402
from agi_maestro.model_policy import ExecutionIntent, ModelRoutingRequest, RoutingStatus, TaskType, route_model  # noqa: E402
from agi_maestro.model_registry import RoutingTable, RoutingTier  # noqa: E402
from dispatch_fakes import agy_backend, install_dispatcher, make_result, proven_models, vibe_backend  # noqa: E402

PRIMARY = "gemini-4-hydrogen-high"
# Shape of an evidence-chosen table: Neon above and below Hydrogen.
ACCOUNT = RoutingTable(
    host=reg.current_host_app(), version="test-account", source="TEST",
    assignments=MappingProxyType({
        RoutingTier.ENTRY: "agy:gemini-4-neon-medium",
        RoutingTier.STANDARD: "agy:gemini-4-hydrogen-high",
        RoutingTier.CRITICAL: "agy:gemini-4-neon-high",
        RoutingTier.CATASTROPHIC: "agy:gemini-4-neon-xhigh",
    }),
)

# Valid v2 table with distinct verifiers for CRITICAL vs CATASTROPHIC so tests can distinguish the two tiers.
TIER_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium", "vibe:glm-5-3"],
    "STANDARD": ["agy:gemini-4-hydrogen-high", "vibe:glm-5-3"],
    "CRITICAL": ["vibe:glm-5-3", "agy:gemini-4-argon-medium"],
    "CATASTROPHIC": ["vibe:deepseek-v4-flash-max", "agy:gemini-4-argon-high"],
}


def _route(table: RoutingTable, **kw) -> object:
    kw.setdefault("task_type", TaskType.ROUTINE_VERIFICATION)
    kw.setdefault("severity", "MEDIUM")
    kw.setdefault("finding_category", "LOGIC")
    return route_model(ModelRoutingRequest(**kw), routing_table=table)


def test_routine_verification_leaves_the_primary_model_line() -> None:
    d = _route(ACCOUNT, primary_model=PRIMARY)
    assert not d.is_blocked
    assert d.selected_model.value == "gemini-4-neon-high"
    assert d.routing_tier == RoutingTier.CRITICAL
    assert d.is_cross_model_required
    assert "different model line" in d.decision_reason


def test_critical_verification_without_a_validated_anchor_still_leaves_the_line() -> None:
    # The worker sends severity MEDIUM when no HIGH/CRITICAL candidate passed the evidence gate.
    d = _route(ACCOUNT, task_type=TaskType.CRITICAL_VERIFICATION, severity="MEDIUM",
               finding_category="SECURITY", primary_model=PRIMARY)
    assert d.selected_model.value == "gemini-4-neon-high"


@pytest.mark.parametrize("severity, model, tier", [
    ("CRITICAL", "gemini-4-neon-xhigh", RoutingTier.CATASTROPHIC),
    ("HIGH", "gemini-4-neon-high", RoutingTier.CRITICAL),
])
@pytest.mark.parametrize("category", ["SECURITY", "INJECTION", "LOGIC", "RCE", "DATABASE_INTEGRITY"])
def test_validated_critical_and_high_route_by_severity_not_category(severity: str, model: str, tier: RoutingTier,
                                                                   category: str) -> None:
    d = _route(ACCOUNT, task_type=TaskType.CRITICAL_VERIFICATION, severity=severity, finding_category=category,
               evidence_gate_status="PASSED", primary_model=PRIMARY)
    assert d.selected_model.value == model and d.routing_tier == tier


def test_unvalidated_critical_candidate_is_blocked_from_the_upper_tiers() -> None:
    d = _route(ACCOUNT, task_type=TaskType.CRITICAL_VERIFICATION, severity="CRITICAL", finding_category="LOGIC",
               evidence_gate_status="FAILED", primary_model=PRIMARY)
    assert d.is_blocked and d.routing_status == RoutingStatus.BLOCKED_EVIDENCE


def test_unchanged_without_a_primary_model_or_on_another_line() -> None:
    assert _route(ACCOUNT).selected_model.value == PRIMARY
    assert _route(ACCOUNT, primary_model="gemini-4-neon-high").selected_model.value == PRIMARY


def test_primary_audit_and_other_tasks_are_not_affected() -> None:
    d = _route(ACCOUNT, task_type=TaskType.PRIMARY_AUDIT, primary_model=PRIMARY)
    assert d.selected_model.value == PRIMARY and d.routing_tier == RoutingTier.STANDARD


def test_blocked_critical_verification_stays_blocked() -> None:
    d = _route(ACCOUNT, task_type=TaskType.CRITICAL_VERIFICATION, severity="CRITICAL",
               finding_category="DATABASE_INTEGRITY", evidence_gate_status="FAILED",
               execution_intent=ExecutionIntent.REQUIRED_CRITICAL_VERIFICATION, primary_model=PRIMARY)
    assert d.is_blocked and d.routing_status == RoutingStatus.BLOCKED_EVIDENCE


def test_worker_routes_the_verifier_off_the_primary_model_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end through VerificationWorker: the run's primary model reaches routing and the dispatcher."""
    from agi_maestro.db import connect, ingest_findings
    from agi_maestro.verification import VerificationWorker
    from test_second_pass_verification import _sample_candidate_findings, _seed_project_and_run

    db_path, repo_dir, _ = _seed_project_and_run(tmp_path, run_id="RUN-IND")
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET primary_model=?, primary_model_attestation='RUNTIME_ATTESTED' WHERE run_id='RUN-IND'",
            (f"agy:{PRIMARY}",),
        )
        conn.commit()
    ingest_findings(db_path, project_key="pay", run_id="RUN-IND", findings=[_sample_candidate_findings()[0]],
                    report_dir=tmp_path / "reports", repo_path=repo_dir)

    vibe = vibe_backend([make_result(
        "vibe:deepseek-v4-flash-max", status=DispatchStatus.FAILED, error_message="stop after routing"
    )])
    agy = agy_backend()
    proven_models(monkeypatch)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe, "agy": agy}, table=TIER_TABLE)

    VerificationWorker(db_path=db_path, app_home=tmp_path, worker_id="w").process_one_job()
    assert len(vibe.requests) == 1 and agy.requests == []
    # The CRITICAL candidate's evidence matches the snapshot, so the CATASTROPHIC tier verifies the run off the primary line.
    assert vibe.requests[0].model_ref == "vibe:deepseek-v4-flash-max"


def test_a_verifier_on_trial_never_falls_through_to_the_primary_model_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model on trial hands over on any failure (ADR 0024 §4), but only to a candidate that is still independent."""
    from agi_maestro.db import connect, ingest_findings
    from agi_maestro.model_registry import model_line
    from agi_maestro.verification import VerificationWorker
    from test_second_pass_verification import _sample_candidate_findings, _seed_project_and_run

    db_path, repo_dir, _ = _seed_project_and_run(tmp_path, run_id="RUN-TRIAL")
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET primary_model=?, primary_model_attestation='RUNTIME_ATTESTED' "
            "WHERE run_id='RUN-TRIAL'", (f"agy:{PRIMARY}",),
        )
        conn.commit()
    ingest_findings(db_path, project_key="pay", run_id="RUN-TRIAL", findings=[_sample_candidate_findings()[0]],
                    report_dir=tmp_path / "reports", repo_path=repo_dir)
    failed = make_result("vibe:deepseek-v4-flash-max", status=DispatchStatus.FAILED, error_message="no answer")
    vibe = vibe_backend([failed], repeat_last=True)
    agy = agy_backend([make_result("agy:gemini-4-neon-xhigh", status=DispatchStatus.FAILED, error_message="no answer")],
                      repeat_last=True)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe, "agy": agy}, table=TIER_TABLE)

    VerificationWorker(db_path=db_path, app_home=tmp_path, worker_id="w").process_one_job()
    assert vibe.requests and agy.requests  # the failure did not end the walk
    lines = {model_line(request.model_ref.partition(":")[2]) for request in agy.requests}
    assert model_line(PRIMARY) not in lines, lines


def test_worker_does_not_block_on_a_candidate_with_unmatched_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A CRITICAL candidate whose cited lines do not match the source cannot raise the tier, but it no longer
    blocks the verification of the whole run: the run stays critical verification off the primary's line."""
    from agi_maestro.db import connect, ingest_findings
    from agi_maestro.verification import VerificationWorker
    from test_second_pass_verification import _sample_candidate_findings, _seed_project_and_run

    db_path, repo_dir, _ = _seed_project_and_run(tmp_path, run_id="RUN-BAD")
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET primary_model=?, primary_model_attestation='RUNTIME_ATTESTED' WHERE run_id='RUN-BAD'",
            (f"agy:{PRIMARY}",),
        )
        conn.commit()
    bad = {**_sample_candidate_findings()[0], "evidence": "this text is not in the file", "line_start": 1,
           "line_end": 1}
    ingest_findings(db_path, project_key="pay", run_id="RUN-BAD", findings=[bad],
                    report_dir=tmp_path / "reports", repo_path=repo_dir)

    vibe = vibe_backend([make_result("vibe:glm-5-3", status=DispatchStatus.FAILED, error_message="stop after routing")])
    agy = agy_backend()
    proven_models(monkeypatch)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe, "agy": agy}, table=TIER_TABLE)

    res = VerificationWorker(db_path=db_path, app_home=tmp_path, worker_id="w").process_one_job()
    assert res["status"] != "BLOCKED", res
    assert len(vibe.requests) == 1 and agy.requests == []
    assert vibe.requests[0].model_ref == "vibe:glm-5-3"  # off the primary's line, CRITICAL tier, not the top tier
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT task_type FROM model_dispatches WHERE audit_run_id='RUN-BAD' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
    assert row is not None and row["task_type"] == TaskType.CRITICAL_VERIFICATION.value


@pytest.mark.parametrize("severity, tier", [
    ("CRITICAL", RoutingTier.CATASTROPHIC),
    ("HIGH", RoutingTier.CRITICAL),
    ("MEDIUM", RoutingTier.STANDARD),
    ("LOW", RoutingTier.STANDARD),
])
def test_a_diff_review_follows_the_tier_of_the_finding_verification(severity: str, tier: RoutingTier) -> None:
    # The fix of a CRITICAL finding is reviewed on the strongest tier, as its verification is (ADR 0012 section 6).
    d = _route(ACCOUNT, task_type=TaskType.DIFF_REVIEW, severity=severity)
    assert not d.is_blocked and d.routing_tier == tier
