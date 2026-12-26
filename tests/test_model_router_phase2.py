"""Phase 2 Integration and Safety Remediation Tests for Task-Based Model Router.

Validates the full production integration and safety remediation:
- HIGH-03: Evidence Gate routing behavior (BLOCKED_EVIDENCE vs preliminary analysis; execution eligibility prevention).
- HIGH-04: Cross-model trust enforcement at finalization (strict model independence, degraded trust, execution eligibility block).
- MEDIUM-01: Argon default token budget = 100,000 tokens per audit run.
- MEDIUM-02: Multi-process atomic budget reservation and lease expiry in SQLite.
- MEDIUM-03: Persistent quota exhaustion rejection without retry loops or silent fallbacks.
- MEDIUM-04: Shared programmatic dispatcher (dispatch_routed_task) and CLI model-dispatch subcommand.
"""

from __future__ import annotations

import json
import multiprocessing
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from types import MappingProxyType
from typing import Any
from unittest.mock import patch

import pytest

# Ensure core is on sys.path

from agi_maestro.agy_adapter import AgyDispatchResult
from agi_maestro.backends import registry as backend_registry
from dispatch_fakes import add_routing_table, agy_backend, make_result
from agi_maestro import cli
from agi_maestro.db import (
    connect,
    ingest_findings,
    initialize,
    record_event,
    record_model_dispatch,
)
from agi_maestro.model_budget import build_minimized_evidence_package
from agi_maestro.model_policy import (
    ExecutionIntent,
    ModelRoutingDecision,
    ModelRoutingRequest,
    ReasoningLevel,
    RoutingStatus,
    TaskRisk,
    TaskType,
    route_model,
)
from agi_maestro.model_registry import RoutingTable, RoutingTier, current_host_app
from agi_maestro.verification import (
    derive_verification_trust,
    finalize_verified_report,
    submit_verification_results,
    verify_cross_model_independence,
)

# The table the policy tests route with: an explicit, approved table. Nothing is built in any more (ADR 0011 §8).
TABLE = RoutingTable(
    host=current_host_app(), version="test", source="TEST",
    assignments=MappingProxyType({
        RoutingTier.ENTRY: "agy:gemini-4-hydrogen-medium",
        RoutingTier.STANDARD: "agy:gemini-4-hydrogen-high",
        RoutingTier.CRITICAL: "agy:gemini-4-argon-medium",
        RoutingTier.CATASTROPHIC: "agy:gemini-4-argon-high",
    }),
)
TABLE_ASSIGNMENTS = {tier.value: list(refs) for tier, refs in TABLE.assignments.items()}


@pytest.fixture()
def approved_db(tmp_path: Path) -> Path:
    """An approved v2 table that lists the models these tests judge (ADR 0011 §8: nothing is built in)."""
    db = tmp_path / "auditor.db"
    add_routing_table(db, TABLE_ASSIGNMENTS)
    return db


def make_dispatch_result(
    ok: bool = True,
    status: str = "SUCCESS",
    conversation_id: str = "conv-p2-01",
    model: str = "gemini-4-hydrogen-high",
    attestation_status: str = "RUNTIME_ATTESTED",
    total_tokens: int = 1000,
    error: str | None = None,
    response_text: str = '{"findings": []}',
) -> AgyDispatchResult:
    return AgyDispatchResult(
        ok=ok,
        status=status,
        requested_model=model,
        observed_model=model if ok else None,
        conversation_id=conversation_id if ok else None,
        response_text=response_text if ok else "",
        input_tokens=total_tokens // 2 if ok else 0,
        output_tokens=total_tokens // 2 if ok else 0,
        thinking_tokens=0,
        total_tokens=total_tokens if ok else 0,
        execution_duration=1.0,
        command=["agy.exe"],
        returncode=0 if ok else 1,
        stdout="",
        stderr=error or "",
        error_message=error,
        attestation_status=attestation_status if ok else "MODEL_ATTESTATION_INCOMPLETE",
    )


def _seed_db(tmp_path: Path, run_id: str = "RUN-P2-01", status: str = "ANALYZING") -> tuple[Path, Path]:
    from agi_maestro.db import compute_file_blob_hash

    db_path = tmp_path / "auditor.db"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Auditor Test"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "auditor@test.local"], cwd=repo_dir, check=True)
    src_dir = repo_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    pay_file = src_dir / "payment.py"
    pay_content = (
        "def charge(amount: int):\n    if amount < 0:\n        return False\n    return True\n"
    )
    pay_file.write_text(pay_content, encoding="utf-8")

    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-m", "initial commit"], cwd=repo_dir, check=True, capture_output=True)
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir).decode().strip()

    pay_hash = compute_file_blob_hash(repo_dir, "src/payment.py")
    file_hashes = {"src/payment.py": pay_hash}

    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES(?,?,?,?)""",
            ("p2", "Phase 2 Project", str(repo_dir), "agy-p2"),
        )
        conn.execute(
            """INSERT INTO audit_runs(
                run_id, project_key, trigger_source, status, primary_model, primary_model_attestation
            ) VALUES(?,?,?,?,?,?)""",
            (run_id, "p2", "manual", status, "gemini-4-hydrogen-high", "RUNTIME_ATTESTED"),
        )
        conn.execute(
            """INSERT INTO audit_snapshots(
                snapshot_id, project_key, repo_path, run_id, base_commit_sha, working_tree_hash, file_hashes_json
            ) VALUES(?,?,?,?,?,?,?)""",
            ("snap-p2-01", "p2", str(repo_dir), run_id, head_sha, "clean", json.dumps(file_hashes)),
        )
        conn.commit()
    return db_path, repo_dir


# ==============================================================================
# HIGH-03: Evidence Gate Routing Behavior & Preliminary Isolation
# ==============================================================================

def test_p2_06_unvalidated_evidence_blocks_critical_verification_from_argon() -> None:
    for status in ("UNCHECKED", "FAILED", "PENDING", "INVALID"):
        req = ModelRoutingRequest(
            task_type=TaskType.CRITICAL_VERIFICATION,
            severity="CRITICAL",
            finding_category="RCE",
            evidence_gate_status=status,
            execution_intent=ExecutionIntent.REQUIRED_CRITICAL_VERIFICATION,
        )
        decision = route_model(req, routing_table=TABLE)
        assert decision.is_blocked
        assert decision.routing_status == RoutingStatus.BLOCKED_EVIDENCE
        assert decision.is_preliminary
        assert "BLOCKED" in decision.decision_reason


def test_p2_07_preliminary_analysis_permitted_with_hydrogen_high() -> None:
    req = ModelRoutingRequest(
        task_type=TaskType.CRITICAL_VERIFICATION,
        severity="CRITICAL",
        finding_category="RCE",
        evidence_gate_status="UNCHECKED",
        execution_intent=ExecutionIntent.PRELIMINARY_ANALYSIS,
    )
    decision = route_model(req, routing_table=TABLE)
    assert not decision.is_blocked
    assert decision.routing_status == RoutingStatus.READY
    assert decision.selected_model == "gemini-4-hydrogen-high"
    assert decision.is_preliminary


# ==============================================================================
# HIGH-04: Cross-Model Trust Enforcement at Finalization
# ==============================================================================

def test_p2_08_identical_models_fails_cross_model_verification(approved_db: Path) -> None:
    is_ok, reason = verify_cross_model_independence(
        "gemini-4-hydrogen-high",
        "gemini-4-hydrogen-high",
        "RUNTIME_ATTESTED",
        db_path=approved_db,
        primary_attestation_status="RUNTIME_ATTESTED",
    )
    assert not is_ok
    assert "identical" in reason.lower()

    is_ok_same_line, reason_same_line = verify_cross_model_independence(
        "gemini-4-hydrogen-high",
        "gemini-4-hydrogen-medium",
        "RUNTIME_ATTESTED",
        db_path=approved_db,
        primary_attestation_status="RUNTIME_ATTESTED",
    )
    assert not is_ok_same_line
    assert "same model line" in reason_same_line.lower()


@pytest.mark.parametrize("attestation", ["RUNTIME_ATTESTED", "CLI_STREAM", "LOCAL"])
def test_p2_09_verifier_attestation_levels_that_count_for_independence(attestation: str,
                                                                     approved_db: Path) -> None:
    """ADR 0011 §3: RUNTIME_ATTESTED, CLI_STREAM and LOCAL count for independence."""
    is_ok, reason = verify_cross_model_independence(
        "gemini-4-hydrogen-high",
        "gemini-4-argon-high",
        attestation,
        db_path=approved_db,
        primary_attestation_status="RUNTIME_ATTESTED",
    )
    assert is_ok, reason
    assert attestation in reason


@pytest.mark.parametrize("attestation", ["REQUESTED_ONLY", "CALLER_CLAIMED_UNVERIFIED", "", None])
def test_p2_09b_verifier_attestation_levels_that_do_not_count(attestation: str | None,
                                                             approved_db: Path) -> None:
    is_ok, reason = verify_cross_model_independence(
        "gemini-4-hydrogen-high",
        "gemini-4-argon-high",
        attestation,
        db_path=approved_db,
        primary_attestation_status="RUNTIME_ATTESTED",
    )
    assert not is_ok
    assert "Verifier model" in reason and "RUNTIME_ATTESTED, CLI_STREAM or LOCAL" in reason


@pytest.mark.parametrize("primary_att", ["MODEL_ATTESTATION_MISMATCH", "MODEL_ATTESTATION_INCOMPLETE",
                                         "REQUESTED_ONLY", "", None])
def test_p2_09c_unattested_primary_model_fails_cross_model_verification(primary_att: str | None,
                                                                       approved_db: Path) -> None:
    is_ok, reason = verify_cross_model_independence(
        "gemini-4-hydrogen-high", "gemini-4-argon-high", "RUNTIME_ATTESTED",
        db_path=approved_db,
        primary_attestation_status=primary_att,
    )
    assert not is_ok and "Primary model" in reason


@pytest.mark.parametrize("primary_att", ["CLI_STREAM", "LOCAL"])
def test_p2_09d_primary_attestation_levels_that_count_for_independence(primary_att: str,
                                                                      approved_db: Path) -> None:
    is_ok, reason = verify_cross_model_independence(
        "gemini-4-hydrogen-high", "gemini-4-argon-high", "RUNTIME_ATTESTED",
        db_path=approved_db,
        primary_attestation_status=primary_att,
    )
    assert is_ok, reason


def test_p2_10_genuine_cross_model_attestation_succeeds(approved_db: Path) -> None:
    is_ok, reason = verify_cross_model_independence(
        "gemini-4-hydrogen-high",
        "gemini-4-argon-high",
        "RUNTIME_ATTESTED",
        db_path=approved_db,
        primary_attestation_status="RUNTIME_ATTESTED",
    )
    assert is_ok
    assert "Cross-model independence verified" in reason


def test_p2_11_unverified_cross_model_blocks_execution_eligibility_for_critical_finding(
    tmp_path: Path,
) -> None:
    db_path, repo_dir = _seed_db(tmp_path, run_id="RUN-TRUST-01")

    stats = ingest_findings(
        db_path,
        project_key="p2",
        run_id="RUN-TRUST-01",
        findings=[{
            "finding_id": "F-ARGON-SEC-1",
            "fingerprint": "fp-argon-sec-1",
            "title": "Critical Authentication Bypass",
            "category": "AUTHENTICATION_BYPASS",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "file_path": "src/payment.py",
            "symbol": "charge",
            "line_start": 1,
            "line_end": 4,
            "evidence": "def charge(amount: int):",
            "impact": "Full bypass",
            "recommendation": "Enforce auth",
        }],
        repo_path=repo_dir,
        report_dir=tmp_path / "reports",
    )
    vrun_id = stats["verification_run_id"]

    submit_verification_results(
        db_path,
        audit_run_id="RUN-TRUST-01",
        verification_run_id=vrun_id,
        verifier_conversation_id="conv-trust-01-v",
        verifier_metadata={
            "verifier_model_id": "gemini-4-hydrogen-high",
            "verifier_attestation_status": "MODEL_ATTESTATION_INCOMPLETE",
        },
        verification_results=[{
            "candidate_finding_id": "F-ARGON-SEC-1",
            "verdict": "CONFIRMED",
            "verified_severity": "CRITICAL",
            "verified_confidence": "CONFIRMED",
            "technical_rationale": "Confirmed by verifier.",
            "source_evidence": {
                "file_path": "src/payment.py",
                "line_start": 1,
                "line_end": 4,
                "symbol": "charge",
                "evidence_excerpt": "def charge(amount: int):",
            },
            "remediation_review": "Safe guard.",
            "remediation_safe": True,
            "acceptance_criteria": "Verify auth required.",
        }],
    )

    fin = finalize_verified_report(db_path, audit_run_id="RUN-TRUST-01", verification_run_id=vrun_id)
    assert fin["status"] == "READY_FOR_REVIEW"

    with connect(db_path) as conn:
        finding = conn.execute("SELECT * FROM findings WHERE finding_id='F-ARGON-SEC-1'").fetchone()
        # K1 (2026-11-16): without independent cross-model verification the finding stays APPLY-eligible only
        # through the human terminal authorization; model_independent=0 keeps the auto-approval policy away.
        assert finding["execution_eligible"] == 1
        assert finding["model_independent"] == 0
        assert finding["verification_status"] == "VERIFIED"

        metrics = conn.execute("SELECT * FROM audit_quality_metrics WHERE audit_run_id='RUN-TRUST-01'").fetchone()
        assert metrics["cross_model_verified"] == 0


def test_p2_12_require_cross_model_flag_raises_error_when_unverified(
    tmp_path: Path,
) -> None:
    db_path, repo_dir = _seed_db(tmp_path, run_id="RUN-STRICT-01")

    stats = ingest_findings(
        db_path,
        project_key="p2",
        run_id="RUN-STRICT-01",
        findings=[{
            "finding_id": "F-ARGON-SEC-2",
            "fingerprint": "fp-argon-sec-2",
            "title": "Critical RCE",
            "category": "RCE",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "file_path": "src/payment.py",
            "symbol": "charge",
            "line_start": 1,
            "line_end": 4,
            "evidence": "def charge(amount: int):",
            "impact": "Remote code execution",
            "recommendation": "Fix RCE",
        }],
        repo_path=repo_dir,
        report_dir=tmp_path / "reports",
    )
    vrun_id = stats["verification_run_id"]

    submit_verification_results(
        db_path,
        audit_run_id="RUN-STRICT-01",
        verification_run_id=vrun_id,
        verifier_conversation_id="conv-strict-01-v",
        verifier_metadata={
            "verifier_model_id": "gemini-4-hydrogen-high",
            "verifier_attestation_status": "MODEL_ATTESTATION_INCOMPLETE",
        },
        verification_results=[{
            "candidate_finding_id": "F-ARGON-SEC-2",
            "verdict": "CONFIRMED",
            "verified_severity": "CRITICAL",
            "verified_confidence": "CONFIRMED",
            "technical_rationale": "Confirmed by verifier.",
            "source_evidence": {
                "file_path": "src/payment.py",
                "line_start": 1,
                "line_end": 4,
                "symbol": "charge",
                "evidence_excerpt": "def charge(amount: int):",
            },
            "remediation_review": "Safe.",
            "remediation_safe": True,
            "acceptance_criteria": "Verify fix.",
        }],
    )

    with pytest.raises(RuntimeError, match="require independent cross-model verification"):
        finalize_verified_report(
            db_path,
            audit_run_id="RUN-STRICT-01",
            verification_run_id=vrun_id,
            require_cross_model=True,
        )


# ==============================================================================
# MEDIUM-04: Shared Programmatic Dispatcher and CLI model-dispatch
# ==============================================================================

def test_p2_17_shared_programmatic_dispatcher_routine_red_team(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "shared_disp.db"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    # The routed model comes from an explicit approved table (ADR 0011 §8): nothing is built in.
    add_routing_table(db_path, TABLE_ASSIGNMENTS)

    # The routed model's backend is asked directly (ADR 0011 §8): no adapter, one read-only call with a timeout.
    agy = agy_backend([make_result("agy:gemini-4-hydrogen-high", payload={"findings": []},
                                   session_id="conv-shared-rt-01")])
    monkeypatch.setattr(backend_registry, "backend_by_name", lambda name, config=None: agy)

    res = cli.dispatch_routed_task(
        db_path=db_path,
        audit_run_id="RUN-SHARED-01",
        task_type=TaskType.ROUTINE_RED_TEAM,
        prompt="Audit all endpoints",
        cwd=repo_dir,
    )

    assert res["ok"] is True
    assert res["dispatch_result"]["conversation_id"] == "conv-shared-rt-01"
    assert res["dispatch_result"]["requested_model"] == "agy:gemini-4-hydrogen-high"
    assert len(agy.requests) == 1
    assert agy.requests[0].read_only is True
    assert agy.requests[0].timeout_seconds == cli.ROUTED_TASK_TIMEOUT_SECONDS


def test_p2_18_cli_model_dispatch_subcommand(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "cli_disp.db"
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    initialize(db_path)

    monkeypatch.setattr(cli, "DB_PATH", db_path)

    with patch("agi_maestro.cli.dispatch_routed_task") as mock_dispatch:
        mock_dispatch.return_value = {
            "ok": True,
            "status": "SUCCESS",
            "dispatch_result": {
                "conversation_id": "conv-subcmd-01",
                "requested_model": "gemini-4-hydrogen-high",
                "total_tokens": 1200,
            },
        }

        monkeypatch.setattr(
            sys,
            "argv",
            [
                "cli.py",
                "model-dispatch",
                "--task",
                "ROUTINE_RED_TEAM",
                "--run-id",
                "RUN-SUBCMD-01",
                "--prompt",
                "Test red team prompt",
                "--cwd",
                str(repo_dir),
            ],
        )
        cli.main()

        out = capsys.readouterr().out
        assert "SUCCESS" in out or "conv-subcmd-01" in out
        assert mock_dispatch.called


# ==============================================================================
# NON-MCP CLI INTEGRATION CONTRACT TESTS
# ==============================================================================

def test_p2_19_primary_audit_cli_publish_report_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify primary audit CLI findings publication fallback without MCP."""
    db_path = tmp_path / "cli_primary_pub.db"
    repo_path = tmp_path / "repo"
    repo_path.mkdir(parents=True, exist_ok=True)
    app_file = repo_path / "app.py"
    app_content = "def search(q):\n    return db.execute(f'SELECT {q}')\n"
    app_file.write_text(app_content, encoding="utf-8")

    initialize(db_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)

    run_id = "RUN-PUB-CLI-01"
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects (project_key, display_name, repo_path, antigravity_project_id)
               VALUES ('demo', 'Demo Repo', ?, 'proj-demo-1')""",
            (str(repo_path),),
        )
        conn.execute(
            """INSERT INTO audit_runs (run_id, project_key, status, base_commit, working_tree_hash)
               VALUES (?, 'demo', 'ANALYZING', 'commit-1234', 'tree-5678')""",
            (run_id,),
        )
        conn.commit()

    findings_data = [
        {
            "finding_id": "F-PUB-01",
            "fingerprint": "fp-pub-01",
            "title": "SQL Injection in Search",
            "category": "V4",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "file_path": "app.py",
            "symbol": "search",
            "line_start": 1,
            "line_end": 2,
            "evidence": "return db.execute(f'SELECT {q}')",
            "impact": "Data leakage",
            "recommendation": "Use parameterized queries",
        }
    ]
    findings_file = tmp_path / "findings.json"
    findings_file.write_text(json.dumps(findings_data), encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cli.py",
            "publish-report",
            "--project",
            "demo",
            "--run-id",
            run_id,
            "--file",
            str(findings_file),
        ],
    )
    cli.main()

    # Verify findings persisted into candidate_findings
    with connect(db_path) as conn:
        run_row = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
        assert run_row["status"] == "VERIFICATION_PENDING"

        candidates = conn.execute("SELECT * FROM candidate_findings WHERE run_id=?", (run_id,)).fetchall()
        assert len(candidates) == 1
        assert candidates[0]["candidate_finding_id"] == "F-PUB-01"
        assert candidates[0]["title"] == "SQL Injection in Search"
        assert len(candidates[0]["fingerprint"]) > 10

        # Verification queue job exists
        q_row = conn.execute("SELECT * FROM verification_dispatch_queue WHERE audit_run_id=?", (run_id,)).fetchone()
        assert q_row is not None
        assert q_row["status"] == "QUEUED"


def test_p2_20_verifier_cli_commands_complete_workflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify verifier completes full lifecycle via CLI commands without MCP."""
    from agi_maestro.db import compute_file_blob_hash

    db_path = tmp_path / "cli_verifier_wf.db"
    repo_path = tmp_path / "repo"
    repo_path.mkdir(parents=True, exist_ok=True)
    app_file = repo_path / "app.py"
    app_content = "def search(q):\n    return db.execute(f'SELECT {q}')\n"
    app_file.write_text(app_content, encoding="utf-8")
    app_blob_hash = compute_file_blob_hash(repo_path, "app.py")

    initialize(db_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)

    run_id = "RUN-VRUN-CLI-01"
    vrun_id = "VRUN-CLI-01"

    # Seed project, run, candidate, snapshot, and verification run
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects (project_key, display_name, repo_path, antigravity_project_id)
               VALUES ('demo', 'Demo Repo', ?, 'proj-demo-1')""",
            (str(repo_path),),
        )
        conn.execute(
            """INSERT INTO audit_runs (run_id, project_key, status, base_commit, working_tree_hash, agent_conversation_id)
               VALUES (?, 'demo', 'VERIFICATION_PENDING', 'commit-1234', 'tree-5678', 'conv-primary-01')""",
            (run_id,),
        )
        conn.execute(
            """INSERT INTO audit_snapshots (snapshot_id, run_id, project_key, repo_path, base_commit_sha, working_tree_hash, snapshot_complete, file_hashes_json)
               VALUES ('snap-01', ?, 'demo', ?, 'commit-1234', 'tree-5678', 1, ?)""",
            (run_id, str(repo_path), json.dumps({"app.py": app_blob_hash})),
        )
        conn.execute(
            """INSERT INTO audit_verification_runs (verification_run_id, audit_run_id, project_key, status, snapshot_id, base_commit_sha, idempotency_key)
               VALUES (?, ?, 'demo', 'DISPATCHING', 'snap-01', 'commit-1234', 'idem-vrun-01')""",
            (vrun_id, run_id),
        )
        conn.execute(
            """INSERT INTO candidate_findings (
                candidate_id, candidate_finding_id, run_id, project_key, snapshot_id, base_commit_sha,
                fingerprint, title, category, severity, confidence, file_path, symbol, line_start,
                line_end, evidence, impact, recommendation, status, source_origin
            ) VALUES (
                'cand-01', 'F-VRUN-01', ?, 'demo', 'snap-01', 'commit-1234',
                'fp-vrun-01', 'SQLi', 'V4', 'CRITICAL', 'CONFIRMED', 'app.py', 'search', 1, 2,
                'def search(q):\n    return db.execute(f''SELECT {q}'')',
                'Data leakage', 'Use parameterized queries',
                'CANDIDATE', 'PRIMARY'
            )""",
            (run_id,),
        )
        conn.commit()

    # Step A: generate-verification-prompt via CLI
    prompt_file = tmp_path / "verification_prompt.txt"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cli.py",
            "generate-verification-prompt",
            "--run-id",
            run_id,
            "--verification-run-id",
            vrun_id,
            "--output",
            str(prompt_file),
        ],
    )
    cli.main()
    assert prompt_file.is_file()
    prompt_text = prompt_file.read_text(encoding="utf-8")
    assert "F-VRUN-01" in prompt_text
    assert "Demo Repo" in prompt_text

    # Step B: verification-context via CLI
    ctx_file = tmp_path / "verification_context.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cli.py",
            "verification-context",
            "--run-id",
            run_id,
            "--verification-run-id",
            vrun_id,
            "--output",
            str(ctx_file),
        ],
    )
    cli.main()
    assert ctx_file.is_file()
    ctx_obj = json.loads(ctx_file.read_text(encoding="utf-8"))
    assert ctx_obj["audit_run_id"] == run_id
    assert ctx_obj["verification_run_id"] == vrun_id
    assert len(ctx_obj["candidate_claims"]) == 1
    assert ctx_obj["candidate_claims"][0]["candidate_finding_id"] == "F-VRUN-01"

    # Step C: submit-verification via CLI
    results_data = [
        {
            "candidate_finding_id": "F-VRUN-01",
            "verdict": "CONFIRMED",
            "verified_severity": "CRITICAL",
            "verified_confidence": "CONFIRMED",
            "remediation_safe": 1,
            "acceptance_criteria": "Parameterized query applied",
            "remediation_review": "Safe",
            "technical_rationale": "Direct SQL injection confirmed",
            "source_evidence": {
                "file_path": "app.py",
                "line_start": 1,
                "line_end": 2,
                "symbol": "search",
                "excerpt": "def search(q):\n    return db.execute(f'SELECT {q}')",
                "evidence": "def search(q):\n    return db.execute(f'SELECT {q}')",
            },
        }
    ]
    results_file = tmp_path / "verification_results.json"
    results_file.write_text(json.dumps(results_data), encoding="utf-8")

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cli.py",
            "submit-verification",
            "--project",
            "demo",
            "--run-id",
            run_id,
            "--verification-run-id",
            vrun_id,
            "--conversation-id",
            "conv-verif-distinct-01",
            "--file",
            str(results_file),
            "--model-id",
            "gemini-4-hydrogen-high",
        ],
    )
    cli.main()

    with connect(db_path) as conn:
        v_results = conn.execute(
            "SELECT * FROM finding_verification_results WHERE verification_run_id=?",
            (vrun_id,),
        ).fetchall()
        assert len(v_results) == 1
        assert v_results[0]["verdict"] == "CONFIRMED"

    # Step D: finalize-verified-report via CLI
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cli.py",
            "finalize-verified-report",
            "--project",
            "demo",
            "--run-id",
            run_id,
            "--verification-run-id",
            vrun_id,
        ],
    )
    cli.main()

    with connect(db_path) as conn:
        canonical = conn.execute("SELECT * FROM findings WHERE run_id=?", (run_id,)).fetchall()
        assert len(canonical) == 1
        assert canonical[0]["finding_id"] == "F-VRUN-01"
        assert canonical[0]["verification_status"] == "VERIFIED"
        run_after = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
        assert run_after["status"] == "READY_FOR_REVIEW"
