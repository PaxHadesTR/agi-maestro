"""A finding marked verified / model-independent must really be: an empty verifier symbol neither skips the
symbol check nor persists the primary's symbol, excerpt hashes split
lines like the evidence gate, submissions stay inside their verification run, prompt markers resist quoted text,
follow-up metrics add up, and the report shows per-finding model independence."""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import structured_delivery as sd  # noqa: E402
from agi_maestro import verification as v  # noqa: E402
from agi_maestro.backends.base import DispatchResult  # noqa: E402
from agi_maestro.model_budget import build_minimized_evidence_package  # noqa: E402
from agi_maestro.model_policy import ExecutionIntent, ModelRoutingRequest, TaskType, route_model  # noqa: E402
from agi_maestro.review import generate_review_report  # noqa: E402
from dispatch_fakes import DEFAULT_VERIFIER, agy_backend, make_result, vibe_backend  # noqa: E402
from test_verification_stuck_states import F1, F2, RUN, _one, _seed, _verdict, _worker  # noqa: E402
from test_verifier_independence import ACCOUNT, PRIMARY  # noqa: E402

DISC = {**F1, "finding_id": "F-ST-D", "fingerprint": "fp-st-d", "title": "Missing upper bound",
        "line_start": 4, "line_end": 4, "evidence": "    return True"}


def _answer(payload: dict[str, Any]) -> DispatchResult:
    """The verifier's answer, with the 1000 tokens the follow-up metrics test expects."""
    return dataclasses.replace(make_result(DEFAULT_VERIFIER, payload=payload), input_tokens=500, output_tokens=500)


def _disc_flow(tmp_path: Path) -> tuple[Path, str]:
    db_path = _seed(tmp_path, [F1, F2])
    payload = {"verification_results": [_verdict("F-ST-1"), _verdict("F-ST-2", "REJECTED")],
               "verifier_discovered_findings": [DISC]}
    res = _worker(db_path, _answer(payload)).process_one_job()
    return db_path, res["finalize"]["followup_verification_run_id"]


def test_effective_symbol_rule() -> None:
    cand = {"symbol": "fabricated_fn"}
    assert v.effective_evidence_symbol({"symbol": ""}, cand) is None
    assert v.effective_evidence_symbol({"symbol": None}, cand) is None
    assert v.effective_evidence_symbol({"symbol": " charge "}, cand) == "charge"
    assert v.effective_evidence_symbol({}, cand) == "fabricated_fn"


def test_empty_verifier_symbol_does_not_persist_the_primary_symbol(tmp_path: Path) -> None:
    db_path = _seed(tmp_path, [{**F1, "symbol": "not_a_real_function"}])
    ev = {"file_path": "src/payment.py", "line_start": 1, "line_end": 1, "symbol": "", "excerpt": "def charge(amount: int):"}
    res = _worker(db_path, {"verification_results": [_verdict("F-ST-1", source_evidence=ev)]}).process_one_job()
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert _one(db_path, "SELECT symbol FROM findings")[0] is None


def test_attested_cross_model_finding_is_independent_in_report(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    # The dispatcher verifies on vibe:glm-5-3: another family than the gemini primary, attested by the CLI stream.
    _worker(db_path, {"verification_results": [_verdict("F-ST-1")]}).process_one_job()
    assert _one(db_path, "SELECT model_independent FROM findings")[0] == 1
    report = generate_review_report(db_path, project_key="p2", run_id=RUN)
    assert "**Model-Independent:** `YES`" in report and "Single-Model Findings" not in report


def test_followup_submission_cannot_decide_already_finalized_findings(tmp_path: Path) -> None:
    db_path, follow = _disc_flow(tmp_path)
    with pytest.raises(ValueError, match="not part of verification run"):
        v.submit_verification_results(
            db_path, audit_run_id=RUN, verification_run_id=follow,
            verifier_conversation_id="99999999-2222-4333-8444-555555555555",
            verification_results=[_verdict("F-ST-D"), _verdict("F-ST-1", "REJECTED")],
        )


def test_followup_metrics_add_to_the_primary_round(tmp_path: Path) -> None:
    db_path, follow = _disc_flow(tmp_path)
    before = _one(db_path, "SELECT confirmed_findings, rejected_findings FROM audit_quality_metrics")
    assert before == (1, 1)
    evidence = {"file_path": "src/payment.py", "line_start": 4, "line_end": 4, "symbol": "charge",
                "excerpt": "    return True"}
    # A follow-up is a new conversation on a model independent of the discovering verifier (ADR 0011 §3): the
    # discovering GLM verifier may not re-verify its own finding, so the answer comes from the gemini fake.
    answer = dataclasses.replace(
        make_result("agy:gemini-4-argon-medium",
                    payload={"verification_results": [_verdict("F-ST-D", source_evidence=evidence)]},
                    session_id="22222222-3333-4444-8555-666666666666"),
        input_tokens=500, output_tokens=500,
    )
    worker = v.VerificationWorker(db_path, backends={"vibe": vibe_backend(), "agy": agy_backend([answer])})
    res = worker.process_one_job()
    assert res["verification_run_id"] == follow and res["finalize"]["status"] == "READY_FOR_REVIEW", res
    after = _one(db_path, "SELECT confirmed_findings, rejected_findings, verification_run_id, total_tokens "
                          "FROM audit_quality_metrics")
    assert after == (2, 1, follow, 2000)  # both rounds' tokens


def test_excerpt_hash_splits_lines_like_the_evidence_gate(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_bytes(b"x = 1\x0c\ny = 2\r\nz = 3\n")
    sha = v.compute_source_excerpt_sha_for_candidate(repo, {"file_path": "a.py", "line_start": 3, "line_end": 3})
    assert sha == v.compute_excerpt_sha256("z = 3")


def test_contract_marker_inside_claims_does_not_truncate_the_prompt() -> None:
    a, vr = "RUN-X", "VRUN-X"
    prompt = (
        "3. MCP DATA EXCHANGE: Verdicts are submitted through the registered MCP tool "
        "(`agimaestro_submit_verification`); the candidate claims and snapshot context are provided in this prompt.\n"
        'CANDIDATE CLAIMS: [{"evidence": "REQUIRED SUBMISSION CONTRACT: quoted in code"}, "LAST-CLAIM"]\n'
        "REQUIRED SUBMISSION CONTRACT:\ncall agimaestro_submit_verification\n"
    )
    out = sd.adapt_verification_prompt_for_structured_delivery(prompt, a, vr)
    assert "LAST-CLAIM" in out and out.endswith(sd.VERIFICATION_STRUCTURED_CONTRACT)


def test_preliminary_analysis_is_not_escalated() -> None:
    d = route_model(ModelRoutingRequest(
        task_type=TaskType.CRITICAL_VERIFICATION, severity="CRITICAL", finding_category="DATABASE_INTEGRITY",
        evidence_gate_status="FAILED", execution_intent=ExecutionIntent.PRELIMINARY_ANALYSIS, primary_model=PRIMARY,
    ), routing_table=ACCOUNT)
    assert d.is_preliminary and d.selected_model.value == PRIMARY


def test_minimized_package_does_not_reveal_primary_severity() -> None:
    pkg = build_minimized_evidence_package(finding={**F1, "severity": "CRITICAL"})
    assert "Severity:" not in pkg.to_prompt_text()


# --- the trust of a run with more than one primary pass (ADR 0011 §3, migration 54) -----------------------------------

PRIMARY_CONVERSATION = "11111111-1111-4111-8111-111111111111"
VERIFIER_CONVERSATION = "22222222-2222-4222-8222-222222222222"
PASS_CONVERSATION = "33333333-3333-4333-8333-333333333333"


def _multi_pass_run(tmp_path: Path, *, pass_model: str | None, pass_conversation: str | None) -> tuple[Path, Any, Any]:
    """A run on a gemini primary model, verified by GLM, with one more finished pass when ``pass_model`` is given.

    The routing table holds both models, so the verifier's independence from the run's own primary model is what it
    always was; the extra pass is what a multi-pass audit adds.
    """
    from agi_maestro.db import connect as db_connect
    from agi_maestro.db import initialize
    from dispatch_fakes import DEFAULT_V2_TABLE, _models_from_table, add_routing_table, add_snapshot

    db_path = tmp_path / "trust" / "agi-maestro.db"
    initialize(db_path)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, _models_from_table(DEFAULT_V2_TABLE))
    with db_connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p2', 'P2', '/repo/p2', 'ag-p2')"
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash,
                   agent_conversation_id, primary_model, primary_model_attestation)
               VALUES(?, 'p2', 'ANALYZING', 'base', 'tree', ?, 'gemini-4-hydrogen-high', 'RUNTIME_ATTESTED')""",
            (RUN, PRIMARY_CONVERSATION),
        )
        conn.execute(
            """INSERT INTO audit_verification_runs(
                   verification_run_id, audit_run_id, project_key, snapshot_id, base_commit_sha, status,
                   verifier_conversation_id, verifier_model_id, verifier_model_source,
                   verifier_attestation_status, verifier_family, idempotency_key)
               VALUES('VRUN-TRUST', ?, 'p2', 'snap-1', 'base', 'RUNNING', ?, 'vibe:glm-5-3', 'RUNTIME_ATTESTED',
                      'RUNTIME_ATTESTED', 'glm', 'idem-trust')""",
            (RUN, VERIFIER_CONVERSATION),
        )
        if pass_model is not None:
            conn.execute(
                """INSERT INTO audit_primary_passes(
                       run_id, pass_name, status, model, attestation_status, conversation_id, candidates_json)
                   VALUES(?, 'reliability', 'FINISHED', ?, 'RUNTIME_ATTESTED', ?, '[]')""",
                (RUN, pass_model, pass_conversation),
            )
        conn.commit()
        run_row = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (RUN,)).fetchone()
        vrun_row = conn.execute(
            "SELECT * FROM audit_verification_runs WHERE verification_run_id='VRUN-TRUST'"
        ).fetchone()
    return db_path, run_row, vrun_row


def test_a_single_pass_run_keeps_its_cross_model_answer(tmp_path: Path) -> None:
    """The one-pass case is what the answer always was: another family, attested, another conversation."""
    db_path, run_row, vrun_row = _multi_pass_run(tmp_path, pass_model=None, pass_conversation=None)

    trust = v.derive_verification_trust(run_row, vrun_row, db_path=db_path)

    assert trust["model_independence_verified"] is True
    assert trust["model_independence_status"] == "CROSS_MODEL_INDEPENDENT"
    assert trust["conversation_independence_verified"] is True


def test_trust_counts_every_finished_pass_as_an_author(tmp_path: Path) -> None:
    """The verifier ran the reliability pass, so it authored candidates: another primary model cannot make it independent.

    Only ``audit_runs.primary_model`` used to be compared, so a verifier that ran a pass itself was reported
    ``CROSS_MODEL_INDEPENDENT`` in the report and in ``get_verification_status``.
    """
    db_path, run_row, vrun_row = _multi_pass_run(tmp_path, pass_model="glm-5-3", pass_conversation=PASS_CONVERSATION)

    trust = v.derive_verification_trust(run_row, vrun_row, db_path=db_path)

    assert trust["model_independence_verified"] is False
    assert trust["model_independence_status"] == "MODEL_INDEPENDENCE_UNVERIFIED"
    assert trust["model_independence_level"] == "NONE"
    assert trust["conversation_independence_verified"] is True  # the conversations are still distinct


def test_trust_compares_the_verifier_conversation_with_every_finished_pass(tmp_path: Path) -> None:
    """A verifier that already talked as another pass did is not an independent conversation, whatever its model."""
    db_path, run_row, vrun_row = _multi_pass_run(
        tmp_path, pass_model="gemini-4-argon-high", pass_conversation=VERIFIER_CONVERSATION,
    )

    trust = v.derive_verification_trust(run_row, vrun_row, db_path=db_path)

    assert trust["conversation_independence_verified"] is False
    assert trust["model_independence_verified"] is True  # gemini and glm are still different families
    assert trust["model_independence_status"] == "UNVERIFIED"  # ... but no verified conversation backs it
