"""Structured (MCP-free) result delivery for headless agy audits and verifications, and the weekly
scheduled-audit pipeline. Headless `agy -p` auto-denies MCP tool calls, so scheduled runs must return JSON."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest


from agi_maestro import cli  # noqa: E402
from agi_maestro import structured_delivery as sd  # noqa: E402
from agi_maestro.db import ingest_findings  # noqa: E402
from dispatch_fakes import agy_backend, install_dispatcher, proven_models, vibe_backend  # noqa: E402
from test_model_router_phase2 import _seed_db  # noqa: E402
from agi_maestro.verification import VerificationWorker  # noqa: E402

FINDING = {
    "finding_id": "F-SD-1", "fingerprint": "fp-sd-1", "title": "Charge accepts negative amounts",
    "check_id": "BUG-DATA", "subcategory": "DATA_INTEGRITY",
    "severity": "HIGH", "confidence": "LIKELY", "file_path": "src/payment.py",
    "symbol": "charge", "line_start": 1, "line_end": 4, "evidence": "def charge(amount: int):",
    "impact": "Refunds can be triggered through the charge path.", "recommendation": "Reject amount <= 0 early.",
}


# --- schema conversion / parsing ----------------------------------------------------------------

def test_agent_schema_is_standard_json_schema() -> None:
    schema = sd.to_agent_json_schema(sd.PRIMARY_RESULT_SCHEMA)
    text = json.dumps(schema)
    assert '"nullable"' not in text and '"format"' not in text
    item = schema["properties"]["findings"]["items"]
    assert item["properties"]["file_path"]["type"] == ["string", "null"]
    assert item["additionalProperties"] is False
    # The server-side strict schema itself is untouched.
    assert sd.PRIMARY_RESULT_SCHEMA["properties"]["findings"]["items"]["properties"]["file_path"].get("nullable") is True


def test_parse_accepts_valid_payload_with_trailing_text() -> None:
    payload = sd.parse_structured_result(json.dumps({"findings": [FINDING]}) + "\nDone.", sd.PRIMARY_RESULT_SCHEMA)
    assert payload["findings"][0]["finding_id"] == "F-SD-1"


@pytest.mark.parametrize("text", [
    "I could not finish the audit.",
    '{"findings": "none"}',
    '{"findings": [], "extra": 1}',
    json.dumps({"findings": [{**FINDING, "sql": "DROP TABLE findings"}]}),
    json.dumps({"findings": [{k: v for k, v in FINDING.items() if k != "evidence"}]}),
])
def test_parse_rejects_invalid_payloads(text: str) -> None:
    with pytest.raises(sd.StructuredDeliveryError):
        sd.parse_structured_result(text, sd.PRIMARY_RESULT_SCHEMA)


def test_verification_schema_requires_results() -> None:
    assert sd.parse_structured_result('{"verification_results": []}', sd.VERIFICATION_RESULT_SCHEMA)
    with pytest.raises(sd.StructuredDeliveryError):
        sd.parse_structured_result('{"findings": []}', sd.VERIFICATION_RESULT_SCHEMA)


# --- prompt adaptation --------------------------------------------------------------------------

def test_prompt_adaptation_fails_loudly_when_markers_change() -> None:
    with pytest.raises(RuntimeError, match="marker"):
        sd.adapt_primary_prompt_for_structured_delivery("a prompt without the expected sections")
    with pytest.raises(RuntimeError, match="marker"):
        sd.adapt_verification_prompt_for_structured_delivery("no markers here", "RUN", "VRUN")


def test_verification_prompt_adaptation_removes_mcp_submission() -> None:
    prompt = (
        "HEADER\n3. MCP DATA EXCHANGE: Verdicts are submitted through the registered MCP tool "
        "(`agimaestro_submit_verification`); the candidate claims and snapshot context are provided in this prompt.\n"
        "2. inspect\nREQUIRED SUBMISSION CONTRACT:\ninvoke the MCP tool "
        "`agimaestro_submit_verification` ...\n"
    )
    out = sd.adapt_verification_prompt_for_structured_delivery(prompt, "RUN-1", "VRUN-1")
    assert "invoke the MCP tool" not in out and "REQUIRED RESULT CONTRACT (STRUCTURED OUTPUT" in out
    assert "PRECEDENCE:" in out and out.startswith("HEADER")
    assert "NO MCP TOOLS" in out


def test_a_follow_up_verification_contract_offers_no_discoveries() -> None:
    """A `-DISC` run decides the findings an earlier verifier discovered and accepts no new ones (ADR 0016 §0)."""
    prompt = (
        "HEADER\n3. MCP DATA EXCHANGE: Verdicts are submitted through the registered MCP tool "
        "(`agimaestro_submit_verification`); the candidate claims and snapshot context are provided in this prompt.\n"
        "2. inspect\nREQUIRED SUBMISSION CONTRACT:\ninvoke the MCP tool "
        "`agimaestro_submit_verification` ...\n"
    )
    out = sd.adapt_verification_prompt_for_structured_delivery(prompt, "RUN-1", "VRUN-RUN-1-DISC")
    assert out.endswith(sd.VERIFICATION_STRUCTURED_CONTRACT_FOLLOW_UP)
    assert "MUST be empty (`[]`)" in out
    assert "not accepted in a follow-up run" in out
    assert '"verifier_discovered_findings": []' in out
    # A primary run keeps the optional list.
    primary = sd.adapt_verification_prompt_for_structured_delivery(prompt, "RUN-1", "VRUN-1")
    assert primary.endswith(sd.VERIFICATION_STRUCTURED_CONTRACT)
    assert "is optional (use [] if none)" in primary


# --- verification worker ------------------------------------------------------------------------

def _seed_candidate(tmp_path: Path, run_id: str) -> Path:
    db_path, repo_dir = _seed_db(tmp_path, run_id=run_id, status="ANALYZING")
    ingest_findings(db_path, project_key="p2", run_id=run_id, findings=[FINDING],
                    repo_path=repo_dir, report_dir=tmp_path / "reports")
    return db_path


def test_worker_dispatches_a_structured_read_only_task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _seed_candidate(tmp_path, "RUN-SD-1")
    vibe = vibe_backend([{"verification_results": []}])
    agy = agy_backend()
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe, "agy": agy})
    res = VerificationWorker(db_path).process_one_job()
    request = vibe.requests[0]
    assert request.read_only is True and request.json_schema is not None
    assert "invoke the MCP tool `agimaestro_submit_verification`" not in request.prompt
    # An empty answer covers none of the candidates: it is retried, never submitted.
    assert res["status"] == "RETRYABLE_FAILURE" and res["error_code"] == "STRUCTURED_OUTPUT_INCOMPLETE"


def test_worker_unparsable_answer_takes_retryable_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _seed_candidate(tmp_path, "RUN-SD-2")
    # The vibe backend cannot enforce a schema, so the dispatcher retries once and then rejects the answer.
    vibe = vibe_backend([{"nope": 1}, {"nope": 1}])
    agy = agy_backend()
    proven_models(monkeypatch)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe, "agy": agy})
    res = VerificationWorker(db_path).process_one_job()
    assert res["status"] != "RUNNING"
    conn = sqlite3.connect(db_path)
    try:
        job = conn.execute("SELECT status, last_error_code FROM verification_dispatch_queue").fetchone()
    finally:
        conn.close()
    assert job[0] in ("RETRYABLE_FAILURE", "FAILED") and job[1] == "STRUCTURED_OUTPUT_INVALID"


def test_worker_rejected_submission_is_explicit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _seed_candidate(tmp_path, "RUN-SD-3")
    # Complete and schema-valid, but the handler rejects it: evidence path outside the repository.
    bad = {"verification_results": [{
        "candidate_finding_id": "F-SD-1", "verdict": "CONFIRMED", "verified_severity": "HIGH",
        "verified_confidence": "LIKELY", "technical_rationale": "Checked the charge path end to end.",
        "source_evidence": {"file_path": "../outside.py", "line_start": 1, "line_end": 4, "symbol": "charge",
                            "excerpt": "def charge(amount: int):"},
        "remediation_review": "Safe.", "acceptance_criteria": "Negative amounts are rejected.",
    }]}
    vibe = vibe_backend([bad])
    agy = agy_backend()
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe, "agy": agy})
    res = VerificationWorker(db_path).process_one_job()
    assert res["structured_submission"] == "REJECTED"
    conn = sqlite3.connect(db_path)
    try:
        job = conn.execute("SELECT q.status, v.error_code FROM verification_dispatch_queue q JOIN audit_verification_runs v "
                           "USING (verification_run_id) ORDER BY q.rowid LIMIT 1").fetchone()
        run = conn.execute("SELECT status FROM audit_runs WHERE run_id='RUN-SD-3'").fetchone()
    finally:
        conn.close()
    # The rejected attempt stays explicit; the verification is requeued as a fresh one (attempts remain).
    assert job == ("FAILED", "STRUCTURED_SUBMIT_REJECTED") and run[0] == "VERIFICATION_PENDING"
    assert res["requeued_job_id"]


# --- scheduled-audit pipeline -------------------------------------------------------------------

class _Worker:
    def __init__(self, jobs: list[dict[str, Any] | None]) -> None:
        self.jobs = list(jobs)

    def process_one_job(self) -> dict[str, Any] | None:
        return self.jobs.pop(0) if self.jobs else None


def _pipeline(
    monkeypatch: pytest.MonkeyPatch,
    primary: Any,
    jobs: list[Any],
    finalize: Any,
    *,
    resumable: Any = None,
    retry_waits: list[Any] | None = None,
) -> dict[str, Any]:
    monkeypatch.setattr(cli, "dispatch", lambda project_key, **_kw: primary)
    monkeypatch.setattr(cli, "VerificationWorker", lambda *a, **k: _Worker(jobs))
    monkeypatch.setattr(cli, "finalize_verified_report", finalize)
    monkeypatch.setattr(cli, "_resumable_verification_run", lambda project_key: resumable)
    monkeypatch.setattr(cli, "_weekly_gate", lambda project_key, manual=False, **kwargs: None)
    waits = list(retry_waits or [])
    monkeypatch.setattr(cli, "_seconds_until_retry", lambda run_id: waits.pop(0) if waits else None)
    monkeypatch.setattr(cli, "_sleep", lambda s: None)
    monkeypatch.setattr(cli, "_replan_after_finalize", lambda project_key, run_id: None)
    return cli.scheduled_audit("p")


def test_pipeline_resumes_a_run_left_in_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}
    out = _pipeline(
        monkeypatch,
        None,  # dispatch would refuse: the project still has an active run
        [{"audit_run_id": "OLD", "status": "RUNNING", "structured_submission": "SUBMITTED"}],
        lambda db, **kw: seen.update(kw) or {"status": "READY_FOR_REVIEW"},
        resumable={"run_id": "OLD", "status": "VERIFICATION_PENDING", "verification_run_id": "V-OLD", "resumed": True},
    )
    assert out["result"] == "FINALIZED" and seen["audit_run_id"] == "OLD" and out["primary"]["resumed"] is True


def test_pipeline_waits_for_a_retryable_verification_job(monkeypatch: pytest.MonkeyPatch) -> None:
    out = _pipeline(
        monkeypatch,
        {"run_id": "R", "status": "VERIFICATION_PENDING", "verification_run_id": "V"},
        [
            {"audit_run_id": "R", "status": "RETRYABLE_FAILURE", "structured_submission": None},
            # -> waits for the job's back-off right away, then retries it
            {"audit_run_id": "R", "status": "RUNNING", "structured_submission": "SUBMITTED"},
        ],
        lambda db, **kw: {"status": "READY_FOR_REVIEW"},
        retry_waits=[30.0],
    )
    assert out["result"] == "FINALIZED"


def test_pipeline_finalizes_after_submitted_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fin(db, **kw):
        seen.update(kw)
        return {"status": "READY_FOR_REVIEW"}

    out = _pipeline(monkeypatch, {"run_id": "R", "status": "VERIFICATION_PENDING", "verification_run_id": "V"},
                    [{"audit_run_id": "R", "status": "RUNNING", "structured_submission": "SUBMITTED"}], fin)
    assert out["result"] == "FINALIZED" and seen["audit_run_id"] == "R" and seen["verification_run_id"] == "V"


@pytest.mark.parametrize("primary, jobs, expected", [
    (None, [], "PRIMARY_NOT_READY_FOR_VERIFICATION"),
    ({"run_id": "R", "status": "FAILED"}, [], "PRIMARY_NOT_READY_FOR_VERIFICATION"),
    ({"run_id": "R", "status": "VERIFICATION_PENDING"}, [None], "VERIFICATION_NOT_SUBMITTED"),
    ({"run_id": "R", "status": "VERIFICATION_PENDING"},
     [{"audit_run_id": "R", "status": "RUNNING", "structured_submission": "REJECTED"}], "VERIFICATION_NOT_SUBMITTED"),
])
def test_pipeline_stops_with_explicit_result(monkeypatch: pytest.MonkeyPatch, primary: Any, jobs: list[Any], expected: str) -> None:
    out = _pipeline(monkeypatch, primary, jobs, lambda *a, **k: pytest.fail("must not finalize"))
    assert out["result"] == expected


def test_pipeline_reports_finalize_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a, **k):
        raise RuntimeError("UNVERIFIABLE candidates remain")

    out = _pipeline(monkeypatch, {"run_id": "R", "status": "VERIFICATION_PENDING"},
                    [{"audit_run_id": "R", "status": "RUNNING", "structured_submission": "SUBMITTED"}], boom)
    assert out["result"] == "FINALIZE_BLOCKED" and "UNVERIFIABLE" in out["finalize_error"]


# --- agy structured_output is authoritative (regression from the first real end-to-end run) ------

class _Res:
    def __init__(self, response_text: str, structured: Any) -> None:
        self.response_text = response_text
        self.events = [{"event": "step_update", "step_update": {}},
                       {"event": "result", "result": {"response": response_text, "structured_output": structured}}]


def test_structured_output_takes_precedence_over_response_text() -> None:
    good = {"findings": [FINDING]}
    # Real run: the plain response text held a different, schema-invalid object (missing 'title').
    stale = json.dumps({"findings": [{k: v for k, v in FINDING.items() if k != "title"}]})
    payload = sd.agent_result_payload(_Res(stale, good))
    assert payload == good
    assert sd.parse_structured_result(payload, sd.PRIMARY_RESULT_SCHEMA)["findings"][0]["title"] == FINDING["title"]


def test_falls_back_to_response_text_without_structured_output() -> None:
    res = _Res(json.dumps({"findings": []}), None)
    assert sd.agent_result_payload(res) == json.dumps({"findings": []})
    assert sd.structured_output_from_events([]) is None


def test_structured_output_is_still_server_validated() -> None:
    with pytest.raises(sd.StructuredDeliveryError):
        sd.parse_structured_result({"findings": [{"finding_id": "x"}]}, sd.PRIMARY_RESULT_SCHEMA)


def test_pipeline_runs_the_followup_verification_round(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Any] = []

    def fin(db, **kw):
        calls.append(kw["verification_run_id"])
        return {"status": "VERIFICATION_PENDING", "followup_verification_run_id": "V-DISC"} if len(calls) == 1 else {"status": "READY_FOR_REVIEW"}

    out = _pipeline(
        monkeypatch,
        {"run_id": "R", "status": "VERIFICATION_PENDING", "verification_run_id": "V"},
        [
            {"audit_run_id": "R", "status": "RUNNING", "structured_submission": "SUBMITTED"},
            {"audit_run_id": "R", "status": "RUNNING", "structured_submission": "SUBMITTED"},
        ],
        fin,
    )
    assert out["result"] == "FINALIZED" and calls == ["V", "V-DISC"]
