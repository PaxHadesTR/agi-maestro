"""The advisory (E4) path: verdicts by evidence class, finalization, the cap, promotion and issue export.

ADR 0014 §3 and §8 step 6. The fixtures are the ones the second-pass verification tests use
(``test_second_pass_verification._seed_project_and_run``), so a run here is a real run: a git repository, a snapshot,
candidates, a verifier submission and a finalization.

Nothing here calls ``gh``: the export takes an injected command runner, and the CLI test refuses before any command.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import advisories as adv  # noqa: E402
from agi_maestro import cli  # noqa: E402
from agi_maestro.cli_exit import NeedsHuman, Usage  # noqa: E402
from agi_maestro.db import (  # noqa: E402
    SCHEMA_VERSION,
    connect,
    ingest_findings,
    initialize,
    schema_version,
)
from agi_maestro.review import ADVISORY_NOTE, generate_review_report  # noqa: E402
from agi_maestro.verification import (  # noqa: E402
    ADVISORY_FINDING_VERDICTS,
    ADVISORY_VERDICTS,
    ALLOWED_VERDICTS,
    _select_candidates_for_verification_run,
    allowed_verdicts_for,
    build_verification_prompt,
    finalize_verified_report,
    structured_verdicts_problem,
    submit_verification_results,
)
from test_second_pass_verification import PRIMARY_MODEL, _seed_project_and_run  # noqa: E402

# The location every fixture cites: the negative-amount path of the seeded repository.
LOCATION = {
    "file_path": "src/payment.py",
    "line_start": 4,
    "line_end": 9,
    "symbol": "charge_card",
    "evidence_excerpt": "balance_delta = -amount",
}


def _candidate(**overrides: Any) -> dict[str, Any]:
    """A candidate finding that passes ``validate_finding_item`` for the seeded repository."""
    item: dict[str, Any] = {
        "finding_id": "F-ADV-1",
        "fingerprint": "fp-adv-1",
        "title": "The charge path has no test that would catch a negative amount",
        "check_id": "TEST-GAP",
        "subcategory": "COVERAGE",
        "severity": "MEDIUM",
        "confidence": "LIKELY",
        "file_path": "src/payment.py",
        "symbol": "charge_card",
        "line_start": 4,
        "line_end": 9,
        "evidence": "balance_delta = -amount",
        "impact": "A regression in the negative-amount guard would ship unnoticed.",
        "recommendation": "Add a test that charges a negative amount and asserts the refusal.",
    }
    item.update(overrides)
    return item


def _result(
    candidate_id: str,
    verdict: str,
    *,
    severity: str = "MEDIUM",
    confidence: str = "LIKELY",
    evidence: dict[str, Any] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    """One verifier result item; ``evidence`` defaults to the fixture location."""
    item: dict[str, Any] = {
        "candidate_finding_id": candidate_id,
        "verdict": verdict,
        "verified_severity": severity,
        "verified_confidence": confidence,
        "technical_rationale": "Reviewed against the snapshot.",
        "source_evidence": dict(LOCATION) if evidence is None else evidence,
        "remediation_review": "Adding a test is safe.",
        "remediation_safe": True,
        "acceptance_criteria": "The new test fails without the guard and passes with it.",
    }
    item.update(overrides)
    return item


def _discovered(**overrides: Any) -> dict[str, Any]:
    """A verifier-discovered candidate: a defect the verifier found itself, held back for the follow-up round."""
    item: dict[str, Any] = {
        "finding_id": "F-DISC-1",
        "fingerprint": "fp-disc-1",
        "title": "The receipt path strips the order id twice",
        "check_id": "BUG-LOGIC",
        "subcategory": "LOGIC",
        "severity": "MEDIUM",
        "confidence": "LIKELY",
        "file_path": "src/payment.py",
        "symbol": "format_receipt",
        "line_start": 11,
        "line_end": 12,
        "evidence": "return f'Receipt: {order_id.strip()}'",
        "impact": "A doubled strip changes the receipt text.",
        "recommendation": "Strip the order id once, in the caller.",
    }
    item.update(overrides)
    return item


# The location of the verifier-discovered candidate: the receipt path of the seeded repository.
DISC_LOCATION = {
    "file_path": "src/payment.py",
    "line_start": 11,
    "line_end": 12,
    "symbol": "format_receipt",
    "evidence_excerpt": "return f'Receipt: {order_id.strip()}'",
}


def _ingest(
    tmp_path: Path,
    *,
    run_id: str,
    findings: list[dict[str, Any]],
    project_key: str = "pay",
) -> tuple[Path, Path, str, str]:
    """Seed a project and a run, publish the candidates, and return the verification run id."""
    db_path, repo_dir, head_sha = _seed_project_and_run(tmp_path, project_key=project_key, run_id=run_id)
    stats = ingest_findings(
        db_path,
        project_key=project_key,
        run_id=run_id,
        findings=findings,
        report_dir=tmp_path / "reports" / run_id,
        repo_path=repo_dir,
    )
    return db_path, repo_dir, head_sha, str(stats["verification_run_id"])


def _submit(
    db_path: Path,
    *,
    run_id: str,
    verification_run_id: str,
    results: list[dict[str, Any]],
) -> None:
    submit_verification_results(
        db_path,
        audit_run_id=run_id,
        verification_run_id=verification_run_id,
        verifier_conversation_id=f"conv-verifier-{run_id.lower()}",
        verification_results=results,
    )


def _publish_and_finalize(
    tmp_path: Path,
    *,
    run_id: str,
    findings: list[dict[str, Any]],
    results: list[dict[str, Any]],
) -> tuple[Path, Path, dict[str, Any]]:
    db_path, repo_dir, _, vrun_id = _ingest(tmp_path, run_id=run_id, findings=findings)
    _submit(db_path, run_id=run_id, verification_run_id=vrun_id, results=results)
    fin = finalize_verified_report(db_path, audit_run_id=run_id, verification_run_id=vrun_id)
    return db_path, repo_dir, fin


def _add_run(db_path: Path, *, run_id: str, head_sha: str, project_key: str = "pay") -> None:
    """A second audit run of the same project and repository (the first one is closed first)."""
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET status='COMPLETED' WHERE project_key=? AND status != 'COMPLETED'",
            (project_key,),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash,
                   agent_conversation_id, primary_model, primary_model_attestation)
               VALUES(?, ?, 'PRIMARY_AUDIT_RUNNING', ?, 'clean', ?, ?, 'RUNTIME_ATTESTED')""",
            (run_id, project_key, head_sha, f"conv-primary-{run_id.lower()}", PRIMARY_MODEL),
        )
        conn.commit()


def _finding_row(db_path: Path, finding_id: str) -> Any:
    with connect(db_path) as conn:
        return conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- verdicts by evidence class -----------------------------------------------------------------------------------


def test_the_verdict_set_is_the_union_of_the_two_classes() -> None:
    assert set(ADVISORY_VERDICTS) == {"PLAUSIBLE", "NOT_PLAUSIBLE"}
    assert set(ADVISORY_FINDING_VERDICTS) == {"PLAUSIBLE", "ADVISORY"}
    assert set(ALLOWED_VERDICTS) == {
        "CONFIRMED", "PARTIALLY_CONFIRMED", "REJECTED", "UNVERIFIABLE",
        "ADVISORY", "PLAUSIBLE", "NOT_PLAUSIBLE",
    }


def test_an_e2_candidate_takes_the_code_verdicts_and_advisory_only_when_its_check_allows_e4() -> None:
    authz = {"evidence_class": "E2", "check_id": "SEC-AUTHZ"}
    assert allowed_verdicts_for(authz) == (
        "CONFIRMED", "PARTIALLY_CONFIRMED", "REJECTED", "UNVERIFIABLE", "ADVISORY",
    )
    injection = {"evidence_class": "E2", "check_id": "SEC-INJECTION"}
    assert "ADVISORY" not in allowed_verdicts_for(injection)
    assert allowed_verdicts_for(injection) == ("CONFIRMED", "PARTIALLY_CONFIRMED", "REJECTED", "UNVERIFIABLE")


def test_an_e4_candidate_takes_only_the_plausibility_review() -> None:
    assert allowed_verdicts_for({"evidence_class": "E4", "check_id": "TEST-GAP"}) == ADVISORY_VERDICTS
    # Even a check that also allows E2: the candidate's own class decides.
    assert allowed_verdicts_for({"evidence_class": "E4", "check_id": "SEC-AUTHZ"}) == ADVISORY_VERDICTS


def test_an_advisory_verdict_on_a_check_that_allows_e4_becomes_an_e4_finding(tmp_path: Path) -> None:
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-AUTHZ",
        findings=[
            _candidate(
                finding_id="F-AUTHZ-1",
                fingerprint="fp-authz-1",
                title="Tenant isolation is not enforced on the export path",
                check_id="SEC-AUTHZ",
                subcategory="AUTHZ",
            )
        ],
        results=[_result("F-AUTHZ-1", "ADVISORY")],
    )
    assert fin["canonical_finding_ids"] == ["F-AUTHZ-1"]
    row = _finding_row(db_path, "F-AUTHZ-1")
    assert row["evidence_class"] == "E4"
    assert row["advisory_origin"] == "candidate"
    assert row["verification_status"] == "VERIFIED"
    assert int(row["execution_eligible"]) == 0


def test_an_advisory_verdict_on_a_check_without_e4_is_refused(tmp_path: Path) -> None:
    db_path, _, _, vrun_id = _ingest(
        tmp_path,
        run_id="RUN-ADV-INJECTION",
        findings=[
            _candidate(
                finding_id="F-INJ-1",
                fingerprint="fp-inj-1",
                title="The query is built from an unvalidated parameter",
                check_id="SEC-INJECTION",
                subcategory="INJECTION",
            )
        ],
    )
    with pytest.raises(ValueError, match="Invalid verdict 'ADVISORY'"):
        _submit(
            db_path,
            run_id="RUN-ADV-INJECTION",
            verification_run_id=vrun_id,
            results=[_result("F-INJ-1", "ADVISORY")],
        )


def test_a_plausible_verdict_on_an_e4_candidate_becomes_an_advisory(tmp_path: Path) -> None:
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-PLAUSIBLE",
        findings=[_candidate()],
        results=[_result("F-ADV-1", "PLAUSIBLE")],
    )
    assert fin["canonical_finding_ids"] == ["F-ADV-1"]
    row = _finding_row(db_path, "F-ADV-1")
    assert row["evidence_class"] == "E4"
    assert row["advisory_origin"] == "advisory"
    assert row["verification_status"] == "VERIFIED"
    assert int(row["execution_eligible"]) == 0


def test_a_confirmed_verdict_on_an_e4_candidate_is_refused(tmp_path: Path) -> None:
    db_path, _, _, vrun_id = _ingest(tmp_path, run_id="RUN-ADV-CONFIRMED", findings=[_candidate()])
    with pytest.raises(ValueError, match="Invalid verdict 'CONFIRMED'"):
        _submit(
            db_path,
            run_id="RUN-ADV-CONFIRMED",
            verification_run_id=vrun_id,
            results=[_result("F-ADV-1", "CONFIRMED")],
        )


def test_not_plausible_is_counted_as_a_rejection_and_creates_no_finding(tmp_path: Path) -> None:
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-NOT-PLAUSIBLE",
        findings=[_candidate()],
        results=[_result("F-ADV-1", "NOT_PLAUSIBLE")],
    )
    assert fin["canonical_finding_ids"] == []
    assert fin["stats"]["rejected_count"] == 1
    assert fin["stats"]["advisory_count"] == 0
    with connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
        candidate = conn.execute(
            "SELECT status FROM candidate_findings WHERE candidate_finding_id='F-ADV-1'"
        ).fetchone()
    assert candidate["status"] == "REJECTED"


def test_not_plausible_without_evidence_is_a_rejection_with_no_evidence_anomaly(tmp_path: Path) -> None:
    """NOT_PLAUSIBLE is a rejection with no finding: no evidence is required and none is ever an anomaly."""
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-NOT-PLAUSIBLE-NO-EVIDENCE",
        findings=[
            _candidate(
                finding_id="F-NP-1",
                fingerprint="fp-np-1",
                title="The refund path has no test",
                file_path=None,
                symbol=None,
                line_start=None,
                line_end=None,
            ),
            _candidate(
                finding_id="F-NP-2",
                fingerprint="fp-np-2",
                title="The payout path has no test",
                file_path=None,
                symbol=None,
                line_start=None,
                line_end=None,
            ),
        ],
        results=[
            _result("F-NP-1", "NOT_PLAUSIBLE", source_evidence=None),
            _result("F-NP-2", "NOT_PLAUSIBLE", evidence={}),
        ],
    )
    assert fin["canonical_finding_ids"] == []
    assert fin["stats"]["rejected_count"] == 2
    assert fin["stats"]["advisory_count"] == 0
    with connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
        statuses = {
            str(row["candidate_finding_id"]): str(row["evidence_validation_status"])
            for row in conn.execute(
                "SELECT candidate_finding_id, evidence_validation_status FROM finding_verification_results"
            ).fetchall()
        }
        candidates = {
            str(row["candidate_finding_id"]): str(row["status"])
            for row in conn.execute("SELECT candidate_finding_id, status FROM candidate_findings").fetchall()
        }
        anomaly = conn.execute(
            "SELECT evidence_anomaly_json FROM audit_runs WHERE run_id='RUN-ADV-NOT-PLAUSIBLE-NO-EVIDENCE'"
        ).fetchone()
    assert statuses == {"F-NP-1": "PASSED", "F-NP-2": "PASSED"}
    assert candidates == {"F-NP-1": "REJECTED", "F-NP-2": "REJECTED"}
    assert anomaly["evidence_anomaly_json"] in (None, "", "{}")


def test_structured_verdicts_problem_accepts_not_plausible_without_evidence() -> None:
    """The headless submission check exempts NOT_PLAUSIBLE from the evidence requirement, like an advisory."""
    payload = {
        "verification_results": [
            {
                "candidate_finding_id": "F-NP-1",
                "verdict": "NOT_PLAUSIBLE",
                "technical_rationale": "The observation does not hold.",
                "remediation_review": "Nothing to remediate.",
                "acceptance_criteria": "None: the claim is rejected.",
                "source_evidence": None,
            }
        ]
    }
    assert structured_verdicts_problem(payload, ["F-NP-1"]) is None


# --- the evidence gate --------------------------------------------------------------------------------------------


def test_a_fabricated_excerpt_on_an_advisory_is_rejected(tmp_path: Path) -> None:
    fabricated = dict(LOCATION)
    fabricated["evidence_excerpt"] = "this line is not in the file at all"
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-FABRICATED",
        findings=[_candidate()],
        results=[_result("F-ADV-1", "PLAUSIBLE", evidence=fabricated)],
    )
    assert fin["canonical_finding_ids"] == []
    with connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
        result = conn.execute(
            "SELECT evidence_validation_status FROM finding_verification_results "
            "WHERE candidate_finding_id='F-ADV-1'"
        ).fetchone()
    assert result["evidence_validation_status"] == "FABRICATED_REFERENCE"


def test_an_advisory_without_a_location_is_accepted(tmp_path: Path) -> None:
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-NO-LOCATION",
        findings=[
            _candidate(
                finding_id="F-ADV-NOLOC",
                fingerprint="fp-adv-noloc",
                title="The repository has no test for the refund path",
                file_path=None,
                symbol=None,
                line_start=None,
                line_end=None,
            )
        ],
        results=[_result("F-ADV-NOLOC", "PLAUSIBLE", evidence={})],
    )
    assert fin["canonical_finding_ids"] == ["F-ADV-NOLOC"]
    row = _finding_row(db_path, "F-ADV-NOLOC")
    assert row["evidence_class"] == "E4"
    assert row["advisory_origin"] == "advisory"
    assert row["file_path"] is None and row["line_start"] is None and row["line_end"] is None


def test_an_unlocated_plausible_on_a_fabricated_candidate_location_is_rejected(tmp_path: Path) -> None:
    """The verifier cites no location, so the candidate's own location is checked: a fabricated one rejects it."""
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-FABRICATED-CANDIDATE",
        findings=[
            _candidate(
                file_path="nonexistent.py",
                line_start=10,
                line_end=20,
                evidence="def fake(): pass",
            )
        ],
        results=[_result("F-ADV-1", "PLAUSIBLE", evidence={})],
    )
    assert fin["canonical_finding_ids"] == []
    with connect(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
        result = conn.execute(
            "SELECT evidence_validation_status FROM finding_verification_results "
            "WHERE candidate_finding_id='F-ADV-1'"
        ).fetchone()
        candidate = conn.execute(
            "SELECT status FROM candidate_findings WHERE candidate_finding_id='F-ADV-1'"
        ).fetchone()
    assert result["evidence_validation_status"] == "FABRICATED_REFERENCE"
    assert candidate["status"] == "REJECTED"


def test_an_unlocated_plausible_keeps_the_candidates_validated_location(tmp_path: Path) -> None:
    """The verifier cites no location and the candidate has a full one: the gate checks it and it is kept."""
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-CANDIDATE-LOCATION",
        findings=[_candidate()],
        results=[_result("F-ADV-1", "PLAUSIBLE", evidence={})],
    )
    assert fin["canonical_finding_ids"] == ["F-ADV-1"]
    row = _finding_row(db_path, "F-ADV-1")
    assert row["file_path"] == "src/payment.py"
    assert row["line_start"] == 4 and row["line_end"] == 9
    assert row["symbol"] == "charge_card"
    assert row["evidence"] == "balance_delta = -amount"


def test_an_advisory_without_a_full_location_stores_no_coordinates(tmp_path: Path) -> None:
    """Neither side has a full location: the finding keeps NULL coordinates and no candidate excerpt."""
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-PARTIAL-LOCATION",
        findings=[_candidate(file_path="src/payment.py", symbol=None, line_start=None, line_end=None)],
        results=[_result("F-ADV-1", "PLAUSIBLE", evidence={})],
    )
    assert fin["canonical_finding_ids"] == ["F-ADV-1"]
    row = _finding_row(db_path, "F-ADV-1")
    assert row["file_path"] is None and row["line_start"] is None and row["line_end"] is None
    assert row["symbol"] is None
    assert row["evidence"] == ""


def test_a_stale_located_advisory_fails_the_run_as_stale(tmp_path: Path) -> None:
    """A stale evidence check on a located advisory is a run-level condition, exactly as for a confirmed finding."""
    db_path, _, _, vrun_id = _ingest(tmp_path, run_id="RUN-ADV-STALE", findings=[_candidate()])
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE candidate_findings SET evidence_sha256=? WHERE candidate_finding_id='F-ADV-1'",
            ("0" * 64,),
        )
        conn.commit()
    _submit(
        db_path,
        run_id="RUN-ADV-STALE",
        verification_run_id=vrun_id,
        results=[_result("F-ADV-1", "PLAUSIBLE")],
    )
    with pytest.raises(RuntimeError, match="EXCERPT_HASH_DRIFT"):
        finalize_verified_report(db_path, audit_run_id="RUN-ADV-STALE", verification_run_id=vrun_id)
    with connect(db_path) as conn:
        run = conn.execute("SELECT status FROM audit_runs WHERE run_id='RUN-ADV-STALE'").fetchone()
        vrun = conn.execute(
            "SELECT status, error_code FROM audit_verification_runs WHERE verification_run_id=?", (vrun_id,)
        ).fetchone()
        anomaly = conn.execute(
            "SELECT evidence_anomaly_json FROM audit_runs WHERE run_id='RUN-ADV-STALE'"
        ).fetchone()
    assert run["status"] == "VERIFICATION_STALE"
    assert vrun["status"] == "STALE"
    assert vrun["error_code"] == "EXCERPT_HASH_DRIFT"
    assert anomaly["evidence_anomaly_json"] in (None, "", "{}")


# --- the noise cap ------------------------------------------------------------------------------------------------


def _four_advisories() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Four plausible advisories of four severities, all of the same check."""
    severities = ("LOW", "CRITICAL", "MEDIUM", "HIGH")
    findings: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    for index, severity in enumerate(severities, start=1):
        finding_id = f"F-CAP-{index}"
        findings.append(
            _candidate(
                finding_id=finding_id,
                fingerprint=f"fp-cap-{index}",
                title=f"Critical path {index} has no effective test",
                severity=severity,
            )
        )
        results.append(_result(finding_id, "PLAUSIBLE", severity=severity))
    return findings, results


def test_the_cap_keeps_the_highest_severities_and_counts_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("agi_maestro.audit_catalog.max_advisories", lambda: 2)
    findings, results = _four_advisories()
    db_path, _, fin = _publish_and_finalize(
        tmp_path, run_id="RUN-ADV-CAP", findings=findings, results=results
    )
    assert fin["stats"]["advisories_kept"] == 2
    assert fin["stats"]["advisories_capped"] == 2
    with connect(db_path) as conn:
        kept = {
            str(row["finding_id"]): str(row["severity"])
            for row in conn.execute("SELECT finding_id, severity FROM findings").fetchall()
        }
        run = conn.execute("SELECT advisories_capped FROM audit_runs WHERE run_id='RUN-ADV-CAP'").fetchone()
        events = [
            str(row["event_type"])
            for row in conn.execute(
                "SELECT event_type FROM audit_events WHERE run_id='RUN-ADV-CAP'"
            ).fetchall()
        ]
    assert kept == {"F-CAP-2": "CRITICAL", "F-CAP-4": "HIGH"}
    assert int(run["advisories_capped"]) == 2
    assert "ADVISORIES_CAPPED" in events


def test_the_cap_does_not_count_advisories_that_stay_dismissed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-detected advisory that stays DISMISSED takes no cap slot, so the new open ones are kept."""
    monkeypatch.setattr("agi_maestro.audit_catalog.max_advisories", lambda: 2)
    db_path, repo_dir, head_sha, vrun_id = _ingest(
        tmp_path,
        run_id="RUN-DISM-1",
        findings=[
            _candidate(
                finding_id="F-DISM-1",
                fingerprint="fp-dism-1",
                title="The refund path has no test",
                severity="HIGH",
            ),
            _candidate(
                finding_id="F-DISM-2",
                fingerprint="fp-dism-2",
                title="The charge path has no test",
                severity="HIGH",
            ),
        ],
    )
    _submit(
        db_path,
        run_id="RUN-DISM-1",
        verification_run_id=vrun_id,
        results=[
            _result("F-DISM-1", "PLAUSIBLE", severity="HIGH"),
            _result("F-DISM-2", "PLAUSIBLE", severity="HIGH"),
        ],
    )
    finalize_verified_report(db_path, audit_run_id="RUN-DISM-1", verification_run_id=vrun_id)
    with connect(db_path) as conn:
        conn.execute("UPDATE findings SET lifecycle='DISMISSED' WHERE finding_id IN ('F-DISM-1', 'F-DISM-2')")
        conn.commit()

    _add_run(db_path, run_id="RUN-DISM-2", head_sha=head_sha)
    stats = ingest_findings(
        db_path,
        project_key="pay",
        run_id="RUN-DISM-2",
        findings=[
            _candidate(
                finding_id="F-DISM-1B",
                fingerprint="fp-dism-1",
                title="The refund path has no test",
                severity="HIGH",
            ),
            _candidate(
                finding_id="F-DISM-2B",
                fingerprint="fp-dism-2",
                title="The charge path has no test",
                severity="HIGH",
            ),
            _candidate(
                finding_id="F-DISM-3",
                fingerprint="fp-dism-3",
                title="The payout path has no test",
                severity="MEDIUM",
            ),
            _candidate(
                finding_id="F-DISM-4",
                fingerprint="fp-dism-4",
                title="The ledger path has no test",
                severity="MEDIUM",
            ),
        ],
        report_dir=tmp_path / "reports" / "RUN-DISM-2",
        repo_path=repo_dir,
    )
    vrun_2 = str(stats["verification_run_id"])
    _submit(
        db_path,
        run_id="RUN-DISM-2",
        verification_run_id=vrun_2,
        results=[
            _result("F-DISM-1B", "PLAUSIBLE", severity="HIGH"),
            _result("F-DISM-2B", "PLAUSIBLE", severity="HIGH"),
            _result("F-DISM-3", "PLAUSIBLE", severity="MEDIUM"),
            _result("F-DISM-4", "PLAUSIBLE", severity="MEDIUM"),
        ],
    )
    fin = finalize_verified_report(db_path, audit_run_id="RUN-DISM-2", verification_run_id=vrun_2)
    assert fin["stats"]["advisories_kept"] == 2
    assert fin["stats"]["advisories_capped"] == 0
    with connect(db_path) as conn:
        lifecycles = {
            str(row["finding_id"]): str(row["lifecycle"])
            for row in conn.execute("SELECT finding_id, lifecycle FROM findings").fetchall()
        }
    assert lifecycles["F-DISM-1"] == "DISMISSED"
    assert lifecycles["F-DISM-2"] == "DISMISSED"
    assert lifecycles["F-DISM-3"] == "OPEN"
    assert lifecycles["F-DISM-4"] == "OPEN"


def test_two_duplicate_advisories_give_one_finding_and_one_cap_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An advisory may merge into another advisory: the pair is one finding and takes one cap slot."""
    monkeypatch.setattr("agi_maestro.audit_catalog.max_advisories", lambda: 1)
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-DUP",
        findings=[
            _candidate(
                finding_id="F-DUP-1",
                fingerprint="fp-dup-1",
                title="The refund path has no test",
                severity="MEDIUM",
            ),
            _candidate(
                finding_id="F-DUP-2",
                fingerprint="fp-dup-2",
                title="The refund path has no effective test",
                severity="HIGH",
            ),
        ],
        results=[
            _result("F-DUP-1", "PLAUSIBLE", severity="MEDIUM"),
            _result("F-DUP-2", "PLAUSIBLE", severity="HIGH", duplicate_of="F-DUP-1"),
        ],
    )
    assert fin["stats"]["advisories_kept"] == 1
    assert fin["stats"]["advisories_capped"] == 0
    assert fin["stats"]["merged_duplicates"] == 1
    with connect(db_path) as conn:
        rows = conn.execute("SELECT finding_id, severity, evidence_class FROM findings").fetchall()
        duplicate = conn.execute(
            "SELECT status, canonical_finding_id FROM candidate_findings WHERE candidate_finding_id='F-DUP-2'"
        ).fetchone()
    assert [(row["finding_id"], row["severity"], row["evidence_class"]) for row in rows] == [
        ("F-DUP-1", "HIGH", "E4")
    ]
    assert duplicate["status"] == "PLAUSIBLE"
    assert duplicate["canonical_finding_id"] == "F-DUP-1"


def test_a_defect_is_not_merged_into_an_advisory(tmp_path: Path) -> None:
    """A defect outranks an advisory: a CONFIRMED candidate pointing at an advisory is ignored, not merged."""
    db_path, _, fin = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-DUP-DEFECT",
        findings=[
            _candidate(finding_id="F-DUP-ADV", fingerprint="fp-dup-adv", title="The refund path has no test"),
            _candidate(
                finding_id="F-DUP-DEF",
                fingerprint="fp-dup-def",
                title="The negative amount is credited instead of refused",
                check_id="BUG-LOGIC",
                subcategory="LOGIC",
            ),
        ],
        results=[
            _result("F-DUP-ADV", "PLAUSIBLE"),
            _result("F-DUP-DEF", "CONFIRMED", duplicate_of="F-DUP-ADV"),
        ],
    )
    assert fin["stats"]["merged_duplicates"] == 0
    assert sorted(fin["canonical_finding_ids"]) == ["F-DUP-ADV", "F-DUP-DEF"]
    with connect(db_path) as conn:
        event = conn.execute(
            "SELECT details FROM audit_events WHERE run_id='RUN-ADV-DUP-DEFECT' "
            "AND event_type='DUPLICATE_FINDINGS_MERGED'"
        ).fetchone()
        classes = {
            str(row["finding_id"]): str(row["evidence_class"])
            for row in conn.execute("SELECT finding_id, evidence_class FROM findings").fetchall()
        }
    details = json.loads(str(event["details"]))
    assert details["merged"] == []
    assert [item["candidate_finding_id"] for item in details["ignored"]] == ["F-DUP-DEF"]
    assert classes == {"F-DUP-ADV": "E4", "F-DUP-DEF": "E2"}


# --- promotion ----------------------------------------------------------------------------------------------------


def test_an_open_advisory_is_promoted_when_a_later_run_confirms_it_as_e2(tmp_path: Path) -> None:
    db_path, repo_dir, head_sha, vrun_id = _ingest(
        tmp_path,
        run_id="RUN-PROMOTE-1",
        findings=[_candidate(finding_id="F-PROMOTE", fingerprint="fp-promote-1")],
    )
    _submit(
        db_path,
        run_id="RUN-PROMOTE-1",
        verification_run_id=vrun_id,
        results=[_result("F-PROMOTE", "PLAUSIBLE")],
    )
    finalize_verified_report(db_path, audit_run_id="RUN-PROMOTE-1", verification_run_id=vrun_id)
    before = _finding_row(db_path, "F-PROMOTE")
    assert (before["evidence_class"], before["advisory_origin"]) == ("E4", "advisory")
    assert int(before["execution_eligible"]) == 0

    # A later run finds code evidence for the same fingerprint: the same finding becomes E2 and executable.
    _add_run(db_path, run_id="RUN-PROMOTE-2", head_sha=head_sha)
    stats = ingest_findings(
        db_path,
        project_key="pay",
        run_id="RUN-PROMOTE-2",
        findings=[
            _candidate(
                finding_id="F-PROMOTE-E2",
                fingerprint="fp-promote-1",
                title="The negative amount is credited instead of refused",
                check_id="BUG-LOGIC",
                subcategory="LOGIC",
            )
        ],
        report_dir=tmp_path / "reports" / "RUN-PROMOTE-2",
        repo_path=repo_dir,
    )
    vrun_2 = str(stats["verification_run_id"])
    _submit(
        db_path,
        run_id="RUN-PROMOTE-2",
        verification_run_id=vrun_2,
        results=[_result("F-PROMOTE-E2", "CONFIRMED", severity="HIGH")],
    )
    fin = finalize_verified_report(db_path, audit_run_id="RUN-PROMOTE-2", verification_run_id=vrun_2)
    assert fin["stats"]["promoted_from_advisory"] == 1

    after = _finding_row(db_path, "F-PROMOTE")
    assert after["evidence_class"] == "E2"
    assert after["advisory_origin"] is None
    assert after["verification_status"] == "VERIFIED"
    assert int(after["execution_eligible"]) == 1
    with connect(db_path) as conn:
        history = conn.execute(
            "SELECT reason FROM finding_history WHERE finding_id='F-PROMOTE' ORDER BY history_id"
        ).fetchall()
    assert "PROMOTED_FROM_ADVISORY" in [str(row["reason"]) for row in history]


# --- follow-up rounds ---------------------------------------------------------------------------------------------


def test_a_follow_up_round_finalizes_and_a_capped_advisory_is_not_reselected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A -DISC round decides only its own candidate, and a re-verification never re-selects a capped advisory."""
    monkeypatch.setattr("agi_maestro.audit_catalog.max_advisories", lambda: 1)
    db_path, _, _, vrun_id = _ingest(
        tmp_path,
        run_id="RUN-ADV-DISC",
        findings=[
            _candidate(
                finding_id="F-DISC-ADV-1",
                fingerprint="fp-disc-adv-1",
                title="The refund path has no test",
                severity="HIGH",
            ),
            _candidate(
                finding_id="F-DISC-ADV-2",
                fingerprint="fp-disc-adv-2",
                title="The charge path has no test",
                severity="MEDIUM",
            ),
        ],
    )
    submit_verification_results(
        db_path,
        audit_run_id="RUN-ADV-DISC",
        verification_run_id=vrun_id,
        verifier_conversation_id="conv-verifier-run-adv-disc",
        verification_results=[
            _result("F-DISC-ADV-1", "PLAUSIBLE", severity="HIGH"),
            _result("F-DISC-ADV-2", "PLAUSIBLE", severity="MEDIUM"),
        ],
        verifier_discovered_findings=[_discovered()],
    )
    fin = finalize_verified_report(db_path, audit_run_id="RUN-ADV-DISC", verification_run_id=vrun_id)
    assert fin["stats"]["advisories_kept"] == 1
    assert fin["stats"]["advisories_capped"] == 1
    assert fin["pending_discovered_candidate_ids"] == ["F-DISC-1"]
    disc_vrun_id = fin["followup_verification_run_id"]
    assert disc_vrun_id == "VRUN-RUN-ADV-DISC-DISC"

    # The follow-up round decides the verifier-discovered candidate; the primary round's advisories are resolved.
    # A different conversation verifies it: the one that discovered it cannot confirm it (HIGH-03).
    submit_verification_results(
        db_path,
        audit_run_id="RUN-ADV-DISC",
        verification_run_id=disc_vrun_id,
        verifier_conversation_id="conv-verifier-run-adv-disc-followup",
        verification_results=[_result("F-DISC-1", "CONFIRMED", evidence=DISC_LOCATION)],
    )
    disc_fin = finalize_verified_report(db_path, audit_run_id="RUN-ADV-DISC", verification_run_id=disc_vrun_id)
    assert "F-DISC-1" in disc_fin["canonical_finding_ids"]

    # A re-verification never re-selects the capped advisory (canonical_finding_id NULL, status PLAUSIBLE).
    with connect(db_path) as conn:
        reselected = [
            str(row["candidate_finding_id"])
            for row in _select_candidates_for_verification_run(conn, "RUN-ADV-DISC", "VRUN-RUN-ADV-DISC-RE")
        ]
        capped = conn.execute(
            "SELECT status, canonical_finding_id FROM candidate_findings WHERE candidate_finding_id='F-DISC-ADV-2'"
        ).fetchone()
    assert capped["status"] == "PLAUSIBLE" and capped["canonical_finding_id"] is None
    assert reselected == []


# --- the report ---------------------------------------------------------------------------------------------------


def test_the_report_shows_the_origin_the_impact_and_the_recommendation(tmp_path: Path) -> None:
    db_path, _, _ = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-REPORT",
        findings=[
            _candidate(
                finding_id="F-REP-CAND",
                fingerprint="fp-rep-cand",
                title="Tenant isolation is not enforced on the export path",
                check_id="SEC-AUTHZ",
                subcategory="AUTHZ",
            ),
            _candidate(finding_id="F-REP-ADV", fingerprint="fp-rep-adv"),
        ],
        results=[
            _result("F-REP-CAND", "ADVISORY"),
            _result("F-REP-ADV", "PLAUSIBLE"),
        ],
    )
    text = generate_review_report(db_path, project_key="pay", run_id="RUN-ADV-REPORT")
    advisories = text[text.index("## 3. Advisories (E4)"):text.index("## 4. Scope")]
    assert "came in as a candidate, not proven" in advisories
    assert "came in as an advisory" in advisories
    assert "F-REP-CAND" in advisories and "F-REP-ADV" in advisories
    assert "**Check:** `SEC-AUTHZ`" in advisories
    assert "**Location:** src/payment.py:L4-L9" in advisories
    assert "**Impact:**" in advisories and "**Recommendation:**" in advisories
    assert "**Verified Severity:** `MEDIUM`" in advisories
    assert ADVISORY_NOTE in advisories
    assert "agimaestro advisories export" in advisories


def test_the_scope_section_shows_the_advisories_the_cap_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("agi_maestro.audit_catalog.max_advisories", lambda: 2)
    findings, results = _four_advisories()
    db_path, _, _ = _publish_and_finalize(
        tmp_path, run_id="RUN-ADV-CAP-REPORT", findings=findings, results=results
    )
    text = generate_review_report(db_path, project_key="pay", run_id="RUN-ADV-CAP-REPORT")
    scope = text[text.index("## 4. Scope"):]
    # The line names the run's own cap, never today's setting: the setting may have changed since the run.
    assert "2 advisories over the run's advisory cap were not kept" in scope


def test_the_advisories_the_cap_dropped_are_not_listed_as_active_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A capped advisory stays in `candidate_findings` with its verdict as status and no canonical finding: neither
    the listing nor the report may show it as an open candidate (it bypassed the cap in Section 3 before)."""
    from agi_maestro.review import list_project_findings

    monkeypatch.setattr("agi_maestro.audit_catalog.max_advisories", lambda: 2)
    findings, results = _four_advisories()
    db_path, _, _ = _publish_and_finalize(
        tmp_path, run_id="RUN-ADV-CAP-LIST", findings=findings, results=results
    )
    listed = {
        str(item.get("finding_id")) for item in list_project_findings(
            db_path, project_key="pay", run_id="RUN-ADV-CAP-LIST", include_candidates=True)
    }
    assert listed == {"F-CAP-2", "F-CAP-4"}
    text = generate_review_report(db_path, project_key="pay", run_id="RUN-ADV-CAP-LIST")
    assert "F-CAP-1" not in text and "F-CAP-3" not in text
    assert "F-CAP-2" in text and "F-CAP-4" in text


# --- the verifier prompt ------------------------------------------------------------------------------------------


def test_the_verifier_prompt_lists_the_verdicts_of_each_evidence_class(tmp_path: Path) -> None:
    db_path, _, _, _ = _ingest(
        tmp_path,
        run_id="RUN-ADV-PROMPT",
        findings=[
            _candidate(finding_id="F-PROMPT-E4", fingerprint="fp-prompt-e4"),
            _candidate(
                finding_id="F-PROMPT-E2",
                fingerprint="fp-prompt-e2",
                title="Tenant isolation is not enforced on the export path",
                check_id="SEC-AUTHZ",
                subcategory="AUTHZ",
            ),
        ],
    )
    prompt = build_verification_prompt(db_path, audit_run_id="RUN-ADV-PROMPT")
    assert "VERDICTS BY EVIDENCE CLASS (MANDATORY):" in prompt
    assert "`ADVISORY`" in prompt and "`PLAUSIBLE`" in prompt and "`NOT_PLAUSIBLE`" in prompt
    assert "E4 candidates (only `PLAUSIBLE` or `NOT_PLAUSIBLE`): F-PROMPT-E4" in prompt
    assert "F-PROMPT-E2" in prompt
    # Every candidate shown to the verifier carries its class.
    assert '"evidence_class": "E4"' in prompt
    assert '"evidence_class": "E2"' in prompt


# --- issue export -------------------------------------------------------------------------------------------------


def _fake_gh(
    calls: list[list[str]],
    bodies: list[str],
    *,
    fail_titles: tuple[str, ...] = (),
    url: str = "https://github.com/acme/pay/issues/7",
) -> adv.Runner:
    """A ``gh`` that records its argument lists and the body file it was given, and never runs anything."""

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        calls.append(list(cmd))
        if cmd[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess(cmd, 0, stdout='{"nameWithOwner": "acme/pay"}', stderr="")
        if cmd[:3] == ["gh", "issue", "create"]:
            title = cmd[cmd.index("--title") + 1]
            body_path = Path(cmd[cmd.index("--body-file") + 1])
            bodies.append(body_path.read_text(encoding="utf-8"))
            if any(marker in title for marker in fail_titles):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="HTTP 403: Resource not accessible")
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{url}\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected command")

    return runner


@pytest.fixture()
def advisory_run(tmp_path: Path) -> dict[str, Any]:
    """A finalized run with two advisories: one from a candidate, one that came in as an advisory."""
    db_path, repo_dir, _ = _publish_and_finalize(
        tmp_path,
        run_id="RUN-ADV-EXPORT",
        findings=[
            _candidate(
                finding_id="F-EXP-CAND",
                fingerprint="fp-exp-cand",
                title="Tenant isolation is not enforced on the export path",
                check_id="SEC-AUTHZ",
                subcategory="AUTHZ",
                impact="A tenant can read another tenant's export.",
                recommendation="Scope the export query by tenant id.",
            ),
            _candidate(
                finding_id="F-EXP-ADV",
                fingerprint="fp-exp-adv",
                title="The refund path has no effective test",
                impact="A regression in the refund guard would ship unnoticed.",
                recommendation="Add a test that refunds a negative amount and asserts the refusal.",
            ),
        ],
        results=[
            _result("F-EXP-CAND", "ADVISORY"),
            _result("F-EXP-ADV", "PLAUSIBLE"),
        ],
    )
    return {
        "db": db_path,
        "repo": repo_dir,
        "tmp": tmp_path,
        "run_id": "RUN-ADV-EXPORT",
        "ids": ["F-EXP-CAND", "F-EXP-ADV"],
    }


def test_export_creates_one_issue_with_an_argument_list_and_stores_the_url(advisory_run: dict[str, Any]) -> None:
    calls: list[list[str]] = []
    bodies: list[str] = []
    result = adv.export_advisories(
        advisory_run["db"],
        project_key="pay",
        finding_ids=["F-EXP-CAND"],
        repo="acme/pay",
        runner=_fake_gh(calls, bodies),
    )
    assert result["failed"] == [] and result["skipped"] == []
    assert [item["finding_id"] for item in result["exported"]] == ["F-EXP-CAND"]
    assert result["exported"][0]["issue_url"] == "https://github.com/acme/pay/issues/7"

    # An argument list, never a shell: the command is a list of words and the body goes through a file.
    assert len(calls) == 1
    cmd = calls[0]
    assert cmd[:3] == ["gh", "issue", "create"]
    assert cmd[3:5] == ["--repo", "acme/pay"]
    assert "--title" in cmd and "--body-file" in cmd
    assert isinstance(cmd, list) and all(isinstance(part, str) for part in cmd)

    body = bodies[0]
    assert "Tenant isolation is not enforced on the export path" in body
    assert "`SEC-AUTHZ`" in body and "`security`" in body
    assert "src/payment.py:4-9" in body
    assert "A tenant can read another tenant's export." in body
    assert "Scope the export query by tenant id." in body
    assert "`RUN-ADV-EXPORT`" in body
    assert adv.ADVISORY_EXPORT_NOTE in body
    # No repository text beyond the stored fields: the evidence quote is not part of the body.
    assert "balance_delta = -amount" not in body

    row = _finding_row(advisory_run["db"], "F-EXP-CAND")
    assert row["issue_url"] == "https://github.com/acme/pay/issues/7"
    with connect(advisory_run["db"]) as conn:
        events = [
            str(row["event_type"])
            for row in conn.execute(
                "SELECT event_type FROM audit_events WHERE run_id='RUN-ADV-EXPORT'"
            ).fetchall()
        ]
    assert "ADVISORY_ISSUE_EXPORTED" in events


def test_the_issue_body_is_redacted(advisory_run: dict[str, Any]) -> None:
    with connect(advisory_run["db"]) as conn:
        conn.execute(
            "UPDATE findings SET impact=? WHERE finding_id='F-EXP-ADV'",
            ("The token ghp_abcdefghijklmnopqrstuvwxyz0123456789 is printed in the log.",),
        )
        conn.commit()
    calls: list[list[str]] = []
    bodies: list[str] = []
    adv.export_advisories(
        advisory_run["db"],
        project_key="pay",
        finding_ids=["F-EXP-ADV"],
        repo="acme/pay",
        runner=_fake_gh(calls, bodies),
    )
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in bodies[0]
    assert "<REDACTED>" in bodies[0]


def test_a_second_export_skips_an_advisory_that_already_has_an_issue(advisory_run: dict[str, Any]) -> None:
    calls: list[list[str]] = []
    bodies: list[str] = []
    runner = _fake_gh(calls, bodies)
    adv.export_advisories(
        advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], repo="acme/pay", runner=runner
    )
    assert len(calls) == 1

    again = adv.export_advisories(
        advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], repo="acme/pay", runner=runner
    )
    assert again["exported"] == []
    assert again["skipped"] == [
        {
            "finding_id": "F-EXP-CAND",
            "issue_url": "https://github.com/acme/pay/issues/7",
            "reason": "already exported",
        }
    ]
    assert len(calls) == 1  # no second `gh issue create`


def test_a_failing_gh_for_one_advisory_does_not_stop_the_others(advisory_run: dict[str, Any]) -> None:
    calls: list[list[str]] = []
    bodies: list[str] = []
    result = adv.export_advisories(
        advisory_run["db"],
        project_key="pay",
        finding_ids=["F-EXP-CAND", "F-EXP-ADV"],
        repo="acme/pay",
        runner=_fake_gh(calls, bodies, fail_titles=("Tenant isolation",)),
    )
    assert [item["finding_id"] for item in result["exported"]] == ["F-EXP-ADV"]
    assert [item["finding_id"] for item in result["failed"]] == ["F-EXP-CAND"]
    assert "gh issue create" in result["failed"][0]["error"]
    assert _finding_row(advisory_run["db"], "F-EXP-ADV")["issue_url"] == "https://github.com/acme/pay/issues/7"
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] is None


def test_the_repository_defaults_to_the_projects_github_remote(advisory_run: dict[str, Any]) -> None:
    calls: list[list[str]] = []
    bodies: list[str] = []
    result = adv.export_advisories(
        advisory_run["db"],
        project_key="pay",
        finding_ids=["F-EXP-CAND"],
        runner=_fake_gh(calls, bodies),
    )
    assert result["repository"] == "acme/pay"
    assert calls[0][:3] == ["gh", "repo", "view"]
    assert calls[1][3:5] == ["--repo", "acme/pay"]


def test_an_unknown_id_is_refused_before_anything_is_created(advisory_run: dict[str, Any]) -> None:
    calls: list[list[str]] = []
    bodies: list[str] = []
    with pytest.raises(adv.AdvisoryExportError, match="Not an advisory"):
        adv.export_advisories(
            advisory_run["db"],
            project_key="pay",
            finding_ids=["F-NOT-AN-ADVISORY"],
            repo="acme/pay",
            runner=_fake_gh(calls, bodies),
        )
    assert calls == []


def test_export_refuses_an_invalid_repository_before_any_gh_call(advisory_run: dict[str, Any]) -> None:
    """`export_advisories` validates the slug itself: a leading `-` never reaches `gh issue create`."""
    calls: list[list[str]] = []
    bodies: list[str] = []
    with pytest.raises(adv.InvalidRepositorySlug, match="not a GitHub repository slug"):
        adv.export_advisories(
            advisory_run["db"],
            project_key="pay",
            finding_ids=["F-EXP-CAND"],
            repo="-R",
            runner=_fake_gh(calls, bodies),
        )
    assert calls == []
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] is None


def test_resolve_repository_refuses_a_slug_gh_returns_that_is_not_one(advisory_run: dict[str, Any]) -> None:
    """A `gh repo view` answer that is not a slug is refused too, before it can be shown or used."""
    calls: list[list[str]] = []

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"nameWithOwner": "-R"}', stderr="")

    with pytest.raises(adv.InvalidRepositorySlug, match="not a GitHub repository slug"):
        adv.resolve_repository_with_host(advisory_run["repo"], runner=runner)
    assert calls == [["gh", "repo", "view", "--json", "nameWithOwner,url"]]


def test_the_cli_lists_the_open_advisories(advisory_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(cli, "DB_PATH", advisory_run["db"])
    monkeypatch.setattr(cli, "APP_HOME", advisory_run["tmp"])
    monkeypatch.setattr(cli, "JSONL_PATH", advisory_run["tmp"] / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "advisories", "list", "--project", "pay", "--json"])
    cli.main()
    document = json.loads(capsys.readouterr().out)
    ids = [row["finding_id"] for row in document["advisories"]]
    assert sorted(ids) == ["F-EXP-ADV", "F-EXP-CAND"]
    assert {row["advisory_origin"] for row in document["advisories"]} == {"candidate", "advisory"}


def test_export_without_a_terminal_exits_three(advisory_run: dict[str, Any],
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "DB_PATH", advisory_run["db"])
    monkeypatch.setattr(cli, "APP_HOME", advisory_run["tmp"])
    monkeypatch.setattr(cli, "JSONL_PATH", advisory_run["tmp"] / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", [
        "cli.py", "advisories", "export", "--project", "pay", "--ids", "F-EXP-CAND", "--repo", "acme/pay",
    ])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(adv, "RUN", lambda cmd, cwd: pytest.fail("gh must not run without a terminal"))
    with pytest.raises(NeedsHuman) as raised:
        cli.main()
    assert raised.value.code == 3
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] is None


def _cli_export_env(advisory_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the CLI at the fixture database and keep the routing store out of the test."""
    monkeypatch.setattr(cli, "DB_PATH", advisory_run["db"])
    monkeypatch.setattr(cli, "APP_HOME", advisory_run["tmp"])
    monkeypatch.setattr(cli, "JSONL_PATH", advisory_run["tmp"] / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)


@pytest.mark.parametrize("repo_args", [["--repo=-R"], ["--repo", "a/b\nc"]])
def test_an_invalid_repository_slug_is_a_usage_error(
    advisory_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch, repo_args: list[str]
) -> None:
    """A leading `-` or a control character never reaches `gh` or the confirmation: it is a usage error (exit 2)."""
    _cli_export_env(advisory_run, monkeypatch)
    monkeypatch.setattr(sys, "argv", [
        "cli.py", "advisories", "export", "--project", "pay", "--ids", "F-EXP-CAND", *repo_args,
    ])
    monkeypatch.setattr(adv, "RUN", lambda cmd, cwd: pytest.fail("gh must not run for an invalid repository"))
    with pytest.raises(Usage) as raised:
        cli.main()
    assert raised.value.code == 2
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] is None


def test_a_repository_that_looks_like_a_flag_is_refused_with_exit_two(
    advisory_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--repo -R` is refused before anything runs: argparse itself reads `-R` as a flag, which is exit 2 too."""
    _cli_export_env(advisory_run, monkeypatch)
    monkeypatch.setattr(sys, "argv", [
        "cli.py", "advisories", "export", "--project", "pay", "--ids", "F-EXP-CAND", "--repo", "-R",
    ])
    monkeypatch.setattr(adv, "RUN", lambda cmd, cwd: pytest.fail("gh must not run for an invalid repository"))
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 2
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] is None


def test_export_without_a_terminal_never_resolves_the_repository(
    advisory_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The TTY check comes before the repository is resolved, so a headless caller never spawns `gh repo view`."""
    _cli_export_env(advisory_run, monkeypatch)
    monkeypatch.setattr(sys, "argv", [
        "cli.py", "advisories", "export", "--project", "pay", "--ids", "F-EXP-CAND",
    ])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(adv, "RUN", lambda cmd, cwd: pytest.fail("gh must not run without a terminal"))
    with pytest.raises(NeedsHuman) as raised:
        cli.main()
    assert raised.value.code == 3
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] is None


def test_duplicate_ids_ask_for_one_issue(
    advisory_run: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`--ids A,A` names one advisory: the confirmation counts one issue and one issue is created."""
    _cli_export_env(advisory_run, monkeypatch)
    asked: list[str] = []
    questions: list[str] = []

    def confirm(expected: str, question: str) -> str:
        asked.append(expected)
        questions.append(question)
        return "tester"

    monkeypatch.setattr(cli, "_require_typed_confirmation", confirm)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    calls: list[list[str]] = []
    bodies: list[str] = []
    monkeypatch.setattr(adv, "RUN", _fake_gh(calls, bodies))
    monkeypatch.setattr(sys, "argv", [
        "cli.py", "advisories", "export", "--project", "pay", "--ids", "F-EXP-CAND,F-EXP-CAND",
        "--repo", "acme/pay", "--json",
    ])
    cli.main()
    document = json.loads(capsys.readouterr().out)
    assert asked == ["export 1 issues to acme/pay"]
    # The labels are named before anything is opened, as in the GUI.
    assert "agimaestro" in questions[0] and "advisory," in questions[0]
    assert document["requested"] == 1
    assert [item["finding_id"] for item in document["exported"]] == ["F-EXP-CAND"]
    assert len(calls) == 1


# --- migration 20 -------------------------------------------------------------------------------------------------


def test_migration_20_adds_the_advisory_columns_to_a_version_19_database(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute("ALTER TABLE findings DROP COLUMN advisory_origin")
        conn.execute("ALTER TABLE findings DROP COLUMN issue_url")
        conn.execute("ALTER TABLE audit_runs DROP COLUMN advisories_capped")
        conn.execute("PRAGMA user_version = 19")
        conn.commit()
    assert schema_version(db_path) == 19

    out = initialize(db_path, backup=False)

    # Every later migration runs too.
    assert [migration["version"] for migration in out["applied"]] == list(range(20, SCHEMA_VERSION + 1))
    with connect(db_path) as conn:
        finding_columns = {row["name"] for row in conn.execute("PRAGMA table_info(findings)")}
        run_columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_runs)")}
        run_default = conn.execute(
            "SELECT dflt_value FROM pragma_table_info('audit_runs') WHERE name='advisories_capped'"
        ).fetchone()
    assert {"advisory_origin", "issue_url"} <= finding_columns
    assert "advisories_capped" in run_columns
    assert str(run_default["dflt_value"]) == "0"
    assert schema_version(db_path) == SCHEMA_VERSION


# --- the labels, the plan's early return and the closed advisory -----------------------------------------------------

def _label_runner(
    calls: list[list[str]],
    bodies: list[str],
    *,
    existing: list[str] | None,
    create_ok: bool = True,
    url: str = "https://github.com/acme/pay/issues/7",
) -> adv.Runner:
    """A ``gh`` whose repository has ``existing`` labels, and whose ``gh issue create`` refuses a label it lacks.

    ``existing`` is ``None`` when ``gh label list`` itself fails, which is the case the export has to survive without
    losing the advisory.
    """

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        calls.append(list(cmd))
        if cmd[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess(cmd, 0, stdout='{"nameWithOwner": "acme/pay"}', stderr="")
        if cmd[:3] == ["gh", "label", "list"]:
            if existing is None:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="HTTP 403: Resource not accessible")
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps([{"name": name} for name in existing]), stderr=""
            )
        if cmd[:3] == ["gh", "label", "create"]:
            if not create_ok:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="HTTP 403: Resource not accessible")
            if existing is not None:
                existing.append(str(cmd[3]))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[:3] == ["gh", "issue", "create"]:
            body_path = Path(cmd[cmd.index("--body-file") + 1])
            bodies.append(body_path.read_text(encoding="utf-8"))
            labels = [cmd[index + 1] for index, part in enumerate(cmd) if part == "--label"]
            missing = [label for label in labels if existing is None or label not in existing]
            if missing:
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="", stderr=f"could not add label: '{missing[0]}' not found"
                )
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{url}\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected command")

    return runner


def test_a_missing_label_is_created_and_the_issue_is_retried(advisory_run: dict[str, Any]) -> None:
    """A repository that never exported an advisory has none of the program's labels: they are created, then used.

    GitHub refuses an issue whose label does not exist, so the first attempt fails; the export creates the missing
    labels and retries once, and the issue carries them. The terminal and the GUI reach the same function.
    """
    calls: list[list[str]] = []
    bodies: list[str] = []
    runner = _label_runner(calls, bodies, existing=[])

    result = adv.export_advisories(
        advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], repo="acme/pay", runner=runner
    )

    assert result["failed"] == []
    assert [item["finding_id"] for item in result["exported"]] == ["F-EXP-CAND"]
    created = [cmd[3] for cmd in calls if cmd[:3] == ["gh", "label", "create"]]
    assert created == ["agimaestro", "advisory", "medium"]
    assert all("--color" in cmd for cmd in calls if cmd[:3] == ["gh", "label", "create"])
    issue_commands = [cmd for cmd in calls if cmd[:3] == ["gh", "issue", "create"]]
    assert len(issue_commands) == 2
    first_labels = [issue_commands[0][index + 1] for index, part in enumerate(issue_commands[0]) if part == "--label"]
    assert first_labels == ["agimaestro", "advisory", "medium"]
    assert [issue_commands[1][index + 1] for index, part in enumerate(issue_commands[1]) if part == "--label"] == [
        "agimaestro",
        "advisory",
        "medium",
    ]
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] == "https://github.com/acme/pay/issues/7"


def test_a_label_that_cannot_be_created_falls_back_to_no_label(advisory_run: dict[str, Any]) -> None:
    """A label the export cannot create is dropped, and the issue is opened without it: no advisory is lost."""
    calls: list[list[str]] = []
    bodies: list[str] = []
    runner = _label_runner(calls, bodies, existing=[], create_ok=False)

    result = adv.export_advisories(
        advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], repo="acme/pay", runner=runner
    )

    assert result["failed"] == []
    assert [item["finding_id"] for item in result["exported"]] == ["F-EXP-CAND"]
    issue_commands = [cmd for cmd in calls if cmd[:3] == ["gh", "issue", "create"]]
    assert len(issue_commands) == 2
    assert "--label" not in issue_commands[1]
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] == "https://github.com/acme/pay/issues/7"


def test_a_label_list_that_fails_falls_back_to_no_label(advisory_run: dict[str, Any]) -> None:
    """When `gh label list` itself fails, the export opens the issue without labels instead of failing."""
    calls: list[list[str]] = []
    bodies: list[str] = []
    runner = _label_runner(calls, bodies, existing=None)

    result = adv.export_advisories(
        advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], repo="acme/pay", runner=runner
    )

    assert result["failed"] == []
    issue_commands = [cmd for cmd in calls if cmd[:3] == ["gh", "issue", "create"]]
    assert len(issue_commands) == 2
    assert "--label" not in issue_commands[1]


def test_the_plan_makes_no_gh_call_when_every_advisory_already_has_an_issue(
    advisory_run: dict[str, Any],
) -> None:
    """An idempotent re-run without `--repo` stays offline: nothing is pending, so no repository is resolved.

    The command's own early return answered `repository: None` without spawning `gh`, and the plan keeps that: a
    machine that is offline or logged out still reports that every named advisory already has an issue.
    """
    calls: list[list[str]] = []
    bodies: list[str] = []
    runner = _fake_gh(calls, bodies)
    adv.export_advisories(
        advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], repo="acme/pay", runner=runner
    )
    calls.clear()

    plan = adv.export_plan(
        advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], runner=runner
    )

    assert calls == []
    assert plan["repository"] is None
    assert plan["visibility"] == ""
    assert plan["issues"] == []
    assert [item["finding_id"] for item in plan["skipped"]] == ["F-EXP-CAND"]
    assert plan["requested"] == 1


def test_the_plan_resolves_the_repository_when_something_is_left_to_open(
    advisory_run: dict[str, Any],
) -> None:
    """One pending advisory is one `gh repo view`, and the plan names the repository and its visibility."""
    calls: list[list[str]] = []
    bodies: list[str] = []

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        calls.append(list(cmd))
        if cmd[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout='{"nameWithOwner": "acme/pay", "visibility": "private"}', stderr=""
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected command")

    plan = adv.export_plan(advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], runner=runner)

    assert calls == [["gh", "repo", "view", "--json", "nameWithOwner,visibility,url"]]
    assert plan["repository"] == "acme/pay"
    assert plan["visibility"] == "private"
    assert [item["finding_id"] for item in plan["issues"]] == ["F-EXP-CAND"]
    assert plan["issues"][0]["severity"] == "MEDIUM"
    assert plan["issues"][0]["location"] == "src/payment.py:4-9"


def test_the_export_and_its_plan_name_the_enterprise_host(advisory_run: dict[str, Any]) -> None:
    """A user logged in to github.com too must not get the issues opened on ``github.com/owner/name``."""
    calls: list[list[str]] = []
    answer = {"nameWithOwner": "acme/pay", "url": "https://ghe.example.com/acme/pay"}
    issues = _fake_gh(calls, [])

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        if cmd[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(answer), stderr="")
        return issues(cmd, cwd)

    plan = adv.export_plan(advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], runner=runner)
    adv.export_advisories(advisory_run["db"], project_key="pay", finding_ids=["F-EXP-CAND"], runner=runner)

    assert plan["repository"] == "ghe.example.com/acme/pay"
    created = [cmd for cmd in calls if cmd[:3] == ["gh", "issue", "create"]]
    assert [cmd[cmd.index("--repo") + 1] for cmd in created] == ["ghe.example.com/acme/pay"]


def test_an_advisory_a_decision_closed_is_refused_by_the_export(advisory_run: dict[str, Any]) -> None:
    """The export applies the same closed-lifecycle filter the plan does: a closed advisory is never opened."""
    with connect(advisory_run["db"]) as conn:
        conn.execute("UPDATE findings SET lifecycle='DISMISSED' WHERE finding_id='F-EXP-CAND'")
        conn.commit()
    calls: list[list[str]] = []
    bodies: list[str] = []

    with pytest.raises(adv.AdvisoryExportError, match="Not an open advisory"):
        adv.export_advisories(
            advisory_run["db"],
            project_key="pay",
            finding_ids=["F-EXP-CAND"],
            repo="acme/pay",
            runner=_fake_gh(calls, bodies),
        )

    assert calls == []
    assert _finding_row(advisory_run["db"], "F-EXP-CAND")["issue_url"] is None
