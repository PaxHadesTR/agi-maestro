"""Verified findings whose proposed fix the verifier rejected get a new proposal from the repair planner and an
independent review; an accepted proposal makes the finding applicable, a rejected one changes nothing."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro.backends.base import DispatchStatus  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.remediation_replan import replan_unsafe_remediations  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    DEFAULT_PRIMARY,
    DEFAULT_VERIFIER,
    agy_backend,
    install_dispatcher,
    make_result,
    proven_models,
    vibe_backend,
)
from test_verification_stuck_states import RUN, _one, _seed, _verdict, _worker  # noqa: E402

UNSAFE = _verdict("F-ST-1", remediation_safe=False,
                  remediation_review="UNSAFE_REMEDIATION: rejecting all amounts breaks refunds.")


def _finalized_with_unsafe_fix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch | None = None) -> Path:
    db_path = _seed(tmp_path)
    res = _worker(db_path, {"verification_results": [UNSAFE]}, monkeypatch=monkeypatch).process_one_job()
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    return db_path


PROPOSAL = {"proposals": [{"finding_id": "F-ST-1", "recommendation": "Reject amount < 0 in charge(); keep refunds "
                           "on their own path.", "addresses_objection": "Refunds no longer go through charge().",
                           "test_plan": "Negative charge raises; refund path unchanged."}]}


def test_accepted_proposal_makes_the_finding_applicable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path, monkeypatch=monkeypatch)
    assert _one(db_path, "SELECT remediation_safe, execution_eligible FROM findings") == (0, 0)
    folder = tmp_path / "report-of-the-run"
    folder.mkdir()
    (folder / "review-report.md").write_text("written before the new proposal", encoding="utf-8")
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET report_path=? WHERE run_id=?", (str(folder), RUN))
        conn.commit()
    agy = agy_backend([PROPOSAL])
    vibe = vibe_backend([{"reviews": [{"finding_id": "F-ST-1", "remediation_safe": True,
                                       "remediation_review": "Safe: refunds keep their own path."}]}])
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    out = replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN)
    assert out["status"] == "ACCEPTED" and out["accepted"] == ["F-ST-1"], out
    rec, safe, eligible, review = _one(db_path, "SELECT recommendation, remediation_safe, execution_eligible, "
                                                "remediation_review FROM findings")
    assert safe == 1 and eligible == 1 and "Test plan: Negative charge raises" in rec and review.startswith("Safe")
    # The report on disk was written before the replan: it now carries the proposal that made the finding applicable.
    assert "Test plan: Negative charge raises" in (folder / "review-report.md").read_text(encoding="utf-8")
    assert _one(db_path, "SELECT reason FROM finding_history ORDER BY rowid DESC LIMIT 1")[0] == "REMEDIATION_REPLANNED"
    assert len(agy.requests) == 1 and agy.requests[0].read_only is True
    assert agy.requests[0].model_ref == DEFAULT_PRIMARY
    assert "rejecting all amounts breaks refunds" in agy.requests[0].prompt  # the planner sees the objection
    # The reviewer is another model line and family than the planner.
    assert len(vibe.requests) == 1 and vibe.requests[0].read_only is True
    assert vibe.requests[0].model_ref == DEFAULT_VERIFIER
    assert out["planner_model"] == DEFAULT_PRIMARY
    assert out["reviewer_model"] == DEFAULT_VERIFIER
    assert _one(
        db_path,
        "SELECT task_type FROM model_dispatches WHERE requested_model=? ORDER BY rowid DESC LIMIT 1",
        DEFAULT_PRIMARY,
    ) == ("REPAIR_PLANNING",)
    assert _one(
        db_path,
        "SELECT task_type FROM model_dispatches WHERE requested_model=? ORDER BY rowid DESC LIMIT 1",
        DEFAULT_VERIFIER,
    ) == ("CRITICAL_VERIFICATION",)


def test_rejected_proposal_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path, monkeypatch=monkeypatch)
    before = _one(db_path, "SELECT recommendation FROM findings")[0]
    agy = agy_backend([PROPOSAL])
    vibe = vibe_backend([{"reviews": [{"finding_id": "F-ST-1", "remediation_safe": False,
                                       "remediation_review": "Still breaks the webhook replay path."}]}])
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    out = replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN)
    assert out["status"] == "ALL_REJECTED" and out["rejected"][0]["reason"].startswith("Still breaks")
    assert _one(db_path, "SELECT recommendation, remediation_safe FROM findings") == (before, 0)


def test_unsafe_markers_in_the_review_still_reject(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path, monkeypatch=monkeypatch)
    agy = agy_backend([PROPOSAL])
    vibe = vibe_backend([{"reviews": [{"finding_id": "F-ST-1", "remediation_safe": True,
                                       "remediation_review": "INTRODUCES_REGRESSION in refunds."}]}])
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    out = replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN)
    assert out["status"] == "ALL_REJECTED" and _one(db_path, "SELECT remediation_safe FROM findings")[0] == 0


def test_nothing_to_replan_makes_no_model_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _seed(tmp_path)
    _worker(db_path, {"verification_results": [_verdict("F-ST-1")]}, monkeypatch=monkeypatch).process_one_job()
    agy = agy_backend()
    vibe = vibe_backend()
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    out = replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN)
    assert out["status"] == "NOTHING_TO_REPLAN" and agy.requests == [] and vibe.requests == []


def test_planner_failure_raises_and_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path, monkeypatch=monkeypatch)
    agy = agy_backend([make_result(DEFAULT_PRIMARY, status=DispatchStatus.TIMEOUT, error_message="timed out")])
    vibe = vibe_backend()
    proven_models(monkeypatch)
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    with pytest.raises(RuntimeError, match="remediation-proposals dispatch failed"):
        replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN)
    assert vibe.requests == []
    assert _one(db_path, "SELECT remediation_safe FROM findings")[0] == 0


def test_accepted_proposal_reaches_the_verification_result_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`authorize_execution` re-reads `finding_verification_results.remediation_safe`: an approved proposal must
    reach that row as well, or the replanned finding is eligible in `findings` and refused at authorization."""
    db_path = _finalized_with_unsafe_fix(tmp_path, monkeypatch=monkeypatch)
    assert _one(db_path, "SELECT remediation_safe FROM finding_verification_results")[0] == 0
    agy = agy_backend([PROPOSAL])
    vibe = vibe_backend([{"reviews": [{"finding_id": "F-ST-1", "remediation_safe": True,
                                       "remediation_review": "Safe: refunds keep their own path."}]}])
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    out = replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN)
    assert out["accepted"] == ["F-ST-1"], out
    assert _one(db_path, "SELECT remediation_safe, remediation_review FROM finding_verification_results") == (
        1, "Safe: refunds keep their own path.")


def test_rejected_proposal_leaves_the_verification_result_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path, monkeypatch=monkeypatch)
    agy = agy_backend([PROPOSAL])
    vibe = vibe_backend([{"reviews": [{"finding_id": "F-ST-1", "remediation_safe": False,
                                       "remediation_review": "Still breaks the webhook replay path."}]}])
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN)
    assert _one(db_path, "SELECT remediation_safe FROM finding_verification_results")[0] == 0
