"""Remediation replanning through the backend-agnostic dispatcher (ADR 0011 §7/§8).

``replan_unsafe_remediations`` dispatches both the planner (``REPAIR_PLANNING``) and the independent reviewer
(``CRITICAL_VERIFICATION``) through ``Dispatcher``, without constructing ``AntigravityCliAdapter``. Without a
discovery snapshot or an active v2 routing table it stops before any model call and never falls back to the agy
adapter. Fakes only: ``conftest`` sets ``AGI_MAESTRO_SKIP_BACKENDS=1``.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro.backends.base import AttestationLevel, DispatchStatus  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.dispatch_bridge import (  # noqa: E402
    NO_MEASURED_TABLE_MESSAGE,
    NO_SNAPSHOT_MESSAGE,
    DispatcherUnavailable,
)
from agi_maestro.model_registry import current_host_app  # noqa: E402
from agi_maestro.remediation_replan import REPLAN_TIMEOUT_SECONDS, replan_unsafe_remediations  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    add_routing_table,
    add_snapshot,
    agy_backend,
    clear_snapshots,
    make_result,
    vibe_backend,
)
from test_primary_audit_dispatcher import (  # noqa: E402
    AGY_STANDARD,
    AGY_VERIFIER,
    GLM_VERIFIER,
    PRIMARY_VIBE,
    SNAPSHOT_MODELS,
    V1_TABLE,
    V2_TABLE,
    VIBE_ONLY_TABLE,
    _one,
)
from test_remediation_replan import PROPOSAL, _finalized_with_unsafe_fix  # noqa: E402
from test_verification_stuck_states import RUN  # noqa: E402

SAFE_REVIEW: dict[str, Any] = {
    "reviews": [
        {
            "finding_id": "F-ST-1",
            "remediation_safe": True,
            "remediation_review": "Safe: refunds keep their own path.",
        }
    ]
}


def test_dispatches_planner_and_reviewer_without_building_adapter(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)

    vibe = vibe_backend([
        make_result(
            PRIMARY_VIBE,
            family="deepseek",
            line="deepseek-v4-flash-max",
            payload=PROPOSAL,
            session_id="conv-planner-1",
        )
    ])
    agy = agy_backend([
        make_result(
            AGY_VERIFIER,
            family="gemini",
            line="gemini-4-argon",
            attestation=AttestationLevel.RUNTIME_ATTESTED,
            payload=SAFE_REVIEW,
            session_id="conv-reviewer-1",
        )
    ])

    with patch(
        "agi_maestro.agy_adapter.AntigravityCliAdapter",
        side_effect=AssertionError("AntigravityCliAdapter must not be constructed on the dispatcher path"),
    ):
        out = replan_unsafe_remediations(
            db_path,
            project_key="p2",
            run_id=RUN,
            backends={"vibe": vibe, "agy": agy},
        )

    assert out["status"] == "ACCEPTED" and out["accepted"] == ["F-ST-1"], out
    assert out["planner_model"] == PRIMARY_VIBE
    assert out["planner_conversation"] == "conv-planner-1"
    assert out["reviewer_model"] == AGY_VERIFIER
    assert out["reviewer_conversation"] == "conv-reviewer-1"

    assert [req.model_ref for req in vibe.requests] == [PRIMARY_VIBE]
    assert [req.model_ref for req in agy.requests] == [AGY_VERIFIER]
    assert vibe.requests[0].read_only is True
    assert vibe.requests[0].json_schema is not None
    assert vibe.requests[0].timeout_seconds == REPLAN_TIMEOUT_SECONDS
    assert agy.requests[0].read_only is True
    assert agy.requests[0].json_schema is not None
    assert agy.requests[0].timeout_seconds == REPLAN_TIMEOUT_SECONDS

    rec, safe, eligible = _one(db_path, "SELECT recommendation, remediation_safe, execution_eligible FROM findings")
    assert safe == 1 and eligible == 1 and "Test plan: Negative charge raises" in rec
    assert _one(
        db_path,
        "SELECT backend, family, dispatch_status FROM model_dispatches WHERE task_type='REPAIR_PLANNING' AND requested_model=?",
        PRIMARY_VIBE,
    ) == ("vibe", "deepseek", "OK")
    assert _one(
        db_path,
        "SELECT backend, family, dispatch_status FROM model_dispatches WHERE task_type='CRITICAL_VERIFICATION' AND requested_model=?",
        AGY_VERIFIER,
    ) == ("agy", "gemini", "OK")


def test_reviewer_is_a_different_model_line_from_the_planner(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    # The review route starts on the planner's own model (CRITICAL's first candidate is that line too, so the route
    # stays on STANDARD): the reviewer must not dispatch that line and must use another one. CATASTROPHIC carries a
    # second-family candidate so the table validates.
    table = {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": [PRIMARY_VIBE, AGY_STANDARD],
        "CRITICAL": [PRIMARY_VIBE, AGY_VERIFIER],
        "CATASTROPHIC": ["agy:gemini-4-argon-high", GLM_VERIFIER],
    }
    add_routing_table(db_path, table)
    add_snapshot(db_path, SNAPSHOT_MODELS)

    vibe = vibe_backend([
        make_result(
            PRIMARY_VIBE,
            family="deepseek",
            line="deepseek-v4-flash-max",
            payload=PROPOSAL,
            session_id="conv-planner-line",
        )
    ])
    agy = agy_backend([
        make_result(
            AGY_STANDARD,
            family="gemini",
            line="gemini-4-hydrogen",
            attestation=AttestationLevel.RUNTIME_ATTESTED,
            payload=SAFE_REVIEW,
            session_id="conv-reviewer-line",
        )
    ])

    out = replan_unsafe_remediations(
        db_path,
        project_key="p2",
        run_id=RUN,
        backends={"vibe": vibe, "agy": agy},
    )

    assert out["status"] == "ACCEPTED", out
    assert out["planner_model"] == PRIMARY_VIBE
    assert out["reviewer_model"] == AGY_STANDARD
    assert [req.model_ref for req in vibe.requests] == [PRIMARY_VIBE]  # never dispatched for review
    assert [req.model_ref for req in agy.requests] == [AGY_STANDARD]


def test_reviewer_skips_same_line_candidate_and_fails_when_none_independent(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    # The table must offer an independent verifier (validation), but the snapshot does not list it: the only
    # dispatchable candidate is the planner's own model line, which the reviewer must skip and then fail.
    no_independent_dispatchable = {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": [PRIMARY_VIBE],
        "CRITICAL": [AGY_VERIFIER, PRIMARY_VIBE],
        "CATASTROPHIC": [AGY_VERIFIER, PRIMARY_VIBE],
    }
    add_routing_table(db_path, no_independent_dispatchable)
    add_snapshot(db_path, [(PRIMARY_VIBE, "deepseek", "deepseek-v4-flash-max")])

    vibe = vibe_backend([
        make_result(
            PRIMARY_VIBE,
            family="deepseek",
            line="deepseek-v4-flash-max",
            payload=PROPOSAL,
            session_id="conv-planner-only",
        )
    ])

    # The dispatcher walks the only dispatchable candidate, skips it for independence, and the pass fails closed:
    # no candidate is left, and the attempt's NOT_INDEPENDENT reason is in the message.
    with pytest.raises(
        RuntimeError,
        match=rf"remediation-reviews dispatch failed: NO_CANDIDATE no candidate left "
              rf"\({re.escape(PRIMARY_VIBE)} \(NOT_INDEPENDENT\)\)",
    ):
        replan_unsafe_remediations(
            db_path,
            project_key="p2",
            run_id=RUN,
            backends={"vibe": vibe},
        )

    assert [req.model_ref for req in vibe.requests] == [PRIMARY_VIBE]
    assert _one(
        db_path,
        "SELECT dispatch_status, fallback_reason FROM model_dispatches WHERE task_type='CRITICAL_VERIFICATION' AND requested_model=?",
        PRIMARY_VIBE,
    ) == ("SKIPPED", "NOT_INDEPENDENT")
    assert _one(db_path, "SELECT remediation_safe FROM findings")[0] == 0


def test_reserve_models_are_not_used_unless_the_project_allows_reserves(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    add_routing_table(db_path, VIBE_ONLY_TABLE)
    add_snapshot(
        db_path,
        [(PRIMARY_VIBE, "deepseek", "deepseek-v4-flash-max")],
        reserve=[(AGY_STANDARD, "gemini", "gemini-4-hydrogen")],
    )
    vibe = vibe_backend([], read_only_mode=False)
    agy = agy_backend([
        make_result(
            AGY_STANDARD,
            family="gemini",
            line="gemini-4-hydrogen",
            attestation=AttestationLevel.RUNTIME_ATTESTED,
            payload=PROPOSAL,
        )
    ])

    with pytest.raises(RuntimeError, match="remediation-proposals dispatch failed.*READ_ONLY_UNSUPPORTED"):
        replan_unsafe_remediations(
            db_path,
            project_key="p2",
            run_id=RUN,
            backends={"vibe": vibe, "agy": agy},
        )

    assert agy.requests == []
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches WHERE requested_model=?", AGY_STANDARD) == (0,)
    assert _one(db_path, "SELECT remediation_safe FROM findings")[0] == 0


def test_reserve_models_are_used_when_the_project_allows_reserves(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    add_routing_table(db_path, VIBE_ONLY_TABLE)
    add_snapshot(
        db_path,
        [(PRIMARY_VIBE, "deepseek", "deepseek-v4-flash-max")],
        reserve=[
            (AGY_STANDARD, "gemini", "gemini-4-hydrogen"),
            (AGY_VERIFIER, "gemini", "gemini-4-argon"),
        ],
    )
    with connect(db_path) as conn:
        conn.execute("UPDATE projects SET allow_reserve_models=1 WHERE project_key='p2'")
        conn.commit()

    vibe = vibe_backend([], read_only_mode=False)
    agy = agy_backend([
        make_result(
            AGY_STANDARD,
            family="gemini",
            line="gemini-4-hydrogen",
            attestation=AttestationLevel.RUNTIME_ATTESTED,
            payload=PROPOSAL,
            session_id="conv-reserve-plan",
        ),
        make_result(
            AGY_VERIFIER,
            family="gemini",
            line="gemini-4-argon",
            attestation=AttestationLevel.RUNTIME_ATTESTED,
            payload=SAFE_REVIEW,
            session_id="conv-reserve-review",
        ),
    ])

    out = replan_unsafe_remediations(
        db_path,
        project_key="p2",
        run_id=RUN,
        backends={"vibe": vibe, "agy": agy},
    )

    assert out["status"] == "ACCEPTED" and out["accepted"] == ["F-ST-1"], out
    assert out["planner_model"] == AGY_STANDARD
    assert out["reviewer_model"] == AGY_VERIFIER
    assert [req.model_ref for req in agy.requests] == [AGY_STANDARD, AGY_VERIFIER]


def test_dispatcher_failure_raises_and_leaves_finding_unchanged(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    add_routing_table(db_path, V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend([
        make_result(
            PRIMARY_VIBE,
            family="deepseek",
            line="deepseek-v4-flash-max",
            status=DispatchStatus.POLICY_DENIED,
            error_message="policy denied",
        )
    ])
    agy = agy_backend()

    with pytest.raises(RuntimeError, match="remediation-proposals dispatch failed: POLICY_DENIED policy denied"):
        replan_unsafe_remediations(
            db_path,
            project_key="p2",
            run_id=RUN,
            backends={"vibe": vibe, "agy": agy},
        )

    assert agy.requests == []
    assert _one(db_path, "SELECT remediation_safe FROM findings")[0] == 0


# --- no snapshot / no measured table: the replanning stops before any model call (ADR 0011 §8) ------------------

def test_without_a_discovery_snapshot_the_replanning_fails_before_any_model_call(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    add_routing_table(db_path, V2_TABLE)  # a v2 table alone is not enough: the snapshot decides the families
    clear_snapshots(db_path)  # the verification above needed one; the replanning must not
    vibe = vibe_backend()
    agy = agy_backend()
    # The fixture's verification recorded its own dispatch; the replanning must record none.
    dispatches_before = _one(db_path, "SELECT COUNT(*) FROM model_dispatches")

    with pytest.raises(DispatcherUnavailable, match="No discovery snapshot") as exc:
        replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN, backends={"vibe": vibe, "agy": agy})

    assert str(exc.value) == NO_SNAPSHOT_MESSAGE
    assert vibe.requests == [] and agy.requests == []
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == dispatches_before
    assert _one(db_path, "SELECT remediation_safe FROM findings")[0] == 0


def test_without_a_v2_table_the_replanning_fails_before_any_model_call(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    add_routing_table(db_path, V1_TABLE, engine=None)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    vibe = vibe_backend()
    agy = agy_backend()
    # The fixture's verification recorded its own dispatch; the replanning must record none.
    dispatches_before = _one(db_path, "SELECT COUNT(*) FROM model_dispatches")

    with pytest.raises(DispatcherUnavailable, match="No measured routing table is active") as exc:
        replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN, backends={"vibe": vibe, "agy": agy})

    assert str(exc.value) == NO_MEASURED_TABLE_MESSAGE
    assert vibe.requests == [] and agy.requests == []
    assert _one(db_path, "SELECT COUNT(*) FROM model_dispatches") == dispatches_before


def test_an_invalid_active_table_fails_the_replanning_with_the_table_message(tmp_path: Path) -> None:
    db_path = _finalized_with_unsafe_fix(tmp_path)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    with connect(db_path) as conn:
        # The fixture's verification installed an ACTIVE table for this host, and a host has at most one: replace it
        # with the broken one, as add_routing_table(replace=True) does.
        conn.execute("DELETE FROM routing_table_versions")
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by) VALUES('RT-broken', ?, 'ACTIVE', ?, '{}', 't', 't', 'tester')""",
            (current_host_app(), "{not json"),
        )
        conn.commit()
    vibe = vibe_backend()

    with pytest.raises(DispatcherUnavailable, match="No measured routing table is active") as exc:
        replan_unsafe_remediations(db_path, project_key="p2", run_id=RUN, backends={"vibe": vibe})

    # The table's own message is part of the error: an invalid table is never silently ignored.
    assert "RT-broken" in str(exc.value) and "malformed" in str(exc.value)
    assert vibe.requests == []
    assert _one(db_path, "SELECT remediation_safe FROM findings")[0] == 0
