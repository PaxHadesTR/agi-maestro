"""Phase 4 of dynamic model routing: DB-backed active table, measured proposals, human approval.

The v2 engine is the only proposal engine (ADR 0011 §8), so the approval tests store a PROPOSED row directly: they
exercise the decision path, not the engine (``test_model_routing_v2`` covers the engine).
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest


from agi_maestro import paths  # noqa: E402
from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro import model_routing_proposals as rp  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.mcp_server import TOOL_DEFINITIONS  # noqa: E402
from agi_maestro.model_policy import ModelRoutingRequest, route_model  # noqa: E402
from agi_maestro.model_registry import (  # noqa: E402
    RoutingTableError,
    RoutingTier,
    current_host_app,
    get_active_routing_table,
    is_approved_model,
)

FULL = {
    "gemini-4-argon-medium": "Gemini 4 Argon (Medium)",
    "gemini-4-argon-high": "Gemini 4 Argon (High)",
    "gemini-4-hydrogen-medium": "Gemini 4 Hydrogen (Medium)",
    "gemini-4-hydrogen-high": "Gemini 4 Hydrogen (High)",
    "gemini-4-hydrogen-xhigh": "Gemini 4 Hydrogen (XHigh)",
    "gemini-4-hydrogen-low": "Gemini 4 Hydrogen (Low)",
    "gemini-3.8-flash-high": "Gemini 3.8 Flash (High)",
}

# The table the tests start from: an explicit, approved table. Nothing is built in any more (ADR 0011 §8).
BASE = {"ENTRY": "agy:gemini-4-hydrogen-medium", "STANDARD": "agy:gemini-4-hydrogen-high",
        "CRITICAL": "agy:gemini-4-argon-medium", "CATASTROPHIC": "agy:gemini-4-argon-high"}


def _listing(without: tuple[str, ...] = ()) -> str:
    return "".join(f"{s}\t{d}\n" for s, d in FULL.items() if s not in without)


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    cat.sync_catalog(path, listing=_listing())
    return path


def _probe(db: Path, slug: str, status: str = "PASSED", latency: float = 20.0, sha: str | None = None) -> None:
    metrics = {"suite_sha256": sha or mp.suite_sha256(), "latency_seconds": latency, "total_tokens": 1000, "score": 1.0}
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": "agy", "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": status, "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _table_row(db: Path, assignments: dict[str, Any], version: str, status: str = "ACTIVE") -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at, decided_at, decided_by)
               VALUES(?, ?, ?, ?, 't', 't', 'tester')""",
            (version, current_host_app(), status, json.dumps(assignments)),
        )
        conn.commit()


def _active_row(db: Path, assignments: dict[str, Any], version: str = "RT-test") -> None:
    _table_row(db, assignments, version, "ACTIVE")


def _proposed_row(db: Path, assignments: dict[str, Any], *, version: str | None = None) -> str:
    """Store a PROPOSED table with the rationale the views read (the engine is tested elsewhere)."""
    version = version or f"RT-prop-{uuid.uuid4().hex[:8]}"
    rationale = []
    for tier_name, refs in assignments.items():
        first = refs[0] if isinstance(refs, (list, tuple)) else refs
        rationale.append({"tier": tier_name, "from": BASE[tier_name], "to": first,
                          "changed": first != BASE[tier_name]})
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, rationale_json,
                   evidence_json, base_version, created_at)
               VALUES(?, ?, 'PROPOSED', ?, ?, '{}', 'RT-old', 't')""",
            (version, current_host_app(), json.dumps(assignments), json.dumps(rationale)),
        )
        conn.commit()
    return version


# --- store ------------------------------------------------------------------------------------------

def test_migration_010_enforces_single_active_and_proposed(db: Path) -> None:
    _active_row(db, BASE, "RT-1")
    with pytest.raises(sqlite3.IntegrityError):
        _active_row(db, BASE, "RT-2")


def test_no_approved_table_blocks_routing(db: Path) -> None:
    """There is no built-in table: without an approved one the program refuses to route (ADR 0011 §8)."""
    with pytest.raises(RoutingTableError, match="models setup"):
        get_active_routing_table(db_path=db)
    d = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), db_path=db)
    assert d.is_blocked and d.selected_model is None
    assert "ROUTING_TABLE_UNAVAILABLE" in d.blocked_reason
    assert not is_approved_model("gemini-4-hydrogen-high", db_path=db)


def test_approved_table_drives_routing_and_dispatch_approval(db: Path) -> None:
    _active_row(db, {**BASE, "STANDARD": "agy:gemini-4-hydrogen-xhigh"})
    t = get_active_routing_table(db_path=db)
    assert t.source == "APPROVED" and t.approved_by == "tester"
    assert route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), db_path=db).selected_model == "gemini-4-hydrogen-xhigh"
    assert is_approved_model("gemini-4-hydrogen-xhigh", db_path=db)
    assert not is_approved_model("gemini-4-hydrogen-high", db_path=db)


def test_invalid_approved_table_fails_closed(db: Path) -> None:
    _active_row(db, {**BASE, "STANDARD": "agy:mystery-model-1"})
    with pytest.raises(RoutingTableError):
        get_active_routing_table(db_path=db)
    d = route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), db_path=db)
    assert d.is_blocked and d.selected_model is None
    assert not is_approved_model("gemini-4-hydrogen-high", db_path=db)


def test_malformed_approved_row_fails_closed(db: Path) -> None:
    with connect(db) as conn:
        conn.execute("INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at) "
                     "VALUES('RT-bad', ?, 'ACTIVE', '{\"NOPE\": 1}', 't')", (current_host_app(),))
        conn.commit()
    with pytest.raises(RoutingTableError):
        get_active_routing_table(db_path=db)


# --- proposals --------------------------------------------------------------------------------------

def test_no_snapshot_means_no_proposal(tmp_path: Path) -> None:
    path = tmp_path / "x" / "auditor.db"
    initialize(path)
    out = rp.create_proposal(path)
    assert out["status"] == "NO_SNAPSHOT" and "agimaestro agents" in out["detail"]
    assert rp.pending_proposal(path) is None


# --- decisions --------------------------------------------------------------------------------------

def _make_proposal(db: Path) -> str:
    """A PROPOSED table that moves STANDARD to a probed model, every candidate probed on the current suite."""
    assignments = {**BASE, "STANDARD": "agy:gemini-4-hydrogen-xhigh"}
    for ref in {ref for refs in assignments.values() for ref in ([refs] if isinstance(refs, str) else refs)}:
        _probe(db, ref.split(":")[1])
    return _proposed_row(db, assignments)


def test_approval_activates_supersedes_and_audits(db: Path) -> None:
    _active_row(db, BASE, "RT-old")
    vid = _make_proposal(db)
    out = rp.approve_proposal(db, vid, decided_by="alice")
    assert out["previous_active"] == "RT-old"
    statuses = {h["version_id"]: h["status"] for h in rp.table_history(db)}
    assert statuses[vid] == "ACTIVE" and statuses["RT-old"] == "SUPERSEDED"
    assert get_active_routing_table(db_path=db).version == vid
    conn = sqlite3.connect(db)
    try:
        events = [r[0] for r in conn.execute("SELECT event_type FROM audit_events")]
    finally:
        conn.close()
    assert "ROUTING_TABLE_APPROVED" in events
    with pytest.raises(rp.ProposalError, match="not PROPOSED"):
        rp.approve_proposal(db, vid, decided_by="alice")


def test_approval_revalidates_against_current_catalogue(db: Path) -> None:
    vid = _make_proposal(db)
    cat.sync_catalog(db, listing=_listing(without=("gemini-4-hydrogen-high", "gemini-4-hydrogen-medium")))
    with pytest.raises(rp.ProposalError, match="no longer offered"):
        rp.approve_proposal(db, vid, decided_by="alice")
    assert rp.pending_proposal(db)["version_id"] == vid  # unchanged
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        get_active_routing_table(db_path=db)


def test_reject_and_deactivate(db: Path) -> None:
    vid = _make_proposal(db)
    assert rp.reject_proposal(db, vid, decided_by="alice")["status"] == "REJECTED"
    assert rp.pending_proposal(db) is None
    assert rp.deactivate_table(db, decided_by="alice")["status"] == "ALREADY_INACTIVE"
    vid2 = _make_proposal(db)
    rp.approve_proposal(db, vid2, decided_by="alice")
    assert rp.deactivate_table(db, decided_by="alice")["status"] == "DEACTIVATED"
    # No active table: audits stop until `models setup` or an approval, and the table can be restored.
    with pytest.raises(RoutingTableError, match="models setup"):
        get_active_routing_table(db_path=db)
    assert rp.restore_version(db, vid2, decided_by="alice")["status"] == "ACTIVE"
    assert get_active_routing_table(db_path=db).version != vid2  # a restore is a new version


def test_overview_shows_pending_proposal_and_no_mcp_approval_tool(db: Path) -> None:
    vid = _make_proposal(db)
    view = cat.catalog_overview(db)
    assert view["proposal"]["version_id"] == vid and view["proposal"]["changes"][0]["tier"] == "STANDARD"
    names = {t["name"] for t in TOOL_DEFINITIONS}
    assert not any("approve" in n or "proposal" in n or "routing_table" in n for n in names)


def test_cli_approval_refuses_non_interactive_use(db: Path) -> None:
    vid = _make_proposal(db)
    env = paths.child_environment({**os.environ, "AGI_MAESTRO_HOME": str(db.parent.parent), "AGI_MAESTRO_DB": str(db)})
    proc = subprocess.run(
        [sys.executable, "-m", "agi_maestro", "models", "proposal", "approve", vid],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 3 and "interactive terminal" in proc.stdout + proc.stderr
    assert rp.pending_proposal(db)["version_id"] == vid
    with pytest.raises(RoutingTableError, match="models setup"):  # nothing was activated
        get_active_routing_table(db_path=db)


def test_cli_deactivate_refuses_non_interactive_use(db: Path) -> None:
    _active_row(db, BASE, "RT-old")
    env = paths.child_environment({**os.environ, "AGI_MAESTRO_HOME": str(db.parent.parent), "AGI_MAESTRO_DB": str(db)})
    proc = subprocess.run(
        [sys.executable, "-m", "agi_maestro", "models", "deactivate"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=120,
    )
    assert proc.returncode == 3 and "interactive terminal" in proc.stdout + proc.stderr
    assert get_active_routing_table(db_path=db).version == "RT-old"  # nothing changed


# --- regressions from the independent Argon review of Phase 4 ----------------------------------

def test_approval_no_longer_rechecks_probes_at_decision_time(db: Path) -> None:
    """No probe gates an approval (ADR 0024 §4): a new candidate is activated whatever its probe records say."""
    _active_row(db, BASE, "RT-old")
    vid = _proposed_row(db, {**BASE, "STANDARD": "agy:gemini-4-hydrogen-xhigh"})  # never probed at all
    assert rp.pending_proposal(db)["assignments"]["STANDARD"] == ["agy:gemini-4-hydrogen-xhigh"]
    assert rp.approve_proposal(db, vid, decided_by="alice")["status"] == "ACTIVE"
    assert get_active_routing_table(db_path=db).model_for(RoutingTier.STANDARD) == "agy:gemini-4-hydrogen-xhigh"
    # A failing probe of a later run does not take a table back either: the table is not re-validated against probes.
    _probe(db, "gemini-4-hydrogen-xhigh", status="FAILED")
    vid2 = _proposed_row(db, {**BASE, "STANDARD": "agy:gemini-4-hydrogen-low"})
    assert rp.approve_proposal(db, vid2, decided_by="alice")["status"] == "ACTIVE"


def test_new_table_does_not_invalidate_in_flight_independence(db: Path) -> None:
    from agi_maestro.verification import verify_cross_model_independence

    # The table the audit ran under is now SUPERSEDED; the new one no longer lists hydrogen-high.
    _table_row(db, BASE, "RT-old", "SUPERSEDED")
    _active_row(db, {**BASE, "STANDARD": "agy:gemini-4-hydrogen-xhigh"})
    ok, _ = verify_cross_model_independence("gemini-4-hydrogen-high", "gemini-4-argon-medium", "RUNTIME_ATTESTED", db_path=db,
                                         primary_attestation_status="RUNTIME_ATTESTED")
    assert ok  # hydrogen-high was approved when the audit ran
    ok, reason = verify_cross_model_independence("gemini-4-hydrogen-low", "gemini-4-argon-medium", "RUNTIME_ATTESTED", db_path=db,
                                         primary_attestation_status="RUNTIME_ATTESTED")
    assert not ok and "not an approved model" in reason
    ok, _ = verify_cross_model_independence("gemini-3.8-flash-high", "gemini-4-argon-medium", "RUNTIME_ATTESTED", db_path=db,
                                         primary_attestation_status="RUNTIME_ATTESTED")
    assert not ok


@pytest.mark.parametrize("payload", ["[]", "null", "42", '"x"'])
def test_non_object_assignments_fail_closed(db: Path, payload: str) -> None:
    with connect(db) as conn:
        conn.execute("INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at) "
                     "VALUES('RT-bad', ?, 'ACTIVE', ?, 't')", (current_host_app(), payload))
        conn.commit()
    with pytest.raises(RoutingTableError):
        get_active_routing_table(db_path=db)
    assert route_model(ModelRoutingRequest(task_type="PRIMARY_AUDIT"), db_path=db).is_blocked


def test_corrupt_store_fails_closed(tmp_path: Path) -> None:
    bad = tmp_path / "auditor.db"
    bad.write_bytes(b"this is not a sqlite database" * 100)
    with pytest.raises(RoutingTableError):
        get_active_routing_table(db_path=bad)


def test_proposal_show_prints_the_pending_proposal_in_words(db: Path, monkeypatch: pytest.MonkeyPatch,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    """The document stays the answer of `--json`; a person reads which proposal waits and how to approve it."""
    from agi_maestro import cli

    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(rp, "pending_proposal", lambda *args, **kwargs: {
        "version_id": "V-2", "created_at": "2026-12-22T10:00:00+00:00", "base_version": "V-1",
        "assignments": {}, "changes": [{"tier": "ENTRY", "from": "agy:a", "to": "vibe:glm-5-3"}], "approval": ""})
    monkeypatch.setattr(rp, "table_history", lambda *args, **kwargs: [])
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "proposal", "show"])

    cli.main()

    text = capsys.readouterr().out
    assert "Pending proposal V-2" in text and "ENTRY" in text and "vibe:glm-5-3" in text
    assert "models proposal approve V-2" in text
    assert not text.lstrip().startswith("{")


@pytest.mark.parametrize("who", ["", "   ", None])
def test_blank_decider_is_rejected(db: Path, who: Any) -> None:
    vid = _make_proposal(db)
    with pytest.raises(rp.ProposalError):
        rp.reject_proposal(db, vid, decided_by=who)
    with pytest.raises(rp.ProposalError):
        rp.deactivate_table(db, decided_by=who)
    with pytest.raises(rp.ProposalError):
        rp.approve_proposal(db, vid, decided_by=who)
