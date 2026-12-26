"""Opt-in automatic activation of routing-table proposals: the setting, the human-only CLI gate and manual proposals.

The gates of automatic approval and the v2 engine that feeds them are covered in ``test_model_routing_v2``; this file
keeps the setting, the CLI gate and the manual-proposal path (ADR 0011 §8: the v2 engine is the only engine).
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

import pytest


from agi_maestro import paths  # noqa: E402
from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro import model_registry as reg  # noqa: E402
from agi_maestro import model_routing_proposals as rp  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.model_registry import RoutingTier, get_active_routing_table  # noqa: E402

FULL = {
    "gemini-4-argon-medium": "Gemini 4 Argon (Medium)",
    "gemini-4-argon-high": "Gemini 4 Argon (High)",
    "gemini-4-hydrogen-medium": "Gemini 4 Hydrogen (Medium)",
    "gemini-4-hydrogen-high": "Gemini 4 Hydrogen (High)",
    "gemini-4-hydrogen-low": "Gemini 4 Hydrogen (Low)",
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
    with connect(path) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at, decided_at, decided_by)
               VALUES('RT-old', ?, 'ACTIVE', ?, 't', 't', 'tester')""", (reg.current_host_app(), json.dumps(BASE)))
        conn.commit()
    return path


def _probe(db: Path, slug: str) -> None:
    metrics = {"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": "agy", "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps(metrics), "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED",
        "error": None, "started_at": "t", "finished_at": "t",
    })


def _events(db: Path) -> list[str]:
    conn = sqlite3.connect(db)
    try:
        return [r[0] for r in conn.execute("SELECT event_type FROM audit_events ORDER BY rowid")]
    finally:
        conn.close()


def test_corrupt_or_missing_setting_means_off(db: Path) -> None:
    path = db.parent.parent / "config" / rp.AUTO_APPROVE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    for content in ("not json", "[]", '{"enabled": "yes"}'):
        path.write_text(content, encoding="utf-8")
        assert rp.auto_approve_enabled(db) is False
    rp.set_auto_approve(db, False, decided_by="alice")
    assert rp.auto_approve_enabled(db) is False and "MODEL_AUTO_APPROVE_DISABLED" in _events(db)


def test_cli_toggle_needs_a_terminal_but_status_does_not(db: Path) -> None:
    env = paths.child_environment({**os.environ, "AGI_MAESTRO_HOME": str(db.parent.parent), "AGI_MAESTRO_DB": str(db)})

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", "agi_maestro", "models", *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, env=env, timeout=120)

    on = run("auto-approve", "on")
    assert on.returncode == 3 and "interactive terminal" in on.stdout + on.stderr
    assert not (db.parent.parent / "config" / rp.AUTO_APPROVE_FILE).exists()  # nothing written
    status = run("auto-approve", "status")
    assert status.returncode == 0 and json.loads(status.stdout)["enabled"] is True
    restore = run("restore", "RT-old")
    assert restore.returncode == 3


# --- manual proposals (e.g. after a benchmark) ------------------------------------------------------

def test_manual_proposal_changes_only_requested_tiers_and_needs_approval(db: Path) -> None:
    _probe(db, "gemini-4-argon-medium")
    out = rp.create_manual_proposal(db, {"catastrophic": "agy:gemini-4-argon-medium"}, note="bench: medium enough")
    # The tiers hold ordered candidate lists (ADR 0011 §6): one ref here, and the change names both lists.
    assert out["changes"] == [{"tier": "CATASTROPHIC", "from": ["agy:gemini-4-argon-high"],
                               "to": ["agy:gemini-4-argon-medium"]}]
    assert rp.pending_proposal(db)["version_id"] == out["version_id"]
    assert get_active_routing_table(db_path=db).version == "RT-old"  # not active until approved
    rp.set_auto_approve(db, True, decided_by="alice")
    stored = {"status": "PROPOSAL", "version_id": out["version_id"], "evidence": {"manual": True},
              "rationale": [{"tier": "CATASTROPHIC", "to": "agy:gemini-4-argon-medium", "changed": True}]}
    assert rp.auto_approve_blockers(db, stored)  # automatic approval never applies to a manual proposal
    rp.approve_proposal(db, out["version_id"], decided_by="alice")
    assert get_active_routing_table(db_path=db).model_for(RoutingTier.CATASTROPHIC) == "agy:gemini-4-argon-medium"


@pytest.mark.parametrize("changes, match", [
    ({"CATASTROPHIC": "agy:gemini-4-argon-low"}, "not eligible"),          # not offered
    ({"BOGUS": "agy:gemini-4-argon-medium"}, "Unknown tier"),
    ({"CATASTROPHIC": "agy:gemini-4-argon-high"}, "equals the active table"),
])
def test_manual_proposal_rejects_bad_input(db: Path, changes: dict, match: str) -> None:
    _probe(db, "gemini-4-argon-high")
    with pytest.raises(rp.ProposalError, match=match):
        rp.create_manual_proposal(db, changes, note="x")
    assert rp.pending_proposal(db) is None


def test_a_manual_proposal_needs_no_probe_on_the_model_it_names(db: Path) -> None:
    """A manual candidate is offered and allowed, nothing more: its first real work is its trial (ADR 0024 §4)."""
    _probe(db, "gemini-4-argon-high")
    out = rp.create_manual_proposal(db, {"CATASTROPHIC": "agy:gemini-4-argon-medium"}, note="no exam needed")
    assert out["changes"] == [{"tier": "CATASTROPHIC", "from": ["agy:gemini-4-argon-high"],
                               "to": ["agy:gemini-4-argon-medium"]}]
    rp.approve_proposal(db, out["version_id"], decided_by="alice")
    assert get_active_routing_table(db_path=db).model_for(RoutingTier.CATASTROPHIC) == "agy:gemini-4-argon-medium"


def test_manual_proposal_keeps_critical_tiers_off_the_standard_line(db: Path) -> None:
    _probe(db, "gemini-4-hydrogen-high")
    with pytest.raises(rp.ProposalError, match="different model line"):
        rp.create_manual_proposal(db, {"CATASTROPHIC": "agy:gemini-4-hydrogen-high"}, note="x")
    with pytest.raises(rp.ProposalError, match="note"):
        rp.create_manual_proposal(db, {"CATASTROPHIC": "agy:gemini-4-argon-medium"}, note="  ")
