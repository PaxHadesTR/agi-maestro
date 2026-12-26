"""Verification independence by attestation level and family (ADR 0011 §3, phase 2 step 5c).

An attestation counts for independence when it is ``RUNTIME_ATTESTED``, ``CLI_STREAM`` or ``LOCAL``;
``REQUESTED_ONLY``, a missing status and an unknown status never do. The level is ``NONE`` when the independence
check fails, ``FAMILY`` when both families are known and differ, else ``LINE``. The level is recorded on the finding
and on the verification run, shown in the report and the status, and the APPLY auto-approval policy can require
``FAMILY``.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import apply_policy as ap  # noqa: E402
from agi_maestro import verification as v  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    UNKNOWN_FAMILY,
    AttestationLevel,
    IndependenceLevel,
    ModelInfo,
)
from agi_maestro.db import connect, initialize, schema_version  # noqa: E402
from agi_maestro.db import SCHEMA_VERSION  # noqa: E402
from agi_maestro.discovery import HostFacts, Snapshot, latest_snapshot, save_snapshot  # noqa: E402
from agi_maestro.model_registry import current_host_app, qualify_model  # noqa: E402
from agi_maestro.review import generate_review_report  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    _models_from_table,
    add_routing_table,
    add_snapshot,
    agy_backend,
    make_result,
    vibe_backend,
)
from test_apply_policy_and_quota import ready  # noqa: E402,F401  (fixture)
from test_verification_stuck_states import RUN, _one, _seed, _verdict  # noqa: E402

PRIMARY = "gemini-4-hydrogen-high"              # agy, family gemini
SAME_FAMILY_VERIFIER = "gemini-4-argon-high"    # agy, family gemini, another line
OTHER_FAMILY_VERIFIER = "vibe:deepseek-v4-pro"  # vibe, family deepseek
SESSION = "11111111-2222-4333-8444-555555555555"

# A table that offers a verifier of another family than the primary audit model.
VIBE_TABLE = {
    "ENTRY": "agy:gemini-4-hydrogen-medium",
    "STANDARD": "agy:gemini-4-hydrogen-high",
    "CRITICAL": "vibe:deepseek-v4-pro",
    "CATASTROPHIC": "vibe:deepseek-v4-pro",
}
# Two aliases of one backend whose slug prefixes say nothing reliable (ADR 0011 §1).
ALIAS_TABLE = {
    "ENTRY": "vibe:deepseek-v4-flash",
    "STANDARD": "vibe:deepseek-v4-flash",
    "CRITICAL": "vibe:deepseek-v4-pro",
    "CATASTROPHIC": "vibe:deepseek-v4-pro",
}
V1_SCHEMA = Path(__file__).resolve().parent / "fixtures" / "v1_schema.sql"


def _db(tmp_path: Path, assignments: dict[str, str] | None = None) -> Path:
    """A migrated database, optionally with an ACTIVE routing table."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    if assignments:
        _add_active_table(db, assignments)
    return db


def _add_active_table(db: Path, assignments: dict[str, str]) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at,
                   decided_at, decided_by) VALUES('RT-independence', ?, 'ACTIVE', ?, 't', 't', 'tester')""",
            (current_host_app(), json.dumps(assignments)),
        )
        conn.commit()


# The table the independence checks judge against: an explicit, approved table (ADR 0011 §8: nothing is built in).
INDEPENDENCE_TABLE = {
    "ENTRY": "agy:gemini-4-hydrogen-medium",
    "STANDARD": "agy:gemini-4-hydrogen-high",
    "CRITICAL": "agy:gemini-4-argon-high",
    "CATASTROPHIC": "agy:gemini-4-argon-high",
}


@pytest.fixture()
def approved_db(tmp_path: Path) -> Path:
    """A database whose ACTIVE table lists the models these checks judge."""
    return _db(tmp_path, INDEPENDENCE_TABLE)


def _snapshot(db: Path, models: list[tuple[str, str]], *, active: bool = False) -> None:
    """Store one discovery snapshot with ``(ref, family)`` pairs; ``active`` also makes each model ACTIVE, so the
    dispatcher may choose it."""
    from agi_maestro.backends.base import Eligibility, EligibilityRow

    save_snapshot(db, Snapshot(
        taken_at="2026-11-27T00:00:00.000000Z",
        host=HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        models=[
            ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family,
                      line=ref.partition(":")[2])
            for ref, family in models
        ],
        eligibility=[EligibilityRow(ref=ref, state=Eligibility.ACTIVE) for ref, _ in models] if active else [],
    ))


# --- attestation levels that count for independence -------------------------------------------------------------

@pytest.mark.parametrize("level", ["RUNTIME_ATTESTED", "CLI_STREAM", "LOCAL"])
def test_attestation_levels_that_count_for_independence(level: str, approved_db: Path) -> None:
    ok, reason = v.verify_cross_model_independence(
        PRIMARY, SAME_FAMILY_VERIFIER, level, db_path=approved_db, primary_attestation_status=level,
    )
    assert ok, reason
    assert level in reason


@pytest.mark.parametrize("level", ["REQUESTED_ONLY", "CALLER_CLAIMED_UNVERIFIED", "", None])
def test_attestation_levels_that_do_not_count_for_independence(level: str | None, approved_db: Path) -> None:
    ok, reason = v.verify_cross_model_independence(
        PRIMARY, SAME_FAMILY_VERIFIER, level, db_path=approved_db, primary_attestation_status="RUNTIME_ATTESTED",
    )
    assert not ok and "Verifier model" in reason
    assert "RUNTIME_ATTESTED, CLI_STREAM or LOCAL" in reason
    ok, reason = v.verify_cross_model_independence(
        PRIMARY, SAME_FAMILY_VERIFIER, "RUNTIME_ATTESTED", db_path=approved_db, primary_attestation_status=level,
    )
    assert not ok and "Primary model" in reason


def test_qualified_model_refs_are_accepted(approved_db: Path) -> None:
    ok, reason = v.verify_cross_model_independence(
        "agy:gemini-4-hydrogen-high", "agy:gemini-4-argon-high", "CLI_STREAM",
        db_path=approved_db, primary_attestation_status="LOCAL",
    )
    assert ok, reason


def test_the_same_line_still_fails_whatever_the_attestation(approved_db: Path) -> None:
    ok, reason = v.verify_cross_model_independence(
        PRIMARY, "gemini-4-hydrogen-medium", "RUNTIME_ATTESTED", db_path=approved_db,
        primary_attestation_status="RUNTIME_ATTESTED",
    )
    assert not ok and "same model line" in reason


# --- the level --------------------------------------------------------------------------------------------------

def test_level_is_none_when_the_independence_check_fails(approved_db: Path) -> None:
    assert v.cross_model_independence_level(
        PRIMARY, "gemini-4-hydrogen-medium", "RUNTIME_ATTESTED", "RUNTIME_ATTESTED", db_path=approved_db
    ) is IndependenceLevel.NONE
    assert v.cross_model_independence_level(
        PRIMARY, SAME_FAMILY_VERIFIER, "REQUESTED_ONLY", "RUNTIME_ATTESTED", db_path=approved_db
    ) is IndependenceLevel.NONE


def test_level_is_line_for_two_lines_of_one_family(approved_db: Path) -> None:
    assert v.cross_model_independence_level(
        PRIMARY, SAME_FAMILY_VERIFIER, "RUNTIME_ATTESTED", "CLI_STREAM", db_path=approved_db
    ) is IndependenceLevel.LINE


def test_level_is_family_for_two_families(tmp_path: Path) -> None:
    db = _db(tmp_path, VIBE_TABLE)
    assert v.cross_model_independence_level(
        PRIMARY, OTHER_FAMILY_VERIFIER, "RUNTIME_ATTESTED", "CLI_STREAM", db_path=db
    ) is IndependenceLevel.FAMILY


def test_an_unknown_family_is_line_at_most(tmp_path: Path) -> None:
    db = _db(tmp_path, VIBE_TABLE)
    # Without a snapshot the slug prefix says deepseek: another family than the primary's gemini.
    assert v.cross_model_independence_level(
        PRIMARY, OTHER_FAMILY_VERIFIER, "RUNTIME_ATTESTED", "RUNTIME_ATTESTED", db_path=db
    ) is IndependenceLevel.FAMILY
    # The backend could not resolve the family: it never counts as family-independent.
    _snapshot(db, [(OTHER_FAMILY_VERIFIER, UNKNOWN_FAMILY)])
    assert v.cross_model_independence_level(
        PRIMARY, OTHER_FAMILY_VERIFIER, "RUNTIME_ATTESTED", "RUNTIME_ATTESTED", db_path=db
    ) is IndependenceLevel.LINE


def test_the_discovery_snapshot_resolves_an_alias_family(tmp_path: Path) -> None:
    """Vibe model names are user-defined aliases: the slug prefix says nothing reliable (ADR 0011 §1)."""
    db = _db(tmp_path, ALIAS_TABLE)
    assert v.cross_model_independence_level(
        "vibe:deepseek-v4-flash", "vibe:deepseek-v4-pro", "CLI_STREAM", "CLI_STREAM", db_path=db
    ) is IndependenceLevel.LINE  # the slug prefix says both are deepseek
    _snapshot(db, [("vibe:deepseek-v4-pro", "glm")])
    assert v.cross_model_independence_level(
        "vibe:deepseek-v4-flash", "vibe:deepseek-v4-pro", "CLI_STREAM", "CLI_STREAM", db_path=db
    ) is IndependenceLevel.FAMILY  # the backend resolved the provider model id: glm


def test_an_alias_without_a_snapshot_entry_has_no_family(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert v._independence_family("vibe:zai-glm-5-3-flash", None) == UNKNOWN_FAMILY
    _snapshot(db, [("vibe:zai-glm-5-3-flash", "glm")])
    assert v._independence_family("vibe:zai-glm-5-3-flash", latest_snapshot(db)) == "glm"


# --- migration 4: independence levels ---------------------------------------------------------------------------

LEVEL_COLUMNS = {
    "findings": {"model_independence_level"},
    "audit_verification_runs": {"independence_level", "verifier_backend", "verifier_family", "primary_family"},
    "model_dispatches": {"backend", "family", "attestation_level", "cost_usd"},
}


def _columns(db: Path, table: str) -> set[str]:
    conn = sqlite3.connect(db)
    try:
        return _conn_columns(conn, table)
    finally:
        conn.close()


def _conn_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})")}


def _v1_database(path: Path) -> Path:
    """A v1 database with one project, one run and one model-independent finding."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(V1_SCHEMA.read_text(encoding="utf-8"))
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p1', 'P1', '/repo/p1', 'ag-1')")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('R-1', 'p1', 'READY_FOR_REVIEW')")
        conn.execute(
            """INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity,
                   confidence, evidence, impact, recommendation, model_independent)
               VALUES('F-1', 'p1', 'R-1', 'fp-1', 'T', 'C', 'HIGH', 'LIKELY', 'e', 'i', 'r', 1)"""
        )
        conn.commit()
    finally:
        conn.close()
    return path


def test_migration_4_adds_the_columns_to_a_fresh_database(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert schema_version(db) == SCHEMA_VERSION
    for table, columns in LEVEL_COLUMNS.items():
        assert columns <= _columns(db, table)


def test_migration_4_upgrades_an_older_database_and_leaves_old_rows_null(tmp_path: Path) -> None:
    db = _v1_database(tmp_path / "old" / "database" / "agi-maestro.db")
    out = initialize(db)
    assert [m["version"] for m in out["applied"]] == list(range(1, SCHEMA_VERSION + 1))
    assert schema_version(db) == SCHEMA_VERSION
    for table, columns in LEVEL_COLUMNS.items():
        assert columns <= _columns(db, table)
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT model_independent, model_independence_level FROM findings "
                            "WHERE finding_id='F-1'").fetchone() == (1, None)
    finally:
        conn.close()


def test_migration_4_level_columns_accept_only_the_three_levels(tmp_path: Path) -> None:
    db = _db(tmp_path)
    conn = sqlite3.connect(db)
    try:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p1', 'P1', '/repo/p1', 'ag-1')")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('R-1', 'p1', 'READY_FOR_REVIEW')")
        conn.execute(
            """INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity,
                   confidence, evidence, impact, recommendation, model_independence_level)
               VALUES('F-1', 'p1', 'R-1', 'fp-1', 'T', 'C', 'HIGH', 'LIKELY', 'e', 'i', 'r', 'FAMILY')"""
        )
        conn.execute(
            """INSERT INTO audit_verification_runs(verification_run_id, audit_run_id, project_key, snapshot_id,
                   base_commit_sha, status, idempotency_key)
               VALUES('VR-1', 'R-1', 'p1', 's', 'c', 'PENDING', 'idem-1')"""
        )
        conn.commit()
        for bad in ("MAYBE", "family", ""):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute("UPDATE findings SET model_independence_level=? WHERE finding_id='F-1'", (bad,))
            conn.rollback()
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute("UPDATE audit_verification_runs SET independence_level=? "
                             "WHERE verification_run_id='VR-1'", (bad,))
            conn.rollback()
        conn.execute("UPDATE findings SET model_independence_level=NULL WHERE finding_id='F-1'")
        conn.execute("UPDATE audit_verification_runs SET independence_level='LINE' WHERE verification_run_id='VR-1'")
        conn.commit()
    finally:
        conn.close()


def test_migration_4_rolls_back_with_the_fault_hook(tmp_path: Path) -> None:
    db = _v1_database(tmp_path / "database" / "agi-maestro.db")

    def fail(conn: sqlite3.Connection, stage: str) -> None:
        # Only migration 4 has added the column when its hook runs.
        if stage == "before_commit" and "model_independence_level" in _conn_columns(conn, "findings"):
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        initialize(db, _migration_fault_hook=fail, backup=False)
    assert schema_version(db) == 3  # migrations 1-3 committed, migration 4 rolled back
    assert "model_independence_level" not in _columns(db, "findings")


# --- finalize records the level ---------------------------------------------------------------------------------

def _verifier_table(model: str) -> dict[str, list[str]]:
    """A v2 table whose CRITICAL tier offers ``model`` as the verifier of the seeded HIGH finding."""
    return {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": ["agy:gemini-4-hydrogen-high"],
        "CRITICAL": [model],
        "CATASTROPHIC": [model],
    }


def _run_verification(db_path: Path, model: str = SAME_FAMILY_VERIFIER,
                      attestation: str = "RUNTIME_ATTESTED") -> dict[str, Any]:
    """Run one verification job whose dispatch reports ``model`` at ``attestation`` (dispatcher path)."""
    ref = qualify_model(model)
    payload = {"verification_results": [_verdict("F-ST-1")]}
    table = _verifier_table(ref)
    add_routing_table(db_path, table)
    add_snapshot(db_path, _models_from_table(table))
    result = make_result(ref, payload=payload, attestation=AttestationLevel(attestation), session_id=SESSION)
    backends: dict[str, Any] = {"agy": agy_backend(), "vibe": vibe_backend()}
    backends[ref.partition(":")[0]] = agy_backend([result]) if ref.startswith("agy:") else vibe_backend([result])
    return v.VerificationWorker(db_path, backends=backends).process_one_job()


def test_finalize_records_the_level_on_the_finding_and_the_run(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    res = _run_verification(db_path)
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert _one(db_path, "SELECT model_independent, model_independence_level FROM findings") == (1, "LINE")
    assert _one(db_path, "SELECT independence_level, primary_family, verifier_family "
                         "FROM audit_verification_runs") == ("LINE", "gemini", "gemini")


def test_finalize_records_family_independence(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    res = _run_verification(db_path, model=OTHER_FAMILY_VERIFIER)
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert _one(db_path, "SELECT model_independent, model_independence_level FROM findings") == (1, "FAMILY")
    assert _one(db_path, "SELECT independence_level, primary_family, verifier_family "
                         "FROM audit_verification_runs") == ("FAMILY", "gemini", "deepseek")


# --- report and status ------------------------------------------------------------------------------------------

def test_status_exposes_the_level_and_both_attestations(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    res = _run_verification(db_path)
    status = v.get_verification_status(db_path, audit_run_id=RUN, verification_run_id=res["verification_run_id"])
    trust = status["verification_trust"]
    assert trust["model_independence_level"] == "LINE"
    assert trust["primary_attestation_status"] == "RUNTIME_ATTESTED"
    assert trust["verifier_attestation_status"] == "RUNTIME_ATTESTED"
    assert trust["model_independence_verified"] is True


def test_report_shows_the_level_and_both_attestations(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    _run_verification(db_path)
    report = generate_review_report(db_path, project_key="p2", run_id=RUN)
    assert "Independence Level: `LINE (independent model line)`" in report
    assert "Primary Attestation: `RUNTIME_ATTESTED`" in report
    assert "Verifier Attestation: `RUNTIME_ATTESTED`" in report
    assert "**Model-Independent:** `YES` (`LINE (independent model line)`)" in report


def test_report_shows_family_independence_resolved_from_the_discovery_snapshot(tmp_path: Path) -> None:
    """The header and the finding agree on ``FAMILY`` when the snapshot resolves the alias's family.

    ``vibe:deepseek-v4-pro`` is a Vibe alias: its slug prefix says deepseek, the discovery snapshot says glm, so
    only the snapshot tells the two families apart. Without ``db_path`` the report header resolves neither the
    snapshot nor the non-seed approved model and reports ``NONE`` while the finding in the same report shows
    ``FAMILY``.
    """
    db_path = _seed(tmp_path)
    _add_active_table(db_path, ALIAS_TABLE)
    _snapshot(db_path, [(OTHER_FAMILY_VERIFIER, "glm")], active=True)
    with connect(db_path) as conn:
        # The primary audit ran on the other alias of the same backend: the slug prefixes alone say "same family".
        conn.execute("UPDATE audit_runs SET primary_model=? WHERE run_id=?", ("vibe:deepseek-v4-flash", RUN))
        conn.commit()
    ref = qualify_model(OTHER_FAMILY_VERIFIER)
    answer = make_result(ref, payload={"verification_results": [_verdict("F-ST-1")]},
                         attestation=AttestationLevel.RUNTIME_ATTESTED, session_id=SESSION)
    res = v.VerificationWorker(
        db_path, backends={"vibe": vibe_backend([answer]), "agy": agy_backend()}
    ).process_one_job()
    assert res["finalize"]["status"] == "READY_FOR_REVIEW", res
    assert _one(db_path, "SELECT model_independence_level FROM findings") == ("FAMILY",)
    report = generate_review_report(db_path, project_key="p2", run_id=RUN)
    assert "Independence Level: `FAMILY (independent model family)`" in report
    assert "**Model-Independent:** `YES` (`FAMILY (independent model family)`)" in report


# --- the APPLY policy can require family independence -----------------------------------------------------------

def _policy(db: Path, **over: Any) -> None:
    with connect(db) as conn:
        ap.set_policy(conn, "svc1", {**ap.DEFAULT_POLICY, "enabled": True, **over}, updated_by="test")
        conn.commit()


def _auto(ready: dict[str, Any]) -> dict[str, Any]:
    return ready["d"].call_tool("agimaestro_start_execution",
                                {"project_key": "svc1", "run_id": "R-AP", "auto_approve": True})


def _approvals(db: Path) -> list[sqlite3.Row]:
    with connect(db) as conn:
        return conn.execute("SELECT * FROM execution_approvals").fetchall()


def _set_level(db: Path, level: str | None) -> None:
    with connect(db) as conn:
        conn.execute("UPDATE findings SET model_independent=1, model_independence_level=? "
                     "WHERE finding_id='F-AP-1'", (level,))
        conn.commit()


def test_require_family_independence_refuses_a_line_independent_finding(ready: dict[str, Any]) -> None:
    _set_level(ready["db"], "LINE")
    _policy(ready["db"], require_family_independence=True)
    with pytest.raises(PermissionError, match="independent model family"):
        _auto(ready)
    assert _approvals(ready["db"]) == []


def test_require_family_independence_accepts_a_family_independent_finding(ready: dict[str, Any]) -> None:
    _set_level(ready["db"], "FAMILY")
    _policy(ready["db"], require_family_independence=True)
    assert _auto(ready)["approval"]["mode"] == "auto_policy"


def test_family_independence_is_not_required_by_default(ready: dict[str, Any]) -> None:
    _set_level(ready["db"], "LINE")
    _policy(ready["db"])
    assert ap.DEFAULT_POLICY["require_family_independence"] is False
    assert _auto(ready)["approval"]["mode"] == "auto_policy"


def test_require_family_independence_must_be_a_bool() -> None:
    assert ap.validate_policy({"require_family_independence": True})["require_family_independence"] is True
    with pytest.raises(ValueError, match="require_family_independence"):
        ap.validate_policy({"require_family_independence": "yes"})
