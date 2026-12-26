"""ADR 0005: versioned migrations with a pre-migration backup, and importing an Antigravity Auditor (v1) database.

The v1 fixture (tests/fixtures/v1_schema.sql) is the schema, without data, of a real v1 database."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import paths
from agi_maestro import db as dbmod
from agi_maestro.db import (
    SCHEMA_VERSION,
    DatabaseTooNewError,
    NotADatabaseError,
    check_constraints,
    connect,
    import_v1_database,
    initialize,
    schema_version,
)

V1_SCHEMA = Path(__file__).resolve().parent / "fixtures" / "v1_schema.sql"


def _v1_database(path: Path, *, with_project: bool = True, wal: bool = False) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        if wal:  # like a real v1 database (db.connect sets WAL)
            conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(V1_SCHEMA.read_text(encoding="utf-8"))
        if with_project:
            conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                         "VALUES('p1', 'P1', '/repo/p1', 'ag-1')")
        conn.commit()
    finally:
        conn.close()
    assert schema_version(path) == 0
    return path


def _normalized_schema(path: Path) -> dict[str, Any]:
    """Tables -> sorted columns (name, type, not null, default, pk), CHECK constraints, foreign keys and indexes
    (including partial-index predicates); triggers. Column order and other DDL formatting are ignored on purpose (v1
    table rebuilds reorder columns)."""
    conn = sqlite3.connect(path)
    try:
        out: dict[str, Any] = {}
        tables = dict(conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall())
        index_sql = {n: " ".join(str(q).split()).lower().replace("if not exists ", "") for n, q in conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")}
        for t in sorted(tables):
            cols = sorted(tuple(r[1:6]) for r in conn.execute(f"PRAGMA table_info('{t}')"))
            checks = check_constraints(str(tables[t]))
            fks = sorted(tuple(r[2:5]) for r in conn.execute(f"PRAGMA foreign_key_list('{t}')"))
            idx = sorted((r[1], r[2], tuple(c[2] for c in conn.execute(f"PRAGMA index_info('{r[1]}')")))
                         for r in conn.execute(f"PRAGMA index_list('{t}')") if not r[1].startswith("sqlite_"))
            out[t] = {"columns": cols, "checks": checks, "foreign_keys": fks, "indexes": idx,
                      "index_sql": sorted(index_sql[r[1]] for r in conn.execute(f"PRAGMA index_list('{t}')")
                                          if r[1] in index_sql)}
        out["_triggers"] = sorted(r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'"))
        return out
    finally:
        conn.close()


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_fresh_database_gets_the_current_version_once(tmp_path: Path) -> None:
    db = tmp_path / "home" / "database" / "agi-maestro.db"
    first = initialize(db)
    assert first["from_version"] == 0 and [m["version"] for m in first["applied"]] == list(range(1, SCHEMA_VERSION + 1))
    assert first["backup"] is None  # nothing to back up
    assert schema_version(db) == SCHEMA_VERSION
    again = initialize(db)
    assert again["applied"] == [] and again["backup"] is None  # nothing runs on every start any more


def test_a_v1_database_migrates_to_the_same_schema_as_a_fresh_one(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh" / "database" / "agi-maestro.db"
    initialize(fresh)
    old = _v1_database(tmp_path / "old" / "database" / "agi-maestro.db")
    out = initialize(old)
    assert schema_version(old) == SCHEMA_VERSION
    backup = Path(out["backup"])  # an existing database is copied to the data directory's backups/ first
    assert backup.is_file() and backup.parent == paths.backups_dir(paths.app_home()) and schema_version(backup) == 0
    assert _normalized_schema(old) == _normalized_schema(fresh)


def test_a_newer_database_is_refused_and_untouched(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    conn = sqlite3.connect(db)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 5}")
    conn.commit()
    conn.close()
    before = _digest(db)
    with pytest.raises(DatabaseTooNewError, match="newer AGI Maestro"):
        initialize(db)
    assert _digest(db) == before


def test_a_failing_migration_leaves_the_version_and_the_data(tmp_path: Path) -> None:
    db = _v1_database(tmp_path / "database" / "agi-maestro.db")

    def fail(_conn: Any, stage: str) -> None:
        if stage == "before_commit":
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        initialize(db, _migration_fault_hook=fail)
    assert schema_version(db) == 0
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT project_key FROM projects").fetchall() == [("p1",)]
    finally:
        conn.close()


def test_import_v1_copies_migrates_and_never_writes_the_source(tmp_path: Path) -> None:
    source = _v1_database(tmp_path / "v1" / "auditor.db")
    before = _digest(source)
    target = tmp_path / "home" / "database" / "agi-maestro.db"
    out = import_v1_database(source, target)
    assert _digest(source) == before  # read-only
    assert out["source_version"] == 0 and out["counts"]["projects"] == 1
    assert schema_version(target) == SCHEMA_VERSION
    with pytest.raises(FileExistsError, match="--replace"):
        import_v1_database(source, target)
    again = import_v1_database(source, target, replace=True)
    assert Path(again["replaced_backup"]).is_file()  # the replaced database was backed up first
    with pytest.raises(ValueError):
        import_v1_database(target, target, replace=True)


def test_import_v1_command(tmp_path: Path) -> None:
    source = _v1_database(tmp_path / "v1" / "auditor.db")
    home = tmp_path / "home"
    env = paths.child_environment(home=home)
    env.pop("AGI_MAESTRO_DB", None)
    res = subprocess.run([sys.executable, "-m", "agi_maestro", "import-v1", "--from", str(source)],
                         capture_output=True, text=True, env=env, timeout=120)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert Path(out["target"]) == (home / "database" / "agi-maestro.db").resolve() and out["counts"]["projects"] == 1


def test_the_comparison_sees_checks_and_partial_indexes(tmp_path: Path) -> None:
    a = tmp_path / "a" / "database" / "x.db"
    b = tmp_path / "b" / "database" / "x.db"
    initialize(a)
    initialize(b)
    conn = sqlite3.connect(b)
    conn.execute("DROP INDEX ux_active_audit_per_project")
    conn.execute("CREATE UNIQUE INDEX ux_active_audit_per_project ON audit_runs(project_key)")  # predicate lost
    conn.commit()
    conn.close()
    assert _normalized_schema(a) != _normalized_schema(b)


def test_data_violating_a_new_check_rolls_the_migration_back(tmp_path: Path) -> None:
    db = _v1_database(tmp_path / "database" / "agi-maestro.db")
    conn = sqlite3.connect(db)
    conn.execute("UPDATE projects SET health_status='SOMETHING_ELSE'")
    conn.commit()
    conn.close()
    with pytest.raises(sqlite3.IntegrityError):
        initialize(db, backup_dir=tmp_path / "bk")
    assert schema_version(db) == 0
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT health_status FROM projects").fetchall() == [("SOMETHING_ELSE",)]
    finally:
        conn.close()


def test_a_migration_another_process_finished_is_not_run_twice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(dbmod, "schema_version", lambda _p: 0)  # this process read the version before the other won
    out = initialize(db, backup=False)
    assert out["applied"] == []  # re-read under the lock: already current, nothing done


def test_a_wal_source_gets_no_new_files_and_replace_works_with_an_open_target(tmp_path: Path) -> None:
    source = _v1_database(tmp_path / "v1" / "auditor.db", wal=True)
    before = (_digest(source), sorted(p.name for p in source.parent.iterdir()))
    target = tmp_path / "home" / "database" / "agi-maestro.db"
    import_v1_database(source, target)
    holder = sqlite3.connect(target)  # e.g. a running MCP server
    try:
        holder.execute("SELECT COUNT(*) FROM projects").fetchone()
        again = import_v1_database(source, target, replace=True)
        assert again["counts"]["projects"] == 1
    finally:
        holder.close()
    assert (_digest(source), sorted(p.name for p in source.parent.iterdir())) == before  # nothing written next to it


def test_import_v1_replace_migrates_the_copy_before_it_touches_the_target(tmp_path: Path) -> None:
    """A v1 database that fails a migration must leave the live database exactly as it was (ADR 0005).

    The copy used to overwrite the target first and be migrated afterwards, so a `CHECK` constraint the v1 data
    violates left the installation with a v0 database (or a half-migrated one) and no way back.
    """
    target = tmp_path / "home" / "database" / "agi-maestro.db"
    initialize(target)
    with sqlite3.connect(target) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('live', 'Live', '/repo/live', 'ag-live')")
        conn.commit()
    live_digest = _digest(target)

    source = _v1_database(tmp_path / "v1" / "auditor.db")
    with sqlite3.connect(source) as conn:
        conn.execute("UPDATE projects SET health_status='SOMETHING_ELSE'")  # migration 1's CHECK refuses this
        conn.commit()

    with pytest.raises(sqlite3.IntegrityError):
        import_v1_database(source, target, replace=True)

    # Nothing of the live database changed, and no half-migrated copy or staging file is left behind.
    assert _digest(target) == live_digest
    assert schema_version(target) == SCHEMA_VERSION
    with sqlite3.connect(target) as conn:
        assert conn.execute("SELECT project_key FROM projects").fetchall() == [("live",)]
    assert not list(target.parent.glob("agi-maestro.db.importing*"))


def test_import_v1_replace_stores_a_migrated_database_that_opens_at_once(tmp_path: Path) -> None:
    """The target a `--replace` leaves behind is at the current version, with the v1 data in it, not a v0 copy."""
    target = tmp_path / "home" / "database" / "agi-maestro.db"
    initialize(target)
    source = _v1_database(tmp_path / "v1" / "auditor.db")

    out = import_v1_database(source, target, replace=True)

    assert schema_version(target) == SCHEMA_VERSION
    assert out["counts"]["projects"] == 1
    # The document reports the copy's own migration: every version ran on the staging file, not on the target.
    assert [m["version"] for m in out["migration"]["applied"]] == list(range(1, SCHEMA_VERSION + 1))
    with sqlite3.connect(target) as conn:
        assert conn.execute("SELECT project_key FROM projects").fetchall() == [("p1",)]
    assert not list(target.parent.glob("agi-maestro.db.importing*"))  # no -wal/-shm either


def test_import_refuses_files_that_are_not_v1_databases(tmp_path: Path) -> None:
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"this is not a database at all" * 100)
    with pytest.raises(NotADatabaseError):
        import_v1_database(junk, tmp_path / "t1.db")
    other = tmp_path / "other.db"
    conn = sqlite3.connect(other)
    conn.execute("CREATE TABLE notes(x)")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="not an Antigravity Auditor database"):
        import_v1_database(other, tmp_path / "t2.db")


# --- migration 2: discovery snapshots (ADR 0011 §5) -----------------------------------------------------------------

DISCOVERY_TABLES = {"discovery_snapshots", "discovery_backends", "discovery_models", "discovery_quota",
                    "model_eligibility"}


def _tables(path: Path) -> set[str]:
    conn = sqlite3.connect(path)
    try:
        return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()


def test_a_fresh_database_migrates_to_the_current_version_with_the_discovery_tables(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    out = initialize(db)
    assert [m["version"] for m in out["applied"]] == list(range(1, SCHEMA_VERSION + 1))
    assert schema_version(db) == SCHEMA_VERSION
    assert DISCOVERY_TABLES <= _tables(db)


def test_a_v1_database_migrates_to_the_current_version_with_the_discovery_tables(tmp_path: Path) -> None:
    old = _v1_database(tmp_path / "old" / "database" / "agi-maestro.db")
    out = initialize(old)
    assert [m["version"] for m in out["applied"]] == list(range(1, SCHEMA_VERSION + 1))
    assert schema_version(old) == SCHEMA_VERSION
    assert DISCOVERY_TABLES <= _tables(old)


def test_the_discovery_tables_enforce_their_constraints(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    conn = sqlite3.connect(db)
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        conn.execute("INSERT INTO discovery_snapshots(taken_at, host_json) VALUES('2026-11-27T00:00:00Z', '{}')")
        snapshot_id = conn.execute("SELECT id FROM discovery_snapshots").fetchone()[0]
        conn.execute("INSERT INTO discovery_backends(snapshot_id, backend, installed) VALUES(?, 'agy', 1)",
                     (snapshot_id,))
        conn.execute("INSERT INTO discovery_backends(snapshot_id, backend, installed, logged_in) "
                     "VALUES(?, 'codex', 0, NULL)", (snapshot_id,))
        conn.execute("INSERT INTO discovery_models(snapshot_id, ref, backend, provider_model_id, family, line) "
                     "VALUES(?, 'agy:gemini-4-neon-high', 'agy', 'gemini-4-neon-high', 'gemini', 'gemini-4-neon')",
                     (snapshot_id,))
        conn.execute("INSERT INTO discovery_quota(snapshot_id, backend, pool, percent_left) "
                     "VALUES(?, 'agy', 'Gemini Models', 80.0)", (snapshot_id,))
        conn.execute("INSERT INTO discovery_quota(snapshot_id, backend, pool, percent_left) "
                     "VALUES(?, 'agy', 'unknown', NULL)", (snapshot_id,))
        conn.execute("INSERT INTO model_eligibility(snapshot_id, ref, state, reason) "
                     "VALUES(?, 'agy:gemini-4-neon-high', 'ACTIVE', NULL)", (snapshot_id,))
        conn.execute("INSERT INTO model_eligibility(snapshot_id, ref, state, reason) "
                     "VALUES(?, 'codex:*', 'EXCLUDED', 'NOT_INSTALLED')", (snapshot_id,))
        conn.commit()

        rejected = [
            ("INSERT INTO discovery_backends(snapshot_id, backend, installed) VALUES(?, 'vibe', 2)", (snapshot_id,)),
            ("INSERT INTO discovery_backends(snapshot_id, backend, installed, logged_in) "
             "VALUES(?, 'vibe', 1, 2)", (snapshot_id,)),
            ("INSERT INTO discovery_backends(snapshot_id, backend, installed) VALUES(?, 'agy', 1)", (snapshot_id,)),
            ("INSERT INTO discovery_backends(snapshot_id, backend, installed) VALUES(999, 'vibe', 1)", ()),
            ("INSERT INTO discovery_quota(snapshot_id, backend, pool, percent_left) "
             "VALUES(?, 'agy', 'x', 101.0)", (snapshot_id,)),
            ("INSERT INTO discovery_quota(snapshot_id, backend, pool, percent_left) "
             "VALUES(?, 'agy', 'x', -1.0)", (snapshot_id,)),
            ("INSERT INTO model_eligibility(snapshot_id, ref, state) VALUES(?, 'agy:x', 'MAYBE')", (snapshot_id,)),
            ("INSERT INTO discovery_models(snapshot_id, ref, backend, provider_model_id, family, line) "
             "VALUES(?, 'agy:gemini-4-neon-high', 'agy', 'x', 'gemini', 'gemini-4-neon')", (snapshot_id,)),
        ]
        for sql, params in rejected:
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(sql, params)
            conn.rollback()
    finally:
        conn.close()


# --- migration 3: no host, the installation's routing table (ADR 0011 §4) -------------------------------------------

SEED_ASSIGNMENTS = {"ENTRY": "agy:gemini-4-hydrogen-medium", "STANDARD": "agy:gemini-4-hydrogen-high",
                    "CRITICAL": "agy:gemini-4-argon-medium", "CATASTROPHIC": "agy:gemini-4-argon-high"}


def _routing_rows(path: Path) -> dict[str, tuple[str, str]]:
    conn = sqlite3.connect(path)
    try:
        return {row[0]: (row[1], row[2]) for row in conn.execute(
            "SELECT version_id, host, status FROM routing_table_versions")}
    finally:
        conn.close()


def _add_routing_rows(path: Path, rows: list[tuple[str, str, str]]) -> None:
    conn = sqlite3.connect(path)
    try:
        for version_id, host, status in rows:
            conn.execute(
                "INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at) "
                "VALUES(?, ?, ?, ?, 't')", (version_id, host, status, json.dumps(SEED_ASSIGNMENTS)))
        conn.commit()
    finally:
        conn.close()


def _rewind_to_version_two(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA user_version = 2")
        conn.commit()
    finally:
        conn.close()


def test_migration_3_moves_the_antigravity_table_to_the_installation(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _add_routing_rows(db, [("RT-ag", "antigravity", "ACTIVE"), ("RT-ag-p", "antigravity", "PROPOSED"),
                           ("RT-cc", "claude_code", "ACTIVE"), ("RT-old", "antigravity", "SUPERSEDED"),
                           ("RT-rej", "antigravity", "REJECTED")])
    _rewind_to_version_two(db)
    out = initialize(db, backup=False)
    assert [m["version"] for m in out["applied"]] == list(range(3, SCHEMA_VERSION + 1))
    assert _routing_rows(db) == {
        "RT-ag": ("agimaestro", "ACTIVE"),
        "RT-ag-p": ("agimaestro", "PROPOSED"),
        "RT-cc": ("claude_code", "SUPERSEDED"),
        # every antigravity row moves, whatever its status, so the pre-upgrade history stays visible
        "RT-old": ("agimaestro", "SUPERSEDED"),
        "RT-rej": ("agimaestro", "REJECTED"),
    }


def test_migration_3_withdraws_a_pending_table_of_another_host(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _add_routing_rows(db, [("RT-cc-p", "claude_code", "PROPOSED"), ("RT-cd", "claude_desktop", "ACTIVE")])
    _rewind_to_version_two(db)
    initialize(db, backup=False)
    # a pending proposal of another client is withdrawn, never left restorable as an approved table
    assert _routing_rows(db) == {"RT-cc-p": ("claude_code", "WITHDRAWN"),
                                 "RT-cd": ("claude_desktop", "SUPERSEDED")}


def test_migration_3_keeps_an_existing_installation_table(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _add_routing_rows(db, [("RT-new", "agimaestro", "ACTIVE"), ("RT-ag", "antigravity", "ACTIVE")])
    _rewind_to_version_two(db)
    initialize(db, backup=False)
    assert _routing_rows(db) == {"RT-new": ("agimaestro", "ACTIVE"), "RT-ag": ("agimaestro", "SUPERSEDED")}


def test_migration_54_adds_the_pass_attestation_and_conversation_to_a_version_53_database(tmp_path: Path) -> None:
    """A finished primary pass keeps the attestation and the conversation of its model (ADR 0015 §3, ADR 0011 §3).

    A run resumed after all its passes finished has no new dispatch to read them from, so the pass row is the only
    source. A row written before this migration has NULL in both and behaves as before: the run's own columns decide.
    """
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("ALTER TABLE audit_primary_passes DROP COLUMN attestation_status")
        conn.execute("ALTER TABLE audit_primary_passes DROP COLUMN conversation_id")
        conn.execute("PRAGMA user_version = 53")
        conn.commit()
    assert schema_version(db) == 53

    out = initialize(db, backup=False)

    assert [migration["version"] for migration in out["applied"]] == list(range(54, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_primary_passes)")}
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p1', 'P1', '/repo/p1', 'ag-1')"
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('R-OLD', 'p1', 'COMPLETED')"
        )
        conn.execute("INSERT INTO audit_primary_passes(run_id, pass_name, status) VALUES('R-OLD', 'single', 'FINISHED')")
        conn.commit()
    assert {"attestation_status", "conversation_id"} <= columns
    assert schema_version(db) == SCHEMA_VERSION
    # An old row keeps NULL in both: nothing invents an attestation for a pass that never recorded one.
    with connect(db) as conn:
        row = conn.execute(
            "SELECT attestation_status, conversation_id FROM audit_primary_passes WHERE run_id='R-OLD'"
        ).fetchone()
    assert tuple(row) == (None, None)


def test_migration_3_rolls_back_with_the_fault_hook(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _add_routing_rows(db, [("RT-ag", "antigravity", "ACTIVE")])
    _rewind_to_version_two(db)

    def fail(_conn: Any, stage: str) -> None:
        if stage == "before_commit":
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        initialize(db, _migration_fault_hook=fail, backup=False)
    assert schema_version(db) == 2
    assert _routing_rows(db) == {"RT-ag": ("antigravity", "ACTIVE")}


def test_an_existing_database_learns_the_unreadable_index_status_and_keeps_its_reports(tmp_path: Path) -> None:
    """A database written before migration 55 refused NO_PUBLISHED_INDEX; the rebuild keeps every stored report."""
    path = tmp_path / "database" / "agi-maestro.db"
    path.parent.mkdir(parents=True)
    conn = dbmod.connect(path)
    try:
        for version, _name, migrate in dbmod.MIGRATIONS:
            if version > 54:
                break
            conn.execute("PRAGMA foreign_keys=OFF")
            migrate(conn, None)
        conn.execute("PRAGMA user_version = 54")
        insert = ("INSERT INTO model_evidence_reports(report_id, backend, researcher_model, status, scores_json, "
                  "created_at) VALUES (?, 'index', 'program', ?, '[1]', '2026-12-01T00:00:00Z')")
        conn.execute(insert, ("R-1", "COMPLETED"))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(insert, ("R-2", "NO_PUBLISHED_INDEX"))
        conn.commit()
    finally:
        conn.close()

    out = initialize(path)

    assert [m["version"] for m in out["applied"]] == list(range(55, SCHEMA_VERSION + 1))
    conn = dbmod.connect(path)
    try:
        conn.execute(insert, ("R-2", "NO_PUBLISHED_INDEX"))
        rows = conn.execute("SELECT report_id, status, scores_json FROM model_evidence_reports ORDER BY 1").fetchall()
        assert [tuple(r) for r in rows] == [("R-1", "COMPLETED", "[1]"), ("R-2", "NO_PUBLISHED_INDEX", "[1]")]
    finally:
        conn.close()
