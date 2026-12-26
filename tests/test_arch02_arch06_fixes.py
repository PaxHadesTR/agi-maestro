"""Regression tests for audit finding ARCH-02.

ARCH-02: ``agimaestro_get_status`` (CORE_READ, reachable even by UNKNOWN callers) must not
write to SQLite or the JSONL audit log when it detects a moved/missing repository.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from typing import Any


from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from agi_maestro.recovery import detect_moved_repositories  # noqa: E402


def _snapshot(db_path: Path) -> dict[str, Any]:
    conn = sqlite3.connect(db_path)
    try:
        return {
            "projects": conn.execute(
                "SELECT project_key, health_status, repo_fingerprint, updated_at FROM projects ORDER BY project_key"
            ).fetchall(),
            "audit_events": conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
        }
    finally:
        conn.close()


def _setup_missing_repo_project(tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "home"
    db_path = home / "database" / "auditor.db"
    initialize(db_path)
    missing_repo = tmp_path / "does-not-exist"
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(
                project_key, display_name, repo_path, antigravity_project_id,
                repo_fingerprint, min_free_mb, health_status
            ) VALUES('ghost', 'Ghost Repo', ?, 'proj-ghost-1', 'fp-old', 1, 'HEALTHY')""",
            (str(missing_repo),),
        )
        conn.commit()
    return home, db_path


def test_arch02_get_status_reports_live_health_without_writing(tmp_path: Path) -> None:
    home, db_path = _setup_missing_repo_project(tmp_path)
    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=home)
    jsonl = dispatcher.jsonl_path
    jsonl_before = jsonl.read_bytes() if jsonl.exists() else None
    before = _snapshot(db_path)

    result = dispatcher.call_tool("agimaestro_get_status", {"project_key": "ghost"})

    # The caller still sees the live, accurate health ...
    assert [p["health_status"] for p in result["projects"]] == ["MOVED_OR_MISSING"]
    # ... but nothing was persisted.
    assert _snapshot(db_path) == before
    assert (jsonl.read_bytes() if jsonl.exists() else None) == jsonl_before


def test_arch02_get_status_all_projects_is_also_side_effect_free(tmp_path: Path) -> None:
    home, db_path = _setup_missing_repo_project(tmp_path)
    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=home)
    before = _snapshot(db_path)

    result = dispatcher.call_tool("agimaestro_get_status", {})

    assert {p["project_key"]: p["health_status"] for p in result["projects"]} == {"ghost": "MOVED_OR_MISSING"}
    assert _snapshot(db_path) == before


def test_arch02_default_persist_behaviour_is_unchanged_for_cli_and_executor(tmp_path: Path) -> None:
    home, db_path = _setup_missing_repo_project(tmp_path)
    jsonl = home / "logs" / "audit-events.jsonl"

    moved = detect_moved_repositories(db_path, project_key="ghost", jsonl_path=jsonl)

    assert moved[0]["health_status"] == "MOVED_OR_MISSING"
    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("SELECT health_status FROM projects WHERE project_key='ghost'").fetchone()[0] == "MOVED_OR_MISSING"
        assert conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type='REPO_MOVED_OR_MISSING'"
        ).fetchone()[0] == 1
    finally:
        conn.close()
    assert "REPO_MOVED_OR_MISSING" in jsonl.read_text(encoding="utf-8")
