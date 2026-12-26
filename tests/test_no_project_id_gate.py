from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

import pytest

from agi_maestro import cli
from agi_maestro.db import connect, initialize
from agi_maestro.recovery import detect_moved_repositories


def _init_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    for args in (
        ["init", "-q"],
        ["config", "user.email", "test@example.com"],
        ["config", "user.name", "Test"],
    ):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    (repo / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def test_audit_now_on_project_without_project_id_does_not_raise_pending_id_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_path = tmp_path / "auditor.db"
    initialize(db_path)
    repo = tmp_path / "repo"
    head = _init_git_repo(repo)

    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "events.jsonl")
    monkeypatch.setattr(cli, "detect_project_id_for_path", lambda _p: None)

    cli.register(
        argparse.Namespace(
            key="nopid",
            path=str(repo),
            project_id="",
            name="NoPid",
            cron="0 4 * * 1",
        )
    )
    out = capsys.readouterr().out
    assert "Registered: nopid" in out
    assert "pending Project ID" not in out

    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT antigravity_project_id, health_status FROM projects WHERE project_key='nopid'"
        ).fetchone()
        assert row["health_status"] == "HEALTHY"
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
            "VALUES('R-ACTIVE', 'nopid', 'PRIMARY_AUDIT_RUNNING', ?, 'th')",
            (head,),
        )
        conn.commit()

    # audit-now invokes scheduled_audit(..., manual=True) -> dispatch(...); must not raise pending-id error
    summary = cli.scheduled_audit("nopid", manual=True)
    assert isinstance(summary, dict)
    # The old gate raised inside dispatch, and _scheduled_audit reports a dispatch error in the summary: no part of
    # the summary may mention a project id.
    assert "project id" not in json.dumps(summary, default=str).lower()


def test_recovery_does_not_report_pending_project_id(tmp_path: Path) -> None:
    db_path = tmp_path / "auditor.db"
    initialize(db_path)
    for idx, ag_id in enumerate(("", "PENDING", "UNKNOWN")):
        repo = tmp_path / f"repo_{idx}"
        _init_git_repo(repo)
        with connect(db_path) as conn:
            conn.execute(
                "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                "VALUES(?, ?, ?, ?)",
                (f"proj_{idx}", f"Proj {idx}", str(repo), ag_id),
            )
            conn.commit()

    results = detect_moved_repositories(db_path, config_root=tmp_path / "cfg")
    assert len(results) == 3
    assert all(r["health_status"] == "HEALTHY" for r in results)
    assert all(r["health_status"] != "PENDING_PROJECT_ID" for r in results)
