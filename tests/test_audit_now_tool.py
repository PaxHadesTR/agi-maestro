"""MCP agimaestro_audit_now: the guards, then one `audit` Engine job. No real audit and no real Engine runs."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import audit_launcher, paths  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "T")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    db = tmp_path / "database" / "auditor.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p', 'P', ?, 'ag')", (str(repo),))
        conn.commit()
    d = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)
    spawned: list[dict[str, Any]] = []

    def fake_ensure(home: Path, **kwargs: Any) -> dict[str, Any]:
        spawned.append({"home": home, **kwargs})
        return {"pid": os.getpid(), "started": True}

    d.engine_ensure = fake_ensure
    return {"d": d, "db": db, "repo": repo, "home": tmp_path, "spawned": spawned}


def _run(env: dict[str, Any], run_id: str, status: str, *, current_code: bool = True) -> None:
    from agi_maestro.verification import compute_clean_working_tree_hash

    head = _git(env["repo"], "rev-parse", "HEAD") if current_code else "0" * 40
    with connect(env["db"]) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
                     "VALUES(?, 'p', ?, ?, ?)", (run_id, status, head, compute_clean_working_tree_hash(env["repo"])))
        conn.commit()


def _call(env: dict[str, Any], **args: Any) -> dict[str, Any]:
    return env["d"].call_tool("agimaestro_audit_now", {"project_key": "p", **args})


def _state(db_path: Path) -> dict[str, Any]:
    """Everything a status read must leave alone: run statuses, queued jobs and the event log."""
    with connect(db_path) as conn:
        return {
            "runs": [tuple(r) for r in conn.execute("SELECT run_id, status, error FROM audit_runs ORDER BY run_id")],
            "jobs": [tuple(r) for r in conn.execute(
                "SELECT job_id, status FROM verification_dispatch_queue ORDER BY job_id")],
            "events": conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
        }


def _park_verification(env: dict[str, Any]) -> None:
    """Give run R1 a verification run and one queued job that waits for a retry (due now)."""
    with connect(env["db"]) as conn:
        conn.execute("INSERT INTO audit_verification_runs(verification_run_id, audit_run_id, project_key, snapshot_id, "
                     "base_commit_sha, status, idempotency_key) VALUES('V1', 'R1', 'p', 'S1', 'abc', 'PENDING', 'iv1')")
        conn.execute("""INSERT INTO verification_dispatch_queue(job_id, audit_run_id, verification_run_id, project_key,
                        snapshot_id, idempotency_key, status, attempt_count, max_attempts, next_attempt_at)
                        VALUES('J1', 'R1', 'V1', 'p', 'S1', 'k1', 'QUEUED', 0, 3, NULL)""")
        conn.commit()


def _dead_lock(env: dict[str, Any]) -> Path:
    lock = audit_launcher._lock_path(env["home"], "p")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(json.dumps({"pid": 999999999, "process_start": 12345}), encoding="utf-8")
    return lock


def _finish_the_job(env: dict[str, Any]) -> None:
    """The previous audit finished, so its dedupe key is free again."""
    with connect(env["db"]) as conn:
        conn.execute("UPDATE engine_jobs SET state='SUCCEEDED'")
        conn.commit()


def test_the_first_audit_enqueues_a_job(env: dict[str, Any]) -> None:
    res = _call(env)

    assert res["status"] == "STARTED" and res["chat_audits_left_today"] == 2
    assert res["job_id"]
    assert len(env["spawned"]) == 1  # ensure_engine was called once
    with connect(env["db"]) as conn:
        job = conn.execute("SELECT job_id, kind, state, dedupe_key, payload_json FROM engine_jobs").fetchone()
        assert job["job_id"] == res["job_id"]
        assert job["kind"] == "audit" and job["state"] == "QUEUED"
        assert job["dedupe_key"] == "audit:p"
        assert json.loads(job["payload_json"])["project_key"] == "p"
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type=?",
                            (audit_launcher.LAUNCH_EVENT,)).fetchone()[0] == 1


def test_a_second_call_answers_already_running(env: dict[str, Any]) -> None:
    first = _call(env)

    second = _call(env)

    assert second["status"] == "ALREADY_RUNNING" and second["job_id"] == first["job_id"]
    # The deduplicated branch starts the Engine too: the queued job may be waiting for one that never started.
    assert len(env["spawned"]) == 2


def test_the_job_log_is_the_engines_job_log(env: dict[str, Any]) -> None:
    res = _call(env)

    assert res["log_path"] == str(paths.engine_logs_dir(env["home"]) / f"job-{res['job_id']}.log")


def test_dead_launch_process_does_not_block(env: dict[str, Any]) -> None:
    lock = audit_launcher._lock_path(env["home"], "p")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(json.dumps({"pid": 999999999}), encoding="utf-8")
    assert _call(env)["status"] == "STARTED"


def test_running_audit_is_reported(env: dict[str, Any]) -> None:
    _run(env, "R1", "VERIFICATION_PENDING")
    res = _call(env)
    assert res["status"] == "ALREADY_RUNNING" and res["run_id"] == "R1" and not env["spawned"]


def test_waiting_report_needs_explicit_replace(env: dict[str, Any]) -> None:
    _run(env, "R1", "READY_FOR_REVIEW")
    res = _call(env)
    assert res["status"] == "REPORT_WAITING_FOR_REVIEW" and res["run_id"] == "R1" and not env["spawned"]
    res = _call(env, replace_pending_report=True)
    assert res["status"] == "STARTED" and res["replaces_run_id"] == "R1"


def test_unchanged_code_needs_force(env: dict[str, Any]) -> None:
    _run(env, "R1", "COMPLETED")
    assert _call(env)["status"] == "NO_CHANGES" and not env["spawned"]
    assert _call(env, force=True)["status"] == "STARTED"


def test_changed_code_starts_without_force(env: dict[str, Any]) -> None:
    _run(env, "R1", "COMPLETED", current_code=False)
    assert _call(env)["status"] == "STARTED"


def test_daily_limit(env: dict[str, Any]) -> None:
    for _ in range(audit_launcher.DAILY_CHAT_AUDIT_LIMIT):
        assert _call(env)["status"] == "STARTED"
        _finish_the_job(env)  # the previous audit finished
    res = _call(env)
    assert res["status"] == "DAILY_LIMIT_REACHED" and "audit-now --project p" in res["hint"]
    assert len(env["spawned"]) == audit_launcher.DAILY_CHAT_AUDIT_LIMIT


def test_unknown_project_is_refused(env: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="not registered"):
        env["d"].call_tool("agimaestro_audit_now", {"project_key": "nope"})


def test_an_unregistered_project_creates_no_mutex_file(env: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="not registered"):
        env["d"].call_tool("agimaestro_audit_now", {"project_key": "nope"})

    # The launch mutex is a file named after the key: an unknown key never creates it, nor its directory.
    assert not (env["home"] / "locks").exists()
    assert env["spawned"] == []


def test_a_project_key_with_a_path_separator_is_refused(env: dict[str, Any]) -> None:
    # Every one of these passes the tool's `safe_id` schema, so the refusal is the launcher's own.
    for key in ("../escape", "a/b", "..", "p/../x"):
        with pytest.raises(RuntimeError, match="not registered"):
            env["d"].call_tool("agimaestro_audit_now", {"project_key": key})

    # Nothing touched the file system: no directory and no `.mutex` file outside `locks/`.
    assert not (env["home"] / "locks").exists()
    assert env["spawned"] == []


def test_the_project_key_pattern_is_the_registration_pattern() -> None:
    from agi_maestro.cli import slug

    # Every key registration can produce matches ...
    for raw in ("p", "Alpha Repo", "a/b", "../x", "___", "x" * 60, "Ünïcode", "a.b"):
        assert audit_launcher.PROJECT_KEY_PATTERN.fullmatch(slug(raw)), raw
    # ... and nothing that could name a path does.
    for bad in ("../x", "a/b", "a\\b", "..", "A", "a b", "", "-x", "x" * 49, "a.b", "/abs", "C:x"):
        assert not audit_launcher.PROJECT_KEY_PATTERN.fullmatch(bad), bad


# --- review fixes ----------------------------------------------------------------------------------------------

def test_concurrent_call_is_serialized(env: dict[str, Any]) -> None:
    with audit_launcher._LaunchMutex(env["home"] / "locks" / "audit-now-p.mutex") as held:
        assert held
        res = _call(env)
    assert res["status"] == "ALREADY_RUNNING" and not env["spawned"]
    assert _call(env)["status"] == "STARTED"  # released afterwards


def test_reused_pid_does_not_block(env: dict[str, Any]) -> None:
    lock = audit_launcher._lock_path(env["home"], "p")
    lock.parent.mkdir(parents=True, exist_ok=True)
    # an alive pid, but with a different creation time: another program now uses that pid
    lock.write_text(json.dumps({"pid": os.getpid(), "process_start": 1}), encoding="utf-8")
    assert _call(env)["status"] == "STARTED"


def test_malformed_lock_file_does_not_crash(env: dict[str, Any]) -> None:
    lock = audit_launcher._lock_path(env["home"], "p")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(json.dumps({"pid": "bad"}), encoding="utf-8")
    assert _call(env)["status"] == "STARTED"


def test_waiting_report_with_a_pending_fix_is_not_replaced(env: dict[str, Any]) -> None:
    _run(env, "R1", "READY_FOR_REVIEW")
    with connect(env["db"]) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(execution_approvals)")}
        row = {"approval_id": "APPR-x", "project_key": "p", "run_id": "R1", "status": "AUTHORIZED",
               "expires_at": "2999-01-01T00:00:00+00:00", "approval_token": "t", "authorized_by": "user"}
        notnull = {r[1]: r for r in conn.execute("PRAGMA table_info(execution_approvals)")}
        for name, info in notnull.items():
            if info[3] and info[4] is None and name not in row:
                row[name] = "x"
        row = {k: v for k, v in row.items() if k in cols}
        conn.execute(f"INSERT INTO execution_approvals({','.join(row)}) VALUES({','.join('?' for _ in row)})",
                     tuple(row.values()))
        conn.commit()
    res = _call(env, replace_pending_report=True)
    assert res["status"] == "REPORT_IN_USE" and not env["spawned"]
    with connect(env["db"]) as conn:  # no daily slot used
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type=?",
                            (audit_launcher.LAUNCH_EVENT,)).fetchone()[0] == 0


def test_audit_now_returns_the_job_id_and_no_spawn_mode(env: dict[str, Any]) -> None:
    res = _call(env)

    assert res["status"] == "STARTED" and res["job_id"]
    assert "background" not in res and "warning" not in res


def test_dead_lock_pid_marks_running_audit_lost_and_starts_new_one(env: dict[str, Any]) -> None:
    _run(env, "R1", "PRIMARY_AUDIT_RUNNING")
    lock = audit_launcher._lock_path(env["home"], "p")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(json.dumps({"pid": 999999999, "process_start": 12345}), encoding="utf-8")

    res = _call(env)
    assert res["status"] == "STARTED"
    assert len(env["spawned"]) == 1
    with connect(env["db"]) as conn:
        row = conn.execute("SELECT status, error FROM audit_runs WHERE run_id='R1'").fetchone()
        assert row["status"] == "FAILED" and row["error"] == "AUDIT_PROCESS_LOST"
        ev = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_PROCESS_LOST' AND run_id='R1'"
        ).fetchone()[0]
        assert ev == 1


def test_live_lock_pid_is_not_touched_by_status_or_audit_now(env: dict[str, Any]) -> None:
    _run(env, "R1", "PRIMARY_AUDIT_RUNNING")
    lock = audit_launcher._lock_path(env["home"], "p")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(
        json.dumps({"pid": os.getpid(), "process_start": audit_launcher._process_start(os.getpid())}),
        encoding="utf-8",
    )

    status = env["d"].call_tool("agimaestro_get_status", {"project_key": "p"})
    assert status["projects"][0]["latest_run_status"] == "PRIMARY_AUDIT_RUNNING"
    assert "lost_process" not in status["projects"][0]
    res = _call(env)
    assert res["status"] == "ALREADY_RUNNING" and res["run_id"] == "R1" and not env["spawned"]
    assert lock.exists()
    with connect(env["db"]) as conn:
        row = conn.execute("SELECT status FROM audit_runs WHERE run_id='R1'").fetchone()
        assert row["status"] == "PRIMARY_AUDIT_RUNNING"
        ev = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_PROCESS_LOST'"
        ).fetchone()[0]
        assert ev == 0


def test_reused_lock_pid_with_other_process_start_marks_run_lost(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _run(env, "R1", "PRIMARY_AUDIT_RUNNING")
    lock = audit_launcher._lock_path(env["home"], "p")
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(json.dumps({"pid": os.getpid(), "process_start": 100}), encoding="utf-8")
    monkeypatch.setattr(audit_launcher, "_process_start", lambda pid: 200 if pid == os.getpid() else None)

    # A status read only reports the lost process (ARCH-02: it changes nothing) ...
    status = env["d"].call_tool("agimaestro_get_status", {"project_key": "p"})
    assert status["projects"][0]["latest_run_status"] == "PRIMARY_AUDIT_RUNNING"
    assert status["projects"][0]["lost_process"] is True
    assert lock.exists()

    # ... the launch path recovers it.
    res = _call(env)
    assert res["status"] == "STARTED" and len(env["spawned"]) == 1
    with connect(env["db"]) as conn:
        row = conn.execute("SELECT status, error FROM audit_runs WHERE run_id='R1'").fetchone()
        assert row["status"] == "FAILED" and row["error"] == "AUDIT_PROCESS_LOST"
        ev = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_PROCESS_LOST' AND run_id='R1'"
        ).fetchone()[0]
        assert ev == 1


def test_parked_verification_survives_a_dead_lock_and_resumes(env: dict[str, Any]) -> None:
    _run(env, "R1", "VERIFICATION_PENDING")
    _park_verification(env)
    lock = _dead_lock(env)

    res = _call(env)

    assert res["status"] == "STARTED" and len(env["spawned"]) == 1
    with connect(env["db"]) as conn:
        row = conn.execute("SELECT status, error FROM audit_runs WHERE run_id='R1'").fetchone()
        assert row["status"] == "VERIFICATION_PENDING" and row["error"] is None
        job = conn.execute("SELECT status FROM verification_dispatch_queue WHERE job_id='J1'").fetchone()
        assert job["status"] == "QUEUED"  # the retry was not killed
        ev = conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_PROCESS_LOST'").fetchone()[0]
        assert ev == 0
    # The dead lock was released: the audit is the Engine's job now, not a launched process.
    assert not lock.exists()


def test_get_status_reports_a_lost_process_without_changing_anything(env: dict[str, Any]) -> None:
    _run(env, "R1", "PRIMARY_AUDIT_RUNNING")
    lock = _dead_lock(env)
    before = _state(env["db"])

    status = env["d"].call_tool("agimaestro_get_status", {"project_key": "p"})

    project = status["projects"][0]
    assert project["latest_run_status"] == "PRIMARY_AUDIT_RUNNING" and project["lost_process"] is True
    assert lock.exists()  # the lock file is the launcher's to remove
    assert _state(env["db"]) == before  # no status change, no event, no job
