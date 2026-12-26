"""The repairs the program makes by itself (ADR 0025 §1), the check that finds them and the job that runs them.

Every test drives the seams of :class:`agi_maestro.upkeep.repairs.Runners`: no test starts a real ``gh``, a real
Docker CLI, a real platform tool or the network, and no test waits for a clock — ``Context.clock`` is a fixed moment.
The ``upkeep`` job's own test replaces the registry with one rule, so the handler's plumbing (config, journal,
notification, result) is proved without any detection of the machine the tests run on.

The repository a move is looked for is a real ``git`` repository in ``tmp_path`` (a local command, no network), and
the two clones share their root commit exactly as two clones of one origin do.
"""

from __future__ import annotations

import json
import os
import plistlib
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import notifications, osplatform, recovery
from agi_maestro.db import connect, initialize
from agi_maestro.engine import jobs, kinds
from agi_maestro.upkeep import checker, journal, repairs, report, undo

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
DAY = timedelta(days=1)
HOUR = timedelta(hours=1)


# --- helpers ---------------------------------------------------------------------------------------------------------

@pytest.fixture
def db(tmp_path: Path) -> Path:
    """A migrated database, with no project and no job: what a repair leaves unread is what it does not repair."""
    path = tmp_path / "database" / "agi-maestro.db"
    initialize(path)
    return path


def _stamp(moment: datetime) -> str:
    """A time in the queue's own format: UTC, ISO 8601, microseconds."""
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _project(db: Path, key: str = "alpha", repo: Path | str | None = None, **overrides: Any) -> Path | str:
    """One project row, with the columns a repair reads, and the folder it points at."""
    path = repo if repo is not None else (Path(db).parent.parent / f"repo-{key}")
    fields = {
        "project_key": key,
        "display_name": f"{key.title()} Repo",
        "repo_path": str(path),
        "antigravity_project_id": "p-1",
        "enabled": 1,
        "schedule_cron": "0 4 * * 1",
        "repo_fingerprint": None,
        "health_status": "HEALTHY",
        **overrides,
    }
    columns = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    with connect(db) as conn:
        conn.execute(f"INSERT INTO projects({columns}) VALUES({marks})", tuple(fields.values()))
        conn.commit()
    return path


def _job(db: Path, job_id: str = "JOB-1", **overrides: Any) -> None:
    """One Engine job row: a failed audit of alpha by default."""
    fields = {
        "job_id": job_id,
        "kind": "audit",
        "project_key": "alpha",
        "payload_json": "{}",
        "state": "FAILED",
        "attempts": 1,
        "max_attempts": 3,
        "cancel_requested": 0,
        "error": "PRIMARY_FAILED: TimeoutError: no answer",
        "created_at": _stamp(NOW - 2 * HOUR),
        "updated_at": _stamp(NOW - HOUR),
        "started_at": _stamp(NOW - 2 * HOUR),
        "finished_at": _stamp(NOW - HOUR),
        **overrides,
    }
    columns = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    with connect(db) as conn:
        conn.execute(f"INSERT INTO engine_jobs({columns}) VALUES({marks})", tuple(fields.values()))
        conn.commit()


def _run(db: Path, run_id: str = "RUN-1", *, status: str = "FAILED", job_id: str = "JOB-1", **overrides: Any) -> None:
    fields = {
        "run_id": run_id,
        "project_key": "alpha",
        "status": status,
        "engine_job_id": job_id,
        "base_commit": "1111aaaa",
        "working_tree_hash": "2222bbbb",
        "started_at": _stamp(NOW - 2 * HOUR),
        **overrides,
    }
    columns = ", ".join(fields)
    marks = ", ".join("?" for _ in fields)
    with connect(db) as conn:
        conn.execute(f"INSERT INTO audit_runs({columns}) VALUES({marks})", tuple(fields.values()))
        conn.commit()


def _verification(db: Path, *, queue_state: str = "FAILED", run_id: str = "RUN-1") -> None:
    """The verification of a run (RUN-1 by default), with its queue row in a state `requeue` accepts."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_verification_runs(
                   verification_run_id, audit_run_id, project_key, snapshot_id, base_commit_sha, status,
                   idempotency_key)
               VALUES(?, ?, 'alpha', 'SNAP-1', '1111aaaa', 'FAILED', ?)""",
            (f"VR-{run_id}", run_id, f"IK-VR-{run_id}"),
        )
        conn.execute(
            """INSERT INTO verification_dispatch_queue(
                   job_id, verification_run_id, audit_run_id, project_key, snapshot_id, status, idempotency_key,
                   attempt_count, max_attempts, updated_at)
               VALUES(?, ?, ?, 'alpha', 'SNAP-1', ?, ?, 1, 3, ?)""",
            (f"VQ-{run_id}", f"VR-{run_id}", run_id, queue_state, f"IK-VQ-{run_id}", _stamp(NOW - HOUR)),
        )
        conn.commit()


def _delivery(db: Path, *, state: dict[str, Any], exec_id: str = "EXEC-1", status: str = "COMPLETED") -> None:
    """One execution whose saved delivery state is ``state``; it ended an hour ago unless the state says otherwise."""
    state = {"finished_at": (NOW - timedelta(hours=1)).isoformat(), **state}
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids, base_commit,
                   working_tree_hash, status, expires_at)
               VALUES('APR-1', 'alpha', 'RUN-1', 'TOKEN-1', '["F-1"]', '1111aaaa', '2222bbbb', 'AUTHORIZED', ?)""",
            (_stamp(NOW + DAY),),
        )
        conn.execute(
            """INSERT INTO execution_runs(
                   exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash, delivery_json)
               VALUES(?, 'alpha', 'RUN-1', 'APR-1', ?, '1111aaaa', '2222bbbb', ?)""",
            (exec_id, status, json.dumps(state, ensure_ascii=False)),
        )
        conn.commit()


def _runner_document(**overrides: Any) -> dict[str, Any]:
    """A ``tools_status`` document with one tool, as the seam answers it."""
    tool = {
        "name": "ruff",
        "image": "ghcr.io/x/ruff@sha256:abc",
        "image_present": True,
        "holder": "missing",
        "holder_name": "agimaestro-keep-ruff",
        "mode": "container",
        "reason": "",
        "optional": False,
    }
    tool.update(overrides)
    return {"runtime": {"available": True, "command": ["docker"], "server_version": "1.0"}, "tools": [tool]}


def _runners(**overrides: Any) -> repairs.Runners:
    """The seams every test starts from: nothing is slow, nothing leaves the process, no disk is ever full."""
    fields: dict[str, Any] = {
        "disk_free": lambda path: 8 * 1024 ** 3,
        "tools_status": lambda home: {"runtime": {"available": False}, "tools": []},
        "autostart_status": lambda home: {"platform": "windows", "installed": False},
        "gh_auth": lambda: (True, ""),
    }
    fields.update(overrides)
    return repairs.Runners(**fields)


def _ctx(db: Path, home: Path, *, now: datetime = NOW, job_id: str | None = None, **overrides: Any) -> repairs.Context:
    return repairs.Context(
        db_path=db,
        home=home,
        config={},
        clock=lambda: now,
        runners=_runners(**overrides),
        job_id=job_id,
    )


def _pending(ctx: repairs.Context) -> list[tuple[str, str]]:
    return [(item.code, item.subject) for item in repairs.pending(ctx)]


def _move_away(path: Path, tmp_path: Path) -> Path:
    """Move a folder out of the parents a candidate scan looks at: one level deeper, where nothing offers it."""
    destination = tmp_path / "elsewhere" / path.name
    destination.parent.mkdir(parents=True, exist_ok=True)
    path.rename(destination)
    return destination


def _git_repository(path: Path, *, message: str = "first", content: str = "hello\n") -> Path:
    """A real repository with one commit: its root commit is what makes it the same repository as a clone.

    ``message`` and ``content`` are the commit's own text, so two repositories made this way with different text are
    two different root commits — editing the way a test tells one repository from another.
    """
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "README.md").write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", message], check=True, capture_output=True)
    return path


# --- the registry ----------------------------------------------------------------------------------------------------

def test_the_registry_is_the_adrs_table() -> None:
    assert [(repair.code, repair.times, repair.within) for repair in repairs.REPAIRS] == [
        ("audit_retry", 1, None),
        ("delivery_retry", 3, 14 * DAY),
        ("repo_moved", 1, None),
        ("autostart_stale", 1, DAY),
        ("holder_missing", 1, DAY),
        ("disk_low", 1, DAY),
        ("database_compact", 1, 7 * DAY),
    ]
    # `time_limit` belongs to the settings half of the decision (U2), not to this registry.
    assert "time_limit" not in repairs.CODES
    assert repairs.repair_for("disk_low") is not None and repairs.repair_for("magic") is None


# --- 1. audit_retry --------------------------------------------------------------------------------------------------

def test_an_audit_that_timed_out_is_audited_again(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db, status="FAILED")
    queued: list[dict[str, Any]] = []

    def enqueue(db_path: Path, project_key: str, *, trigger: str) -> dict[str, Any]:
        queued.append({"project_key": project_key, "trigger": trigger})
        return {"job_id": "JOB-2"}

    ctx = _ctx(db, tmp_path, enqueue_audit=enqueue)
    assert _pending(ctx) == [("audit_retry", "JOB-1")]
    outcome = repairs.repair_for("audit_retry").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done and outcome.after["trigger"] == "upkeep"
    assert queued == [{"project_key": "alpha", "trigger": "upkeep"}]
    # A retry only repeats something the owner already decided: there is nothing to undo.
    assert outcome.undo is None


def test_a_requeued_verification_is_worked_by_a_verification_job(db: Path, tmp_path: Path) -> None:
    """The queue alone is read by nothing: without the job the requeue would be a DONE row and a stranded run."""
    _project(db)
    _job(db, error="VERIFICATION_NOT_SUBMITTED")
    _run(db, status="VERIFICATION_FAILED")
    _verification(db, queue_state="FAILED")
    ctx = _ctx(
        db,
        tmp_path,
        enqueue_audit=lambda *a, **k: pytest.fail("a completed primary audit is not audited again"),
        recover_verification=lambda db_path, **kwargs: {
            "status": "QUEUED", "verification_run_id": "VR-RUN-1", "job_id": "VQ-RUN-1",
        },
    )
    condition = repairs.pending(ctx)[0].condition
    outcome = repairs.repair_for("audit_retry").repair(ctx, condition)

    assert outcome.done and outcome.after["verification"] == "requeued"
    assert outcome.after["verification_run_id"] == "VR-RUN-1" and outcome.after["queue_job_id"] == "VQ-RUN-1"
    with connect(db) as conn:
        rows = conn.execute(
            "SELECT job_id, kind, dedupe_key, project_key, payload_json FROM engine_jobs WHERE kind='verification'"
        ).fetchall()
    assert len(rows) == 1
    assert rows[0]["dedupe_key"] == "verification:RUN-1" and rows[0]["project_key"] == "alpha"
    assert json.loads(rows[0]["payload_json"]) == {"project_key": "alpha", "run_id": "RUN-1"}
    assert outcome.after["job_id"] == rows[0]["job_id"]


def test_a_failed_job_never_takes_an_older_run_for_its_own(db: Path, tmp_path: Path) -> None:
    """A newer job that failed before creating a run must not requeue the older run's verification."""
    _project(db)
    _job(db, job_id="JOB-0", state="SUCCEEDED", created_at=_stamp(NOW - 3 * HOUR),
         started_at=_stamp(NOW - 3 * HOUR), finished_at=_stamp(NOW - 3 * HOUR))
    _run(db, run_id="RUN-0", job_id="JOB-0", status="VERIFICATION_FAILED", started_at=_stamp(NOW - 3 * HOUR))
    _verification(db, queue_state="FAILED", run_id="RUN-0")
    _job(db)  # JOB-1: created two hours ago, finished an hour ago, and it made no run of its own
    ctx = _ctx(
        db,
        tmp_path,
        enqueue_audit=lambda *a, **k: {"job_id": "JOB-2"},
        recover_verification=lambda *a, **k: pytest.fail("an older run is not this job's"),
        enqueue_verification=lambda *a, **k: pytest.fail("nothing of this job's to verify"),
    )
    condition = repairs.pending(ctx)[0].condition

    assert condition.facts["run_id"] is None and condition.facts["verification_queue_state"] is None
    outcome = repairs.repair_for("audit_retry").repair(ctx, condition)
    assert outcome.done and outcome.after["trigger"] == "upkeep" and outcome.after["job_id"] == "JOB-2"


def test_a_verification_that_was_not_submitted_is_requeued_not_reaudited(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db, error="VERIFICATION_NOT_SUBMITTED")
    _run(db, status="VERIFICATION_FAILED")
    _verification(db, queue_state="FAILED")
    requeued: list[dict[str, Any]] = []
    ctx = _ctx(
        db,
        tmp_path,
        enqueue_audit=lambda *a, **k: pytest.fail("a completed primary audit is not audited again"),
        recover_verification=lambda db_path, **kwargs: requeued.append(kwargs) or {"status": "QUEUED"},
    )
    condition = repairs.pending(ctx)[0].condition
    assert condition.facts["verification_queue_state"] == "FAILED"
    outcome = repairs.repair_for("audit_retry").repair(ctx, condition)
    assert outcome.done
    assert [item["action"] for item in requeued] == ["requeue"]
    assert requeued[0]["audit_run_id"] == "RUN-1" and requeued[0]["project_key"] == "alpha"


@pytest.mark.parametrize(
    "error",
    [
        "PRIMARY_FAILED: RuntimeError: The repository directory does not exist: /gone",
        "PRIMARY_FAILED: RuntimeError: not a Git repository",
        "PRIMARY_FAILED: RuntimeError: the [budget.primary] budget is exhausted",
        "PRIMARY_FAILED: RuntimeError: configuration error in [audit]",
        "PRIMARY_FAILED: RuntimeError: attestation blocked by the model",
        "BUDGET_EXHAUSTED",
        "CONFIGURATION_ERROR",
        "PROJECT_DISABLED",
        "ATTESTATION_BLOCKED",
        "RuntimeError: something crashed",
    ],
)
def test_a_reason_that_is_the_owners_is_left_alone(db: Path, tmp_path: Path, error: str) -> None:
    _project(db)
    _job(db, error=error)
    _run(db, status="FAILED")
    assert _pending(_ctx(db, tmp_path)) == []


def test_a_lost_process_is_audited_again(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db, error="RuntimeError: the child died")
    _run(db, status="FAILED", error="AUDIT_PROCESS_LOST")
    assert _pending(_ctx(db, tmp_path, enqueue_audit=lambda *a, **k: {"job_id": "JOB-2"})) == [
        ("audit_retry", "JOB-1")
    ]


def test_a_failure_older_than_a_day_is_history(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db, finished_at=_stamp(NOW - 25 * HOUR))
    _run(db)
    assert _pending(_ctx(db, tmp_path)) == []


def test_ten_minutes_are_waited_for(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db, finished_at=_stamp(NOW - timedelta(minutes=9)))
    _run(db)
    assert _pending(_ctx(db, tmp_path)) == []
    later = _ctx(db, tmp_path, now=NOW + timedelta(minutes=2))
    assert _pending(later) == [("audit_retry", "JOB-1")]


def test_a_cancelled_job_is_left_alone(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db, cancel_requested=1)
    _run(db)
    assert _pending(_ctx(db, tmp_path)) == []


def test_a_disabled_project_is_left_alone(db: Path, tmp_path: Path) -> None:
    _project(db, enabled=0)
    _job(db)
    _run(db)
    assert _pending(_ctx(db, tmp_path)) == []


def test_a_newer_run_or_job_is_left_alone(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db, run_id="RUN-1")
    _run(db, run_id="RUN-2", job_id="JOB-2", started_at=_stamp(NOW - timedelta(minutes=30)))
    assert _pending(_ctx(db, tmp_path)) == []


def test_a_report_the_owner_replaced_is_left_alone(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_events(project_key, event_type, details, created_at) VALUES('alpha', ?, '{}', ?)",
            ("AUDIT_RUN_SUPERSEDED", _stamp(NOW - timedelta(minutes=20))),
        )
        conn.commit()
    assert _pending(_ctx(db, tmp_path)) == []


def test_an_audit_that_succeeded_since_gives_the_next_failure_its_own_retry(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db)
    journal.record(
        db, kind=journal.REPAIR, code="audit_retry", subject="JOB-0", project_key="alpha",
        reason="the audit of alpha failed with PRIMARY_FAILED", status=journal.DONE,
        after={"job_id": "JOB-B", "reason_code": "PRIMARY_FAILED"}, now=NOW - 30 * DAY,
    )
    assert _pending(_ctx(db, tmp_path)) == []
    _job(db, job_id="JOB-OK", state="SUCCEEDED", created_at=_stamp(NOW - 7 * DAY), finished_at=_stamp(NOW - 7 * DAY))
    assert _pending(_ctx(db, tmp_path)) == [("audit_retry", "JOB-1")]


def test_a_second_retry_of_the_same_reason_is_left_to_the_alert(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db)
    journal.record(
        db,
        kind=journal.REPAIR,
        code="audit_retry",
        subject="JOB-0",
        project_key="alpha",
        reason="the audit of alpha failed with PRIMARY_FAILED",
        status=journal.DONE,
        after={"job_id": "JOB-1", "reason_code": "PRIMARY_FAILED"},
        now=NOW - 2 * DAY,
    )
    assert _pending(_ctx(db, tmp_path)) == []
    # The same failure of another project is not covered by that retry.
    _project(db, key="beta", repo=tmp_path / "repo-beta")
    _job(db, job_id="JOB-9", project_key="beta")
    assert _pending(_ctx(db, tmp_path)) == [("audit_retry", "JOB-9")]


def test_the_same_failed_job_is_retried_once(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db)
    ctx = _ctx(db, tmp_path, enqueue_audit=lambda *a, **k: {"job_id": "JOB-2"})
    assert repairs.run(ctx)["count"] == 1
    assert _pending(ctx) == []  # the action used up the one attempt of this job
    assert journal.recent(db, code="audit_retry")[0]["status"] == journal.DONE


def test_a_retry_the_queue_refuses_is_recorded_failed(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db)

    def refuse(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise sqlite3.OperationalError("database is locked")

    document = repairs.run(_ctx(db, tmp_path, enqueue_audit=refuse))
    assert document["count"] == 0 and len(document["failed"]) == 1
    entry = journal.recent(db, code="audit_retry")[0]
    assert entry["status"] == journal.FAILED and "locked" in entry["error"]
    # A failed attempt counts toward the limit, so it is not tried every hour.
    assert _pending(_ctx(db, tmp_path, enqueue_audit=refuse)) == []


# --- 2. delivery_retry -----------------------------------------------------------------------------------------------

def test_a_delivery_that_failed_on_the_network_is_queued_again(db: Path, tmp_path: Path) -> None:
    _project(db)
    _run(db, status="COMPLETED")
    _delivery(db, state={"status": "FAILED", "reason": "git push failed: Could not resolve host: github.com",
                         "project_key": "alpha", "run_id": "RUN-1", "exec_id": "EXEC-1"})
    requeued: list[dict[str, Any]] = []
    ctx = _ctx(
        db,
        tmp_path,
        requeue_delivery=lambda db_path, exec_id, *, reason: requeued.append({"exec_id": exec_id, "reason": reason})
        or {"exec_id": exec_id, "job_id": "JOB-7"},
    )
    assert _pending(ctx) == [("delivery_retry", "EXEC-1")]
    outcome = repairs.repair_for("delivery_retry").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done and outcome.after["job_id"] == "JOB-7"
    assert requeued[0]["exec_id"] == "EXEC-1" and requeued[0]["reason"] == "delivery_retry"


@pytest.mark.parametrize(
    "reason",
    [
        "the pull request was closed without merging",
        "the local review branch changed since the fix; not pushing it",
        "git push failed: a merge conflict in src/main.py",
        "tests failed: 3 failed",
        "policy refused the push",
        "cancelled by the user",
    ],
)
def test_a_delivery_the_owner_ended_is_never_retried(db: Path, tmp_path: Path, reason: str) -> None:
    _project(db)
    _run(db, status="COMPLETED")
    _delivery(db, state={"status": "FAILED", "reason": reason, "project_key": "alpha", "run_id": "RUN-1"})
    assert _pending(_ctx(db, tmp_path)) == []


def test_the_cheap_read_decides_whether_a_retry_is_worth_one(db: Path, tmp_path: Path) -> None:
    _project(db)
    _run(db, status="COMPLETED")
    _delivery(db, state={"status": "FAILED", "reason": "gh is not logged in", "project_key": "alpha",
                         "run_id": "RUN-1"})
    reads: list[int] = []
    assert _pending(_ctx(db, tmp_path, gh_auth=lambda: reads.append(1) or (False, "`gh` is not logged in"))) == []
    assert reads == [1]
    assert _pending(_ctx(db, tmp_path)) == [("delivery_retry", "EXEC-1")]


def test_a_parked_publication_is_queued_again(db: Path, tmp_path: Path) -> None:
    _project(db)
    _run(db, status="COMPLETED")
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO report_publications(run_id, project_key, status, path, branch, error)
               VALUES('RUN-1', 'alpha', 'parked', 'Raporlar/agi-maestro', 'agi-maestro-reports',
                      'the push to origin/agi-maestro-reports was rejected: rate limit exceeded')"""
        )
        conn.commit()
    asked: list[tuple[str, str]] = []
    ctx = _ctx(
        db,
        tmp_path,
        retry_publication=lambda db_path, project_key, run_id: asked.append((project_key, run_id))
        or {"job_id": "JOB-8"},
    )
    assert _pending(ctx) == [("delivery_retry", "RUN-1")]
    outcome = repairs.repair_for("delivery_retry").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done and outcome.after["kind"] == "publication"
    assert asked == [("alpha", "RUN-1")]


def test_a_publication_of_a_project_that_stopped_publishing_is_a_failure(db: Path, tmp_path: Path) -> None:
    _project(db)
    _run(db, status="COMPLETED")
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO report_publications(run_id, project_key, status, path, branch, error)
               VALUES('RUN-1', 'alpha', 'parked', 'Raporlar/agi-maestro', 'agi-maestro-reports', 'timed out')"""
        )
        conn.commit()
    # `report_publish.enqueue_after_finalize` answers nothing when the project's setting is off: no job, no repair.
    context = _ctx(db, tmp_path, retry_publication=lambda db_path, project_key, run_id: None)
    condition = repairs.pending(context)[0].condition
    outcome = repairs.repair_for("delivery_retry").repair(context, condition)
    assert outcome.status == journal.FAILED
    assert "does not publish" in outcome.error


def test_a_delivery_is_retried_three_times_a_day_apart(db: Path, tmp_path: Path) -> None:
    _project(db)
    _run(db, status="COMPLETED")
    _delivery(db, state={"status": "FAILED", "reason": "timeout while pushing", "project_key": "alpha",
                         "run_id": "RUN-1"})

    def attempted(at: datetime) -> None:
        """One retry, and the delivery failing again right after it, which is the state's new end."""
        journal.record(
            db, kind=journal.REPAIR, code="delivery_retry", subject="EXEC-1", reason="a timeout",
            status=journal.DONE, now=at,
        )
        with connect(db) as conn:
            state = json.loads(conn.execute("SELECT delivery_json FROM execution_runs").fetchone()[0])
            state["finished_at"] = at.isoformat()
            conn.execute("UPDATE execution_runs SET delivery_json=?", (json.dumps(state),))
            conn.commit()

    due = [("delivery_retry", "EXEC-1")]
    for day in range(3):
        at = NOW + day * (DAY + timedelta(minutes=5))
        assert _pending(_ctx(db, tmp_path, now=at)) == due
        attempted(at)
        assert _pending(_ctx(db, tmp_path, now=at + timedelta(hours=5))) == []  # not twice in one day
    # The three tries are used up, and after two weeks the failure is too old to act on.
    assert _pending(_ctx(db, tmp_path, now=NOW + 4 * DAY)) == []
    assert _pending(_ctx(db, tmp_path, now=NOW + 20 * DAY)) == []


def test_a_delivery_that_failed_long_ago_is_never_sent_again(db: Path, tmp_path: Path) -> None:
    """An approval from last month is not acted on because the program was updated and learned to retry."""
    _project(db)
    _run(db, status="COMPLETED")
    _delivery(db, state={"status": "FAILED", "reason": "timeout while pushing", "project_key": "alpha",
                         "run_id": "RUN-1", "finished_at": (NOW - 10 * DAY).isoformat()})
    assert _pending(_ctx(db, tmp_path)) == []


def test_an_undo_of_a_retry_refuses_it_for_good(db: Path, tmp_path: Path) -> None:
    _project(db)
    _run(db, status="COMPLETED")
    _delivery(db, state={"status": "FAILED", "reason": "rate limit", "project_key": "alpha", "run_id": "RUN-1"})
    action = journal.record(
        db, kind=journal.REPAIR, code="delivery_retry", subject="EXEC-1", reason="a rate limit",
        status=journal.DONE, now=NOW - 30 * DAY,
    )
    journal.set_status(db, action, journal.UNDONE, now=NOW - 30 * DAY)
    assert _pending(_ctx(db, tmp_path)) == []


# --- 3. repo_moved ---------------------------------------------------------------------------------------------------

def test_a_moved_repository_is_registered_at_its_new_folder(db: Path, tmp_path: Path) -> None:
    old = _git_repository(tmp_path / "projects" / "alpha")
    fingerprint = recovery.compute_repo_fingerprint(old)
    _project(db, repo=old, repo_fingerprint=fingerprint)
    # A move the rule looks for: a sibling of the old folder, so one level deep under the parent it was registered in.
    moved = tmp_path / "projects" / "alpha-2026"
    old.rename(moved)
    ctx = _ctx(db, tmp_path)
    assert _pending(ctx) == [("repo_moved", f"alpha:{repairs._resolved(old)}")]
    outcome = repairs.repair_for("repo_moved").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done
    assert outcome.after["repo_path"] == str(moved)
    assert outcome.undo == {"operation": "repo_path", "project_key": "alpha", "path": str(old)}
    with connect(db) as conn:
        row = conn.execute("SELECT repo_path, project_key FROM projects WHERE project_key='alpha'").fetchone()
    assert Path(row["repo_path"]).resolve() == moved.resolve()


def test_two_folders_with_the_same_root_commit_are_left_to_the_alert(db: Path, tmp_path: Path) -> None:
    old = _git_repository(tmp_path / "alpha")
    fingerprint = recovery.compute_repo_fingerprint(old)
    _project(db, repo=old, repo_fingerprint=fingerprint)
    first = tmp_path / "copy-one"
    second = tmp_path / "copy-two"
    subprocess.run(["git", "clone", "-q", str(old), str(first)], check=True, capture_output=True)
    subprocess.run(["git", "clone", "-q", str(old), str(second)], check=True, capture_output=True)
    _move_away(old, tmp_path)
    assert _pending(_ctx(db, tmp_path)) == []
    candidates = repairs.moved_candidates(db, "alpha")
    assert {candidate.name for candidate in candidates} == {"copy-one", "copy-two"}


def test_a_linked_worktree_is_not_a_move(db: Path, tmp_path: Path) -> None:
    repository = _git_repository(tmp_path / "alpha")
    fingerprint = recovery.compute_repo_fingerprint(repository)
    _project(db, repo=repository, repo_fingerprint=fingerprint)
    worktree = tmp_path / "worktree"
    subprocess.run(
        ["git", "-C", str(repository), "worktree", "add", "-q", str(worktree), "HEAD"],
        check=True,
        capture_output=True,
    )
    assert not (worktree / ".git").is_dir()  # a worktree's .git is a file, so the scan never offers it
    assert [path for path in repairs.moved_candidates(db, "alpha") if path == worktree] == []


def test_a_folder_another_project_registers_is_not_taken(db: Path, tmp_path: Path) -> None:
    old = _git_repository(tmp_path / "alpha")
    fingerprint = recovery.compute_repo_fingerprint(old)
    _project(db, repo=old, repo_fingerprint=fingerprint)
    clone = tmp_path / "beta-clone"
    subprocess.run(["git", "clone", "-q", str(old), str(clone)], check=True, capture_output=True)
    _project(db, key="beta", repo=clone, repo_fingerprint=fingerprint)
    _move_away(old, tmp_path)
    assert _pending(_ctx(db, tmp_path)) == []


def test_a_repository_without_a_recorded_identity_is_left_alone(db: Path, tmp_path: Path) -> None:
    old = _git_repository(tmp_path / "alpha")
    _project(db, repo=old, repo_fingerprint=None)
    (tmp_path / "copy").mkdir()
    subprocess.run(["git", "clone", "-q", str(old), str(tmp_path / "copy" / "inside")], check=True,
                   capture_output=True)
    _move_away(old, tmp_path)
    assert _pending(_ctx(db, tmp_path)) == []


# --- 4. autostart_stale ----------------------------------------------------------------------------------------------

def _autostart(status: dict[str, Any], argv: list[str], *, alive: bool = False, **overrides: Any) -> dict[str, Any]:
    return {
        "autostart_status": lambda home: status,
        "autostart_argv": lambda home: tuple(argv),
        "engine_alive": lambda home: alive,
        **overrides,
    }


def test_an_entry_that_names_a_missing_interpreter_is_written_again(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An entry that names no data directory starts the default one, which is this Engine's here: the test never
    # reads a real installation of the machine it runs on.
    monkeypatch.setattr(repairs, "_default_home", lambda: tmp_path)
    gone = str(tmp_path / "python-gone" / "python.exe")
    written: list[Path] = []
    ctx = _ctx(
        db,
        tmp_path,
        **_autostart(
            {"platform": "windows", "installed": True, "entry": "\\AGIMaestro\\Engine"},
            [gone, "-m", "agi_maestro", "engine", "run"],
            autostart_install=lambda home: written.append(home) or {"status": "INSTALLED", "command": ["py"]},
        ),
    )
    assert _pending(ctx) == [("autostart_stale", str(tmp_path))]
    outcome = repairs.repair_for("autostart_stale").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done and written == [tmp_path]


def test_an_entry_of_another_data_directory_is_written_again(db: Path, tmp_path: Path) -> None:
    other = tmp_path / "other-home"
    interpreter = tmp_path / "python.exe"
    interpreter.write_text("", encoding="utf-8")
    written: list[Path] = []
    ctx = _ctx(
        db,
        tmp_path,
        **_autostart(
            {"platform": "windows", "installed": True},
            [str(interpreter), "-m", "agi_maestro", "--env-file", str(other / "engine-env.json"), "engine", "run"],
            autostart_install=lambda home: written.append(home) or {"status": "INSTALLED"},
        ),
    )
    condition = repairs.pending(ctx)[0].condition
    assert condition.facts["why"] == "other_data_directory"
    assert repairs.repair_for("autostart_stale").repair(ctx, condition).done and written == [tmp_path]


def test_an_entry_of_an_engine_that_lives_is_left_alone(db: Path, tmp_path: Path) -> None:
    other = tmp_path / "other-home"
    interpreter = tmp_path / "python.exe"
    interpreter.write_text("", encoding="utf-8")
    ctx = _ctx(
        db,
        tmp_path,
        **_autostart(
            {"platform": "windows", "installed": True},
            [str(interpreter), "--env-file", str(other / "engine-env.json")],
            alive=True,
        ),
    )
    assert _pending(ctx) == []


def test_the_entry_of_another_installation_is_left_alone_while_its_engine_is_stopped(db: Path, tmp_path: Path) -> None:
    """Two installations on one machine: the entry belongs to the one its owner gave it to."""
    other = tmp_path / "other-home"
    (other / "database").mkdir(parents=True)
    (other / "database" / "agi-maestro.db").write_bytes(b"")
    interpreter = tmp_path / "python.exe"
    interpreter.write_text("", encoding="utf-8")
    argv = [str(interpreter), "--env-file", str(other / "engine-env.json")]
    assert _pending(_ctx(db, tmp_path, **_autostart({"platform": "windows", "installed": True}, argv))) == []


def test_an_entry_that_names_no_data_directory_starts_the_default_one(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default = tmp_path / "default-home"
    (default / "database").mkdir(parents=True)
    (default / "database" / "agi-maestro.db").write_bytes(b"")
    monkeypatch.setattr(repairs, "_default_home", lambda: default)
    interpreter = tmp_path / "python.exe"
    interpreter.write_text("", encoding="utf-8")
    argv = [str(interpreter), "-m", "agi_maestro", "engine", "run"]
    assert _pending(_ctx(db, tmp_path, **_autostart({"platform": "linux", "installed": True}, argv))) == []


def test_the_scheduled_task_is_asked_for_by_its_real_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """PowerShell reads a backslash in quotes as itself: a doubled one names a folder that does not exist."""
    asked: list[str] = []

    def fake_run(argv: Any, **kwargs: Any) -> Any:
        asked.append(argv[-1])
        document = {"execute": "C:\\Python\\pythonw.exe", "arguments": "-m agi_maestro --env-file C:\\d\\engine-env.json"}
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(document), stderr="")

    monkeypatch.setattr(repairs.subprocess, "run", fake_run)
    argv = repairs._windows_task_argv()
    assert "-TaskPath '\\AGIMaestro\\' -TaskName 'Engine'" in asked[0]
    assert argv[0] == "C:\\Python\\pythonw.exe" and argv[-1] == "C:\\d\\engine-env.json"


def test_the_arguments_of_a_scheduled_task_keep_their_backslashes() -> None:
    text = '-m agi_maestro --env-file "C:\\Users\\some one\\home\\engine-env.json" engine run'
    assert repairs._windows_arguments(text) == (
        "-m", "agi_maestro", "--env-file", "C:\\Users\\some one\\home\\engine-env.json", "engine", "run")
    assert repairs._windows_arguments("--env-file C:\\data\\engine-env.json")[1] == "C:\\data\\engine-env.json"


def test_another_copy_of_the_program_is_written_again(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repairs, "_default_home", lambda: tmp_path)
    other = tmp_path / "venv-other" / ("Scripts" if osplatform.IS_WINDOWS else "bin") / "python.exe"
    other.parent.mkdir(parents=True)
    other.write_text("", encoding="utf-8")
    ctx = _ctx(db, tmp_path, **_autostart({"platform": "windows", "installed": True}, [str(other), "-m", "agi_maestro"]))
    condition = repairs.pending(ctx)[0].condition
    assert condition.facts["why"] == "another_copy"


def test_a_live_engine_of_this_data_directory_does_not_make_its_entry_sound(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Engine that holds this data directory is this process: a liveness check here reads a broken entry as well."""
    monkeypatch.setattr(repairs, "_default_home", lambda: tmp_path)
    other = tmp_path / "venv-other" / ("Scripts" if osplatform.IS_WINDOWS else "bin") / "python.exe"
    other.parent.mkdir(parents=True)
    other.write_text("", encoding="utf-8")
    # `engine_alive` answers a live Engine of this very data directory, which is the check that used to hide this.
    ctx = _ctx(
        db, tmp_path,
        **_autostart({"platform": "windows", "installed": True}, [str(other), "-m", "agi_maestro"], alive=True),
    )
    assert _pending(ctx) == [("autostart_stale", str(tmp_path))]
    assert repairs.pending(ctx)[0].condition.facts["why"] == "another_copy"


def test_a_launchd_agent_names_its_data_directory_in_its_environment(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plist writes a name and its value apart: reading it as text finds no `AGI_MAESTRO_HOME=` and sees no owner."""
    other = tmp_path / "other-home"
    (other / "database").mkdir(parents=True)
    (other / "database" / "agi-maestro.db").write_bytes(b"")
    interpreter = tmp_path / "python3"
    interpreter.write_text("", encoding="utf-8")
    raw = plistlib.dumps({
        "Label": "com.agimaestro.engine",
        "ProgramArguments": [str(interpreter), "-m", "agi_maestro", "engine", "run"],
        "EnvironmentVariables": {"AGI_MAESTRO_HOME": str(other)},
    })
    monkeypatch.setattr(repairs, "_entry_bytes", lambda home: raw)
    written: list[Path] = []
    ctx = _ctx(
        db, tmp_path,
        **_autostart(
            {"platform": "macos", "installed": True},
            [str(interpreter), "-m", "agi_maestro", "engine", "run"],
            autostart_install=lambda home: written.append(home) or {"status": "INSTALLED"},
        ),
    )
    assert _pending(ctx) == [] and written == []  # the agent belongs to the installation that wrote it
    assert repairs._entry_home([str(interpreter)], "macos", raw) == other


def test_another_installations_entry_is_left_alone_when_its_interpreter_is_gone(
    db: Path, tmp_path: Path
) -> None:
    """Ownership comes before the interpreter: another installation's data directory with a database is not ours."""
    other = tmp_path / "other-home"
    (other / "database").mkdir(parents=True)
    (other / "database" / "agi-maestro.db").write_bytes(b"")
    written: list[Path] = []
    ctx = _ctx(
        db,
        tmp_path,
        **_autostart(
            {"platform": "windows", "installed": True},
            [str(tmp_path / "gone" / "python.exe"), "--env-file", str(other / "engine-env.json")],
            autostart_install=lambda home: written.append(home) or {"status": "INSTALLED"},
        ),
    )
    assert _pending(ctx) == [] and written == []


def test_a_missing_entry_is_never_created(db: Path, tmp_path: Path) -> None:
    created: list[Path] = []
    ctx = _ctx(
        db,
        tmp_path,
        **_autostart(
            {"platform": "windows", "installed": False},
            [str(tmp_path / "gone.exe")],
            autostart_install=lambda home: created.append(home) or {"status": "INSTALLED"},
        ),
    )
    assert _pending(ctx) == [] and created == []


def test_an_entry_that_cannot_be_read_is_left_alone(db: Path, tmp_path: Path) -> None:
    ctx = _ctx(db, tmp_path, **_autostart({"platform": "windows", "installed": True}, []))
    assert _pending(ctx) == []


def test_a_platform_that_refuses_the_entry_is_a_failed_action(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repairs, "_default_home", lambda: tmp_path)
    ctx = _ctx(
        db,
        tmp_path,
        **_autostart(
            {"platform": "windows", "installed": True},
            [str(tmp_path / "gone.exe")],
            autostart_install=lambda home: {"status": "UNSUPPORTED", "reason": "no systemd"},
        ),
    )
    document = repairs.run(ctx)
    assert document["count"] == 0 and len(document["failed"]) == 1
    assert "UNSUPPORTED" in document["failed"][0]["error"]


def test_writing_the_entry_again_is_limited_to_once_a_day(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repairs, "_default_home", lambda: tmp_path)
    journal.record(
        db, kind=journal.REPAIR, code="autostart_stale", subject=str(tmp_path), reason="gone",
        status=journal.DONE, now=NOW - 2 * HOUR,
    )
    ctx = _ctx(
        db,
        tmp_path,
        **_autostart({"platform": "windows", "installed": True}, [str(tmp_path / "gone.exe")]),
    )
    assert _pending(ctx) == []
    assert _pending(_ctx(db, tmp_path, now=NOW + DAY, **_autostart(
        {"platform": "windows", "installed": True}, [str(tmp_path / "gone.exe")]
    ))) == [("autostart_stale", str(tmp_path))]


# --- 5. holder_missing -----------------------------------------------------------------------------------------------

def test_a_present_image_without_a_holder_gets_one(db: Path, tmp_path: Path) -> None:
    created: list[str] = []
    ctx = _ctx(
        db,
        tmp_path,
        tools_status=lambda home: _runner_document(),
        holder_create=lambda home, tool: created.append(tool) or {"tool": tool, "status": "created",
                                                                  "holder": "agimaestro-keep-ruff"},
    )
    assert _pending(ctx) == [("holder_missing", "ruff")]
    outcome = repairs.repair_for("holder_missing").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done and outcome.after["status"] == "created"
    assert created == ["ruff"]


def test_a_tool_whose_image_is_not_present_is_left_alone(db: Path, tmp_path: Path) -> None:
    ctx = _ctx(db, tmp_path, tools_status=lambda home: _runner_document(image_present=False))
    assert _pending(ctx) == []


def test_a_tool_whose_holder_is_there_is_left_alone(db: Path, tmp_path: Path) -> None:
    ctx = _ctx(db, tmp_path, tools_status=lambda home: _runner_document(holder="ok"))
    assert _pending(ctx) == []


def test_a_container_runtime_that_does_not_answer_is_left_alone(db: Path, tmp_path: Path) -> None:
    document = _runner_document()
    document["runtime"] = {"available": False}
    ctx = _ctx(db, tmp_path, tools_status=lambda home: document)
    assert _pending(ctx) == []


def test_a_holder_the_runtime_refuses_is_a_failed_action(db: Path, tmp_path: Path) -> None:
    ctx = _ctx(
        db,
        tmp_path,
        tools_status=lambda home: _runner_document(),
        holder_create=lambda home, tool: {"tool": tool, "status": "failed", "error": "docker create exited 1"},
    )
    document = repairs.run(ctx)
    assert document["count"] == 0 and "docker create" in document["failed"][0]["error"]


# --- 6. disk_low -----------------------------------------------------------------------------------------------------

def test_a_data_disk_under_two_gigabytes_gets_the_retention_pass(db: Path, tmp_path: Path) -> None:
    pruned: list[dict[str, Any]] = []

    def prune(db_path: Path, home: Path, config: Any) -> dict[str, Any]:
        pruned.append({"config": config})
        return {"bytes": 4 * 1024 ** 3, "count": 12}

    ctx = _ctx(
        db,
        tmp_path,
        disk_free=lambda path: 5 * 1024 ** 3 if pruned else 1 * 1024 ** 3,
        prune=prune,
    )
    assert _pending(ctx) == [("disk_low", "data_disk")]
    outcome = repairs.repair_for("disk_low").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done
    assert outcome.after == {"free_bytes": 5 * 1024 ** 3, "freed_bytes": 4 * 1024 ** 3, "deleted": 12}
    assert pruned == [{"config": {}}]


def test_a_broken_configuration_fails_the_disk_repair_and_deletes_nothing(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The pass could not read config.toml, so its own config is `{}`. The retention step must then read the file
    # itself and refuse, never delete with the built-in limits, which are shorter than an owner's.
    config = tmp_path / "config" / "config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("[retention\nlog_days = 365\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    home = tmp_path / "home"
    log = home / "logs" / "audit-events-20260101.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("{}\n", encoding="utf-8")
    old = (NOW - 800 * DAY).timestamp()
    os.utime(log, (old, old))

    ctx = _ctx(db, home, disk_free=lambda path: 1 * 1024 ** 3)
    document = repairs.run(ctx)

    failed = [action for action in document["failed"] if action["code"] == "disk_low"]
    assert document["repaired"] == []
    assert len(failed) == 1
    assert "config" in str(failed[0]["error"]).lower()
    assert log.is_file()


def test_a_disk_above_the_mark_is_left_alone(db: Path, tmp_path: Path) -> None:
    assert _pending(_ctx(db, tmp_path)) == []


def test_the_retention_pass_is_run_once_a_day(db: Path, tmp_path: Path) -> None:
    journal.record(db, kind=journal.REPAIR, code="disk_low", subject="data_disk", reason="low",
                   status=journal.DONE, now=NOW - HOUR)
    low = lambda path: 1024 ** 3  # noqa: E731 - a seam, and the value is the test's point
    assert _pending(_ctx(db, tmp_path, disk_free=low)) == []
    assert _pending(_ctx(db, tmp_path, now=NOW + DAY, disk_free=low)) == [("disk_low", "data_disk")]


# --- 7. database_compact ---------------------------------------------------------------------------------------------

def _fill_and_empty(db: Path) -> None:
    """Give the database free pages: rows written and deleted leave the pages on the file's freelist."""
    with connect(db) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS filler(payload TEXT)")
        conn.executemany("INSERT INTO filler(payload) VALUES(?)", [(("x" * 2000),) for _ in range(200)])
        conn.execute("DELETE FROM filler")
        conn.commit()


def test_a_database_that_is_mostly_free_space_is_compacted(db: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(repairs, "DATABASE_COMPACT_MIN_BYTES", 1024)
    _fill_and_empty(db)
    footprint = repairs.database_footprint(db)
    assert footprint["ratio"] > repairs.DATABASE_COMPACT_FREE_RATIO
    ctx = _ctx(db, tmp_path)
    assert _pending(ctx) == [("database_compact", "database")]
    outcome = repairs.repair_for("database_compact").repair(ctx, repairs.pending(ctx)[0].condition)
    assert outcome.done
    assert repairs.database_footprint(db)["bytes"] <= footprint["bytes"]


def test_a_small_database_is_left_alone(db: Path, tmp_path: Path) -> None:
    assert _pending(_ctx(db, tmp_path)) == []


def test_a_database_that_is_mostly_data_is_left_alone(db: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(repairs, "DATABASE_COMPACT_MIN_BYTES", 1024)
    assert _pending(_ctx(db, tmp_path)) == []


def test_nothing_else_may_be_running(db: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(repairs, "DATABASE_COMPACT_MIN_BYTES", 1024)
    _fill_and_empty(db)
    _job(db, job_id="JOB-RUN", state="RUNNING", finished_at=None, error=None)
    assert _pending(_ctx(db, tmp_path, job_id="JOB-UPKEEP")) == []
    # The upkeep job itself is not "another job".
    assert _pending(_ctx(db, tmp_path, job_id="JOB-RUN")) == [("database_compact", "database")]


def test_a_locked_database_ends_the_repair_quietly(db: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(repairs, "DATABASE_COMPACT_MIN_BYTES", 1024)
    _fill_and_empty(db)

    def locked(path: Path) -> dict[str, Any]:
        raise sqlite3.OperationalError("database is locked")

    document = repairs.run(_ctx(db, tmp_path, compact=locked))
    assert document["count"] == 0 and len(document["failed"]) == 1
    assert "busy" in document["failed"][0]["error"]


def test_a_compaction_needs_twice_the_file_on_the_disk(db: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(repairs, "DATABASE_COMPACT_MIN_BYTES", 1024)
    # Twice the file's size is what VACUUM needs, so the test asks for headroom no disk can offer.
    monkeypatch.setattr(repairs, "DATABASE_COMPACT_HEADROOM", 10 ** 9)
    _fill_and_empty(db)
    assert [item for item in _pending(_ctx(db, tmp_path)) if item[0] == "database_compact"] == []


# --- the pass --------------------------------------------------------------------------------------------------------

def test_a_detection_that_raises_is_recorded_and_the_others_go_on(db: Path, tmp_path: Path, monkeypatch) -> None:
    def broken(ctx: repairs.Context) -> list[repairs.Condition]:
        raise RuntimeError("boom")

    def found(ctx: repairs.Context) -> list[repairs.Condition]:
        return [repairs.Condition(code="disk_low", subject="data_disk", project_key=None, reason="low")]

    monkeypatch.setattr(
        repairs,
        "REPAIRS",
        (
            repairs.Repair(code="audit_retry", detect=broken, repair=lambda c, x: repairs.done(), times=1,
                           within=None, why=""),
            repairs.Repair(code="disk_low", detect=found, repair=lambda c, x: repairs.done(), times=1,
                           within=None, why=""),
        ),
    )
    document = repairs.run(_ctx(db, tmp_path))
    assert document["count"] == 1
    assert document["errors"] and "boom" in document["errors"][0]


def test_a_repair_that_raises_is_a_failed_action(db: Path, tmp_path: Path, monkeypatch) -> None:
    def explode(ctx: repairs.Context, condition: repairs.Condition) -> repairs.Outcome:
        raise RuntimeError("the disk is gone")

    monkeypatch.setattr(
        repairs,
        "REPAIRS",
        (
            repairs.Repair(
                code="disk_low",
                detect=lambda ctx: [repairs.Condition(code="disk_low", subject="data_disk", project_key=None,
                                                      reason="low")],
                repair=explode,
                times=1,
                within=None,
                why="",
            ),
        ),
    )
    document = repairs.run(_ctx(db, tmp_path))
    assert document["count"] == 0
    assert "the disk is gone" in document["failed"][0]["error"]
    assert journal.recent(db)[0]["status"] == journal.FAILED


def test_the_pass_stops_when_the_job_is_cancelled(db: Path, tmp_path: Path, monkeypatch) -> None:
    calls: list[str] = []

    def found(code: str):
        return lambda ctx: [repairs.Condition(code=code, subject="x", project_key=None, reason="r")]

    monkeypatch.setattr(
        repairs,
        "REPAIRS",
        tuple(
            repairs.Repair(
                code=code,
                detect=found(code),
                repair=lambda ctx, condition: calls.append(condition.code) or repairs.done(),
                times=1,
                within=None,
                why="",
            )
            for code in ("disk_low", "holder_missing")
        ),
    )
    document = repairs.run(_ctx(db, tmp_path), should_stop=lambda: bool(calls))
    assert calls == ["disk_low"] and document["stopped"] is True


# --- the check -------------------------------------------------------------------------------------------------------

def _quiet_ctx(db: Path, tmp_path: Path) -> repairs.Context:
    return _ctx(db, tmp_path)


def test_a_quiet_installation_enqueues_nothing(db: Path, tmp_path: Path) -> None:
    document = checker.check_upkeep(db, home=tmp_path, config={}, now=NOW, context=_quiet_ctx(db, tmp_path))
    assert document["pending"] == [] and document["enqueued"] is None
    assert document["reason"] == "nothing to repair and nothing to tune"
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM engine_jobs").fetchone()[0] == 0


def test_a_quiet_check_is_the_last_check_the_report_shows(db: Path, tmp_path: Path) -> None:
    checker.check_upkeep(db, home=tmp_path, config={}, now=NOW, context=_quiet_ctx(db, tmp_path))

    document = report.document(db, tmp_path, config={}, now=NOW)

    # A quiet installation queues no job and writes no journal row, so the check's own record is the only answer.
    assert document["last_check"] is not None
    assert document["last_check"].startswith("2026-12-23T12:00")
    assert "Last check: 2026-12-23 12:00" in report.text_lines(document)


def test_work_for_the_tuning_alone_enqueues_the_job_too(db: Path, tmp_path: Path, monkeypatch) -> None:
    from agi_maestro.upkeep import tuning

    monkeypatch.setattr(tuning, "pending", lambda *args, **kwargs: ["settle"])
    document = checker.check_upkeep(db, home=tmp_path, config={}, now=NOW, context=_quiet_ctx(db, tmp_path))
    assert document["codes"] == ["settle"] and document["enqueued"]


def test_a_tuning_that_cannot_look_never_hides_a_repair(db: Path, tmp_path: Path, monkeypatch) -> None:
    from agi_maestro.upkeep import tuning

    def explode(*args: Any, **kwargs: Any) -> list[str]:
        raise RuntimeError("the records cannot be read")

    monkeypatch.setattr(tuning, "pending", explode)
    _project(db)
    _job(db)
    _run(db)
    document = checker.check_upkeep(db, home=tmp_path, config={}, now=NOW, context=_quiet_ctx(db, tmp_path))
    assert document["codes"] == ["audit_retry"] and document["enqueued"]
    assert any("the records cannot be read" in error for error in document["errors"])


def test_the_job_tunes_after_the_repairs_and_a_spent_budget_never_parks_it(
    db: Path, tmp_path: Path, monkeypatch
) -> None:
    from agi_maestro import budget
    from agi_maestro.engine import upkeep as engine_upkeep
    from agi_maestro.upkeep import tuning

    order: list[str] = []
    monkeypatch.setattr(engine_upkeep, "_config", lambda: ({}, None))
    monkeypatch.setattr(repairs, "run", lambda *args, **kwargs: order.append("repairs") or {"count": 0})
    monkeypatch.setattr(tuning, "run", lambda ctx: order.append("tuning") or {"codes": ["settle"], "steps": []})
    result = engine_upkeep.upkeep_handler(_job_context(db, tmp_path))
    assert order == ["repairs", "tuning"]
    assert result.outcome == kinds.OUTCOME_SUCCEEDED and result.result["tuning"]["codes"] == ["settle"]

    def spent(ctx: Any) -> dict[str, Any]:
        raise budget.BudgetExhausted("the week's advisor budget is used up", command="agimaestro budget show")

    monkeypatch.setattr(tuning, "run", spent)
    # A parked `upkeep` job keeps its dedupe key, so every later pass would deduplicate onto it and no repair by rule
    # would run until somebody resumed it: the refusal is recorded and the pass succeeds, and is asked again next week.
    spent_result = engine_upkeep.upkeep_handler(_job_context(db, tmp_path))
    assert spent_result.outcome == kinds.OUTCOME_SUCCEEDED
    assert spent_result.result["tuning"]["refused"] == "the week's advisor budget is used up"
    assert spent_result.result["tuning"]["command"] == "agimaestro budget show"
    assert "the week's advisor budget is used up" in spent_result.result["errors"]


def test_a_pending_condition_enqueues_one_job_with_the_dedupe_key(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db)
    context = _quiet_ctx(db, tmp_path)
    first = checker.check_upkeep(db, home=tmp_path, config={}, now=NOW, context=context)
    assert first["codes"] == ["audit_retry"] and first["enqueued"]
    second = checker.check_upkeep(db, home=tmp_path, config={}, now=NOW, context=context)
    assert second["deduplicated"] is True and second["enqueued"] == first["enqueued"]
    with connect(db) as conn:
        rows = conn.execute(
            "SELECT job_id, kind, dedupe_key, payload_json FROM engine_jobs WHERE kind='upkeep'"
        ).fetchall()
    assert len(rows) == 1
    assert rows[0]["dedupe_key"] == "upkeep"
    assert json.loads(rows[0]["payload_json"]) == {"trigger": "checker", "codes": ["audit_retry"]}


def test_the_check_can_be_turned_off(db: Path, tmp_path: Path) -> None:
    _project(db)
    _job(db)
    _run(db)
    document = checker.check_upkeep(
        db, home=tmp_path, config={"upkeep": {"enabled": False}}, now=NOW, context=_quiet_ctx(db, tmp_path)
    )
    assert document["enabled"] is False and document["enqueued"] is None
    assert "[upkeep]" in document["reason"]


def test_a_malformed_table_leaves_the_pass_on_and_says_so(db: Path, tmp_path: Path) -> None:
    document = checker.check_upkeep(
        db, home=tmp_path, config={"upkeep": {"enable": False}}, now=NOW, context=_quiet_ctx(db, tmp_path)
    )
    assert document["enabled"] is True
    assert any("[upkeep]" in note for note in document["errors"])


def test_the_first_check_is_two_minutes_after_the_start() -> None:
    ticks = [0.0]
    checker_obj = checker.UpkeepChecker(
        "unused",
        home=Path("."),
        monotonic=lambda: ticks[0],
        detector=lambda *args, **kwargs: {"enabled": True, "pending": []},
    )
    assert checker_obj.start() is False  # two minutes have not passed
    ticks[0] = 119.0
    assert checker_obj.start() is False
    ticks[0] = 120.0
    assert checker_obj.start() is True
    assert checker_obj.wait(2.0)


def test_a_check_runs_at_most_once_an_hour() -> None:
    ticks = [120.0]
    checker_obj = checker.UpkeepChecker(
        "unused",
        home=Path("."),
        monotonic=lambda: ticks[0],
        first_delay=0,
        detector=lambda *a, **k: {"enabled": True, "pending": []},
    )
    assert checker_obj.start() is True
    assert checker_obj.wait(2.0)
    ticks[0] += 10
    assert checker_obj.start() is False
    ticks[0] += 3600
    assert checker_obj.start() is True
    assert checker_obj.wait(2.0)


def test_two_checks_never_overlap() -> None:
    release = __import__("threading").Event()
    ticks = [120.0]

    def slow(*args: Any, **kwargs: Any) -> dict[str, Any]:
        release.wait(5.0)
        return {"enabled": True, "pending": []}

    checker_obj = checker.UpkeepChecker(
        "unused", home=Path("."), monotonic=lambda: ticks[0], detector=slow, interval=0.0, first_delay=0
    )
    assert checker_obj.start(force=True) is True
    assert checker_obj.start(force=True) is False
    release.set()
    assert checker_obj.wait(5.0)


def test_a_check_that_fails_is_logged_and_kept(db: Path, tmp_path: Path) -> None:
    lines: list[tuple[str, dict[str, Any]]] = []

    def boom(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("the database vanished")

    checker_obj = checker.UpkeepChecker(
        db,
        home=tmp_path,
        monotonic=lambda: 1000.0,
        first_delay=0,
        detector=boom,
        log=lambda event, **fields: lines.append((event, fields)),
    )
    assert checker_obj.start() is True
    assert checker_obj.wait(5.0)
    assert [event for event, _ in lines] == ["UPKEEP_CHECK_FAILED"]
    assert "vanished" in checker_obj.last_result()["errors"][0]


def test_the_checker_logs_what_it_found(db: Path, tmp_path: Path) -> None:
    lines: list[tuple[str, dict[str, Any]]] = []

    def found(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"enabled": True, "pending": [{"code": "disk_low", "subject": "data_disk"}], "codes": ["disk_low"],
                "enqueued": "JOB-2", "deduplicated": False, "errors": []}

    checker_obj = checker.UpkeepChecker(
        db, home=tmp_path, monotonic=lambda: 0.0, first_delay=0, detector=found,
        log=lambda event, **fields: lines.append((event, fields)),
    )
    assert checker_obj.start() is True and checker_obj.wait(5.0)
    assert lines and lines[0][0] == "UPKEEP_CHECKED"
    assert lines[0][1]["enqueued"] == "JOB-2"


# --- the job ---------------------------------------------------------------------------------------------------------

def _job_context(db: Path, home: Path, job_id: str = "JOB-UPKEEP") -> kinds.JobContext:
    return kinds.JobContext(
        job={"job_id": job_id, "kind": "upkeep", "payload_json": "{}"},
        db_path=db,
        app_home=home,
    )


def test_the_job_repairs_records_and_tells_the_owner(db: Path, tmp_path: Path, monkeypatch) -> None:
    from agi_maestro.engine import upkeep as engine_upkeep

    def detect(ctx: repairs.Context) -> list[repairs.Condition]:
        return [repairs.Condition(code="disk_low", subject="data_disk", project_key=None, reason="the disk is low")]

    monkeypatch.setattr(
        repairs,
        "REPAIRS",
        (
            repairs.Repair(
                code="disk_low",
                detect=detect,
                repair=lambda ctx, condition: repairs.done(before={"free": 1}, after={"free": 2}),
                times=1,
                within=DAY,
                why="",
            ),
        ),
    )
    monkeypatch.setattr(engine_upkeep, "_config", lambda: ({}, None))
    result = engine_upkeep.upkeep_handler(_job_context(db, tmp_path))
    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["repaired"] == 1 and result.result["failed"] == 0
    action = journal.recent(db)[0]
    assert action["code"] == "disk_low" and action["decided_by"] == journal.BY_RULE
    assert action["status"] == journal.DONE and action["before"] == {"free": 1}
    with connect(db) as conn:
        rows = conn.execute(
            "SELECT event_type, payload, severity FROM notification_outbox WHERE event_type=?",
            (notifications.UPKEEP_REPAIRED,),
        ).fetchall()
    assert len(rows) == 1 and rows[0]["severity"] == notifications.INFO
    payload = json.loads(rows[0]["payload"])
    assert "1 thing by itself" in payload["title"] and payload["count"] == 1


def test_a_pass_that_frees_nothing_leaves_the_disk_action_failed(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro.engine import upkeep as engine_upkeep

    monkeypatch.setattr(
        repairs,
        "REPAIRS",
        (
            repairs.Repair(
                code="disk_low",
                detect=repairs._disk_low,
                repair=repairs._repair_disk,
                times=1,
                within=DAY,
                why="",
            ),
        ),
    )
    # A retention pass that frees nothing, over a disk that is still under the mark: the repair did not work.
    low = 1 * 1024 ** 3
    runners = repairs.Runners(
        disk_free=lambda path: low,
        prune=lambda db_path, home, config: {"bytes": 0, "count": 0},
    )
    real_context = repairs.Context
    monkeypatch.setattr(repairs, "Context", lambda **kwargs: real_context(**{**kwargs, "runners": runners}))
    monkeypatch.setattr(engine_upkeep, "_config", lambda: ({}, None))

    result = engine_upkeep.upkeep_handler(_job_context(db, tmp_path))

    assert result.result["repaired"] == 0 and result.result["failed"] == 1
    action = journal.recent(db)[0]
    assert action["code"] == "disk_low" and action["status"] == journal.FAILED
    assert "0 MB" in str(action["error"]) and "under the 2 GB" in str(action["error"])
    # Nothing was repaired, so the owner is never told that something was.
    with connect(db) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM notification_outbox WHERE event_type=?", (notifications.UPKEEP_REPAIRED,)
        ).fetchone()[0] == 0


def test_the_job_does_nothing_when_the_pass_is_off(db: Path, tmp_path: Path, monkeypatch) -> None:
    from agi_maestro.engine import upkeep as engine_upkeep

    monkeypatch.setattr(engine_upkeep, "_config", lambda: ({"upkeep": {"enabled": False}}, None))
    result = engine_upkeep.upkeep_handler(_job_context(db, tmp_path))
    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["enabled"] is False and result.result["repaired"] == 0
    assert journal.recent(db) == []


def test_a_cancelled_job_ends_as_cancelled(db: Path, tmp_path: Path, monkeypatch) -> None:
    from agi_maestro.engine import upkeep as engine_upkeep

    context = _job_context(db, tmp_path)
    context.is_cancel_requested = lambda: True
    with pytest.raises(kinds.Cancelled):
        engine_upkeep.upkeep_handler(context)


def test_the_job_kind_is_registered_with_one_at_a_time() -> None:
    from agi_maestro.engine import upkeep as engine_upkeep  # noqa: F401 - importing it registers the kind

    assert kinds.get("upkeep") is not None
    assert kinds.max_concurrent("upkeep") == 1


# --- the undo --------------------------------------------------------------------------------------------------------

def test_the_undo_of_a_move_puts_the_path_back_and_marks_it_undone(db: Path, tmp_path: Path) -> None:
    old = tmp_path / "old-alpha"
    new = tmp_path / "new-alpha"
    old.mkdir()
    new.mkdir()
    _project(db, repo=new)
    action = journal.record(
        db,
        kind=journal.REPAIR,
        code="repo_moved",
        subject=f"alpha:{old}",
        project_key="alpha",
        reason="the folder of alpha is gone and new-alpha has its root commit",
        status=journal.DONE,
        before={"repo_path": str(old)},
        after={"repo_path": str(new)},
        undo={"operation": "repo_path", "project_key": "alpha", "path": str(old)},
        now=NOW,
    )
    document = undo.undo(db, action, now=NOW)
    assert document["undone"] is True and document["status"] == journal.UNDONE
    with connect(db) as conn:
        row = conn.execute("SELECT repo_path FROM projects WHERE project_key='alpha'").fetchone()
    assert Path(row["repo_path"]) == old
    # The owner's undo records nothing else: one row, and it is the one that was undone.
    assert [entry["action_id"] for entry in journal.recent(db)] == [action]
    # The same move is never made again for this project path.
    assert journal.already_done(db, "repo_moved", f"alpha:{old}")


def test_a_second_undo_does_not_claim_it_worked(db: Path, tmp_path: Path) -> None:
    _project(db, repo=tmp_path / "somewhere")
    action = journal.record(
        db, kind=journal.REPAIR, code="repo_moved", subject="alpha:/x", reason="moved",
        status=journal.DONE, undo={"operation": "repo_path", "project_key": "alpha", "path": str(tmp_path)},
        now=NOW,
    )
    assert undo.undo(db, action, now=NOW)["undone"] is True
    again = undo.undo(db, action, now=NOW)
    assert again["undone"] is False and "cannot be undone" in again["reason"]


def test_an_action_without_an_operation_says_so(db: Path) -> None:
    action = journal.record(db, kind=journal.REPAIR, code="audit_retry", subject="JOB-1", reason="retried", now=NOW)
    document = undo.undo(db, action)
    assert document["undone"] is False
    assert "nothing to undo" in document["reason"]
    assert journal.get(db, action)["status"] == journal.DONE


def test_an_unknown_operation_is_refused(db: Path) -> None:
    action = journal.record(
        db, kind=journal.TUNE, code="time_limit", subject="audit", reason="raised", status=journal.DONE,
        undo={"operation": "setting", "key": "audit.time_limit"}, now=NOW,
    )
    document = undo.undo(db, action)
    assert document["undone"] is False and "setting" in document["reason"]


def test_an_unknown_action_is_an_error(db: Path) -> None:
    with pytest.raises(undo.UndoError):
        undo.undo(db, "UPK-none")


def test_a_project_the_undo_cannot_find_is_a_reason_not_a_crash(db: Path) -> None:
    action = journal.record(
        db, kind=journal.REPAIR, code="repo_moved", subject="gone:/x", reason="moved", status=journal.DONE,
        undo={"operation": "repo_path", "project_key": "gone", "path": "/x"}, now=NOW,
    )
    document = undo.undo(db, action)
    assert document["undone"] is False and "no project" in document["reason"]
    assert journal.get(db, action)["status"] == journal.DONE


def test_the_undo_claims_the_row_before_the_operation_runs(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two undos at once: the second finds a claimed row and never runs the operation a second time."""
    old = tmp_path / "old-alpha"
    new = tmp_path / "new-alpha"
    old.mkdir()
    new.mkdir()
    _project(db, repo=new)
    action = journal.record(
        db, kind=journal.REPAIR, code="repo_moved", subject=f"alpha:{old}", project_key="alpha", reason="moved",
        status=journal.DONE, undo={"operation": "repo_path", "project_key": "alpha", "path": str(old)}, now=NOW,
    )
    calls: list[str] = []
    inner: list[dict[str, Any]] = []

    def operation(db_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
        calls.append(str(payload.get("path")))
        if len(calls) > 1:
            raise AssertionError("the operation of one action ran twice")
        inner.append(undo.undo(db, action, now=NOW))  # a second undo, while the first is still working
        return {"project_key": payload["project_key"], "repo_path": payload["path"]}

    monkeypatch.setitem(undo._DISPATCH, undo.REPO_PATH, operation)
    document = undo.undo(db, action, now=NOW)

    assert document["undone"] is True and calls == [str(old)]
    assert inner[0]["undone"] is False and inner[0]["reason"]
    assert journal.get(db, action)["status"] == journal.UNDONE


def test_an_operation_that_fails_puts_the_row_back_with_the_error(
    db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(db_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
        raise undo.UndoError("the repository is not writable")

    monkeypatch.setitem(undo._DISPATCH, undo.REPO_PATH, refuse)
    action = journal.record(
        db, kind=journal.REPAIR, code="repo_moved", subject="alpha:/x", reason="moved", status=journal.DONE,
        undo={"operation": "repo_path", "project_key": "alpha", "path": str(tmp_path)}, now=NOW,
    )
    document = undo.undo(db, action, now=NOW)

    assert document["undone"] is False and "not writable" in document["reason"]
    row = journal.get(db, action)
    assert row["status"] == journal.DONE and row["error"] == "the repository is not writable"


# --- the settings ----------------------------------------------------------------------------------------------------

def test_the_upkeep_table_takes_one_boolean_and_refuses_anything_else() -> None:
    assert checker.UpkeepSettings.from_config(None).enabled is True
    assert checker.UpkeepSettings.from_config({"upkeep": {}}).enabled is True
    assert checker.UpkeepSettings.from_config({"upkeep": {"enabled": False}}).enabled is False
    with pytest.raises(checker.UpkeepConfigError):
        checker.UpkeepSettings.from_config({"upkeep": {"enabled": "no"}})
    with pytest.raises(checker.UpkeepConfigError):
        checker.UpkeepSettings.from_config({"upkeep": {"on": True}})
    with pytest.raises(checker.UpkeepConfigError):
        checker.UpkeepSettings.from_config({"upkeep": "off"})


# --- the alert the repair leaves behind ------------------------------------------------------------------------------

def test_a_repository_that_is_gone_is_an_alert_that_names_the_candidates(db: Path, tmp_path: Path) -> None:
    from agi_maestro import alerts

    # The folder really moved: the candidate holds the root commit the project recorded, which is the rule the repair
    # and the alert share.
    old = _git_repository(tmp_path / "projects" / "alpha")
    _project(db, repo=old, repo_fingerprint=recovery.compute_repo_fingerprint(old))
    clone = tmp_path / "projects" / "moved-alpha"
    subprocess.run(["git", "clone", "-q", str(old), str(clone)], check=True, capture_output=True)
    _move_away(old, tmp_path)
    document = alerts.collect(db, tmp_path, {}, now=NOW, autostart={"installed": False})
    found = [alert for alert in document["alerts"] if alert["code"] == "repo_missing"]
    assert len(found) == 1
    assert found[0]["params"]["candidates"] == [str(clone)]
    assert "moved-alpha" in found[0]["detail"]


def test_a_folder_with_another_root_commit_is_never_offered_as_the_move(db: Path, tmp_path: Path) -> None:
    """Another repository beside the gone one is not the project's: the alert names no candidate and offers no button."""
    from agi_maestro import alerts

    old = _git_repository(tmp_path / "projects" / "alpha")
    _project(db, repo=old, repo_fingerprint=recovery.compute_repo_fingerprint(old))
    # A different repository, with a different root commit, beside the gone folder.
    _git_repository(tmp_path / "projects" / "beta", message="another first", content="goodbye\n")
    _move_away(old, tmp_path)
    assert repairs.moved_candidates(db, "alpha") == []
    document = alerts.collect(db, tmp_path, {}, now=NOW, autostart={"installed": False})
    found = [alert for alert in document["alerts"] if alert["code"] == "repo_missing"]
    assert len(found) == 1
    assert found[0]["params"]["candidates"] == [] and found[0]["params"]["candidate_count"] == 0
    assert "beta" not in found[0]["detail"]
    assert "operation" not in found[0]["remedy"] and found[0]["remedy"]["command"] is None


def test_repositories_nobody_registered_are_one_alert_that_a_dismissal_hides(db: Path, tmp_path: Path) -> None:
    from agi_maestro import alerts

    _git_repository(tmp_path / "alpha")
    _project(db, repo=tmp_path / "alpha")
    for name in ("one", "two"):
        (tmp_path / name / ".git").mkdir(parents=True)
    document = alerts.collect(db, tmp_path, {}, now=NOW, autostart={"installed": False})
    found = [alert for alert in document["alerts"] if alert["code"] == "repositories_unregistered"]
    assert len(found) == 1
    assert found[0]["severity"] == alerts.INFO
    assert found[0]["params"]["count"] == 2
    assert set(found[0]["params"]["paths"]) == {str(tmp_path / "one"), str(tmp_path / "two")}
    assert found[0]["remedy"]["operation"]["family"] == "project.register"
    alerts.dismiss(db, found[0]["id"], now=NOW)
    after = alerts.collect(db, tmp_path, {}, now=NOW, autostart={"installed": False})
    hidden = [alert for alert in after["alerts"] if alert["code"] == "repositories_unregistered"]
    assert len(hidden) == 1 and hidden[0]["dismissed"] is True


def test_a_generous_disk_raises_no_disk_alert(db: Path, tmp_path: Path) -> None:
    from agi_maestro import alerts

    document = alerts.collect(db, tmp_path, {}, now=NOW, autostart={"installed": False})
    assert [alert for alert in document["alerts"] if alert["code"] == "disk_low"] == []
