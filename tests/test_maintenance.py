"""ADR 0015 §7: retention, the daily `maintenance` job and `maintenance prune`.

Every test uses a throw-away database and data directory under ``tmp_path``, files whose times are set with
``os.utime``, and a fixed clock, so nothing waits and nothing depends on the day the suite runs. No test runs Docker,
downloads an OSV database, starts an Engine or touches a real installation: the container runtime, the image list and
the OSV download are fakes, and the suite's ``AGI_MAESTRO_SKIP_DOCKER`` guard is what makes the real runtime answer
``None``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import zipfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import pytest

from agi_maestro import ci_check, cli, maintenance, notifications, osplatform, tool_runner
from agi_maestro import db as db_module
from agi_maestro.db import backup_database, check_database_integrity, connect, initialize
from agi_maestro.engine import child, jobs, schedules
from agi_maestro.maintenance import MAINTENANCE_KIND

OWNER = "owner-1"
NOW = datetime(2030, 6, 1, 12, 0, tzinfo=timezone.utc)


# --- helpers ---------------------------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> tuple[Path, Path]:
    """A throw-away database in a throw-away data directory: ``(db, home)``."""
    home = tmp_path / "home"
    (home / "database").mkdir(parents=True, exist_ok=True)
    db = home / "database" / "agi-maestro.db"
    initialize(db)
    return db, home


def _project(
    db: Path, key: str = "svc1", *, repo: Path | str | None = None, enabled: bool = True
) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, enabled) "
            "VALUES(?, ?, ?, 'ag', ?)",
            (
                key,
                key,
                str(repo) if repo is not None else str(db.parent.parent / "repos" / key),
                1 if enabled else 0,
            ),
        )
        conn.commit()


def _run(
    db: Path,
    run_id: str,
    *,
    project_key: str = "svc1",
    status: str = "COMPLETED",
    report_path: Path | None = None,
    started_at: datetime | None = None,
) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, report_path, started_at) VALUES(?, ?, ?, ?, ?)",
            (
                run_id,
                project_key,
                status,
                str(report_path) if report_path is not None else None,
                (started_at or NOW).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
        conn.commit()


def _finding(db: Path, finding_id: str, *, run_id: str, project_key: str = "svc1",
             lifecycle: str = "OPEN") -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity,
                                    confidence, evidence, impact, recommendation, lifecycle)
               VALUES(?, ?, ?, ?, 'A title', 'correctness', 'HIGH', 'CONFIRMED', 'evidence', 'impact',
                      'recommendation', ?)""",
            (finding_id, project_key, run_id, f"fp-{finding_id}", lifecycle),
        )
        conn.commit()


def _execution(
    db: Path,
    exec_id: str,
    *,
    run_id: str,
    project_key: str = "svc1",
    status: str = "COMPLETED",
    delivery: dict[str, Any] | None = None,
    tests: dict[str, Any] | None = None,
    baseline_tests: dict[str, Any] | None = None,
    started_at: datetime | None = None,
) -> None:
    stamp = (started_at or NOW).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(approval_id, project_key, run_id, approval_token,
                                               approved_finding_ids, base_commit, working_tree_hash, expires_at)
               VALUES(?, ?, ?, ?, '[]', 'abc', 'th', '2030-01-01 00:00:00')""",
            (f"APPR-{exec_id}", project_key, run_id, f"token-{exec_id}"),
        )
        conn.execute(
            """INSERT INTO execution_runs(exec_id, project_key, run_id, approval_id, status, base_commit,
                                          working_tree_hash, delivery_json, tests_json, baseline_tests_json,
                                          started_at)
               VALUES(?, ?, ?, ?, ?, 'abc', 'th', ?, ?, ?, ?)""",
            (
                exec_id,
                project_key,
                run_id,
                f"APPR-{exec_id}",
                status,
                json.dumps(delivery) if delivery is not None else None,
                json.dumps(tests) if tests is not None else None,
                json.dumps(baseline_tests) if baseline_tests is not None else None,
                stamp,
            ),
        )
        conn.commit()


def _event(db: Path, event_type: str, *, days_ago: float) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_events(event_type, details, created_at) VALUES(?, '{}', ?)",
            (event_type, _stamp(days_ago)),
        )
        conn.commit()


def _dispatch(db: Path, dispatch_id: str, *, days_ago: float) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model,
                                            routing_policy_version, dispatch_status, created_at)
               VALUES(?, 'ROUTINE_VERIFICATION', 'LOW', 'agy:x', 'v1', 'DISPATCHED', ?)""",
            (dispatch_id, _stamp(days_ago)),
        )
        conn.commit()


def _turn(db: Path, turn_id: str, *, days_ago: float) -> None:
    """An advisor turn, dated the way ``advisor._iso`` writes it (ISO 8601 with ``+00:00``)."""
    created = (NOW - timedelta(days=days_ago)).astimezone(timezone.utc).isoformat()
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO advisor_turns(turn_id, created_at, backend, question, status) "
            "VALUES(?, ?, 'claude', 'a question', 'OK')",
            (turn_id, created),
        )
        conn.commit()


def _quota_sample(db: Path, pool: str, window: str | None, *, days_ago: float) -> None:
    """One quota sample, dated by its read time (the column the retention pass dates it with)."""
    read_at = (NOW - timedelta(days=days_ago)).astimezone(timezone.utc).isoformat()
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES(?, ?, 42.5, NULL, ?, 'agy /usage')""",
            (pool, window, read_at),
        )
        conn.commit()


def _notification(db: Path, *, days_ago: float, channels: dict[str, Any], status: str = "PENDING") -> int:
    with connect(db) as conn:
        cursor = conn.execute(
            """INSERT INTO notification_outbox(project_key, event_type, payload, status, created_at,
                                               severity, event, channels_json)
               VALUES('svc1', 'REPORT_READY', '{}', ?, ?, 'info', 'REPORT_READY', ?)""",
            (status, _stamp(days_ago), json.dumps(channels)),
        )
        conn.commit()
        return int(cursor.lastrowid or 0)


def _stamp(days_ago: float) -> str:
    """A ``CURRENT_TIMESTAMP``-style stamp ``days_ago`` days before the fixed clock."""
    return (NOW - timedelta(days=days_ago)).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _set_age(path: Path, *, days_ago: float) -> None:
    """Set a path's mtime ``days_ago`` days before the fixed clock (``os.utime``, never the real clock)."""
    moment = NOW.timestamp() - float(days_ago) * 86400
    os.utime(path, (moment, moment))


def _touch(path: Path, *, days_ago: float, text: str = "x") -> Path:
    """Create a file and its parents, and date it ``days_ago`` days before the fixed clock."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    _set_age(path, days_ago=days_ago)
    return path


def _report(home: Path, run_id: str) -> Path:
    """One report directory with a review report in it."""
    directory = home / "reports" / run_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "review-report.md").write_text("the report", encoding="utf-8")
    return directory


def _write_zip(path: Path) -> Path:
    """A valid OSV database: a zip with at least one entry."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("all.zip", "{}")
    return path


def _count(db: Path, table: str) -> int:
    with connect(db) as conn:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


class _FakeRuntime:
    """What ``ci_check.docker_runtime`` returns when Docker answers: the command and nothing else."""

    command = ["docker"]
    translate_paths = False
    server_version = "27.0"


def _fake_docker(lines: list[str], removed: list[str]) -> Any:
    """A ``ci_check.RUN`` replacement: ``image ls`` answers ``lines``, ``image rm`` records the id."""

    def run(cmd: list[str], *, timeout: float = 60, cwd: str | None = None,
            env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        if cmd[1:3] == ["image", "ls"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(lines) + "\n", stderr="")
        if cmd[1:3] == ["image", "rm"]:
            removed.append(cmd[3])
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected command")

    return run


def _symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    """Create a symbolic link, or skip the test where the platform cannot make one."""
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create a symbolic link")


def _junction(link: Path, target: Path) -> None:
    """Create an NTFS directory junction, or skip the test where the platform cannot make one.

    ``Path.is_symlink()`` is ``False`` for a junction, which is exactly the case the pass has to refuse: ``mklink /J``
    is the only way to make one, and it needs no privilege.
    """
    if os.name != "nt":
        pytest.skip("directory junctions are a Windows feature")
    completed = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    if completed.returncode != 0 or not osplatform.is_junction(link):
        pytest.skip("this machine cannot create a directory junction")


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, the Engine faked, and the command line under test."""
    db, home = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", home)
    monkeypatch.setattr(cli, "JSONL_PATH", home / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1})
    # The command runs on the same fixed clock the files are dated against.
    monkeypatch.setattr("agi_maestro.engine.jobs.utcnow", lambda: NOW)
    monkeypatch.setattr("sys.argv", ["cli.py", *argv])
    return db


# --- the settings ----------------------------------------------------------------------------------------------------

def test_the_retention_defaults_are_the_ones_the_adr_names() -> None:
    settings = maintenance.retention_settings({})

    assert settings == {
        "reports_per_project": 20,
        "log_days": 30,
        "record_days": 180,
        "backups": 10,
        "quarantine_days": 30,
        "test_image_days": 30,
        "runtime_signature_days": 30,
        "screenshot_days": 30,
    }


def test_a_retention_value_that_is_not_a_positive_integer_is_refused() -> None:
    for bad in (0, -1, "30", 30.5, True):
        with pytest.raises(ValueError, match="reports_per_project"):
            maintenance.retention_settings({"retention": {"reports_per_project": bad}})


def test_the_maintenance_switches_default_to_on_and_are_validated() -> None:
    assert maintenance.maintenance_settings({}) == {"osv_refresh": True, "tools_check": True}
    assert maintenance.maintenance_settings(
        {"maintenance": {"osv_refresh": False, "tools_check": False}}
    ) == {"osv_refresh": False, "tools_check": False}
    with pytest.raises(ValueError, match="osv_refresh"):
        maintenance.maintenance_settings({"maintenance": {"osv_refresh": "yes"}})


def test_an_unknown_retention_key_is_refused() -> None:
    # `report_per_project` is a typo for `reports_per_project`: ignoring it would apply the shorter default.
    with pytest.raises(ValueError, match="report_per_project"):
        maintenance.retention_settings({"retention": {"report_per_project": 200}})


def test_a_retention_section_that_is_not_a_table_is_refused() -> None:
    with pytest.raises(ValueError, match="retention"):
        maintenance.retention_settings({"retention": 20})


def test_an_unknown_maintenance_key_is_refused() -> None:
    with pytest.raises(ValueError, match="tools_checks"):
        maintenance.maintenance_settings({"maintenance": {"tools_checks": False}})


def test_a_maintenance_section_that_is_not_a_table_is_refused() -> None:
    with pytest.raises(ValueError, match="maintenance"):
        maintenance.maintenance_settings({"maintenance": "on"})


# --- the reports -----------------------------------------------------------------------------------------------------

def test_reports_keep_the_newest_per_project(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db, "svc1")
    _project(db, "svc2")
    for index in range(25):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=25 - index))
    # A second project's single report is under its own limit and stays.
    _run(db, "RUN-OTHER", project_key="svc2", report_path=_report(home, "RUN-OTHER"))

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 5
    remaining = sorted(entry.name for entry in (home / "reports").iterdir())
    assert remaining == [f"RUN-{index:02d}" for index in range(5, 25)] + ["RUN-OTHER"]
    # The run rows stay: only the report directory is gone, so the API answers 404 for the report.
    assert _count(db, "audit_runs") == 26


def test_a_report_with_an_undecided_finding_is_never_pruned(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    # The oldest report still has a finding nobody decided: it stays, and so does the one over the limit.
    _finding(db, "F-1", run_id="RUN-00")

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (home / "reports" / "RUN-00").is_dir()
    assert (home / "reports" / "RUN-01").is_dir()


def test_a_report_with_an_active_execution_is_never_pruned(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    _execution(db, "EXEC-1", run_id="RUN-00", status="RUNNING")

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (home / "reports" / "RUN-00").is_dir()


def test_a_report_with_an_open_pull_request_is_never_pruned(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    _execution(db, "EXEC-1", run_id="RUN-00", delivery={"status": "PR_OPEN", "url": "https://example.invalid/1"})

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (home / "reports" / "RUN-00").is_dir()


def test_a_decided_run_and_a_merged_pull_request_do_not_protect_a_report(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    _finding(db, "F-1", run_id="RUN-00", lifecycle="DISMISSED")
    _execution(db, "EXEC-1", run_id="RUN-00", delivery={"status": "MERGED"})

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 1
    assert not (home / "reports" / "RUN-00").exists()


def test_a_report_directory_outside_the_reports_directory_is_never_touched(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    outside = tmp_path / "elsewhere" / "RUN-00"
    outside.mkdir(parents=True)
    (outside / "review-report.md").write_text("keep me", encoding="utf-8")
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        report = outside if index == 0 else _report(home, run_id)
        _run(db, run_id, report_path=report, started_at=NOW - timedelta(hours=21 - index))

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (outside / "review-report.md").is_file()


def test_a_report_path_with_a_parent_reference_is_never_a_candidate(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    # The oldest run's stored path walks through `..` and lands on its own directory: it is refused, not resolved.
    with connect(db) as conn:
        conn.execute(
            "UPDATE audit_runs SET report_path=? WHERE run_id='RUN-00'",
            (str(home / "reports" / "RUN-00" / ".." / "RUN-00"),),
        )
        conn.commit()

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (home / "reports" / "RUN-00").is_dir()


def test_a_symlinked_report_directory_is_never_a_candidate(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    target = _report(home, "RUN-TARGET")
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    link = home / "reports" / "RUN-00"
    shutil.rmtree(link)
    _symlink(link, target, directory=True)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (target / "review-report.md").is_file()
    assert link.is_symlink()


def test_a_junction_inside_reports_is_not_followed_and_its_target_survives(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    target = _report(home, "RUN-TARGET")
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    link = home / "reports" / "RUN-00"
    shutil.rmtree(link)
    _junction(link, target)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (target / "review-report.md").is_file()
    assert osplatform.is_junction(link)


def test_a_report_row_of_an_old_home_is_pruned_through_its_new_folder(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    old_home = tmp_path / "old-home"
    (old_home / "reports").mkdir(parents=True)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        report = _report(home, run_id)
        if index == 0:
            # The oldest row still names the home the report was written in, and that home is gone.
            report = old_home / "reports" / run_id
        _run(db, run_id, report_path=report, started_at=NOW - timedelta(hours=21 - index))

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    # The stored path does not exist: the data directory's own folder of that name is the report, and it is pruned.
    assert document["categories"]["reports"]["count"] == 1
    assert not (home / "reports" / "RUN-00").exists()


def test_a_report_path_that_names_a_kept_runs_directory_is_never_deleted(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    shared = _report(home, "RUN-SHARED")
    _run(db, "RUN-NEW", report_path=shared, started_at=NOW)
    _run(db, "RUN-OLD", report_path=shared, started_at=NOW - timedelta(hours=1))

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 1}})

    assert document["categories"]["reports"]["count"] == 0
    assert (shared / "review-report.md").is_file()


def test_a_report_candidate_that_holds_a_kept_report_is_never_deleted(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    outer = home / "reports" / "RUN-OUTER"
    nested = outer / "nested"
    nested.mkdir(parents=True)
    (nested / "review-report.md").write_text("the report", encoding="utf-8")
    _run(db, "RUN-NESTED", report_path=nested, started_at=NOW)
    _run(db, "RUN-OUTER", report_path=outer, started_at=NOW - timedelta(hours=1))

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 1}})

    assert document["categories"]["reports"]["count"] == 0
    assert (nested / "review-report.md").is_file()


@pytest.mark.parametrize("delivery_status", ["QUEUED", "RUNNING"])
def test_a_report_with_a_queued_or_running_delivery_is_never_pruned(
    tmp_path: Path, delivery_status: str
) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    # The execution is already COMPLETED while the delivery waits for CI: the report is still in use.
    _execution(db, "EXEC-1", run_id="RUN-00", delivery={"status": delivery_status})

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (home / "reports" / "RUN-00").is_dir()


@pytest.mark.parametrize(
    "audit_status",
    ["VERIFICATION_PENDING", "READY_FOR_REVIEW", "PENDING_APPROVAL", "EXECUTING"],
)
def test_a_report_of_a_run_in_a_non_final_audit_status_is_never_pruned(
    tmp_path: Path, audit_status: str
) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    # `publish_report` names the report directory before any finding row exists, so the status is the only signal.
    with connect(db) as conn:
        conn.execute("UPDATE audit_runs SET status=? WHERE run_id='RUN-00'", (audit_status,))
        conn.commit()

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (home / "reports" / "RUN-00").is_dir()


def test_a_run_that_becomes_protected_during_the_pass_keeps_its_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(21):
        run_id = f"RUN-{index:02d}"
        _run(db, run_id, report_path=_report(home, run_id), started_at=NOW - timedelta(hours=21 - index))
    real_candidates = maintenance._report_candidates

    def candidates_then_protect(db_path: Path | str, home_path: Path, *, keep: int) -> list[dict[str, Any]]:
        found = real_candidates(db_path, home_path, keep=keep)
        # An execution starts after the candidates were read and before the deletion.
        _execution(db, "EXEC-LATE", run_id="RUN-00", status="RUNNING")
        return found

    monkeypatch.setattr(maintenance, "_report_candidates", candidates_then_protect)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"reports_per_project": 20}})

    assert document["categories"]["reports"]["count"] == 0
    assert (home / "reports" / "RUN-00").is_dir()


def test_the_report_candidates_and_the_protection_are_read_in_one_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1", report_path=_report(home, "RUN-1"))
    opened: list[str] = []
    real_read = maintenance._read

    @contextmanager
    def counting_read(db_path: Path | str) -> Iterator[Any]:
        opened.append(str(db_path))
        with real_read(db_path) as conn:
            yield conn

    monkeypatch.setattr(maintenance, "_read", counting_read)

    maintenance._report_candidates(db, home, keep=20)

    # One connection for the run rows and the protection: a run cannot start between the two reads.
    assert opened == [str(db)]


# --- the logs --------------------------------------------------------------------------------------------------------

def test_logs_older_than_the_limit_are_deleted(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    old = _touch(home / "logs" / "engine" / "engine-2029-01-01.log", days_ago=40)
    young = _touch(home / "logs" / "engine" / "engine-2030-05-31.log", days_ago=1)
    events = _touch(home / "logs" / "audit-events.jsonl", days_ago=45)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"log_days": 30}})

    assert document["categories"]["logs"]["count"] == 2
    assert not old.exists() and not events.exists()
    assert young.exists()


def test_the_event_log_is_rotated_by_utc_month_so_an_old_one_can_be_pruned(tmp_path: Path) -> None:
    """The event log is renamed aside, so the `log_days` limit can prune a whole month of it (ADR 0015 §7).

    An append-only log written to every day keeps its ``mtime`` at today, so the ``logs`` category could never age it
    out. Rotating it by UTC month gives the ordinary rule a file with its own date.
    """
    db, home = _db(tmp_path)
    events = _touch(home / "logs" / "audit-events.jsonl", days_ago=40)

    kept = maintenance.prune(db, home, now=NOW, config={"retention": {"log_days": 60}})

    assert kept["events_log"]["rotated"] is True and kept["events_log"]["by"] == "month"
    rotated = Path(kept["events_log"]["rotated_to"])
    assert rotated.name.startswith("audit-events-") and rotated.parent == home / "logs"
    assert rotated.is_file() and rotated.read_text(encoding="utf-8") == "x"
    assert not events.exists()
    assert kept["categories"]["logs"]["count"] == 0  # 40 days is younger than the 60-day limit

    # The rotated file kept the log's own mtime, so the ordinary limit prunes it once it is old enough.
    later = maintenance.prune(db, home, now=NOW, config={"retention": {"log_days": 30}})

    assert later["categories"]["logs"]["count"] == 1
    assert not rotated.exists()


def test_the_event_log_is_rotated_when_it_grows_past_its_size(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A burst of events inside one month is bounded too: the log is rotated by size (ADR 0015 §7)."""
    db, home = _db(tmp_path)
    events = _touch(home / "logs" / "audit-events.jsonl", days_ago=0, text="x" * 200)
    monkeypatch.setattr(maintenance, "EVENTS_LOG_MAX_BYTES", 100)

    document = maintenance.prune(db, home, now=NOW, config={})

    assert document["events_log"]["rotated"] is True and document["events_log"]["by"] == "size"
    assert Path(document["events_log"]["rotated_to"]).is_file()
    assert not events.exists()


def test_a_rename_a_writer_blocks_loses_no_line_and_the_next_pass_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows refuses to rename a file another process holds open: nothing is lost and the pass says so.

    ``telemetry.StructuredAuditLogger.emit`` opens the log per write, but a concurrent process may hold it for the
    moment of the rename. The pass then reports the failure and leaves the file exactly as it was, so the next one
    rotates it.
    """
    db, home = _db(tmp_path)
    events = _touch(home / "logs" / "audit-events.jsonl", days_ago=40, text="a line\n")

    def refuse(*args: Any, **kwargs: Any) -> None:
        raise PermissionError(13, "The process cannot access the file because it is being used by another process")

    monkeypatch.setattr(maintenance.os, "replace", refuse)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"log_days": 60}})

    assert document["events_log"]["rotated"] is False
    assert "another process" in document["events_log"]["reason"]
    assert events.is_file() and events.read_text(encoding="utf-8") == "a line\n"


def test_a_dry_run_rotates_nothing(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    events = _touch(home / "logs" / "audit-events.jsonl", days_ago=40)

    document = maintenance.prune(db, home, now=NOW, config={}, dry_run=True)

    assert document["events_log"]["rotated"] is False
    assert events.is_file()
    assert not list((home / "logs").glob("audit-events-*.jsonl"))


def test_a_link_inside_logs_is_not_followed_and_its_target_survives(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    target = _touch(tmp_path / "outside" / "secret.txt", days_ago=400, text="keep me")
    link = home / "logs" / "old-link.log"
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create a symbolic link")

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"log_days": 30}})

    assert document["categories"]["logs"]["count"] == 0
    assert target.is_file() and target.read_text(encoding="utf-8") == "keep me"
    assert link.is_symlink()


def test_a_link_between_a_candidate_and_its_root_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "logs"
    real = root / "archive"
    real.mkdir(parents=True)
    old = _touch(real / "old.log", days_ago=400, text="keep me")
    _symlink(root / "engine", real, directory=True)

    # The file resolves inside the root, so only the link between it and the root refuses it.
    assert maintenance._contained(root / "engine" / "old.log", root) is None
    assert maintenance._contained(old, root) == old.resolve()


def test_a_junction_between_a_candidate_and_its_root_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "logs"
    real = root / "archive"
    real.mkdir(parents=True)
    old = _touch(real / "old.log", days_ago=400, text="keep me")
    _junction(root / "engine", real)

    assert maintenance._contained(root / "engine" / "old.log", root) is None
    assert maintenance._contained(old, root) == old.resolve()


# --- the records -----------------------------------------------------------------------------------------------------

def _job(db: Path, job_id: str, *, state: str = "SUCCEEDED", days_ago: float = 200,
         finished: bool = True) -> None:
    stamp = _stamp(days_ago)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_jobs(job_id, kind, state, created_at, updated_at, finished_at) "
            "VALUES(?, 'maintenance', ?, ?, ?, ?)",
            (job_id, state, stamp, stamp, stamp if finished else None),
        )
        conn.commit()


def _client(db: Path, client_id: str, *, kind: str = "advisor-session", days_ago: float = 200,
            revoked: bool = False, expires_at: str | None = None) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO mcp_clients(client_id, name, kind, token_hash, created_at, expires_at, revoked_at) "
            "VALUES(?, ?, ?, ?, ?, ?, ?)",
            (client_id, client_id, kind, f"hash-{client_id}", _stamp(days_ago), expires_at,
             _stamp(days_ago) if revoked else None),
        )
        conn.commit()


def _card(db: Path, request_id: str, *, status: str, days_ago: float = 200) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO advisor_permission_requests(
                   request_id, turn_id, session_id, tool_name, input_json, summary, nonce, status, created_at,
                   expires_at)
               VALUES(?, 'T-1', 'S-1', 'tool', '{}', 'a card', 'n', ?, ?, ?)""",
            (request_id, status, _stamp(days_ago), _stamp(days_ago - 1)),
        )
        conn.commit()


def test_finished_engine_jobs_are_pruned_but_a_referenced_one_stays(tmp_path: Path) -> None:
    """A finished job is history once nothing still points to it (ADR 0015 §2, §7)."""
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1")
    _job(db, "JOB-OLD", days_ago=200)
    _job(db, "JOB-NAMED", days_ago=200)
    _job(db, "JOB-RUNNING", state="RUNNING", days_ago=200, finished=False)
    _job(db, "JOB-NEW", days_ago=10)
    with connect(db) as conn:
        conn.execute("UPDATE audit_runs SET engine_job_id='JOB-NAMED' WHERE run_id='RUN-1'")
        conn.execute(
            "INSERT INTO engine_schedules(schedule_id, kind, cron, last_job_id) "
            "VALUES('SCH-1', 'maintenance', '15 3 * * *', 'JOB-OLD')"
        )
        conn.commit()

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    # Both old finished jobs are still named by a row, so neither is a candidate yet.
    assert document["categories"]["history"]["items"] == []
    assert _count(db, "engine_jobs") == 4

    # The schedule moves on to a newer job: the one it used to name is then nothing but history.
    with connect(db) as conn:
        conn.execute("UPDATE engine_schedules SET last_job_id='JOB-NEW' WHERE schedule_id='SCH-1'")
        conn.commit()

    again = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    assert again["categories"]["history"]["items"][0]["count"] == 1
    with connect(db) as conn:
        assert [row["job_id"] for row in conn.execute("SELECT job_id FROM engine_jobs ORDER BY job_id")] == [
            "JOB-NAMED", "JOB-NEW", "JOB-RUNNING",
        ]


def test_the_advisor_turns_revoked_and_expired_tokens_are_pruned(tmp_path: Path) -> None:
    """A turn's own token is history once it is revoked or expired; a client the user registered is not."""
    db, home = _db(tmp_path)
    _client(db, "C-REVOKED", days_ago=200, revoked=True)
    _client(db, "C-EXPIRED", kind="advisor-panel", days_ago=200, expires_at=_stamp(100))
    _client(db, "C-LIVE", days_ago=200, expires_at=_stamp(-1))  # still valid: a turn in flight
    _client(db, "C-REGISTERED", kind="codex", days_ago=200, revoked=True)
    _client(db, "C-YOUNG", days_ago=10, revoked=True)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    assert document["categories"]["history"]["count"] == 2
    with connect(db) as conn:
        remaining = sorted(row["client_id"] for row in conn.execute("SELECT client_id FROM mcp_clients"))
    assert remaining == ["C-LIVE", "C-REGISTERED", "C-YOUNG"]


def test_settled_cards_and_leaked_turn_contexts_are_pruned(tmp_path: Path) -> None:
    """A card still waiting for its owner stays; one that was answered or expired goes with the record limit."""
    db, home = _db(tmp_path)
    _card(db, "CARD-ALLOWED", status="allowed", days_ago=200)
    _card(db, "CARD-EXPIRED", status="expired", days_ago=200)
    _card(db, "CARD-WAITING", status="waiting", days_ago=200)
    with connect(db) as conn:
        for turn_id, days_ago in (("T-LEAKED", 200), ("T-YOUNG", 10)):
            conn.execute(
                "INSERT INTO advisor_turn_context(turn_id, session_id, permission_mode, created_at) "
                "VALUES(?, 'S-1', 'read', ?)",
                (turn_id, _stamp(days_ago)),
            )
        conn.commit()

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    tables = {item["table"]: item["count"] for item in document["categories"]["history"]["items"]}
    assert tables["advisor_permission_requests"] == 2
    assert tables["advisor_turn_context"] == 1
    with connect(db) as conn:
        assert [row["request_id"] for row in conn.execute(
            "SELECT request_id FROM advisor_permission_requests")] == ["CARD-WAITING"]
        assert [row["turn_id"] for row in conn.execute("SELECT turn_id FROM advisor_turn_context")] == ["T-YOUNG"]


def test_the_model_history_is_pruned_and_the_newest_reviews_are_kept(tmp_path: Path) -> None:
    """The daily accounting and the advisor's reviews are bounded, and the newest 20 reviews always stay."""
    db, home = _db(tmp_path)
    with connect(db) as conn:
        for index in range(25):
            conn.execute(
                "INSERT INTO model_reviews(review_id, created_at, status) VALUES(?, ?, 'COMPLETED')",
                (f"REV-{index:02d}", _stamp(400 - index)),
            )
        for provider, day, days_ago in (("openai", "2029-01-01", 200), ("openai", "2030-05-31", 10)):
            conn.execute(
                "INSERT INTO embedding_remote_usage(provider, day, updated_at) VALUES(?, ?, ?)",
                (provider, day, _stamp(days_ago)),
            )
        for change_id, days_ago in (("CHG-OLD", 200), ("CHG-NEW", 10)):
            conn.execute(
                "INSERT INTO model_list_changes(change_id, backend, noticed_at) VALUES(?, 'agy', ?)",
                (change_id, _stamp(days_ago)),
            )
        conn.commit()

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    tables = {item["table"]: item["count"] for item in document["categories"]["history"]["items"]}
    assert tables["model_reviews"] == 5  # 25 older than 180 days, the newest 20 of them are kept
    assert tables["embedding_remote_usage"] == 1
    assert tables["model_list_changes"] == 1
    with connect(db) as conn:
        kept = [row["review_id"] for row in conn.execute(
            "SELECT review_id FROM model_reviews ORDER BY review_id")]
    assert kept == [f"REV-{index:02d}" for index in range(5, 25)]


def test_the_history_category_deletes_nothing_on_a_dry_run(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _job(db, "JOB-OLD", days_ago=200)

    dry = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}}, dry_run=True)

    assert dry["categories"]["history"]["items"] == [
        {"table": "engine_jobs", "count": 1, "deleted": False}
    ]
    assert _count(db, "engine_jobs") == 1


def test_records_older_than_the_limit_are_deleted(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _event(db, "OLD_EVENT", days_ago=200)
    _event(db, "NEW_EVENT", days_ago=10)
    _dispatch(db, "D-OLD", days_ago=200)
    _dispatch(db, "D-NEW", days_ago=10)
    _turn(db, "T-OLD", days_ago=200)
    _turn(db, "T-NEW", days_ago=10)
    _notification(db, days_ago=200, channels={"desktop": {"state": "sent"}})
    _notification(db, days_ago=10, channels={"desktop": {"state": "sent"}})
    # A row that still waits for its retry is not delivered and not failed: it stays.
    _notification(db, days_ago=200, channels={"desktop": {"state": "pending"}})

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    assert document["categories"]["records"]["count"] == 4
    assert [item["table"] for item in document["categories"]["records"]["items"]] == [
        "audit_events", "model_dispatches", "advisor_turns", "notification_outbox",
    ]
    assert _count(db, "audit_events") == 1
    assert _count(db, "model_dispatches") == 1
    assert _count(db, "advisor_turns") == 1
    assert _count(db, "notification_outbox") == 2


def test_quota_samples_older_than_the_limit_are_deleted(tmp_path: Path) -> None:
    """ADR 0016 §2: the samples the dashboard's forecast is measured from are bounded by ``record_days``."""
    db, home = _db(tmp_path)
    _project(db)
    _quota_sample(db, "codex", "5h", days_ago=200)
    _quota_sample(db, "codex", "5h", days_ago=10)
    _quota_sample(db, "codex", "30d", days_ago=10)

    dry = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}}, dry_run=True)
    assert dry["categories"]["quota_samples"]["count"] == 1
    assert dry["categories"]["quota_samples"]["items"] == [
        {"table": "quota_samples", "count": 1, "deleted": False}
    ]
    assert _count(db, "quota_samples") == 3  # a dry run deletes nothing

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    assert document["categories"]["quota_samples"]["count"] == 1
    assert document["categories"]["quota_samples"]["items"] == [
        {"table": "quota_samples", "count": 1, "deleted": True}
    ]
    assert _count(db, "quota_samples") == 2


def test_the_protected_tables_are_never_pruned(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1")
    _event(db, "OLD_EVENT", days_ago=400)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_quality_metrics(project_key, audit_run_id, created_at) VALUES('svc1', 'RUN-1', ?)",
            (_stamp(400),),
        )
        conn.execute(
            """INSERT INTO model_benchmark_runs(run_id, backend, model_slug, bench_version, bench_sha256, suite,
                                                status, started_at, finished_at)
               VALUES('B-1', 'agy', 'x', 'v1', 'sha', 'bench_v1', 'OK', ?, ?)""",
            (_stamp(400), _stamp(400)),
        )
        conn.execute(
            "INSERT INTO discovery_snapshots(taken_at, host_json) VALUES(?, '{}')", (_stamp(400),)
        )
        conn.commit()

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 1}})

    # The event table is pruned; the three tables routing reads are not, however old their rows are.
    assert document["categories"]["records"]["count"] == 1
    assert _count(db, "audit_events") == 0
    assert _count(db, "audit_quality_metrics") == 1
    assert _count(db, "model_benchmark_runs") == 1
    assert _count(db, "discovery_snapshots") == 1


def test_the_database_deletions_run_in_batches_and_checkpoint_the_wal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    _project(db)
    for index in range(7):
        _event(db, f"OLD-{index}", days_ago=400)
    transactions: list[str] = []
    real_write = maintenance._write

    @contextmanager
    def counting_write(db_path: Path | str) -> Iterator[Any]:
        transactions.append(str(db_path))
        with real_write(db_path) as conn:
            yield conn

    monkeypatch.setattr(maintenance, "_write", counting_write)
    checkpoints: list[str] = []
    monkeypatch.setattr(
        maintenance, "wal_checkpoint", lambda path: checkpoints.append(str(path)) or {"ok": True}
    )

    document = maintenance.prune(
        db, home, now=NOW, config={"retention": {"record_days": 1}}, batch_size=2
    )

    assert document["categories"]["records"]["count"] == 7
    assert _count(db, "audit_events") == 0
    # Seven rows in batches of two are four transactions, and a table with nothing to delete opens none at all: its
    # ids are read, found empty, and no write lock is taken.
    assert len(transactions) == 4
    assert checkpoints == [str(db)]
    assert document["checkpoint"] == {"ok": True}


def test_the_wal_is_checkpointed_even_when_nothing_was_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    checkpoints: list[str] = []
    monkeypatch.setattr(
        maintenance, "wal_checkpoint", lambda path: checkpoints.append(str(path)) or {"ok": True}
    )

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"record_days": 180}})

    assert document["categories"]["records"]["count"] == 0
    assert checkpoints == [str(db)]
    assert document["checkpoint"] == {"ok": True}


def test_a_dry_run_deletes_nothing_and_checkpoints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _event(db, "OLD_EVENT", days_ago=400)
    _touch(home / "logs" / "engine" / "engine-2029-01-01.log", days_ago=400)
    _touch(home / "backups" / "database" / "agimaestro-20290101T000000Z-aaaaaa.db", days_ago=400)
    _touch(home / "backups" / "database" / "agimaestro-20290102T000000Z-bbbbbb.db", days_ago=399)
    bundle = home / "quarantine" / "QUAR-EXEC-1-aaaaaa"
    bundle.mkdir(parents=True)
    _set_age(bundle, days_ago=400)
    checkpoints: list[str] = []
    monkeypatch.setattr(
        maintenance, "wal_checkpoint", lambda path: checkpoints.append(str(path)) or {"ok": True}
    )

    document = maintenance.prune(
        db, home, now=NOW, config={"retention": {"record_days": 1, "backups": 1}}, dry_run=True
    )

    assert document["dry_run"] is True
    assert document["count"] == 4  # one event, one log, one backup, one bundle
    assert all(item["deleted"] is False for block in document["categories"].values() for item in block["items"])
    assert _count(db, "audit_events") == 1
    assert (home / "logs" / "engine" / "engine-2029-01-01.log").is_file()
    assert len(list((home / "backups" / "database").iterdir())) == 2
    assert bundle.is_dir()
    assert checkpoints == [] and document["checkpoint"] is None


# --- the backups -----------------------------------------------------------------------------------------------------

def test_backups_keep_the_newest_and_always_the_newest_one(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    root = home / "backups" / "database"
    for index in range(12):
        _touch(root / f"agimaestro-2029{index:02d}T000000Z-abcdef.db", days_ago=100 - index)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"backups": 10}})

    assert document["categories"]["backups"]["count"] == 2
    remaining = sorted(entry.name for entry in root.iterdir())
    assert remaining == [f"agimaestro-2029{index:02d}T000000Z-abcdef.db" for index in range(2, 12)]


def test_pre_migration_backups_are_pruned_to_the_same_limit_on_their_own(tmp_path: Path) -> None:
    """A migration's backups in backups/ count apart from backups/database/: neither kind pushes the other out."""
    db, home = _db(tmp_path)
    root = home / "backups"
    for index in range(5):
        _touch(root / f"pre-migration-{20 + index}-2029{index:02d}T000000Z-abcdef.db", days_ago=50 - index)
    _touch(root / "database" / "agimaestro-20290101T000000Z-aaaaaa.db", days_ago=60)
    mine = _touch(root / "my-notes.db", days_ago=400)  # not a name the pass owns

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"backups": 2}})

    deleted = sorted(Path(item["path"]).name for item in document["categories"]["backups"]["items"])
    assert deleted == [f"pre-migration-{20 + index}-2029{index:02d}T000000Z-abcdef.db" for index in range(3)]
    assert sorted(entry.name for entry in root.glob("pre-migration-*.db")) == [
        "pre-migration-23-202903T000000Z-abcdef.db",
        "pre-migration-24-202904T000000Z-abcdef.db",
    ]
    assert (root / "database" / "agimaestro-20290101T000000Z-aaaaaa.db").is_file()
    assert mine.is_file()


def test_the_newest_backup_is_kept_even_when_its_name_sorts_first(tmp_path: Path) -> None:
    """The limit is the newest by time, and the newest backup is never pruned, whatever its name says."""
    db, home = _db(tmp_path)
    root = home / "backups" / "database"
    _touch(root / "agimaestro-20290101T000000Z-aaaaaa.db", days_ago=10)
    _touch(root / "agimaestro-20290102T000000Z-bbbbbb.db", days_ago=9)
    newest = _touch(root / "agimaestro-20200101T000000Z-cccccc.db", days_ago=1)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"backups": 1}})

    assert document["categories"]["backups"]["count"] == 2
    assert [entry.name for entry in root.iterdir()] == [newest.name]


def test_the_daily_backup_is_taken_when_the_newest_one_is_old(tmp_path: Path) -> None:
    """`maintenance` keeps one verified backup younger than 20 hours (ADR 0005, ADR 0015 §7)."""
    db, home = _db(tmp_path)
    root = home / "backups" / "database"
    old = backup_database(db, backup_dir=root)
    _set_age(old, days_ago=2)

    document = maintenance.ensure_database_backup(db, home, moment=NOW)

    assert document["status"] == "CREATED" and document["verified"] is True
    made = Path(document["path"])
    assert made.is_file() and made.parent == root
    assert check_database_integrity(made)["ok"] is True
    _set_age(made, days_ago=0)  # the pass's clock is the fixed one, not this machine's

    # Yesterday's copy is two days old; today's is minutes old, so the next job writes nothing.
    again = maintenance.ensure_database_backup(db, home, moment=NOW + timedelta(hours=1))

    assert again["status"] == "SKIPPED" and Path(again["path"]) == made


def test_a_backup_that_failed_its_integrity_check_is_not_counted(tmp_path: Path) -> None:
    """A file that is not a database is not a backup, so a fresh one is written next to it."""
    db, home = _db(tmp_path)
    root = home / "backups" / "database"
    broken = _touch(root / "agimaestro-20300601T100000Z-aaaaaa.db", days_ago=0, text="not a database")

    document = maintenance.ensure_database_backup(db, home, moment=NOW)

    assert document["status"] == "CREATED" and Path(document["path"]) != broken
    assert broken.is_file()  # the pass never deletes a file it could not use


def test_a_failed_backup_is_reported_and_keeps_the_backups_limit_out_of_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A disk that cannot hold a new backup must not lose an old one to the limit in the same run."""
    db, home = _db(tmp_path)
    root = home / "backups" / "database"
    for index in range(12):
        _touch(root / f"agimaestro-2029{index:02d}T000000Z-abcdef.db", days_ago=100 - index)

    def refuse(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise OSError("no space left on device")

    monkeypatch.setattr(db_module, "backup_and_verify", refuse)

    failed = maintenance.ensure_database_backup(db, home, moment=NOW)

    assert failed["status"] == "FAILED" and "no space left on device" in failed["error"]

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"backups": 10}}, skip_backups=True)

    assert document["categories"]["backups"]["count"] == 0
    assert "backup step failed" in document["categories"]["backups"]["skipped"]
    assert len(list(root.iterdir())) == 12  # nothing was lost


def test_a_failed_backup_step_is_in_the_job_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The job's own result carries the backup's outcome, and the prune of `backups` is skipped with it."""
    db, home = _db(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    job = jobs.enqueue(db, MAINTENANCE_KIND)
    claimed = jobs.claim(db, OWNER, now=NOW, lease_seconds=600)
    assert claimed is not None
    seen: dict[str, Any] = {}

    def fake_backup(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"status": "FAILED", "error": "the disk is full"}

    def fake_prune(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"dry_run": False, "at": jobs.stamp(NOW), "settings": {}, "categories": {},
                "count": 0, "bytes": 0, "checkpoint": None}

    monkeypatch.setattr(maintenance, "ensure_database_backup", fake_backup)
    monkeypatch.setattr(maintenance, "prune", fake_prune)
    monkeypatch.setattr(maintenance, "tools_check", lambda *a, **k: {"status": "SKIPPED", "missing": [], "notified": 0})
    monkeypatch.setattr(maintenance, "osv_refresh", lambda *a, **k: {"refreshed": [], "failed": []})

    result = child.run_job(db, job["job_id"], owner=OWNER, attempt=claimed["attempts"], sleep=lambda s: None)

    assert result["outcome"] == "succeeded"
    assert seen["skip_backups"] is True
    row = jobs.get_job(db, job["job_id"])
    document = json.loads(str(row["result_json"]))
    assert document["backup"]["status"] == "FAILED"
    assert document["counts"]["backup"] == "FAILED"


# --- the quarantine --------------------------------------------------------------------------------------------------

def test_quarantine_bundles_older_than_the_limit_are_deleted(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    old = home / "quarantine" / "QUAR-EXEC-1-aaaaaa"
    old.mkdir(parents=True)
    (old / "diagnostic.patch").write_text("a diff", encoding="utf-8")
    _set_age(old, days_ago=40)
    young = home / "quarantine" / "QUAR-EXEC-2-bbbbbb"
    young.mkdir(parents=True)
    (young / "diagnostic.patch").write_text("a diff", encoding="utf-8")
    _set_age(young, days_ago=1)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"quarantine_days": 30}})

    assert document["categories"]["quarantine"]["count"] == 1
    assert not old.exists() and young.is_dir()


def test_stale_execution_patches_are_pruned_one_by_one(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    directory = home / "quarantine" / "stale-executions"
    old = _touch(directory / "EXEC-OLD.patch", days_ago=40, text="an old diff")
    young = _touch(directory / "EXEC-NEW.patch", days_ago=1, text="a new diff")
    # The directory itself is fresh: a directory-level check would keep the old patch forever.
    _set_age(directory, days_ago=1)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"quarantine_days": 30}})

    assert document["categories"]["quarantine"]["count"] == 1
    assert not old.exists() and young.is_file()
    assert directory.is_dir()


def test_the_stale_executions_directory_is_removed_only_when_it_is_empty(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    directory = home / "quarantine" / "stale-executions"
    _touch(directory / "EXEC-OLD.patch", days_ago=40, text="an old diff")
    _set_age(directory, days_ago=40)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"quarantine_days": 30}})

    assert document["categories"]["quarantine"]["count"] == 1
    assert not directory.exists()


# --- the executions' checkpoints --------------------------------------------------------------------------------------

def _checkpoints(home: Path, exec_id: str, *, days_ago: float) -> Path:
    directory = home / "checkpoints" / exec_id / "CHK-F-1-abcd1234" / "files"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "app.py").write_text("x = 1\n", encoding="utf-8")
    _set_age(home / "checkpoints" / exec_id, days_ago=days_ago)
    return home / "checkpoints" / exec_id


def test_the_snapshots_of_a_finished_execution_are_swept(tmp_path: Path) -> None:
    """A full copy of the worktree per finding is the largest thing on disk, and nothing pruned it (ADR 0015 §3)."""
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1")
    _execution(db, "EXEC-DONE", run_id="RUN-1", status="COMPLETED")
    _execution(db, "EXEC-ACTIVE", run_id="RUN-1", status="RUNNING")
    done = _checkpoints(home, "EXEC-DONE", days_ago=40)
    active = _checkpoints(home, "EXEC-ACTIVE", days_ago=40)
    fresh = _checkpoints(home, "EXEC-FRESH", days_ago=0)

    document = maintenance.prune(db, home, now=NOW, config={"retention": {"quarantine_days": 30}})

    assert document["categories"]["checkpoints"]["count"] == 1
    assert not done.exists()
    assert active.is_dir() and fresh.is_dir()  # a running execution keeps its rollback point


def test_the_checkpoints_sweep_deletes_nothing_on_a_dry_run(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1")
    _execution(db, "EXEC-DONE", run_id="RUN-1", status="COMPLETED")
    done = _checkpoints(home, "EXEC-DONE", days_ago=40)

    dry = maintenance.prune(db, home, now=NOW, config={"retention": {"quarantine_days": 30}}, dry_run=True)

    assert dry["categories"]["checkpoints"]["count"] == 1
    assert done.is_dir()


# --- the advisor's turn directories -----------------------------------------------------------------------------------

def _turn_dir(home: Path, turn_id: str, *, days_ago: float) -> Path:
    directory = home / "advisor" / "turns" / turn_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "scratch.txt").write_text("work", encoding="utf-8")
    _set_age(directory, days_ago=days_ago)
    return directory


def _advisor_client(db: Path, *, expires_at: str | None, revoked: bool = False) -> None:
    """One advisor turn's own token row, exactly as ``advisor._Launch`` writes it (ADR 0019 §3.2)."""
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO mcp_clients(client_id, name, kind, token_hash, expires_at, revoked_at) "
            "VALUES('C-TURN', 'advisor-session-T', 'advisor-session', 'hash-turn', ?, ?)",
            (expires_at, _stamp(0) if revoked else None),
        )
        conn.commit()


def test_a_crashed_advisor_turns_working_directory_is_swept(tmp_path: Path) -> None:
    """A turn killed mid-run leaves its own folder behind and nothing else reads it (ADR 0019 §3.2)."""
    db, home = _db(tmp_path)
    old = _turn_dir(home, "T-OLD", days_ago=2)
    young = _turn_dir(home, "T-NEW", days_ago=0)

    dry = maintenance.prune(db, home, now=NOW, config={}, dry_run=True)
    assert dry["categories"]["advisor_turns"]["count"] == 1
    assert old.is_dir()  # a dry run removes nothing

    document = maintenance.prune(db, home, now=NOW, config={})

    assert document["categories"]["advisor_turns"]["count"] == 1
    assert not old.exists() and young.is_dir()


def test_the_sweep_waits_while_an_advisor_turn_runs(tmp_path: Path) -> None:
    """A live advisor token is a turn in flight: an old folder may belong to a turn that has run for days."""
    db, home = _db(tmp_path)
    old = _turn_dir(home, "T-LONG", days_ago=2)
    _advisor_client(db, expires_at=_stamp(-1))  # expires tomorrow

    during = maintenance.prune(db, home, now=NOW, config={})

    assert during["categories"]["advisor_turns"]["count"] == 0
    assert during["categories"]["advisor_turns"]["skipped"] == "an advisor turn is running"
    assert old.is_dir()

    # The turn ended: its token is revoked, so the next pass sweeps what a crash left.
    with connect(db) as conn:
        conn.execute("UPDATE mcp_clients SET revoked_at=? WHERE client_id='C-TURN'", (_stamp(0),))
        conn.commit()

    after = maintenance.prune(db, home, now=NOW, config={})

    assert after["categories"]["advisor_turns"]["count"] == 1
    assert not old.exists()


# --- the test images -------------------------------------------------------------------------------------------------

def test_an_old_unused_test_image_is_removed_and_a_recent_or_used_one_is_kept(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1")
    _execution(
        db,
        "EXEC-1",
        run_id="RUN-1",
        tests={"image": "agimaestro-test/svc1:3333", "isolation": "container"},
        started_at=NOW - timedelta(days=2),
    )
    lines = [
        "sha256:aaa\tagimaestro-test/svc1\t1111\t2029-01-01 00:00:00 +0000 UTC",
        "sha256:bbb\tagimaestro-test/svc1\t2222\t2030-05-31 00:00:00 +0000 UTC",
        "sha256:ccc\tagimaestro-test/svc1\t3333\t2029-01-01 00:00:00 +0000 UTC",
        "sha256:ddd\tpython\t3.12\t2029-01-01 00:00:00 +0000 UTC",
    ]
    removed: list[str] = []

    document = maintenance.prune(
        db,
        home,
        now=NOW,
        config={"retention": {"test_image_days": 30}},
        runtime=_FakeRuntime(),
        runner=_fake_docker(lines, removed),
    )

    assert removed == ["sha256:aaa"]
    assert document["categories"]["test_images"]["count"] == 1
    assert document["categories"]["test_images"]["items"][0]["reference"] == "agimaestro-test/svc1:1111"


def test_the_test_images_are_skipped_without_a_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, home = _db(tmp_path)
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: None)
    monkeypatch.setattr(ci_check, "RUN", lambda *args, **kwargs: pytest.fail("no CLI may run without a runtime"))

    document = maintenance.prune(db, home, now=NOW, config={})

    block = document["categories"]["test_images"]
    assert block["count"] == 0 and block["items"] == []
    assert block["skipped"] == "no container runtime is reachable"


def test_a_dry_run_lists_a_test_image_and_removes_nothing(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    lines = ["sha256:aaa\tagimaestro-test/svc1\t1111\t2029-01-01 00:00:00 +0000 UTC"]
    removed: list[str] = []

    document = maintenance.prune(
        db,
        home,
        now=NOW,
        config={"retention": {"test_image_days": 30}},
        dry_run=True,
        runtime=_FakeRuntime(),
        runner=_fake_docker(lines, removed),
    )

    assert removed == []
    assert document["categories"]["test_images"]["count"] == 1
    assert document["categories"]["test_images"]["items"][0]["deleted"] is False


def test_an_image_creation_time_is_read_with_its_offset() -> None:
    assert maintenance._image_created("2024-01-02 15:04:05 -0800 PST") == datetime(
        2024, 1, 2, 23, 4, 5, tzinfo=timezone.utc
    )
    assert maintenance._image_created("2024-01-02 15:04:05 +0000 UTC") == datetime(
        2024, 1, 2, 15, 4, 5, tzinfo=timezone.utc
    )
    # A value without an offset cannot be dated, and an image that cannot be dated is kept.
    assert maintenance._image_created("2024-01-02 15:04:05") is None
    assert maintenance._image_created("not a time") is None


def test_an_image_west_of_utc_is_not_pruned_before_its_limit(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    # 2030-05-02 06:00 -0800 is 2030-05-02 14:00 UTC, two hours inside the 30-day window. Read as UTC it would be
    # eight hours outside it, and the image would be deleted a day early.
    lines = ["sha256:aaa\tagimaestro-test/svc1\t1111\t2030-05-02 06:00:00 -0800 PST"]
    removed: list[str] = []

    document = maintenance.prune(
        db,
        home,
        now=NOW,
        config={"retention": {"test_image_days": 30}},
        runtime=_FakeRuntime(),
        runner=_fake_docker(lines, removed),
    )

    assert removed == []
    assert document["categories"]["test_images"]["count"] == 0


def test_an_image_used_by_a_baseline_test_run_is_kept(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1")
    # A repair execution records the baseline run before `tests_json` exists.
    _execution(
        db,
        "EXEC-1",
        run_id="RUN-1",
        baseline_tests={"image": "agimaestro-test/svc1:1111", "isolation": "container"},
        started_at=NOW - timedelta(days=2),
    )
    lines = ["sha256:aaa\tagimaestro-test/svc1\t1111\t2029-01-01 00:00:00 +0000 UTC"]
    removed: list[str] = []

    document = maintenance.prune(
        db,
        home,
        now=NOW,
        config={"retention": {"test_image_days": 30}},
        runtime=_FakeRuntime(),
        runner=_fake_docker(lines, removed),
    )

    assert removed == []
    assert document["categories"]["test_images"]["count"] == 0


def test_an_image_is_kept_when_any_of_its_tags_was_used(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    _project(db)
    _run(db, "RUN-1")
    _execution(
        db,
        "EXEC-1",
        run_id="RUN-1",
        tests={"image": "agimaestro-test/svc1:2222", "isolation": "container"},
        started_at=NOW - timedelta(days=2),
    )
    # One image id, two tags: the second tag is the one the execution used.
    lines = [
        "sha256:aaa\tagimaestro-test/svc1\t1111\t2029-01-01 00:00:00 +0000 UTC",
        "sha256:aaa\tagimaestro-test/svc1\t2222\t2029-01-01 00:00:00 +0000 UTC",
    ]
    removed: list[str] = []

    document = maintenance.prune(
        db,
        home,
        now=NOW,
        config={"retention": {"test_image_days": 30}},
        runtime=_FakeRuntime(),
        runner=_fake_docker(lines, removed),
    )

    assert removed == []
    assert document["categories"]["test_images"]["count"] == 0


# --- the tools check -------------------------------------------------------------------------------------------------

def test_tools_check_notifies_once_per_missing_image(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, home = _db(tmp_path)
    monkeypatch.setattr(tool_runner, "pull_image", lambda *args, **kwargs: pytest.fail("the check never pulls"))
    status = {
        "runtime": {"available": True, "command": ["docker"], "server_version": "27", "translate_paths": False},
        "tools": [
            {"name": "gitleaks", "image": "ghcr.io/x/tools@sha256:1", "image_present": False},
            {"name": "ruff", "image": "ghcr.io/x/tools@sha256:1", "image_present": False},
            {"name": "semgrep", "image": "ghcr.io/x/semgrep@sha256:2", "image_present": False},
            {"name": "zizmor", "image": "ghcr.io/x/zizmor@sha256:3", "image_present": True},
        ],
    }

    document = maintenance.tools_check(db, now=NOW, config={}, status=status)

    assert document["status"] == "CHECKED"
    assert document["missing"] == ["ghcr.io/x/semgrep@sha256:2", "ghcr.io/x/tools@sha256:1"]
    assert document["notified"] == 2
    rows = notifications.recent_rows(db, limit=10)
    assert [row["event"] for row in rows] == [
        notifications.TOOL_IMAGE_MISSING, notifications.TOOL_IMAGE_MISSING,
    ]
    assert sorted(row["ids"]["image"] for row in rows) == document["missing"]


def test_tools_check_is_skipped_without_a_runtime_or_when_it_is_off(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    no_runtime = {"runtime": {"available": False}, "tools": []}

    skipped = maintenance.tools_check(db, now=NOW, config={}, status=no_runtime)
    off = maintenance.tools_check(db, now=NOW, config={"maintenance": {"tools_check": False}}, status=no_runtime)

    assert skipped["status"] == "SKIPPED" and skipped["notified"] == 0
    assert off["status"] == "SKIPPED" and "tools_check" in str(off["reason"])
    assert notifications.recent_rows(db, limit=10) == []


def test_tools_check_reports_a_probe_that_fails_instead_of_raising(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    monkeypatch.setattr(tool_runner, "tools_disabled", lambda: False)

    def boom() -> dict[str, Any]:
        raise tool_runner.ToolConfigError("tools.json is not valid JSON")

    monkeypatch.setattr(tool_runner, "tools_status", boom)

    document = maintenance.tools_check(db, now=NOW, config={})

    assert document["status"] == "ERROR"
    assert "tools.json is not valid JSON" in document["reason"]
    assert document["missing"] == [] and document["notified"] == 0


def test_tools_check_notifies_a_missing_image_once_until_it_is_present_again(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    runtime = {"available": True, "command": ["docker"], "server_version": "27", "translate_paths": False}
    missing = {
        "runtime": runtime,
        "tools": [{"name": "gitleaks", "image": "ghcr.io/x/tools@sha256:1", "image_present": False}],
    }
    present = {
        "runtime": runtime,
        "tools": [{"name": "gitleaks", "image": "ghcr.io/x/tools@sha256:1", "image_present": True}],
    }

    first = maintenance.tools_check(db, now=NOW, config={}, status=missing)
    # The next day the image is still missing: the user already knows, so the daily job stays quiet.
    second = maintenance.tools_check(db, now=NOW + timedelta(days=1), config={}, status=missing)
    # The image comes back, and then goes missing again: that is a new notification.
    maintenance.tools_check(db, now=NOW + timedelta(days=2), config={}, status=present)
    third = maintenance.tools_check(db, now=NOW + timedelta(days=3), config={}, status=missing)

    assert first["notified"] == 1
    assert second["notified"] == 0
    assert third["notified"] == 1
    assert len(notifications.recent_rows(db, limit=10)) == 2


def test_tools_check_notifies_a_missing_asset_once_until_it_is_present_again(tmp_path: Path) -> None:
    """A pinned asset that came back is recorded present, so its next loss is reported again (ADR 0017 §2).

    The marker-reset rule was written for the images and the assets need it too: a run of ``tools pull`` restores
    ``axe.min.js``, and without the marker the outbox row of the earlier loss suppresses the report of a second loss
    for the whole ``record_days`` window.
    """
    db, home = _db(tmp_path)
    runtime = {"available": True, "command": ["docker"], "server_version": "27", "translate_paths": False}

    def status(present: bool) -> dict[str, Any]:
        return {
            "runtime": runtime,
            "tools": [
                {
                    "name": "gitleaks",
                    "image": "ghcr.io/x/tools@sha256:1",
                    "image_present": True,
                    "assets": [{"name": "axe.min.js", "version": "4.10.2", "present": present}],
                }
            ],
        }

    first = maintenance.tools_check(db, now=NOW, config={}, status=status(False))
    second = maintenance.tools_check(db, now=NOW + timedelta(days=1), config={}, status=status(False))
    # `tools pull` restores the file, and the next daily check records that it is there.
    maintenance.tools_check(db, now=NOW + timedelta(days=2), config={}, status=status(True))
    third = maintenance.tools_check(db, now=NOW + timedelta(days=3), config={}, status=status(False))

    assert first["missing_assets"] == ["asset:axe.min.js-4.10.2"] and first["notified"] == 1
    assert second["notified"] == 0
    assert third["notified"] == 1
    assert len(notifications.recent_rows(db, limit=10)) == 2


# --- the OSV refresh -------------------------------------------------------------------------------------------------

def test_osv_refresh_refreshes_only_the_stale_ecosystems_in_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.0\n", encoding="utf-8")
    (repo / "package-lock.json").write_text("{}", encoding="utf-8")
    _project(db, "svc1", repo=repo)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    fresh = _write_zip(tool_runner.osv_database_path("PyPI"))
    _set_age(fresh, days_ago=0.5)
    stale = _write_zip(tool_runner.osv_database_path("npm"))
    _set_age(stale, days_ago=5)
    refreshed: list[str] = []

    def ensure(ecosystem: str) -> tuple[Path | None, str | None]:
        refreshed.append(ecosystem)
        return tool_runner.osv_database_path(ecosystem), None

    document = maintenance.osv_refresh(db, now=NOW, config={}, ensure=ensure)

    assert refreshed == ["npm"]
    assert document["status"] == "REFRESHED"
    assert [item["ecosystem"] for item in document["refreshed"]] == ["npm"]
    assert document["fresh"] == ["PyPI"]
    assert document["ecosystems"] == ["PyPI", "npm"]


def test_osv_refresh_reports_a_failure_and_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, home = _db(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.0\n", encoding="utf-8")
    _project(db, "svc1", repo=repo)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))

    def boom(ecosystem: str) -> tuple[Path | None, str | None]:
        raise RuntimeError("the network is down")

    document = maintenance.osv_refresh(db, now=NOW, config={}, ensure=boom)

    assert document["status"] == "FAILED"
    assert document["refreshed"] == []
    assert document["failed"][0]["ecosystem"] == "PyPI"
    assert "the network is down" in document["failed"][0]["error"]


def test_osv_refresh_is_skipped_when_it_is_off(tmp_path: Path) -> None:
    db, home = _db(tmp_path)

    document = maintenance.osv_refresh(db, now=NOW, config={"maintenance": {"osv_refresh": False}})

    assert document["status"] == "SKIPPED" and document["ecosystems"] == []


def test_osv_refresh_counts_a_failed_download_with_a_fallback_as_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.0\n", encoding="utf-8")
    _project(db, "svc1", repo=repo)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    fallback = _write_zip(tool_runner.osv_database_path("PyPI"))
    _set_age(fallback, days_ago=5)

    def ensure(ecosystem: str) -> tuple[Path | None, str | None]:
        # The download failed and the valid older zip was kept: the refresh did not happen.
        return fallback, "the network is down"

    document = maintenance.osv_refresh(db, now=NOW, config={}, ensure=ensure)

    assert document["status"] == "FAILED"
    assert document["refreshed"] == []
    assert document["failed"][0]["ecosystem"] == "PyPI"
    assert document["failed"][0]["fallback_path"] == str(fallback)
    assert "the network is down" in document["failed"][0]["error"]


def test_osv_refresh_ignores_disabled_projects_and_blank_repository_paths(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    disabled = tmp_path / "disabled"
    disabled.mkdir()
    (disabled / "requirements.txt").write_text("requests==2.0\n", encoding="utf-8")
    _project(db, "svc1", repo=disabled, enabled=False)
    # An empty repository path would otherwise become `Path("")`, the process's working directory.
    _project(db, "svc2", repo="")

    assert maintenance.ecosystems_in_use(db) == []


# --- the kind --------------------------------------------------------------------------------------------------------

def test_the_maintenance_kind_runs_four_steps_and_records_one_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    job = jobs.enqueue(db, MAINTENANCE_KIND)
    claimed = jobs.claim(db, OWNER, now=NOW, lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job["job_id"]
    seen: list[tuple[str, str | None]] = []

    def fake_backup(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append(("backup", jobs.get_job(db, job["job_id"])["step"]))
        return {"status": "CREATED", "path": "a-backup.db", "verified": True}

    def fake_prune(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append(("prune", jobs.get_job(db, job["job_id"])["step"]))
        return {
            "dry_run": False,
            "at": jobs.stamp(NOW),
            "settings": {},
            "categories": {"logs": {"count": 2, "bytes": 10, "items": []}},
            "count": 2,
            "bytes": 10,
            "checkpoint": None,
        }

    def fake_tools(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append(("tools", jobs.get_job(db, job["job_id"])["step"]))
        return {"status": "CHECKED", "missing": ["ghcr.io/x/tools@sha256:1"], "notified": 1}

    def fake_osv(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen.append(("osv", jobs.get_job(db, job["job_id"])["step"]))
        return {"status": "CURRENT", "ecosystems": [], "refreshed": [], "failed": [], "fresh": []}

    monkeypatch.setattr(maintenance, "ensure_database_backup", fake_backup)
    monkeypatch.setattr(maintenance, "prune", fake_prune)
    monkeypatch.setattr(maintenance, "tools_check", fake_tools)
    monkeypatch.setattr(maintenance, "osv_refresh", fake_osv)

    result = child.run_job(db, job["job_id"], owner=OWNER, attempt=claimed["attempts"], sleep=lambda s: None)

    assert result["outcome"] == "succeeded"
    assert seen == [("backup", "backup"), ("prune", "prune"), ("tools", "tools"), ("osv", "osv")]
    row = jobs.get_job(db, job["job_id"])
    assert row is not None and row["step"] == "osv"
    document = json.loads(str(row["result_json"]))
    assert document["counts"] == {
        "deleted": 2,
        "bytes": 10,
        "categories": {"logs": 2},
        "backup": "CREATED",
        "missing_images": 1,
        "osv_refreshed": 0,
        "osv_failed": 0,
    }
    with connect(db) as conn:
        events = conn.execute(
            "SELECT details FROM audit_events WHERE event_type=?", (maintenance.MAINTENANCE_DONE,)
        ).fetchall()
    assert len(events) == 1
    assert json.loads(str(events[0]["details"]))["deleted"] == 2


def test_the_maintenance_kind_fails_on_a_bad_retention_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    config = tmp_path / "config.toml"
    config.write_text("[retention]\nlog_days = 0\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    job = jobs.enqueue(db, MAINTENANCE_KIND)
    claimed = jobs.claim(db, OWNER, now=NOW, lease_seconds=600)
    assert claimed is not None

    result = child.run_job(db, job["job_id"], owner=OWNER, attempt=claimed["attempts"], sleep=lambda s: None)

    assert result["outcome"] == "failed"
    row = jobs.get_job(db, job["job_id"])
    assert row is not None and row["state"] == jobs.FAILED
    assert "log_days" in str(row["error"])


def test_the_maintenance_kind_fails_on_a_config_that_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _db(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    config = tmp_path / "config.toml"
    config.write_text("[retention\nlog_days = 365\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    old = _touch(home / "logs" / "engine" / "engine-2029-01-01.log", days_ago=400)
    job = jobs.enqueue(db, MAINTENANCE_KIND)
    claimed = jobs.claim(db, OWNER, now=NOW, lease_seconds=600)
    assert claimed is not None

    result = child.run_job(db, job["job_id"], owner=OWNER, attempt=claimed["attempts"], sleep=lambda s: None)

    assert result["outcome"] == "failed"
    row = jobs.get_job(db, job["job_id"])
    assert row is not None and row["state"] == jobs.FAILED
    assert "config.toml" in str(row["error"])
    # Nothing was pruned with the built-in limits: the file the user's 365 days would have kept is still there.
    assert old.is_file()
    with connect(db) as conn:
        done = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE event_type=?", (maintenance.MAINTENANCE_DONE,)
        ).fetchone()[0]
    assert done == 0


# --- the schedule ----------------------------------------------------------------------------------------------------

def test_the_global_maintenance_schedule_exists_and_can_be_disabled(tmp_path: Path) -> None:
    db, home = _db(tmp_path)

    schedules.sync_schedules(db, now=NOW)

    row = schedules.get_schedule(db, schedules.MAINTENANCE_SCHEDULE_ID)
    assert row is not None
    assert row["kind"] == MAINTENANCE_KIND
    assert row["cron"] == "15 3 * * *"
    assert row["project_key"] is None
    assert row["enabled"] == 1
    upcoming = jobs.parse_timestamp(row["next_run_at"])
    assert upcoming is not None and upcoming > NOW

    disabled = schedules.set_enabled(db, schedules.MAINTENANCE_SCHEDULE_ID, False, now=NOW)
    assert disabled["enabled"] == 0
    # The sync never re-enables a schedule the user disabled.
    schedules.sync_schedules(db, now=NOW)
    assert schedules.get_schedule(db, schedules.MAINTENANCE_SCHEDULE_ID)["enabled"] == 0


def test_the_maintenance_schedule_enqueues_the_kind_when_it_is_due(tmp_path: Path) -> None:
    db, home = _db(tmp_path)
    schedules.sync_schedules(db, now=NOW)
    with connect(db) as conn:
        conn.execute(
            "UPDATE engine_schedules SET next_run_at=? WHERE schedule_id=?",
            (jobs.stamp(NOW - timedelta(minutes=5)), schedules.MAINTENANCE_SCHEDULE_ID),
        )
        conn.commit()

    fired = schedules.run_due(db, now=NOW)

    assert [job["kind"] for job in fired] == [MAINTENANCE_KIND]
    assert fired[0]["schedule_id"] == schedules.MAINTENANCE_SCHEDULE_ID
    assert json.loads(str(fired[0]["payload_json"]))["trigger"] == schedules.SCHEDULE_TRIGGER


def test_the_cli_disables_the_global_maintenance_schedule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "disable", "--global", "maintenance", "--json"])

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["schedule_id"] == "maintenance"
    assert document["enabled"] is False
    assert schedules.get_schedule(db, "maintenance")["enabled"] == 0


# --- the CLI ---------------------------------------------------------------------------------------------------------

def test_maintenance_prune_json_lists_what_it_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["maintenance", "prune", "--json"])
    home = cli.APP_HOME
    old = _touch(home / "logs" / "engine" / "engine-2029-01-01.log", days_ago=400)
    young = _touch(home / "logs" / "engine" / "engine-2030-05-31.log", days_ago=1)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["dry_run"] is False
    assert document["categories"]["logs"]["count"] == 1
    assert document["categories"]["logs"]["items"][0]["path"] == str(old)
    assert document["count"] >= 1
    assert not old.exists() and young.exists()


def test_maintenance_prune_dry_run_json_deletes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["maintenance", "prune", "--dry-run", "--json"])
    home = cli.APP_HOME
    old = _touch(home / "logs" / "engine" / "engine-2029-01-01.log", days_ago=400)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["dry_run"] is True
    assert document["categories"]["logs"]["count"] == 1
    assert old.is_file()


def test_maintenance_prune_refuses_a_bad_retention_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["maintenance", "prune"])
    config = tmp_path / "config.toml"
    config.write_text("[retention]\nbackups = -3\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 2
    assert "backups" in capsys.readouterr().err


def test_maintenance_prune_refuses_a_config_that_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["maintenance", "prune"])
    config = tmp_path / "config.toml"
    config.write_text("[retention\nlog_days = 365\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 2
    assert "config.toml" in capsys.readouterr().err


def test_maintenance_prune_prints_a_text_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["maintenance", "prune", "--dry-run"])
    _touch(cli.APP_HOME / "logs" / "engine" / "engine-2029-01-01.log", days_ago=400)

    cli.main()

    out = capsys.readouterr().out
    assert "dry run" in out and "would delete" in out
    assert "logs: 1 item(s)" in out


# --- the write lock never carries the pruning predicate (ADR 0015 §7) -------------------------------------------------

def _scratch_history(db: Path) -> None:
    """A table shaped like the history ones: a date nobody indexed and a flag the predicate also reads."""
    with maintenance._write(db) as conn:
        conn.execute(
            """CREATE TABLE scratch_history(
                   item_id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, keep INTEGER NOT NULL DEFAULT 0)"""
        )
        for item_id, created, keep in (
            (1, "2020-01-01 00:00:00", 0),
            (2, "2020-01-02 00:00:00", 0),
            (3, "2020-01-03 00:00:00", 1),
            (4, "2020-01-04 00:00:00", 0),
            (5, "2020-01-05 00:00:00", 0),
            (6, "2031-01-01 00:00:00", 0),
        ):
            conn.execute("INSERT INTO scratch_history(item_id, created_at, keep) VALUES(?,?,?)",
                         (item_id, created, keep))


def test_pruning_reads_the_ids_first_and_deletes_them_by_rowid(tmp_path: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """Every batch used to re-run the whole predicate — an unindexable date, a subquery, a sort — under the lock.

    The ids are read once in a read-only query, and no ``BEGIN IMMEDIATE`` transaction evaluates the predicate over
    the table: it is checked again for the ids of that batch only.
    """
    db, _home = _db(tmp_path)
    _scratch_history(db)
    statements: list[str] = []
    real_connect = maintenance.connect

    def recording_connect(path: Any, *args: Any, **kwargs: Any) -> Any:
        conn = real_connect(path, *args, **kwargs)
        conn.set_trace_callback(lambda sql: statements.append(" ".join(str(sql).split())))
        return conn

    monkeypatch.setattr(maintenance, "connect", recording_connect)

    removed = maintenance._delete_rows_where(
        db, "scratch_history", "datetime(created_at) < datetime(?) AND keep=0", ("2030-01-01 00:00:00",),
        batch_size=2,
    )

    assert removed == 4
    with connect(db) as conn:
        left = [int(row[0]) for row in conn.execute("SELECT item_id FROM scratch_history ORDER BY item_id")]
    assert left == [3, 6]  # the kept one, and the one that is not old yet
    deletes = [line for line in statements if line.upper().startswith("DELETE")]
    assert len(deletes) == 2  # 4 rows in batches of 2
    assert all("SELECT" not in statement for statement in deletes)  # no subquery inside the write transaction
    assert len([line for line in statements if line.startswith("SELECT rowid")]) == 1  # the ids, read once


def test_a_row_that_stops_matching_before_its_batch_survives(tmp_path: Path) -> None:
    """The predicate is checked again for the ids of each batch: an id alone would delete a row that no longer matches."""
    db, _home = _db(tmp_path)
    _scratch_history(db)
    with maintenance._write(db) as conn:
        # Deleting the first old row flips the second one out of the predicate, before its own batch runs.
        conn.execute(
            """CREATE TRIGGER scratch_history_keeps_its_neighbour AFTER DELETE ON scratch_history
               BEGIN UPDATE scratch_history SET keep=1 WHERE item_id=5; END"""
        )

    removed = maintenance._delete_rows_where(
        db, "scratch_history", "datetime(created_at) < datetime(?) AND keep=0", ("2030-01-01 00:00:00",),
        batch_size=1,
    )

    assert removed == 3
    with connect(db) as conn:
        left = [int(row[0]) for row in conn.execute("SELECT item_id FROM scratch_history ORDER BY item_id")]
    assert left == [3, 5, 6]  # row 5 stopped matching between the read and its own delete
