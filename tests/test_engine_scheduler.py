"""ADR 0015 §4: the Engine's schedules, the `model_sync` and `advisor_report` kinds, and their commands.

Every test uses a throw-away database under ``tmp_path`` (the suite's ``AGI_MAESTRO_HOME`` isolation) and a fixed
clock, so nothing waits. No test starts an Engine, a scheduled task or an agent CLI: ``ensure_engine`` is faked, the
discovery and the model sync are faked, and the advisor turn is faked.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor, cli, cli_exit, discovery, paths
from agi_maestro import model_lanes as ml
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version
from agi_maestro.engine import child, cron, jobs, runner, schedules
from agi_maestro.engine.advisor_report import ADVISOR_REPORT_KIND
from agi_maestro.engine.audit import AUDIT_KIND
from agi_maestro.engine.model_sync import MODEL_SYNC_KIND
from agi_maestro.maintenance import MAINTENANCE_KIND
from agi_maestro.mcp_server import AuditorMCPDispatcher

OWNER = "owner-1"
BASE = datetime(2030, 1, 7, 3, 0, tzinfo=timezone.utc)  # a Monday


# --- helpers ---------------------------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "agi-maestro.db"
    initialize(path)
    return path


def _project(db: Path, key: str = "svc1", *, cron_text: str = "0 4 * * 1", enabled: int = 1) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, schedule_cron, "
            "enabled) VALUES(?, ?, ?, 'ag', ?, ?)",
            (key, key, f"/repo/{key}", cron_text, enabled),
        )
        conn.commit()


def _set_next(db: Path, schedule_id: str, when: datetime, **columns: Any) -> None:
    """Move a schedule's next run, and set any other column the test needs."""
    extra = "".join(f", {name}=?" for name in columns)
    with connect(db) as conn:
        conn.execute(
            f"UPDATE engine_schedules SET next_run_at=?{extra} WHERE schedule_id=?",
            (jobs.stamp(when), *columns.values(), schedule_id),
        )
        conn.commit()


def _schedule(db: Path, schedule_id: str) -> dict[str, Any]:
    row = schedules.get_schedule(db, schedule_id)
    assert row is not None, schedule_id
    return row


def _claim(db_path: Path, job_id: str) -> dict[str, Any]:
    claimed = jobs.claim(db_path, OWNER, now=BASE, lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job_id, claimed
    return claimed


def _run(db_path: Path, job_id: str, *, attempt: int) -> dict[str, Any]:
    return child.run_job(db_path, job_id, owner=OWNER, attempt=attempt, sleep=lambda seconds: None)


def _job(db_path: Path, job_id: str) -> dict[str, Any]:
    row = jobs.get_job(db_path, job_id)
    assert row is not None
    return row


def _events() -> tuple[list[tuple[str, dict[str, Any]]], Any]:
    """A log sink for the pass, and the list it fills."""
    seen: list[tuple[str, dict[str, Any]]] = []

    def log(event: str, **fields: Any) -> None:
        seen.append((event, fields))

    return seen, log


class _Snapshot:
    """What ``discovery.collect`` returns, as far as the ``model_sync`` handler reads it."""

    discoveries = ["agy", "vibe"]
    models = ["agy:gemini-4-neon-high", "vibe:glm-5-3", "vibe:deepseek-v4-flash-max"]


def _turn(answer: str = "One project audited; nothing failed.") -> advisor.AdvisorTurn:
    return advisor.AdvisorTurn(turn_id="TURN-S", created_at="2030-01-07T03:05:00+00:00", backend="claude",
                               model="opus", question="scheduled audit", answer=answer, status="OK")


def _audit_job(db_path: Path, *, trigger: str = "schedule") -> dict[str, Any]:
    return jobs.enqueue(
        db_path, AUDIT_KIND, project_key="svc1",
        payload={"project_key": "svc1", "trigger": trigger},
    )


def _fake_audit(summary: dict[str, Any]) -> Any:
    def run(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return dict(summary)

    return run


# --- migration 27 ----------------------------------------------------------------------------------------------------

def test_migration_27_adds_the_engine_schedules_table(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert SCHEMA_VERSION >= 27
    with connect(db) as conn:
        conn.execute("DROP TABLE engine_schedules")
        conn.execute("PRAGMA user_version = 26")
        conn.commit()
    assert schema_version(db) == 26

    out = initialize(db, backup=False)

    assert [migration["version"] for migration in out["applied"]] == list(range(27, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(engine_schedules)")}
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(engine_schedules)")}
    assert columns == {
        "schedule_id", "kind", "project_key", "cron", "payload_json", "enabled", "catch_up", "user_owned",
        "last_run_at", "next_run_at", "last_job_id", "created_at", "updated_at",
    }
    assert "idx_engine_schedules_due" in indexes


def test_migration_27_is_idempotent(tmp_path: Path) -> None:
    db = _db(tmp_path)

    out = initialize(db, backup=False)

    assert out["applied"] == []
    assert schema_version(db) == SCHEMA_VERSION


def test_the_enabled_and_catch_up_checks_refuse_another_value(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        with connect(db) as conn:
            conn.execute("INSERT INTO engine_schedules(schedule_id, kind, cron, enabled) "
                         "VALUES('model_sync', 'model_sync', '30 3 * * 1', 2)")


# --- the sync --------------------------------------------------------------------------------------------------------

def test_the_sync_creates_a_schedule_for_each_enabled_project_and_the_global_one(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, "svc1", cron_text="0 4 * * 1")
    _project(db, "off", cron_text="0 5 * * 2", enabled=0)

    result = schedules.sync_schedules(db, now=BASE)

    assert sorted(result["created"]) == ["audit:svc1", "maintenance", "model_sync"]
    rows = {row["schedule_id"]: row for row in schedules.list_schedules(db)}
    assert set(rows) == {"audit:svc1", "maintenance", "model_sync"}
    assert rows["audit:svc1"]["kind"] == AUDIT_KIND
    assert rows["audit:svc1"]["project_key"] == "svc1"
    assert rows["audit:svc1"]["cron"] == "0 4 * * 1"
    assert rows["audit:svc1"]["enabled"] == 1 and rows["audit:svc1"]["catch_up"] == 1
    assert rows["model_sync"]["kind"] == MODEL_SYNC_KIND
    assert rows["model_sync"]["project_key"] is None
    assert rows["model_sync"]["cron"] == schedules.DEFAULT_MODEL_SYNC_CRON
    for row in rows.values():
        upcoming = jobs.parse_timestamp(row["next_run_at"])
        assert upcoming is not None and upcoming > BASE


def test_the_global_schedule_runs_before_the_audits(tmp_path: Path) -> None:
    """03:30 on Monday, before the audits' 04:00 on the same Monday (ADR 0015 §4)."""
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)

    model_sync = jobs.parse_timestamp(_schedule(db, "model_sync")["next_run_at"]).astimezone()
    audit = jobs.parse_timestamp(_schedule(db, "audit:svc1")["next_run_at"]).astimezone()

    assert (model_sync.hour, model_sync.minute) == (3, 30)
    assert (audit.hour, audit.minute) == (4, 0)
    assert model_sync.weekday() == 0 and audit.weekday() == 0  # both on a Monday, in local time


def test_a_second_sync_changes_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    before = schedules.list_schedules(db)

    result = schedules.sync_schedules(db, now=BASE + timedelta(hours=1))

    assert result["created"] == [] and result["updated"] == []
    assert schedules.list_schedules(db) == before


def test_a_changed_project_cron_reaches_its_schedule(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, cron_text="0 4 * * 1")
    schedules.sync_schedules(db, now=BASE)
    with connect(db) as conn:
        conn.execute("UPDATE projects SET schedule_cron='0 6 * * 3' WHERE project_key='svc1'")
        conn.commit()

    result = schedules.sync_schedules(db, now=BASE)

    assert result["updated"] == ["audit:svc1"]
    assert _schedule(db, "audit:svc1")["cron"] == "0 6 * * 3"


def test_a_cron_the_user_set_is_never_overwritten(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, cron_text="0 4 * * 1")
    schedules.sync_schedules(db, now=BASE)
    schedules.set_cron(db, "audit:svc1", "15 2 * * 6", now=BASE)
    with connect(db) as conn:
        conn.execute("UPDATE projects SET schedule_cron='0 6 * * 3' WHERE project_key='svc1'")
        conn.commit()

    result = schedules.sync_schedules(db, now=BASE)

    # `kept` lists every row the sync left unchanged; the user-owned project row must be one of them.
    assert "audit:svc1" in result["kept"] and "audit:svc1" not in result["updated"]
    row = _schedule(db, "audit:svc1")
    assert row["cron"] == "15 2 * * 6" and row["user_owned"] == 1


def test_a_schedule_the_user_disabled_stays_disabled(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    schedules.set_enabled(db, "audit:svc1", False, now=BASE)

    schedules.sync_schedules(db, now=BASE)

    row = _schedule(db, "audit:svc1")
    assert row["enabled"] == 0 and row["user_owned"] == 1


def test_an_impossible_project_cron_falls_back_to_the_default_and_is_logged(tmp_path: Path) -> None:
    """`0 0 30 2 *` parses and never fires: the sync keeps the audit on the default time and says so."""
    db = _db(tmp_path)
    _project(db, cron_text="0 0 30 2 *")
    seen, log = _events()

    result = schedules.sync_schedules(db, now=BASE, log=log)

    assert sorted(result["created"]) == ["audit:svc1", "maintenance", "model_sync"]
    assert _schedule(db, "audit:svc1")["cron"] == schedules.DEFAULT_AUDIT_CRON
    assert [event for event, _ in seen] == [schedules.SCHEDULE_INVALID_CRON]
    assert seen[0][1]["cron"] == "0 0 30 2 *"
    assert seen[0][1]["fallback"] == schedules.DEFAULT_AUDIT_CRON


def test_the_sync_removes_the_schedule_of_a_deleted_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    with connect(db) as conn:
        conn.execute("DELETE FROM projects WHERE project_key='svc1'")
        conn.commit()

    result = schedules.sync_schedules(db, now=BASE)

    assert result["removed"] == ["audit:svc1"]
    assert [row["schedule_id"] for row in schedules.list_schedules(db)] == ["maintenance", "model_sync"]


def test_set_cron_keeps_the_project_row_in_step(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)

    schedules.set_cron(db, "audit:svc1", "30 1 * * 0", now=BASE)

    with connect(db) as conn:
        stored = conn.execute("SELECT schedule_cron FROM projects WHERE project_key='svc1'").fetchone()[0]
    assert stored == "30 1 * * 0"


def test_set_cron_refuses_a_bad_expression_before_writing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    before = _schedule(db, "audit:svc1")

    with pytest.raises(cron.CronError):
        schedules.set_cron(db, "audit:svc1", "0 4 * *", now=BASE)

    assert _schedule(db, "audit:svc1") == before


def test_set_cron_refuses_an_expression_that_never_matches(tmp_path: Path) -> None:
    """`0 0 30 2 *` parses, so `parse` alone would store it with `next_run_at = NULL` and it would never run."""
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    before = _schedule(db, "audit:svc1")

    with pytest.raises(cron.CronError, match="no occurrence"):
        schedules.set_cron(db, "audit:svc1", "0 0 30 2 *", now=BASE)

    assert _schedule(db, "audit:svc1") == before
    with connect(db) as conn:
        stored = conn.execute("SELECT schedule_cron FROM projects WHERE project_key='svc1'").fetchone()[0]
    assert stored == "0 4 * * 1"


def test_enabling_a_schedule_whose_time_passed_moves_it_forward(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    schedules.set_enabled(db, "audit:svc1", False, now=BASE)
    _set_next(db, "audit:svc1", BASE - timedelta(days=3))

    row = schedules.set_enabled(db, "audit:svc1", True, now=BASE)

    upcoming = jobs.parse_timestamp(row["next_run_at"])
    assert upcoming is not None and upcoming > BASE


# --- running what is due ---------------------------------------------------------------------------------------------

def test_a_due_schedule_enqueues_one_job_and_advances(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    _set_next(db, "audit:svc1", BASE - timedelta(minutes=5))
    seen, log = _events()

    fired = schedules.run_due(db, now=BASE, log=log)

    assert len(fired) == 1
    job = fired[0]
    assert job["kind"] == AUDIT_KIND and job["project_key"] == "svc1"
    assert job["schedule_id"] == "audit:svc1"
    # One dedupe key per project for audits (ADR 0015 §4): the same key `audit-now`, the chat and the GUI use.
    assert job["dedupe_key"] == "audit:svc1"
    assert json.loads(job["payload_json"]) == {"project_key": "svc1", "trigger": "schedule"}
    row = _schedule(db, "audit:svc1")
    assert row["last_job_id"] == job["job_id"]
    assert jobs.parse_timestamp(row["last_run_at"]) == BASE
    upcoming = jobs.parse_timestamp(row["next_run_at"])
    assert upcoming is not None and BASE < upcoming <= BASE + timedelta(days=7)
    assert [event for event, _ in seen] == [schedules.SCHEDULE_FIRED]


def test_a_schedule_that_is_not_due_enqueues_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)

    assert schedules.run_due(db, now=BASE) == []
    assert jobs.list_jobs(db, kind=AUDIT_KIND) == []


def test_a_held_job_is_not_stacked(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    # A manual audit already queued for the project (`audit-now --background`, the chat, the GUI): its key is the one
    # this schedule uses, so the schedule adds nothing (ADR 0015 §4).
    held = jobs.enqueue(db, AUDIT_KIND, project_key="svc1", dedupe_key="audit:svc1")
    _set_next(db, "audit:svc1", BASE - timedelta(minutes=5))
    seen, log = _events()

    fired = schedules.run_due(db, now=BASE, log=log)

    assert fired == []
    assert [job["job_id"] for job in jobs.list_jobs(db, kind=AUDIT_KIND)] == [held["job_id"]]
    row = _schedule(db, "audit:svc1")
    upcoming = jobs.parse_timestamp(row["next_run_at"])
    assert upcoming is not None and upcoming > BASE
    assert row["last_job_id"] is None  # the held job is the one that will run, not a new one
    assert [event for event, _ in seen] == [schedules.SCHEDULE_DEDUPLICATED]


def test_catch_up_coalesces_three_missed_weeks_into_one_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    _set_next(db, "audit:svc1", BASE - timedelta(days=21))

    fired = schedules.catch_up(db, now=BASE)

    assert len(fired) == 1
    assert len(jobs.list_jobs(db, kind=AUDIT_KIND)) == 1
    row = _schedule(db, "audit:svc1")
    upcoming = jobs.parse_timestamp(row["next_run_at"])
    assert upcoming is not None and upcoming > BASE


def test_a_schedule_without_catch_up_only_moves_on(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    _set_next(db, "audit:svc1", BASE - timedelta(days=21), catch_up=0)
    seen, log = _events()

    fired = schedules.catch_up(db, now=BASE, log=log)

    assert fired == []
    assert jobs.list_jobs(db, kind=AUDIT_KIND) == []
    row = _schedule(db, "audit:svc1")
    upcoming = jobs.parse_timestamp(row["next_run_at"])
    assert upcoming is not None and upcoming > BASE
    assert [event for event, _ in seen] == [schedules.SCHEDULE_SKIPPED]
    assert seen[0][1]["reason"] == "CATCH_UP_OFF"


def test_a_disabled_project_is_not_audited(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    with connect(db) as conn:
        conn.execute("UPDATE projects SET enabled=0 WHERE project_key='svc1'")
        conn.commit()
    _set_next(db, "audit:svc1", BASE - timedelta(minutes=5))
    seen, log = _events()

    fired = schedules.run_due(db, now=BASE, log=log)

    assert fired == []
    assert jobs.list_jobs(db, kind=AUDIT_KIND) == []
    assert seen[0][1]["reason"] == "PROJECT_DISABLED"


def test_the_schedule_of_a_disabled_project_reads_disabled_with_no_next_run(tmp_path: Path) -> None:
    """``run_due`` skips it, so a list that showed it enabled named a run that would never happen."""
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    with connect(db) as conn:
        conn.execute("UPDATE projects SET enabled=0 WHERE project_key='svc1'")
        conn.commit()

    documents = {item["schedule_id"]: item for item in schedules.list_documents(db)}

    assert documents["audit:svc1"]["enabled"] is False
    assert documents["audit:svc1"]["next_run_at"] is None
    # The row keeps its own flag, so a re-enabled project gets its schedule back.
    assert _schedule(db, "audit:svc1")["enabled"]


def test_run_now_enqueues_without_moving_the_next_run(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    before = _schedule(db, "audit:svc1")["next_run_at"]

    job = schedules.run_now(db, "audit:svc1", now=BASE)

    assert job["schedule_id"] == "audit:svc1"
    # The user asked for this run now: the job is a manual audit, not the schedule's own occurrence (ADR 0015 §4).
    assert job["dedupe_key"] == "audit:svc1"
    assert json.loads(job["payload_json"])["trigger"] == "manual"
    row = _schedule(db, "audit:svc1")
    assert row["next_run_at"] == before
    assert row["last_job_id"] == job["job_id"]


def test_run_all_now_enqueues_every_enabled_schedule(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    schedules.set_enabled(db, "model_sync", False, now=BASE)

    queued = schedules.run_all_now(db, now=BASE)

    assert [job["kind"] for job in queued] == [AUDIT_KIND, MAINTENANCE_KIND]
    assert [job["schedule_id"] for job in queued] == ["audit:svc1", "maintenance"]


def test_run_now_refuses_a_disabled_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    with connect(db) as conn:
        conn.execute("UPDATE projects SET enabled=0 WHERE project_key='svc1'")
        conn.commit()

    with pytest.raises(cli_exit.CliExit, match="not registered or disabled"):
        schedules.run_now(db, "audit:svc1", now=BASE)

    assert jobs.list_jobs(db, kind=AUDIT_KIND) == []


def test_run_now_refuses_a_deleted_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    with connect(db) as conn:
        conn.execute("DELETE FROM projects WHERE project_key='svc1'")
        conn.commit()

    with pytest.raises(cli_exit.CliExit, match="not registered or disabled"):
        schedules.run_now(db, "audit:svc1", now=BASE)

    assert jobs.list_jobs(db, kind=AUDIT_KIND) == []


def test_run_all_now_skips_a_disabled_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    with connect(db) as conn:
        conn.execute("UPDATE projects SET enabled=0 WHERE project_key='svc1'")
        conn.commit()

    queued = schedules.run_all_now(db, now=BASE)

    assert [job["kind"] for job in queued] == [MAINTENANCE_KIND, MODEL_SYNC_KIND]
    assert jobs.list_jobs(db, kind=AUDIT_KIND) == []


def test_run_now_leaves_the_last_run_alone_when_the_job_is_deduplicated(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    first = schedules.run_now(db, "audit:svc1", now=BASE)
    before = _schedule(db, "audit:svc1")

    second = schedules.run_now(db, "audit:svc1", now=BASE + timedelta(hours=1))

    assert second["deduplicated"] is True and second["job_id"] == first["job_id"]
    after = _schedule(db, "audit:svc1")
    assert after["last_run_at"] == before["last_run_at"]
    assert after["last_job_id"] == before["last_job_id"]
    assert after["next_run_at"] == before["next_run_at"]


def test_the_engine_catches_up_at_startup(tmp_path: Path) -> None:
    """The runner's startup pass is what makes a missed occurrence run once (ADR 0015 §4)."""
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    _set_next(db, "audit:svc1", BASE - timedelta(days=14))
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)

    class Clock:
        def __init__(self) -> None:
            self.now = BASE

        def __call__(self) -> datetime:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.now += timedelta(seconds=float(seconds))

    class Process:
        pid = 4242

        def poll(self) -> int | None:
            return None

        def kill(self) -> None:
            return None

        def wait(self, timeout: float | None = None) -> int | None:
            return None

    clock = Clock()
    runner.run_engine(
        db_path=db,
        home=home,
        stop_after=1,
        spawn_child=lambda command, *, env, log_path: Process(),
        spawn_engine=lambda *args, **kwargs: Process(),
        clock=clock,
        sleep=clock.sleep,
        kill_tree=lambda proc: None,
        kill_tree_pid=lambda pid: None,
        config={},
    )

    audits = jobs.list_jobs(db, kind=AUDIT_KIND)
    assert len(audits) == 1
    assert audits[0]["schedule_id"] == "audit:svc1"
    assert audits[0]["state"] == jobs.RUNNING  # the Engine claimed it in the same pass


def test_a_backward_clock_jump_does_not_stall_the_scheduler(tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """The pass cadence is monotonic: a system clock that steps back an hour must not freeze the schedules."""
    db = _db(tmp_path)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    passes: list[bool] = []
    real_run_due = schedules.run_due

    def counting_run_due(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        passes.append(bool(kwargs.get("startup")))
        return real_run_due(*args, **kwargs)

    monkeypatch.setattr(schedules, "run_due", counting_run_due)

    class Clock:
        """A wall clock that steps an hour backwards after the first loop sleep."""

        def __init__(self) -> None:
            self.now = BASE
            self.jumped = False

        def __call__(self) -> datetime:
            return self.now

        def sleep(self, seconds: float) -> None:
            self.now += timedelta(seconds=float(seconds))
            if not self.jumped:
                self.now -= timedelta(hours=1)
                self.jumped = True

    class Monotonic:
        """The loop's own clock: it only moves forward, as `time.monotonic` does."""

        def __init__(self) -> None:
            self.seconds = 0.0

        def __call__(self) -> float:
            return self.seconds

        def sleep(self, seconds: float) -> None:
            self.seconds += float(seconds)

    class Process:
        pid = 4242

        def poll(self) -> int | None:
            return None

        def kill(self) -> None:
            return None

        def wait(self, timeout: float | None = None) -> int | None:
            return None

    clock = Clock()
    monotonic = Monotonic()

    def sleep(seconds: float) -> None:
        clock.sleep(seconds)
        monotonic.sleep(seconds)

    runner.run_engine(
        db_path=db,
        home=home,
        stop_after=31,  # 30 loop sleeps of 2 s: the 60 s schedule interval is reached once
        spawn_child=lambda command, *, env, log_path: Process(),
        spawn_engine=lambda *args, **kwargs: Process(),
        clock=clock,
        monotonic=monotonic,
        sleep=sleep,
        kill_tree=lambda proc: None,
        kill_tree_pid=lambda pid: None,
        config={},
    )

    assert passes == [True, False]  # the startup catch-up, then one periodic pass


# --- the model_sync kind ---------------------------------------------------------------------------------------------

def test_the_model_sync_runs_agents_then_models_under_the_lock(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    calls: list[str] = []
    monkeypatch.setattr(discovery, "collect", lambda **kwargs: calls.append("collect") or _Snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda db, snapshot: calls.append("save") or 1)
    monkeypatch.setattr(cli, "run_models_sync", lambda **kwargs: calls.append("sync") or {
        "status": "COMPLETED", "table_health": {"status": "OK"}, "proposal": {"status": "CREATED"}})
    job = jobs.enqueue(db_path, MODEL_SYNC_KIND)
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert calls == ["collect", "save", "sync"]
    assert result["outcome"] == "succeeded"
    row = _job(db_path, job["job_id"])
    assert row["step"] == "models"
    document = json.loads(row["result_json"])
    assert document["status"] == "COMPLETED"
    assert document["backends"] == 2 and document["models"] == 3
    assert document["table_health"] == "OK" and document["proposal"] == "CREATED"


def test_the_model_sync_records_the_agents_step_before_the_models_one(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    steps: list[str | None] = []
    monkeypatch.setattr(discovery, "collect", lambda **kwargs: _Snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda db, snapshot: 1)
    job = jobs.enqueue(db_path, MODEL_SYNC_KIND)
    claimed = _claim(db_path, job["job_id"])

    def sync(**kwargs: Any) -> dict[str, Any]:
        # The step the job holds while the models sync runs: `agents` finished, and `models` is the running step.
        steps.append(_job(db_path, job["job_id"])["step"])
        return {"status": "COMPLETED"}

    monkeypatch.setattr(cli, "run_models_sync", sync)

    _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert steps == ["models"]
    assert _job(db_path, job["job_id"])["step"] == "models"


def test_a_busy_measurement_lock_parks_the_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    # The handler locks the data directory the Engine gave the child, which is this database's home here.
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(db_path.parent.parent))
    job = jobs.enqueue(db_path, MODEL_SYNC_KIND)
    claimed = _claim(db_path, job["job_id"])

    with ml.measure_lock(db_path.parent.parent) as held:
        assert held
        result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "waiting"
    row = _job(db_path, job["job_id"])
    assert row["state"] == jobs.WAITING
    assert row["attempts"] == 1 and row["wake_count"] == 0  # a park is not a crash
    not_before = jobs.parse_timestamp(row["not_before"])
    assert not_before is not None
    assert timedelta(minutes=9) <= not_before - jobs.utcnow() <= timedelta(minutes=11)


def test_the_model_sync_takes_the_lock_in_the_data_directory(tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """`AGI_MAESTRO_DB` may point outside `<home>/database/`: the lock is the data directory's, not the database's."""
    home = tmp_path / "home"
    home.mkdir()
    db_path = tmp_path / "flat.db"  # a database outside <home>/database/, as AGI_MAESTRO_DB allows
    initialize(db_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setattr(discovery, "collect", lambda **kwargs: _Snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda db, snapshot: 1)
    monkeypatch.setattr(cli, "run_models_sync", lambda **kwargs: {"status": "COMPLETED"})
    job = jobs.enqueue(db_path, MODEL_SYNC_KIND)
    claimed = _claim(db_path, job["job_id"])

    with ml.measure_lock(home) as held:
        assert held
        result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "waiting"
    assert _job(db_path, job["job_id"])["state"] == jobs.WAITING


def test_a_failed_model_sync_is_a_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(discovery, "collect", lambda **kwargs: _Snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda db, snapshot: 1)
    monkeypatch.setattr(cli, "run_models_sync", lambda **kwargs: {"status": "ERROR", "error": "no catalogue"})
    job = jobs.enqueue(db_path, MODEL_SYNC_KIND)
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "failed"
    row = _job(db_path, job["job_id"])
    assert row["state"] == jobs.QUEUED  # retry=True, attempts left
    assert "no catalogue" in str(row["error"])


# --- the advisor_report kind -----------------------------------------------------------------------------------------

def test_a_scheduled_audit_enqueues_the_advisor_report(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _project(db_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude"}})
    monkeypatch.setattr(cli, "scheduled_audit", _fake_audit(
        {"result": "FINALIZED", "run_id": "RUN-1", "project_key": "svc1"}))
    job = _audit_job(db_path)
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded"
    reports = jobs.list_jobs(db_path, kind=ADVISOR_REPORT_KIND)
    assert len(reports) == 1
    assert reports[0]["parent_job_id"] == job["job_id"]
    assert reports[0]["project_key"] == "svc1"
    assert reports[0]["dedupe_key"] == f"advisor_report:{job['job_id']}"
    payload = json.loads(reports[0]["payload_json"])
    assert payload["run_id"] == "RUN-1" and payload["trigger"] == "schedule"


def test_without_an_advisor_nothing_is_enqueued(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _project(db_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {})
    monkeypatch.setattr(cli, "scheduled_audit", _fake_audit(
        {"result": "FINALIZED", "run_id": "RUN-1", "project_key": "svc1"}))
    job = _audit_job(db_path)
    claimed = _claim(db_path, job["job_id"])

    _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert jobs.list_jobs(db_path, kind=ADVISOR_REPORT_KIND) == []


def test_a_manual_audit_does_not_enqueue_a_report(tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _project(db_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude"}})
    monkeypatch.setattr(cli, "scheduled_audit", _fake_audit(
        {"result": "FINALIZED", "run_id": "RUN-1", "project_key": "svc1"}))
    job = _audit_job(db_path, trigger="cli")
    claimed = _claim(db_path, job["job_id"])

    _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert jobs.list_jobs(db_path, kind=ADVISOR_REPORT_KIND) == []


def test_the_advisor_report_job_runs_the_existing_report(tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _project(db_path)
    with connect(db_path) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-1', 'svc1', 'COMPLETED')")
        conn.commit()
    # The report goes to the data directory the Engine gave the child, which is this database's home here.
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(db_path.parent.parent))
    asked: list[str] = []
    monkeypatch.setattr(advisor, "ask", lambda question, **kwargs: asked.append(question) or _turn())
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude"}})
    job = jobs.enqueue(db_path, ADVISOR_REPORT_KIND, project_key="svc1",
                       payload={"project_key": "svc1", "run_id": "RUN-1", "trigger": "schedule"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded"
    assert len(asked) == 1 and "RUN-1" in asked[0] and "UNTRUSTED DATA" in asked[0]
    document = json.loads(_job(db_path, job["job_id"])["result_json"])
    assert document["status"] == "REPORTED" and document["turn_id"] == "TURN-S"
    path = Path(document["path"])
    assert path.parent == (db_path.parent.parent / "reports" / "scheduled").resolve()
    assert "One project audited" in path.read_text(encoding="utf-8")


def test_the_advisor_report_uses_the_data_directory_not_the_database_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`AGI_MAESTRO_DB` may point outside `<home>/database/`: the report goes under the data directory's reports/."""
    home = tmp_path / "home"
    home.mkdir()
    db_path = tmp_path / "flat.db"  # a database outside <home>/database/, as AGI_MAESTRO_DB allows
    initialize(db_path)
    _project(db_path)
    with connect(db_path) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-1', 'svc1', 'COMPLETED')")
        conn.commit()
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setattr(advisor, "ask", lambda question, **kwargs: _turn())
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude"}})
    job = jobs.enqueue(db_path, ADVISOR_REPORT_KIND, project_key="svc1",
                       payload={"project_key": "svc1", "run_id": "RUN-1", "trigger": "schedule"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded"
    document = json.loads(_job(db_path, job["job_id"])["result_json"])
    assert document["status"] == "REPORTED"
    assert Path(document["path"]).parent == (home / "reports" / "scheduled").resolve()


def test_a_missing_advisor_is_a_skipped_report_not_a_failed_job(tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {})
    job = jobs.enqueue(db_path, ADVISOR_REPORT_KIND, project_key="svc1",
                       payload={"project_key": "svc1", "run_id": "RUN-1", "trigger": "schedule"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded"
    document = json.loads(_job(db_path, job["job_id"])["result_json"])
    assert document["status"] == "SKIPPED" and document["reason"] == "no advisor is set"


def test_a_stale_audit_attempt_does_not_enqueue_the_report(tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """The report is a follow-up: a fenced `complete` must not leave one behind (ADR 0015 §4)."""
    db_path = _db(tmp_path)
    _project(db_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude"}})
    monkeypatch.setattr(cli, "scheduled_audit", _fake_audit(
        {"result": "FINALIZED", "run_id": "RUN-1", "project_key": "svc1"}))
    job = _audit_job(db_path)
    claimed = _claim(db_path, job["job_id"])
    with connect(db_path) as conn:
        # A later attempt now holds the row: this child's `complete` is fenced.
        conn.execute("UPDATE engine_jobs SET attempts=attempts+1 WHERE job_id=?", (job["job_id"],))
        conn.commit()

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result.get("stale") is True
    assert jobs.list_jobs(db_path, kind=ADVISOR_REPORT_KIND) == []


# --- the CLI ---------------------------------------------------------------------------------------------------------

def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, the Engine faked, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1})
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def test_schedule_list_shows_every_schedule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "list", "--json"])
    _project(db)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["count"] == 3
    by_id = {item["schedule_id"]: item for item in document["schedules"]}
    assert by_id["audit:svc1"]["cron"] == "0 4 * * 1"
    assert by_id["audit:svc1"]["description"] == "Every Monday at 04:00"
    assert by_id["audit:svc1"]["enabled"] is True
    assert by_id["audit:svc1"]["last_job_state"] is None
    assert by_id["model_sync"]["kind"] == MODEL_SYNC_KIND
    assert by_id["model_sync"]["description"] == "Every Monday at 03:30"
    assert by_id["maintenance"]["kind"] == MAINTENANCE_KIND
    assert by_id["maintenance"]["description"] == "Every day at 03:15"


def test_schedule_list_text_says_disabled_and_shows_local_time(capsys: pytest.CaptureFixture[str]) -> None:
    """A disabled schedule has no next run, and every time is the machine's own, with its UTC offset."""
    # The document `schedule list --json` answers, as it comes from a database that kept a past next run: the row was
    # disabled on 2026-12-23 and still carries 2026-12-14, with the microseconds the store writes.
    documents = [
        {"schedule_id": "audit:svc1", "kind": "audit", "project_key": "svc1", "cron": "0 4 * * 1",
         "description": "Every Monday at 04:00", "enabled": False, "catch_up": True, "user_owned": False,
         "next_run_at": "2026-12-14T09:00:00.123456+00:00", "last_run_at": None, "last_job_id": None,
         "last_job_state": None},
        {"schedule_id": "model_sync", "kind": MODEL_SYNC_KIND, "project_key": None, "cron": "30 3 * * 1",
         "description": "Every Monday at 03:30", "enabled": True, "catch_up": True, "user_owned": False,
         "next_run_at": "2026-12-28T01:00:00.654321+00:00", "last_run_at": "2026-12-21T00:30:00+00:00",
         "last_job_id": "JOB-1", "last_job_state": "DONE"},
    ]

    cli._print_schedules(documents)

    text = capsys.readouterr().out
    audit_row = next(line for line in text.splitlines() if line.startswith("audit:svc1"))
    assert "disabled" in audit_row
    assert "2026-12-14" not in text  # a disabled schedule's stored next run is never shown
    model_row = next(line for line in text.splitlines() if line.startswith("model_sync"))
    local = datetime(2026, 12, 28, 1, 0, 0, tzinfo=timezone.utc).astimezone()
    assert local.strftime("%Y-%m-%d %H:%M") in model_row
    offset = local.strftime("%z")
    assert f"{offset[:3]}:{offset[3:]}" in model_row
    assert "654321" not in text and "123456" not in text  # no raw microseconds
    assert "Every Monday at 04:00" in text


def test_schedule_set_changes_the_cron_and_the_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", "--cron", "15 2 * * 6", "--json"])
    _project(db)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["cron"] == "15 2 * * 6" and document["user_owned"] is True
    assert document["description"] == "Every Saturday at 02:15"
    with connect(db) as conn:
        stored = conn.execute("SELECT schedule_cron FROM projects WHERE project_key='svc1'").fetchone()[0]
    assert stored == "15 2 * * 6"


def test_schedule_set_refuses_a_bad_cron(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", "--cron", "0 4 * *"])

    _project(db)
    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.USAGE
    assert "five" in capsys.readouterr().err
    assert _schedule(db, "audit:svc1")["cron"] == "0 4 * * 1"


def test_schedule_set_refuses_an_unknown_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "nope", "--cron", "0 4 * * 1"])

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.ERROR
    assert "not registered" in capsys.readouterr().err


def test_schedule_enable_and_disable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "disable", "--project", "svc1", "--json"])
    _project(db)

    cli.main()
    assert json.loads(capsys.readouterr().out)["enabled"] is False
    assert _schedule(db, "audit:svc1")["enabled"] == 0

    monkeypatch.setattr(sys, "argv", ["cli.py", "schedule", "enable", "--project", "svc1", "--json"])
    cli.main()
    assert json.loads(capsys.readouterr().out)["enabled"] is True
    assert _schedule(db, "audit:svc1")["enabled"] == 1


def test_schedule_run_now_enqueues_and_starts_the_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "run-now", "--global", "model_sync", "--json"])
    ensured: list[Any] = []
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda home, **kwargs: ensured.append(home) or {"pid": 1})

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "STARTED" and document["schedule_id"] == "model_sync"
    assert document["job"]["kind"] == MODEL_SYNC_KIND
    assert ensured == [tmp_path]
    assert [job["kind"] for job in jobs.list_jobs(db)] == [MODEL_SYNC_KIND]


def test_schedule_run_now_shows_a_deduplicated_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "run-now", "--global", "model_sync", "--json"])
    schedules.sync_schedules(db, now=BASE)
    held = jobs.enqueue(db, MODEL_SYNC_KIND, dedupe_key="schedule:model_sync", schedule_id="model_sync")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "STARTED" and document["deduplicated"] is True
    assert document["job"]["job_id"] == held["job_id"]
    assert [job["job_id"] for job in jobs.list_jobs(db)] == [held["job_id"]]


def test_schedule_run_now_says_when_the_job_was_already_queued(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "run-now", "--global", "model_sync"])
    schedules.sync_schedules(db, now=BASE)
    jobs.enqueue(db, MODEL_SYNC_KIND, dedupe_key="schedule:model_sync", schedule_id="model_sync")

    cli.main()

    out = capsys.readouterr().out
    assert "already queued" in out and "no new job was added" in out


def test_register_project_refuses_an_expression_that_never_matches(tmp_path: Path) -> None:
    """`register` and the MCP tool share this check: `0 0 30 2 *` parses and never fires."""
    with pytest.raises(cli_exit.Usage, match="no occurrence"):
        cli.register_project(
            key="svc1",
            path=tmp_path / "repo",
            cron="0 0 30 2 *",
            db_path=tmp_path / "database" / "agi-maestro.db",
        )


def test_weekly_enqueues_every_enabled_schedule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["weekly", "--json"])
    _project(db)
    ensured: list[Any] = []
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda home, **kwargs: ensured.append(home) or {"pid": 1})

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "STARTED" and document["count"] == 3
    assert sorted(job["kind"] for job in document["jobs"]) == [AUDIT_KIND, MAINTENANCE_KIND, MODEL_SYNC_KIND]
    assert ensured == [tmp_path]
    assert len(jobs.list_jobs(db)) == 3


def test_weekly_foreground_runs_the_old_job_in_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["weekly", "--foreground", "--json"])
    called: list[Any] = []
    monkeypatch.setattr("agi_maestro.weekly_scheduler.run_weekly",
                        lambda home, db, **kwargs: called.append((home, db)) or {
                            "steps": [{"step": "discovery", "exit_code": 0}]})

    cli.main()

    assert len(called) == 1
    assert json.loads(capsys.readouterr().out)["steps"][0]["step"] == "discovery"


def test_schedule_install_refuses_and_names_engine_install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["schedule", "install"])
    monkeypatch.setattr("agi_maestro.weekly_scheduler.install",
                        lambda *args, **kwargs: pytest.fail("no task may be registered"))

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.REFUSED
    err = capsys.readouterr().err
    assert "The Engine runs the schedules now" in err
    assert "engine install" in err


def test_schedule_status_and_uninstall_keep_the_old_task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["schedule", "status", "--json"])
    monkeypatch.setattr("agi_maestro.weekly_scheduler.status", lambda: {"installed": False})

    cli.main()
    assert json.loads(capsys.readouterr().out) == {"marker": False, "installed": False}

    monkeypatch.setattr(sys, "argv", ["cli.py", "schedule", "uninstall", "--json"])
    monkeypatch.setattr("agi_maestro.weekly_scheduler.remove", lambda home: {"status": "REMOVED"})
    cli.main()
    assert json.loads(capsys.readouterr().out) == {"status": "REMOVED"}


# --- MCP -------------------------------------------------------------------------------------------------------------

def test_the_mcp_schedule_status_reads_the_schedules_and_the_engine(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _project(db)
    schedules.sync_schedules(db, now=BASE)
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)

    document = dispatcher.call_tool("agimaestro_schedule_status", {})

    assert document["engine"]["running"] is False
    assert document["engine"]["pid"] is None
    assert document["count"] == 3
    by_id = {item["schedule_id"]: item for item in document["schedules"]}
    assert by_id["audit:svc1"]["description"] == "Every Monday at 04:00"
    assert by_id["audit:svc1"]["enabled"] is True
    assert by_id["model_sync"]["kind"] == MODEL_SYNC_KIND
    assert by_id["maintenance"]["kind"] == MAINTENANCE_KIND


def test_the_mcp_schedule_status_is_empty_before_the_engine_ever_ran(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)

    document = dispatcher.call_tool("agimaestro_schedule_status", {})

    assert document["schedules"] == [] and document["count"] == 0
    assert document["engine"]["running"] is False


def test_the_mcp_register_project_refuses_an_expression_that_never_matches(tmp_path: Path) -> None:
    """The MCP tool registers through `cli.register_project`, so it refuses the same impossible expression."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)

    with pytest.raises(cli_exit.Usage, match="no occurrence"):
        dispatcher.call_tool(
            "agimaestro_register_project",
            {"project_key": "svc1", "path": str(tmp_path / "repo"), "schedule_cron": "0 0 30 2 *"},
        )
