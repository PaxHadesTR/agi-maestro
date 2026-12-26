"""ADR 0015 §3, step 10: an approved execution resumes after an interruption.

The ``execution`` Engine job runs an approved execution, records the ``exec_id`` it started, and resumes that same
execution on a later attempt: the finding that was in progress is rolled back to its checkpoint and done again, the
findings already committed stay committed, and the loop continues with the rest. The approval was consumed when the
execution started and is never consumed twice; the resume is authorized by the execution's own record for 24 hours
from the interruption, measured from the job's last heartbeat, and after that only ``agimaestro approve --exec`` is.

Every model call and every test run is faked (the repair-loop and E3 fixtures), the container's pytest runs through
``FakeContainerPytest``, and the worktree is a real git worktree the executor created, so the checkpoint, the diff
policy, the commit and the rollback are the real ones. No test starts an Engine, an agent CLI or Docker.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import budget, cli, cli_exit, executor, paths, repair  # noqa: E402
from agi_maestro.db import (  # noqa: E402
    MIGRATION_30_REASON,
    SCHEMA_VERSION,
    authorize_execution,
    connect,
    initialize,
    record_event,
    recover_stale_runs,
    schema_version,
)
from agi_maestro.engine import execution as execution_kind  # noqa: E402
from agi_maestro.engine import jobs, kinds  # noqa: E402
from agi_maestro.executor import (  # noqa: E402
    ApprovalRefused,
    WorktreeUnavailable,
    execute_approved_findings,
    resume_isolated_execution,
    start_isolated_execution,
)
from agi_maestro.project_settings import pending_terminal_approval  # noqa: E402
from agi_maestro.repair import RepairWorker  # noqa: E402
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from dispatch_fakes import DEFAULT_V2_TABLE, add_routing_table, add_snapshot  # noqa: E402
from test_e3_repro import (  # noqa: E402
    GREEN_JUNIT,
    PYTEST_COMMAND,
    RED_JUNIT,
    REPRO_REL,
    REPRO_TEST,
    FakeContainerPytest,
    _configure_project,
    _e3_finding,
    _fake_container,
    _fake_reviewer,
    _set_run_profile,
    _write_repro,
)
from test_executor_and_recovery import (  # noqa: E402
    _create_isolated_git_repo,
    _setup_project_with_findings,
)
from test_repair_loop import (  # noqa: E402
    SNAPSHOT_MODELS,
    FakeTests,
    FakeWriter,
    _approving_review,
    _finding,
    _fix_calculator,
    _passed,
)

PROJECT = "calc"
RUN = "RUN-EXEC-1"
THIRD_ORIGINAL = "def triple(x: int) -> int:\n    return x * 3\n"
THIRD_FIXED = "def triple(x: int) -> int:\n    return x * 3  # tripled\n"


# --- fixtures ---------------------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _lenient_disk_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """The job's first attempt uses the CLI's default guard; a test machine's free space is not what is under test."""
    monkeypatch.setattr("agi_maestro.executor.check_disk_space", lambda *args, **kwargs: {"ok": True})


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _one(db: Path, sql: str, *args: Any) -> Any:
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, args).fetchone()
    finally:
        conn.close()


def _prepare(tmp_path: Path, findings: list[dict[str, Any]]) -> tuple[Path, str, Path, str]:
    """A real repository with three files, an approved execution and a routing table: (db, token, repo, base)."""
    repo_dir = tmp_path / "sample_repo"
    _create_isolated_git_repo(repo_dir)
    (repo_dir / "third.py").write_text(THIRD_ORIGINAL, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "third"], check=True, capture_output=True)
    head = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head, findings)
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, SNAPSHOT_MODELS)
    return db_path, token, repo_dir, head


def _approval_id(db: Path, token: str) -> str:
    row = _one(db, "SELECT approval_id FROM execution_approvals WHERE approval_token=?", token)
    assert row is not None
    return str(row["approval_id"])


def _formatter_finding() -> dict[str, Any]:
    return _finding(
        "F-2", "formatter.py", symbol="greet", line_start=1, line_end=2,
        evidence="return f'Hello, {name}'", recommendation="Strip the name before formatting",
    )


def _third_finding() -> dict[str, Any]:
    return _finding(
        "F-3", "third.py", symbol="triple", line_start=1, line_end=2,
        evidence="return x * 3", recommendation="Name the multiplication",
    )


def _fix_formatter(worktree: Path) -> None:
    (worktree / "formatter.py").write_text(
        "def greet(name: str) -> str:\n    return f'Hello, {name.strip()}'\n", encoding="utf-8"
    )


def _fix_third(worktree: Path) -> None:
    (worktree / "third.py").write_bytes(THIRD_FIXED.encode("utf-8"))


def _fix_calculator_and_edit_repro(worktree: Path) -> None:
    _fix_calculator(worktree)
    (worktree / REPRO_REL).write_bytes((REPRO_TEST + "# edited\n").encode("utf-8"))


class _InterruptingWriter:
    """A ``FakeWriter`` that dies on one dispatch, the way a killed process does.

    ``KeyboardInterrupt`` is a ``BaseException``: the executor's ``except Exception`` does not catch it, so the
    execution stops exactly where it was, with the finding ``IN_PROGRESS`` and its checkpoint on the row.
    ``interrupt_on_call`` is the 1-based dispatch that dies, so a test can let the repro phase's writer run first.
    """

    def __init__(self, inner: FakeWriter, *, interrupt_on_call: int) -> None:
        self.inner = inner
        self.interrupt_on_call = interrupt_on_call
        self.calls: list[dict[str, Any]] = []

    def __call__(self, *, prompt: str, decision: Any, cwd: Path, finding: dict[str, Any],
                 escalation: bool = False) -> Any:
        self.calls.append({"prompt": prompt, "finding_id": finding["finding_id"]})
        if len(self.calls) == self.interrupt_on_call:
            raise KeyboardInterrupt(f"the process was killed on dispatch {self.interrupt_on_call}")
        return self.inner(prompt=prompt, decision=decision, cwd=cwd, finding=finding, escalation=escalation)


class _BudgetWriter:
    """A ``FakeWriter`` whose dispatch is refused by the per-job budget on one finding (ADR 0015 §8)."""

    def __init__(self, inner: FakeWriter, *, exhaust_on: str | None) -> None:
        self.inner = inner
        self.exhaust_on = exhaust_on

    def __call__(self, *, prompt: str, decision: Any, cwd: Path, finding: dict[str, Any],
                 escalation: bool = False) -> Any:
        if finding["finding_id"] == self.exhaust_on:
            raise budget.BudgetExhausted(
                'the repair budget for pool "Gemini Models" is exhausted: 1 requests used against 1 requests',
                command='raise [budget.repair."Gemini Models"] max_requests in config.toml',
            )
        return self.inner(prompt=prompt, decision=decision, cwd=cwd, finding=finding, escalation=escalation)


def _install_repair_factory(
    monkeypatch: pytest.MonkeyPatch,
    db: Path,
    tmp_path: Path,
    *,
    writer: Any,
    tests: FakeTests,
) -> None:
    """Make the ``execution`` kind build a repair worker with the fakes instead of the real dispatch."""

    def factory(session: dict[str, Any]) -> RepairWorker:
        return RepairWorker(
            db,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            settings=RepairSettings(),
            dispatch=writer,
            run_tests=tests,
            clock=lambda: 0.0,
            review_fn=_approving_review,
            checkpoints_root=tmp_path / "checkpoints",
        )

    monkeypatch.setattr(execution_kind, "_repair_factory", lambda *args, **kwargs: factory)


def _enqueue(db: Path, tmp_path: Path, token: str) -> dict[str, Any]:
    """Enqueue the ``execution`` job for the approval, without starting an Engine."""
    return execution_kind.enqueue_execution_job(
        db,
        tmp_path,
        project_key=PROJECT,
        run_id=RUN,
        approval_id=_approval_id(db, token),
        ensure=lambda *args, **kwargs: None,
    )


def _run_handler(
    db: Path, app_home: Path, job_id: str, *, owner: str = "test-engine", now: Any = None
) -> dict[str, Any]:
    """Claim the job and run its handler the way the ``_job`` child does, writing the outcome on the row."""
    claimed = jobs.claim(db, owner, kinds=[execution_kind.EXECUTION_KIND], now=now)
    assert claimed is not None and str(claimed["job_id"]) == job_id
    attempt = int(claimed["attempts"] or 0)
    ctx = kinds.JobContext(
        job=claimed,
        db_path=db,
        app_home=app_home,
        owner=owner,
        set_step=lambda step: jobs.set_step(db, job_id, step, expected_attempt=attempt),
        is_cancel_requested=lambda: False,
        sleep=lambda seconds: None,
    )
    handler = kinds.get(execution_kind.EXECUTION_KIND)
    assert handler is not None
    result = handler.run(ctx)
    if result.outcome == kinds.OUTCOME_SUCCEEDED:
        jobs.complete(db, job_id, result.result, expected_attempt=attempt)
    elif result.outcome == kinds.OUTCOME_FAILED:
        jobs.fail(db, job_id, result.error or "", retry=result.retry, expected_attempt=attempt)
    elif result.outcome == kinds.OUTCOME_WAITING:
        jobs.wait(db, job_id, result.not_before, result.reason, expected_attempt=attempt)
    else:
        jobs.needs_attention(db, job_id, result.reason or "", result.command, expected_attempt=attempt)
    return {
        "outcome": result.outcome,
        "result": result.result,
        "reason": result.reason,
        "command": result.command,
        "job": jobs.get_job(db, job_id),
    }


def _payload(db: Path, job_id: str) -> dict[str, Any]:
    job = jobs.get_job(db, job_id)
    assert job is not None
    return json.loads(str(job["payload_json"]))


def _interrupt(db: Path, job_id: str) -> None:
    """Simulate the Engine losing the job's process: the lease expires and the job goes back to ``QUEUED``."""
    later = jobs.utcnow() + timedelta(minutes=10)
    jobs.recover_expired(db, now=later, is_alive=lambda pid, start: False)
    with connect(db) as conn:
        # The requeue parks the job until the lease's own time; the test runs it now.
        conn.execute("UPDATE engine_jobs SET not_before=NULL WHERE job_id=?", (job_id,))
        conn.commit()
    assert str(jobs.get_job(db, job_id)["state"]) == jobs.QUEUED


def _set_heartbeat(db: Path, job_id: str, *, hours_ago: float) -> None:
    """Backdate both heartbeats the 24-hour window is measured from: the job's and the execution's."""
    when = jobs.utcnow() - timedelta(hours=hours_ago)
    payload = _payload(db, job_id)
    payload[execution_kind.LAST_HEARTBEAT_KEY] = jobs.stamp(when)
    jobs.update_payload(db, job_id, payload)
    exec_id = str(payload.get(execution_kind.EXEC_ID_KEY) or "").strip()
    if exec_id:
        with connect(db) as conn:
            conn.execute(
                "UPDATE execution_runs SET heartbeat_at=? WHERE exec_id=?",
                (when.strftime("%Y-%m-%d %H:%M:%S"), exec_id),
            )
            conn.commit()


def _interrupted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, str, str, Path, _InterruptingWriter]:
    """An execution interrupted during its second finding, with its job requeued: (db, job_id, exec_id, repo, writer)."""
    findings = [_finding("F-1", "calculator.py"), _formatter_finding(), _third_finding()]
    db, token, repo, _head = _prepare(tmp_path, findings)
    job = _enqueue(db, tmp_path, token)
    writer = _InterruptingWriter(FakeWriter([{"edit": _fix_calculator}]), interrupt_on_call=2)
    _install_repair_factory(monkeypatch, db, tmp_path, writer=writer, tests=FakeTests([_passed()] * 20))
    with pytest.raises(KeyboardInterrupt):
        _run_handler(db, tmp_path, job["job_id"])
    exec_id = str(_payload(db, job["job_id"])["exec_id"])
    _interrupt(db, job["job_id"])
    return db, str(job["job_id"]), exec_id, repo, writer


class _Tty:
    """A stand-in for a terminal: ``isatty()`` is true and ``readline()`` answers from a script."""

    def __init__(self, answers: list[str]) -> None:
        self.answers = list(answers)
        self.written = ""

    def isatty(self) -> bool:
        return True

    def readline(self) -> str:
        return (self.answers.pop(0) if self.answers else "") + "\n"

    def write(self, text: str) -> int:
        self.written += text
        return len(text)

    def flush(self) -> None:
        return None


def _cli_env(monkeypatch: pytest.MonkeyPatch, db: Path, app_home: Path) -> None:
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", app_home)
    monkeypatch.setattr(cli, "JSONL_PATH", app_home / "logs" / "audit-events.jsonl")


def _tty(monkeypatch: pytest.MonkeyPatch, answers: list[str]) -> _Tty:
    terminal = _Tty(answers)
    monkeypatch.setattr(sys, "stdin", terminal)
    monkeypatch.setattr(sys, "stdout", terminal)
    return terminal


# --- migration 30 -----------------------------------------------------------------------------------------------------

def test_migration_30_adds_the_columns_and_the_unique_index(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert SCHEMA_VERSION >= 30
    with connect(db) as conn:
        exec_columns = {row["name"] for row in conn.execute("PRAGMA table_info(execution_runs)")}
        fexec_columns = {row["name"] for row in conn.execute("PRAGMA table_info(finding_executions)")}
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(execution_runs)")}
    assert "engine_job_id" in exec_columns
    assert "repro_pending_json" in fexec_columns
    assert "ux_active_execution_per_project" in indexes


def test_migration_30_is_idempotent(tmp_path: Path) -> None:
    db = _db(tmp_path)
    out = initialize(db, backup=False)
    assert out["applied"] == []
    assert schema_version(db) == SCHEMA_VERSION


def test_the_unique_index_refuses_a_second_active_execution(tmp_path: Path) -> None:
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_runs(
                   exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash
               ) VALUES('EXEC-A', ?, ?, ?, 'RUNNING', 'abc', 'tree')""",
            (PROJECT, RUN, approval_id),
        )
        conn.commit()
    with pytest.raises(sqlite3.IntegrityError):
        with connect(db) as conn:
            conn.execute(
                """INSERT INTO execution_runs(
                       exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash
                   ) VALUES('EXEC-B', ?, ?, ?, 'VERIFYING', 'abc', 'tree')""",
                (PROJECT, RUN, approval_id),
            )
            conn.commit()
    # A finished execution does not hold the project: the index covers the three active statuses only.
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET status='COMPLETED' WHERE exec_id='EXEC-A'")
        conn.execute(
            """INSERT INTO execution_runs(
                   exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash
               ) VALUES('EXEC-C', ?, ?, ?, 'RUNNING', 'abc', 'tree')""",
            (PROJECT, RUN, approval_id),
        )
        conn.commit()


def test_migration_30_resolves_two_active_executions_of_one_project(tmp_path: Path) -> None:
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        conn.execute("DROP INDEX IF EXISTS ux_active_execution_per_project")
        for exec_id, started in (("EXEC-OLD", "2026-01-01 00:00:00"), ("EXEC-NEW", "2026-01-02 00:00:00")):
            conn.execute(
                """INSERT INTO execution_runs(
                       exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash,
                       started_at
                   ) VALUES(?, ?, ?, ?, 'RUNNING', 'abc', 'tree', ?)""",
                (exec_id, PROJECT, RUN, approval_id, started),
            )
        conn.execute("PRAGMA user_version = 29")
        conn.commit()
    assert schema_version(db) == 29

    out = initialize(db, backup=False)

    assert [migration["version"] for migration in out["applied"]] == list(range(30, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        statuses = {
            row["exec_id"]: row["status"]
            for row in conn.execute("SELECT exec_id, status FROM execution_runs")
        }
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(execution_runs)")}
        events = [
            row["details"]
            for row in conn.execute("SELECT details FROM audit_events WHERE event_type='EXECUTION_LOCK_RECOVERED'")
        ]
    assert statuses == {"EXEC-OLD": "RUNNING", "EXEC-NEW": "STALE"}
    assert "ux_active_execution_per_project" in indexes
    assert any("MIGRATION_30_SECOND_ACTIVE_EXECUTION" in str(details) for details in events)


def test_migration_30_records_the_worktree_of_a_closed_execution(tmp_path: Path) -> None:
    """A migration never runs git, so the closed execution's worktree is named in its event (ADR 0015 §3)."""
    db, token, repo, head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    worktree = tmp_path / "worktrees" / PROJECT / "EXEC-NEW"
    worktree.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "-C", str(repo), "worktree", "add", "--detach", str(worktree), head],
        check=True,
        capture_output=True,
    )
    with connect(db) as conn:
        conn.execute("DROP INDEX IF EXISTS ux_active_execution_per_project")
        for exec_id, started, path in (
            ("EXEC-OLD", "2026-01-01 00:00:00", None),
            ("EXEC-NEW", "2026-01-02 00:00:00", str(worktree)),
        ):
            conn.execute(
                """INSERT INTO execution_runs(
                       exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash,
                       worktree_path, started_at
                   ) VALUES(?, ?, ?, ?, 'RUNNING', ?, 'tree', ?, ?)""",
                (exec_id, PROJECT, RUN, approval_id, head, path, started),
            )
        conn.execute("PRAGMA user_version = 29")
        conn.commit()

    initialize(db, backup=False)

    details = json.loads(
        _one(db, "SELECT details FROM audit_events WHERE event_type='EXECUTION_LOCK_RECOVERED'")["details"]
    )
    assert details["exec_id"] == "EXEC-NEW"
    assert details["worktree_path"] == str(worktree)
    assert worktree.is_dir()

    # The stale pass reads that marker and discards the worktree it names.
    recover_stale_runs(db)

    assert not worktree.exists()


def test_migration_30_drops_the_unused_execution_leases_table(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "execution_leases" not in tables


def test_migration_30_drops_execution_leases_from_an_old_database(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute("CREATE TABLE execution_leases (lease_id TEXT PRIMARY KEY, exec_id TEXT)")
        conn.execute("PRAGMA user_version = 29")
        conn.commit()

    initialize(db, backup=False)

    with connect(db) as conn:
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "execution_leases" not in tables


def test_migration_30_rolls_back_on_a_fault(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute("DROP INDEX IF EXISTS ux_active_execution_per_project")
        conn.execute("PRAGMA user_version = 29")
        conn.commit()

    def fail(_conn: Any, stage: str) -> None:
        if stage == "before_commit":
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        initialize(db, _migration_fault_hook=fail, backup=False)

    assert schema_version(db) == 29
    with connect(db) as conn:
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(execution_runs)")}
    assert "ux_active_execution_per_project" not in indexes


# --- the first attempt ------------------------------------------------------------------------------------------------

def test_the_first_attempt_runs_the_execution_and_records_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    assert job["status"] == "STARTED" and job["job_id"]
    assert int(jobs.get_job(db, str(job["job_id"]))["max_attempts"]) == 5
    _install_repair_factory(
        monkeypatch, db, tmp_path, writer=FakeWriter([{"edit": _fix_calculator}]), tests=FakeTests([_passed()] * 4)
    )

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    exec_id = str(outcome["result"]["exec_id"])
    row = _one(db, "SELECT engine_job_id, status FROM execution_runs WHERE exec_id=?", exec_id)
    assert row["engine_job_id"] == job["job_id"]
    assert row["status"] == "COMPLETED"
    assert _payload(db, str(job["job_id"]))["exec_id"] == exec_id
    # The step names the finding the attempt reached, and the payload carries the job's own heartbeat.
    assert "F-1" in str(jobs.get_job(db, str(job["job_id"]))["step"])
    assert _payload(db, str(job["job_id"]))[execution_kind.LAST_HEARTBEAT_KEY]


def test_a_second_enqueue_of_the_same_project_is_deduplicated(tmp_path: Path) -> None:
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    first = _enqueue(db, tmp_path, token)
    second = _enqueue(db, tmp_path, token)
    assert second["status"] == "ALREADY_RUNNING"
    assert second["job_id"] == first["job_id"]
    assert len(jobs.list_jobs(db, kind=execution_kind.EXECUTION_KIND)) == 1


# --- resuming ---------------------------------------------------------------------------------------------------------

def test_a_resume_keeps_the_committed_finding_and_redoes_the_interrupted_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, job_id, exec_id, repo, writer = _interrupted(tmp_path, monkeypatch)
    with connect(db) as conn:
        statuses = {
            row["finding_id"]: row["status"]
            for row in conn.execute("SELECT finding_id, status FROM finding_executions WHERE exec_id=?", (exec_id,))
        }
    assert statuses == {"F-1": "VERIFIED", "F-2": "IN_PROGRESS", "F-3": "PENDING"}

    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]
    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    assert outcome["result"]["verified_finding_ids"] == ["F-1", "F-2", "F-3"]
    with connect(db) as conn:
        statuses = {
            row["finding_id"]: row["status"]
            for row in conn.execute("SELECT finding_id, status FROM finding_executions WHERE exec_id=?", (exec_id,))
        }
    assert statuses == {"F-1": "VERIFIED", "F-2": "VERIFIED", "F-3": "VERIFIED"}
    # One review branch carries all three fixes, and the user's working tree is untouched.
    branch = outcome["result"]["review_branch"]
    assert branch and branch.startswith("audit-fix/")
    for rel, marker in (("calculator.py", "divisor cannot be zero"), ("formatter.py", "name.strip()"),
                        ("third.py", "# tripled")):
        shown = subprocess.run(
            ["git", "-C", str(repo), "show", f"{branch}:{rel}"], check=True, capture_output=True, text=True
        ).stdout
        assert marker in shown
    assert "divisor cannot be zero" not in (repo / "calculator.py").read_text(encoding="utf-8")


def test_the_approval_is_not_consumed_twice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]

    _run_handler(db, tmp_path, job_id)

    with connect(db) as conn:
        approvals = conn.execute("SELECT approval_id, status FROM execution_approvals").fetchall()
    assert len(approvals) == 1
    assert approvals[0]["status"] == "CONSUMED"
    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "COMPLETED"


def test_a_resume_of_an_execution_that_is_not_active_is_refused(tmp_path: Path) -> None:
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    session = start_isolated_execution(
        db, project_key=PROJECT, approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1
    )
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET status='COMPLETED' WHERE exec_id=?", (session["exec_id"],))
        conn.commit()
    with pytest.raises(RuntimeError, match="not PREFLIGHT, RUNNING or VERIFYING"):
        resume_isolated_execution(db, exec_id=str(session["exec_id"]))


# --- the 24-hour window -----------------------------------------------------------------------------------------------

def test_within_the_window_the_job_resumes_on_its_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=1)
    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["exec_id"] == exec_id
    assert outcome["result"]["status"] == "COMPLETED"


def test_after_the_window_the_job_waits_for_the_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "24-hour window" in (outcome["reason"] or "")
    assert outcome["command"] == f"agimaestro approve --exec {exec_id}"
    assert str(outcome["job"]["state"]) == jobs.NEEDS_ATTENTION
    # The execution keeps its worktree and its state: nothing was rolled back or discarded.
    row = _one(db, "SELECT status, worktree_path FROM execution_runs WHERE exec_id=?", exec_id)
    assert row["status"] == "RUNNING"
    assert Path(row["worktree_path"]).is_dir()


def test_the_window_is_measured_from_the_later_heartbeat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repair attempt refreshes the execution's heartbeat, so the window starts from it (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET heartbeat_at=CURRENT_TIMESTAMP WHERE exec_id=?", (exec_id,))
        conn.commit()
    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"


def test_every_repair_attempt_refreshes_the_execution_heartbeat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repair attempt is a finding boundary of its own, so the window is measured from the last one."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    beats: list[str] = []
    real = executor._touch_execution_heartbeat

    def counting(db_path: Path, exec_id: str) -> None:
        beats.append(exec_id)
        real(db_path, exec_id)

    monkeypatch.setattr(executor, "_touch_execution_heartbeat", counting)

    def remediation(worktree: Path, finding: dict[str, Any], attempt: int) -> None:
        _fix_calculator(worktree)

    def happy(worktree: Path, finding: dict[str, Any], attempt: int) -> tuple[bool, str]:
        return attempt >= 1, "the fix is only right on the second attempt"

    result = execute_approved_findings(
        db,
        project_key=PROJECT,
        approval_token=token,
        remediation_fn=remediation,
        happy_test_fn=happy,
        adversarial_test_fn=lambda *args: (True, "adversarial ok"),
        integration_test_fn=lambda worktree: (True, "integration green"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )

    assert result["status"] == "COMPLETED"
    # One at the finding boundary, then one at each of the two attempts the loop ran.
    assert len(beats) == 3


# --- a refused approval -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("state", ["expired", "revoked", "missing"])
def test_a_fresh_start_with_a_refused_approval_fails_without_a_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """An approval the fresh start cannot use fails the job, and the reason says what to do (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    with connect(db) as conn:
        if state == "expired":
            conn.execute(
                "UPDATE execution_approvals SET expires_at=? WHERE approval_token=?",
                ((jobs.utcnow() - timedelta(hours=1)).isoformat(), token),
            )
        elif state == "revoked":
            conn.execute("UPDATE execution_approvals SET status='REVOKED' WHERE approval_token=?", (token,))
        else:
            conn.execute("DELETE FROM execution_approvals WHERE approval_token=?", (token,))
        conn.commit()

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["state"]) == jobs.FAILED
    error = str(outcome["job"]["error"])
    assert f"agimaestro approve --project {PROJECT}" in error
    assert f"agimaestro execute-approved --project {PROJECT} --background" in error
    # It never retried, and no worktree was created.
    assert int(outcome["job"]["attempts"]) == 1
    assert _one(db, "SELECT COUNT(*) AS n FROM execution_runs")["n"] == 0
    # A failed job frees the project's dedupe key, so a new start is never blocked by it.
    again = execution_kind.enqueue_execution_job(
        db, tmp_path, project_key=PROJECT, run_id=RUN, approval_id="APPR-NEW", ensure=lambda *args, **kwargs: None
    )
    assert again["status"] == "STARTED"
    assert again["job_id"] != job["job_id"]


def test_a_fresh_start_from_a_resume_approval_fails_without_a_retry(tmp_path: Path) -> None:
    """``ApprovalRefused`` from ``start_isolated_execution`` is the same non-retry failure (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    with connect(db) as conn:
        conn.execute("UPDATE execution_approvals SET execution_id='EXEC-OTHER' WHERE approval_token=?", (token,))
        conn.commit()

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["state"]) == jobs.FAILED
    error = str(outcome["job"]["error"])
    assert "approve --exec EXEC-OTHER" in error
    assert f"agimaestro approve --project {PROJECT}" in error
    assert f"agimaestro execute-approved --project {PROJECT} --background" in error
    assert int(outcome["job"]["attempts"]) == 1
    assert _one(db, "SELECT COUNT(*) AS n FROM execution_runs")["n"] == 0


@pytest.mark.parametrize("status", ["REVOKED", "CONSUMED"])
def test_start_isolated_execution_names_a_refused_approval(tmp_path: Path, status: str) -> None:
    """The four refusals share one exception type, so the job can tell them from a failure (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    with connect(db) as conn:
        conn.execute("UPDATE execution_approvals SET status=? WHERE approval_token=?", (status, token))
        conn.commit()

    with pytest.raises(ApprovalRefused, match="not active"):
        start_isolated_execution(
            db, project_key=PROJECT, approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1
        )


def test_approve_exec_requeues_the_job_and_authorizes_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    assert _run_handler(db, tmp_path, job_id)["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION

    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"approve exec {exec_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "approve", "--exec", exec_id, "--json"])
    cli.main()

    assert str(jobs.get_job(db, job_id)["state"]) == jobs.QUEUED
    approval = _one(
        db,
        "SELECT approval_id, status, execution_id, approved_finding_ids FROM execution_approvals "
        "WHERE execution_id=?",
        exec_id,
    )
    assert approval["status"] == "AUTHORIZED"
    # It never widens the set of findings: only the ones the execution still has to do.
    assert json.loads(approval["approved_finding_ids"]) == ["F-2", "F-3"]

    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]
    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    assert _one(db, "SELECT status FROM execution_approvals WHERE execution_id=?",
                exec_id)["status"] == "CONSUMED"


def test_approve_exec_enqueues_the_job_that_resumes_the_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no active job holding the execution, `approve --exec` enqueues the one that resumes it (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    # The execution is past its window, and the Engine lost the job for good: nothing holds it any more.
    _set_heartbeat(db, job_id, hours_ago=25)
    jobs.fail(db, job_id, "the Engine lost it", retry=False)
    ensured: list[Path] = []
    monkeypatch.setattr(
        "agi_maestro.engine.runner.ensure_engine",
        lambda home, **kwargs: ensured.append(home) or {"pid": 1, "started": True},
    )
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"approve exec {exec_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "approve", "--exec", exec_id, "--json"])

    cli.main()

    rows = jobs.list_jobs(db, kind=execution_kind.EXECUTION_KIND)
    assert len(rows) == 2
    new_job = next(row for row in rows if str(row["job_id"]) != job_id)
    payload = json.loads(str(new_job["payload_json"]))
    approval = _one(
        db,
        "SELECT approval_id, status, approved_finding_ids FROM execution_approvals WHERE execution_id=?",
        exec_id,
    )
    # The payload carries this execution and the new approval, so the handler resumes instead of starting another.
    assert payload[execution_kind.EXEC_ID_KEY] == exec_id
    assert payload["approval_id"] == approval["approval_id"]
    assert approval["status"] == "AUTHORIZED"
    assert json.loads(approval["approved_finding_ids"]) == ["F-2", "F-3"]
    assert str(new_job["state"]) == jobs.QUEUED
    assert ensured == [tmp_path]

    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]
    outcome = _run_handler(db, tmp_path, str(new_job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["exec_id"] == exec_id
    assert outcome["result"]["status"] == "COMPLETED"
    assert _one(db, "SELECT status FROM execution_approvals WHERE execution_id=?",
                exec_id)["status"] == "CONSUMED"


def test_approve_exec_refuses_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, _job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _cli_env(monkeypatch, db, tmp_path)
    monkeypatch.setattr(sys, "argv", ["agimaestro", "approve", "--exec", exec_id, "--json"])

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3
    assert _one(db, "SELECT COUNT(*) AS n FROM execution_approvals WHERE execution_id=?", exec_id)["n"] == 0


def test_approve_exec_refuses_under_the_advisor_role(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, _job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"approve exec {exec_id}"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(sys, "argv", ["agimaestro", "approve", "--exec", exec_id, "--json"])

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN
    assert _one(db, "SELECT COUNT(*) AS n FROM execution_approvals WHERE execution_id=?", exec_id)["n"] == 0


# --- the pinned repro -------------------------------------------------------------------------------------------------

def test_an_interrupted_repro_is_redone_on_resume(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A finding interrupted after its repro phase goes back to before the repro, and the phase runs again: the loop
    never starts from a test no one verified (ADR 0015 §3)."""
    finding = _e3_finding()
    db, token, repo, _head = _prepare(tmp_path, [finding])
    _configure_project(db, test_command=PYTEST_COMMAND)
    _set_run_profile(db, "pre-release")
    # Red twice for the first repro, red twice again for the redone one, then green twice for the fix.
    container = FakeContainerPytest(
        [(1, RED_JUNIT), (1, RED_JUNIT), (1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)]
    )
    _fake_container(monkeypatch, container)
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    job = _enqueue(db, tmp_path, token)
    writer = _InterruptingWriter(FakeWriter([{"edit": _write_repro}]), interrupt_on_call=2)
    _install_repair_factory(monkeypatch, db, tmp_path, writer=writer, tests=FakeTests([_passed()] * 10))

    with pytest.raises(KeyboardInterrupt):
        _run_handler(db, tmp_path, str(job["job_id"]))

    exec_id = str(_payload(db, str(job["job_id"]))["exec_id"])
    pending = json.loads(
        _one(db, "SELECT repro_pending_json FROM finding_executions WHERE exec_id=?", exec_id)["repro_pending_json"]
    )
    pinned = hashlib.sha256(REPRO_TEST.encode("utf-8")).hexdigest()
    assert pending["path"] == REPRO_REL and pending["hash"] == pinned
    # The checkpoint from before the repro is kept apart from the one the fix cycle starts from (it holds no repro):
    # it is what the resume rolls back to (ADR 0015 §3).
    kept = _one(
        db, "SELECT repro_base_checkpoint, checkpoint_path FROM finding_executions WHERE exec_id=?", exec_id
    )
    assert kept["repro_base_checkpoint"] and kept["repro_base_checkpoint"] != kept["checkpoint_path"]
    base_manifest = Path(kept["repro_base_checkpoint"]).read_text(encoding="utf-8")
    assert REPRO_REL not in base_manifest and REPRO_REL in Path(kept["checkpoint_path"]).read_text(encoding="utf-8")
    # The finding is not E3 yet: it becomes E3 only after the fix commit (ADR 0014 §3).
    assert _one(db, "SELECT evidence_class FROM findings WHERE finding_id=?", finding["finding_id"])["evidence_class"] != "E3"

    _interrupt(db, str(job["job_id"]))
    # The resumed attempt writes the repro again, then the fix.
    writer.inner.script = [{"edit": _write_repro}, {"edit": _fix_calculator}]
    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    # The repro phase ran again: the finding is E3 with the re-established (same) hash, and the record is gone.
    row = _one(db, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", finding["finding_id"])
    assert row["evidence_class"] == "E3"
    stored = json.loads(row["repro_json"])
    assert stored["path"] == REPRO_REL and stored["hash"] == pinned
    assert _one(db, "SELECT repro_pending_json FROM finding_executions WHERE exec_id=?", exec_id)[
        "repro_pending_json"
    ] is None
    # The delivered repro is the pinned one, byte for byte.
    branch = outcome["result"]["review_branch"]
    shown = subprocess.run(
        ["git", "-C", str(repo), "show", f"{branch}:{REPRO_REL}"], check=True, capture_output=True, text=True
    ).stdout
    assert shown == REPRO_TEST


def test_a_committed_finding_keeps_its_e3_evidence_on_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The commit is the verdict, and the repro pinned before it is the finding's E3 evidence (ADR 0014 §3)."""
    finding = _e3_finding()
    db, token, _repo, _head = _prepare(tmp_path, [finding])
    _configure_project(db, test_command=PYTEST_COMMAND)
    _set_run_profile(db, "pre-release")
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    _fake_container(monkeypatch, container)
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    job = _enqueue(db, tmp_path, token)
    writer = _InterruptingWriter(FakeWriter([{"edit": _write_repro}]), interrupt_on_call=2)
    _install_repair_factory(monkeypatch, db, tmp_path, writer=writer, tests=FakeTests([_passed()] * 10))

    with pytest.raises(KeyboardInterrupt):
        _run_handler(db, tmp_path, str(job["job_id"]))

    exec_id = str(_payload(db, str(job["job_id"]))["exec_id"])
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    pinned = hashlib.sha256(REPRO_TEST.encode("utf-8")).hexdigest()
    # The process died between the fix commit and the row's update: the fix is committed, the row still says
    # IN_PROGRESS, and the repro the phase pinned is still pending on the execution row.
    _fix_calculator(worktree)
    subprocess.run(["git", "-C", str(worktree), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(worktree), "-c", "user.name=Auditor Test", "-c", "user.email=test@example.com",
            "commit", "-q", "--no-verify", "-m",
            f"audit({finding['finding_id']}): the fix was committed before the crash",
        ],
        check=True,
        capture_output=True,
    )
    assert _one(db, "SELECT status FROM finding_executions WHERE exec_id=?", exec_id)["status"] == "IN_PROGRESS"
    assert _one(db, "SELECT repro_pending_json FROM finding_executions WHERE exec_id=?", exec_id)[
        "repro_pending_json"
    ]

    _interrupt(db, str(job["job_id"]))
    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    # The finding is E3 with the pinned repro, in the same format `_persist_e3` writes after a commit.
    row = _one(db, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", finding["finding_id"])
    assert row["evidence_class"] == "E3"
    stored = json.loads(row["repro_json"])
    assert stored["path"] == REPRO_REL and stored["hash"] == pinned
    assert stored["green"] == []
    # The pending record is gone, and the row is the verified one the commit made.
    assert _one(db, "SELECT repro_pending_json FROM finding_executions WHERE exec_id=?", exec_id)[
        "repro_pending_json"
    ] is None
    assert _one(db, "SELECT status FROM finding_executions WHERE exec_id=?", exec_id)["status"] == "VERIFIED"


def test_an_unreadable_pending_repro_is_cleared_on_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pending record that cannot be parsed is not evidence: it is cleared and the event says so."""
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    # The process died between F-2's fix commit and the row's update, and its pending repro is unreadable.
    _fix_formatter(worktree)
    subprocess.run(["git", "-C", str(worktree), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(worktree), "-c", "user.name=Auditor Test", "-c", "user.email=test@example.com",
            "commit", "-q", "--no-verify", "-m", "audit(F-2): the fix was committed before the crash",
        ],
        check=True,
        capture_output=True,
    )
    with connect(db) as conn:
        conn.execute(
            "UPDATE finding_executions SET repro_pending_json='not a record' WHERE exec_id=? AND finding_id='F-2'",
            (exec_id,),
        )
        conn.commit()

    _interrupt(db, job_id)
    writer.inner.script = [{"edit": _fix_third}]
    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    row = _one(db, "SELECT status, repro_pending_json FROM finding_executions WHERE exec_id=? AND finding_id='F-2'",
               exec_id)
    assert row["status"] == "VERIFIED" and row["repro_pending_json"] is None
    # It never became E3: an unreadable record is not a pinned repro.
    assert _one(db, "SELECT evidence_class FROM findings WHERE finding_id='F-2'")["evidence_class"] != "E3"
    details = json.loads(
        _one(db, "SELECT details FROM audit_events WHERE event_type='EXECUTION_FINDING_RESUMED'")["details"]
    )
    assert details["finding_id"] == "F-2" and details["repro_pending_unreadable"] is True


# --- a damaged worktree -----------------------------------------------------------------------------------------------

def test_a_missing_worktree_waits_for_the_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil

    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    shutil.rmtree(worktree)

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "no longer exists" in (outcome["reason"] or "")
    assert str(outcome["job"]["state"]) == jobs.NEEDS_ATTENTION
    # It never recreates the worktree silently.
    assert not worktree.exists()
    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "RUNNING"


def test_a_worktree_that_is_not_a_linked_worktree_waits_for_the_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    (worktree / ".git").unlink()
    (worktree / ".git").mkdir()

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "not a linked worktree" in (outcome["reason"] or "")


def test_resume_isolated_execution_raises_for_a_damaged_worktree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil

    db, _job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    shutil.rmtree(worktree)

    with pytest.raises(WorktreeUnavailable):
        resume_isolated_execution(db, exec_id=exec_id)


def test_a_worktree_reset_to_the_base_commit_waits_for_the_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reset worktree still passes the branch check, but the verified finding's commit is gone (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    row = _one(db, "SELECT worktree_path, base_commit FROM execution_runs WHERE exec_id=?", exec_id)
    worktree = Path(row["worktree_path"])
    subprocess.run(
        ["git", "-C", str(worktree), "reset", "--hard", str(row["base_commit"])], check=True, capture_output=True
    )

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "F-1" in (outcome["reason"] or "")
    assert str(outcome["job"]["state"]) == jobs.NEEDS_ATTENTION
    # It never recreates or resets the worktree: the user decides what happens to the lost commit.
    assert worktree.is_dir()
    head = subprocess.run(
        ["git", "-C", str(worktree), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    assert head == str(row["base_commit"])
    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "RUNNING"


def test_a_missing_checkpoint_with_uncommitted_edits_waits_for_the_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Half-applied edits with no checkpoint cannot be rolled back, so the resume refuses (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    row = _one(
        db,
        "SELECT checkpoint_path FROM finding_executions WHERE exec_id=? AND finding_id='F-2'",
        exec_id,
    )
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    Path(row["checkpoint_path"]).unlink()
    (worktree / "formatter.py").write_text(
        "def greet(name: str) -> str:\n    return 'half applied'\n", encoding="utf-8"
    )

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "cannot be rolled back" in (outcome["reason"] or "")
    assert str(outcome["job"]["state"]) == jobs.NEEDS_ATTENTION
    # Nothing was thrown away: the edits are still there for the user to look at.
    assert "half applied" in (worktree / "formatter.py").read_text(encoding="utf-8")


def test_a_missing_checkpoint_on_a_clean_worktree_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A clean worktree has nothing to roll back, so a resume without a checkpoint continues as before."""
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    row = _one(
        db,
        "SELECT checkpoint_path FROM finding_executions WHERE exec_id=? AND finding_id='F-2'",
        exec_id,
    )
    Path(row["checkpoint_path"]).unlink()
    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    assert outcome["result"]["verified_finding_ids"] == ["F-1", "F-2", "F-3"]


# --- the stale passes -------------------------------------------------------------------------------------------------

def test_recover_stale_runs_spares_an_engine_owned_execution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    with connect(db) as conn:
        conn.execute(
            "UPDATE execution_runs SET started_at=datetime('now','-7 hours'), heartbeat_at=datetime('now','-7 hours') "
            "WHERE exec_id=?",
            (exec_id,),
        )
        conn.commit()
    # The job is QUEUED (the interruption requeued it): it still holds the execution.
    assert str(jobs.get_job(db, job_id)["state"]) == jobs.QUEUED

    recover_stale_runs(db)

    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "RUNNING"
    assert worktree.is_dir()


def test_recover_stale_runs_still_recovers_an_execution_without_a_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    with connect(db) as conn:
        conn.execute(
            "UPDATE execution_runs SET started_at=datetime('now','-7 hours'), heartbeat_at=datetime('now','-7 hours') "
            "WHERE exec_id=?",
            (exec_id,),
        )
        conn.commit()
    # The job ended: nothing owns the execution any more, so the pass handles it as it always did.
    jobs.fail(db, job_id, "the Engine lost it", retry=False)

    recover_stale_runs(db)

    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "STALE"
    assert not worktree.exists()


def test_recover_stale_runs_spares_an_execution_whose_job_needs_attention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    with connect(db) as conn:
        conn.execute(
            "UPDATE execution_runs SET started_at=datetime('now','-7 hours'), heartbeat_at=datetime('now','-7 hours') "
            "WHERE exec_id=?",
            (exec_id,),
        )
        conn.commit()
    jobs.needs_attention(db, job_id, "the user has to raise a limit", "agimaestro jobs show " + job_id)

    recover_stale_runs(db)

    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "RUNNING"


# --- the budget -------------------------------------------------------------------------------------------------------

def test_a_budget_refusal_parks_the_job_and_jobs_resume_continues_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    findings = [_finding("F-1", "calculator.py"), _formatter_finding()]
    db, token, _repo, _head = _prepare(tmp_path, findings)
    job = _enqueue(db, tmp_path, token)
    writer = _BudgetWriter(FakeWriter([{"edit": _fix_calculator}]), exhaust_on="F-2")
    _install_repair_factory(monkeypatch, db, tmp_path, writer=writer, tests=FakeTests([_passed()] * 10))

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "budget" in (outcome["reason"] or "")
    assert '[budget.repair."Gemini Models"] max_requests' in (outcome["command"] or "")
    exec_id = str(_payload(db, str(job["job_id"]))["exec_id"])
    row = _one(db, "SELECT status, worktree_path FROM execution_runs WHERE exec_id=?", exec_id)
    assert row["status"] == "RUNNING"
    assert Path(row["worktree_path"]).is_dir()

    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"resume {job['job_id']}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "jobs", "resume", str(job["job_id"]), "--json"])
    cli.main()

    assert str(jobs.get_job(db, str(job["job_id"]))["state"]) == jobs.QUEUED
    # The user raised the budget limit before resuming, so F-2 is no longer refused.
    writer.exhaust_on = None
    writer.inner.script = [{"edit": _fix_formatter}]
    outcome = _run_handler(db, tmp_path, str(job["job_id"]))
    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"


# --- jobs resume ------------------------------------------------------------------------------------------------------

def test_jobs_resume_requeues_a_needs_attention_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, _exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    jobs.needs_attention(db, job_id, "the user has to answer", f"agimaestro jobs show {job_id}")
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"resume {job_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "jobs", "resume", job_id, "--json"])

    cli.main()

    job = jobs.get_job(db, job_id)
    assert str(job["state"]) == jobs.QUEUED
    assert job["error"] is None and job["result_json"] is None


def test_jobs_resume_refuses_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, _exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    jobs.needs_attention(db, job_id, "the user has to answer", f"agimaestro jobs show {job_id}")
    _cli_env(monkeypatch, db, tmp_path)
    monkeypatch.setattr(sys, "argv", ["agimaestro", "jobs", "resume", job_id, "--json"])

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN
    assert str(jobs.get_job(db, job_id)["state"]) == jobs.NEEDS_ATTENTION


def test_jobs_resume_refuses_under_the_advisor_role(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, _exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    jobs.needs_attention(db, job_id, "the user has to answer", f"agimaestro jobs show {job_id}")
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"resume {job_id}"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(sys, "argv", ["agimaestro", "jobs", "resume", job_id, "--json"])

    with pytest.raises(cli_exit.NeedsHuman):
        cli.main()

    assert str(jobs.get_job(db, job_id)["state"]) == jobs.NEEDS_ATTENTION


def test_jobs_resume_refuses_an_execution_past_its_window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    jobs.needs_attention(db, job_id, "the execution waits for the user", f"agimaestro jobs show {job_id}")
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"resume {job_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "jobs", "resume", job_id, "--json"])

    with pytest.raises(cli_exit.CliExit) as raised:
        cli.main()

    assert f"approve --exec {exec_id}" in str(raised.value)
    assert str(jobs.get_job(db, job_id)["state"]) == jobs.NEEDS_ATTENTION


def test_jobs_resume_requeues_an_execution_job_that_records_no_exec_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no ``exec_id`` there is nothing to resume, so the requeue is allowed (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    job_id = str(job["job_id"])
    assert _payload(db, job_id)[execution_kind.EXEC_ID_KEY] is None
    jobs.needs_attention(db, job_id, "the Engine lost it", f"agimaestro jobs show {job_id}")
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"resume {job_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "jobs", "resume", job_id, "--json"])

    cli.main()

    assert str(jobs.get_job(db, job_id)["state"]) == jobs.QUEUED
    # The handler's fresh start is idempotent: it starts the execution instead of trying to resume nothing.
    _install_repair_factory(
        monkeypatch, db, tmp_path, writer=FakeWriter([{"edit": _fix_calculator}]), tests=FakeTests([_passed()] * 4)
    )
    outcome = _run_handler(db, tmp_path, job_id)
    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    assert _payload(db, job_id)[execution_kind.EXEC_ID_KEY] == outcome["result"]["exec_id"]


def test_jobs_resume_refuses_a_job_that_is_not_waiting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, job_id, _exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"resume {job_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "jobs", "resume", job_id, "--json"])

    with pytest.raises(cli_exit.CliExit) as raised:
        cli.main()

    assert "not NEEDS_ATTENTION" in str(raised.value)


# --- the MCP tool -----------------------------------------------------------------------------------------------------

def test_the_mcp_tool_enqueues_the_execution_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro.mcp_server import AuditorMCPDispatcher

    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)
    monkeypatch.setattr(dispatcher, "engine_ensure", lambda *args, **kwargs: None, raising=False)

    answer = dispatcher.call_tool(
        "agimaestro_start_execution", {"project_key": PROJECT, "approval_id": _approval_id(db, token)}
    )

    assert answer["status"] == "STARTED"
    assert answer["job_id"] and answer["approval_id"] == _approval_id(db, token)
    assert answer["approval"]["mode"] == "human_terminal"
    job = jobs.get_job(db, str(answer["job_id"]))
    assert job is not None and str(job["kind"]) == execution_kind.EXECUTION_KIND
    # Nothing was started yet: the worktree is the job's first attempt's business.
    assert _one(db, "SELECT COUNT(*) AS n FROM execution_runs")["n"] == 0


def test_the_mcp_tool_starts_synchronously_in_chat_fix_mode(tmp_path: Path) -> None:
    from agi_maestro.mcp_server import AuditorMCPDispatcher
    from agi_maestro.project_settings import set_settings

    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    with connect(db) as conn:
        set_settings(conn, PROJECT, fix_mode="chat")
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)

    answer = dispatcher.call_tool(
        "agimaestro_start_execution", {"project_key": PROJECT, "approval_id": _approval_id(db, token)}
    )

    assert answer["exec_id"] and Path(answer["worktree_path"]).is_dir()
    assert answer["approved_finding_ids"] == ["F-1"]
    assert answer["approval"]["mode"] == "human_terminal"
    assert "job_id" not in answer
    assert jobs.list_jobs(db, kind=execution_kind.EXECUTION_KIND) == []


# --- the second review round: the queue, the window and the records ---------------------------------------------------

def _stale_execution(db: Path, repo: Path, head: str, *, exec_id: str, worktree: Path) -> None:
    """A ``STALE`` execution with a real worktree, as migration 30 leaves the one it closed (ADR 0015 §3)."""
    approval_id = str(_one(db, "SELECT approval_id FROM execution_approvals LIMIT 1")["approval_id"])
    worktree.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "-C", str(repo), "worktree", "add", "--detach", str(worktree), head],
        check=True,
        capture_output=True,
    )
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_runs(
                   exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash, worktree_path
               ) VALUES(?, ?, ?, ?, 'STALE', ?, 'tree', ?)""",
            (exec_id, PROJECT, RUN, approval_id, head, str(worktree)),
        )
        conn.commit()


def _migration_marker(db: Path, tmp_path: Path, exec_id: str, **extra: Any) -> None:
    """The ``EXECUTION_LOCK_RECOVERED`` event migration 30 records for the execution it closed."""
    with connect(db) as conn:
        record_event(
            conn,
            "EXECUTION_LOCK_RECOVERED",
            project_key=PROJECT,
            run_id=RUN,
            level="WARNING",
            details={
                "exec_id": exec_id,
                "previous_status": "RUNNING",
                "reason": MIGRATION_30_REASON,
                "worktree_path": "",
                **extra,
            },
            jsonl_path=tmp_path / "logs" / "audit-events.jsonl",
        )
        conn.commit()


def test_a_parked_fresh_start_job_still_deduplicates(tmp_path: Path) -> None:
    """The queue deduplicates exactly as before: a parked job holds its project's key (ADR 0015 §2)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    first = _enqueue(db, tmp_path, token)
    jobs.needs_attention(
        db, str(first["job_id"]), "the approval was refused", f"agimaestro approve --project {PROJECT}"
    )

    second = _enqueue(db, tmp_path, token)

    assert second["status"] == "ALREADY_RUNNING"
    assert second["job_id"] == first["job_id"]
    assert str(jobs.get_job(db, str(first["job_id"]))["state"]) == jobs.NEEDS_ATTENTION
    assert len(jobs.list_jobs(db, kind=execution_kind.EXECUTION_KIND)) == 1
    # Nothing cancels the parked job, and no replacement event is recorded.
    assert _one(db, "SELECT COUNT(*) AS n FROM audit_events WHERE event_type='EXECUTION_JOB_REPLACED'")["n"] == 0


def test_a_parked_resume_job_still_holds_the_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A job that carries an ``exec_id`` keeps the dedupe key: the user can still authorize its resume (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    jobs.needs_attention(db, job_id, "the execution waits for the user", f"agimaestro approve --exec {exec_id}")
    approval_id = str(_one(db, "SELECT approval_id FROM execution_runs WHERE exec_id=?", exec_id)["approval_id"])

    again = execution_kind.enqueue_execution_job(
        db,
        tmp_path,
        project_key=PROJECT,
        run_id=RUN,
        approval_id=approval_id,
        exec_id=exec_id,
        ensure=lambda *args, **kwargs: None,
    )

    assert again["status"] == "ALREADY_RUNNING"
    assert again["job_id"] == job_id
    assert str(jobs.get_job(db, job_id)["state"]) == jobs.NEEDS_ATTENTION


def test_the_resume_job_owns_the_execution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The job that resumes an execution records itself as its owner, so the stale passes spare it (ADR 0015 §2)."""
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    # The Engine lost the job for good: nothing owns the execution any more.
    jobs.fail(db, job_id, "the Engine lost it", retry=False)
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET engine_job_id=NULL WHERE exec_id=?", (exec_id,))
        conn.commit()
    approval_id = str(_one(db, "SELECT approval_id FROM execution_runs WHERE exec_id=?", exec_id)["approval_id"])

    enqueued = execution_kind.enqueue_execution_job(
        db,
        tmp_path,
        project_key=PROJECT,
        run_id=RUN,
        approval_id=approval_id,
        exec_id=exec_id,
        ensure=lambda *args, **kwargs: None,
    )

    assert enqueued["status"] == "STARTED"
    assert _one(db, "SELECT engine_job_id FROM execution_runs WHERE exec_id=?", exec_id)[
        "engine_job_id"
    ] == enqueued["job_id"]

    # The handler records it again at the start of its resume path, before anything else runs.
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET engine_job_id=NULL WHERE exec_id=?", (exec_id,))
        conn.commit()
    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]
    outcome = _run_handler(db, tmp_path, str(enqueued["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["exec_id"] == exec_id
    assert _one(db, "SELECT engine_job_id FROM execution_runs WHERE exec_id=?", exec_id)[
        "engine_job_id"
    ] == enqueued["job_id"]


def test_a_resume_approval_cannot_start_a_fresh_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``approve --exec`` authorizes one execution's rest, never a new execution (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    monkeypatch.setattr(
        "agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1, "started": True}
    )
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"approve exec {exec_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "approve", "--exec", exec_id, "--json"])
    cli.main()

    row = _one(
        db,
        "SELECT approval_token FROM execution_approvals WHERE execution_id=? AND status='AUTHORIZED'",
        exec_id,
    )
    with pytest.raises(ApprovalRefused, match="approve --exec"):
        start_isolated_execution(
            db,
            project_key=PROJECT,
            approval_token=str(row["approval_token"]),
            worktrees_root=tmp_path / "worktrees",
            min_free_mb=1,
        )
    # The terminal approval a fresh start picks never returns it either.
    with connect(db) as conn:
        assert pending_terminal_approval(conn, PROJECT, RUN) is None


def test_a_finished_resume_consumes_every_approval_of_the_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every ``AUTHORIZED`` approval bound to the execution is spent when the resume ends (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    monkeypatch.setattr(
        "agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1, "started": True}
    )
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"approve exec {exec_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "approve", "--exec", exec_id, "--json"])
    cli.main()
    # A second authorization for the same execution, recorded while the first one was in use.
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids,
                   base_commit, working_tree_hash, status, authorized_by, expires_at, execution_id
               ) VALUES('APPR-SECOND', ?, ?, 'agya_second', '[]', '', '', 'AUTHORIZED', 'user', ?, ?)""",
            (PROJECT, RUN, (jobs.utcnow() + timedelta(hours=1)).isoformat(), exec_id),
        )
        conn.commit()

    writer.inner.script = [{"edit": _fix_formatter}, {"edit": _fix_third}]
    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    with connect(db) as conn:
        statuses = [
            row["status"]
            for row in conn.execute("SELECT status FROM execution_approvals WHERE execution_id=?", (exec_id,))
        ]
    assert statuses == ["CONSUMED", "CONSUMED"]


def test_approve_exec_refuses_a_job_of_another_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The project's dedupe key is one execution at a time: ``approve --exec`` names the holder, never claims it."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    jobs.fail(db, job_id, "the Engine lost it", retry=False)
    other = jobs.enqueue(
        db,
        execution_kind.EXECUTION_KIND,
        project_key=PROJECT,
        payload={
            "project_key": PROJECT,
            "run_id": RUN,
            "approval_id": "APPR-OTHER",
            execution_kind.EXEC_ID_KEY: "EXEC-OTHER",
        },
        dedupe_key=f"execution:{PROJECT}",
        max_attempts=execution_kind.EXECUTION_MAX_ATTEMPTS,
    )
    jobs.needs_attention(
        db, str(other["job_id"]), "the user has to answer", f"agimaestro jobs show {other['job_id']}"
    )
    monkeypatch.setattr(
        "agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1, "started": True}
    )
    _cli_env(monkeypatch, db, tmp_path)
    _tty(monkeypatch, [f"approve exec {exec_id}"])
    monkeypatch.setattr(sys, "argv", ["agimaestro", "approve", "--exec", exec_id, "--json"])

    with pytest.raises(cli_exit.CliExit) as raised:
        cli.main()

    assert str(other["job_id"]) in str(raised.value)
    assert "jobs resume" in str(raised.value) and "jobs cancel" in str(raised.value)
    # The approval just recorded stays, and the other execution's job was not requeued.
    assert _one(db, "SELECT status FROM execution_approvals WHERE execution_id=?", exec_id)["status"] == "AUTHORIZED"
    assert str(jobs.get_job(db, str(other["job_id"]))["state"]) == jobs.NEEDS_ATTENTION


def test_a_headless_repair_refreshes_the_window_at_every_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The repair worker refreshes the same heartbeats at each cycle, not once per finding (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    beats: list[str] = []
    real = executor._touch_execution_heartbeat

    def counting(db_path: Path, exec_id: str) -> None:
        beats.append(exec_id)
        real(db_path, exec_id)

    monkeypatch.setattr(executor, "_touch_execution_heartbeat", counting)
    job = _enqueue(db, tmp_path, token)
    # The first cycle's dispatch fails, so the loop runs a second one before the finding is verified.
    writer = FakeWriter([{"ok": False}, {"edit": _fix_calculator}])
    _install_repair_factory(monkeypatch, db, tmp_path, writer=writer, tests=FakeTests([_passed()] * 6))

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    # One at the finding boundary, one at the executor's attempt, and one at each of the worker's two cycles.
    assert len(beats) == 4


def test_an_unreadable_worktree_state_waits_for_the_user(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A worktree whose ``git status`` fails may hold half-applied edits, so the resume refuses (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    row = _one(
        db,
        "SELECT checkpoint_path FROM finding_executions WHERE exec_id=? AND finding_id='F-2'",
        exec_id,
    )
    Path(row["checkpoint_path"]).unlink()
    real = executor._git

    def failing(cwd: Path, *args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        if args[:1] == ("status",):
            return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: index file corrupt")
        return real(cwd, *args, timeout=timeout)

    monkeypatch.setattr(executor, "_git", failing)

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "git status" in (outcome["reason"] or "")
    assert str(outcome["job"]["state"]) == jobs.NEEDS_ATTENTION
    # Nothing was thrown away: the worktree is still there for the user to look at.
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    assert worktree.is_dir()


def test_the_migration_cleanup_matches_the_event_exactly(tmp_path: Path) -> None:
    """The marker is the event's parsed reason and ``exec_id``, never a substring of another field (ADR 0015 §3)."""
    db, _token, repo, head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    worktree = tmp_path / "worktrees" / PROJECT / "EXEC-NEW"
    _stale_execution(db, repo, head, exec_id="EXEC-NEW", worktree=worktree)
    # The id appears only inside another field of the event: that is not the migration's marker.
    _migration_marker(db, tmp_path, "EXEC-OTHER", note="EXEC-NEW")

    recover_stale_runs(db)

    assert worktree.is_dir()

    _migration_marker(db, tmp_path, "EXEC-NEW")
    recover_stale_runs(db)

    assert not worktree.exists()


def test_the_migration_cleanup_spares_a_worktree_a_live_execution_uses(tmp_path: Path) -> None:
    """A worktree an execution that is not ``STALE`` still records is never discarded (ADR 0015 §3)."""
    db, _token, repo, head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    worktree = tmp_path / "worktrees" / PROJECT / "EXEC-NEW"
    _stale_execution(db, repo, head, exec_id="EXEC-NEW", worktree=worktree)
    _migration_marker(db, tmp_path, "EXEC-NEW")
    approval_id = str(_one(db, "SELECT approval_id FROM execution_approvals LIMIT 1")["approval_id"])
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_runs(
                   exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash, worktree_path
               ) VALUES('EXEC-LIVE', ?, ?, ?, 'RUNNING', ?, 'tree', ?)""",
            (PROJECT, RUN, approval_id, head, str(worktree)),
        )
        conn.commit()

    recover_stale_runs(db)

    assert worktree.is_dir()
    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id='EXEC-LIVE'")["status"] == "RUNNING"


def test_the_migration_cleanup_honours_the_project_filter(tmp_path: Path) -> None:
    """A pass for one project never discards another project's worktree (ADR 0015 §3)."""
    db, _token, repo, head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    worktree = tmp_path / "worktrees" / PROJECT / "EXEC-NEW"
    _stale_execution(db, repo, head, exec_id="EXEC-NEW", worktree=worktree)
    _migration_marker(db, tmp_path, "EXEC-NEW")

    recover_stale_runs(db, project_key="other")

    assert worktree.is_dir()

    recover_stale_runs(db, project_key=PROJECT)

    assert not worktree.exists()


def test_persist_e3_clears_the_pending_record_in_one_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The E3 evidence and the cleared pending record are written on one connection (ADR 0015 §3)."""
    finding = _e3_finding()
    db, token, _repo, _head = _prepare(tmp_path, [finding])
    session = start_isolated_execution(
        db, project_key=PROJECT, approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1
    )
    exec_id = str(session["exec_id"])
    with connect(db) as conn:
        conn.execute(
            "UPDATE finding_executions SET repro_pending_json=? WHERE exec_id=? AND finding_id=?",
            (json.dumps({"path": REPRO_REL, "hash": "abc"}), exec_id, finding["finding_id"]),
        )
        conn.commit()
    worker = RepairWorker(
        db,
        run_id=RUN,
        exec_id=exec_id,
        worktree=Path(str(session["worktree_path"])),
        settings=RepairSettings(),
        checkpoints_root=tmp_path / "checkpoints",
    )
    opened: list[Path] = []
    real = repair.connect

    def counting(path: Path) -> Any:
        opened.append(Path(path))
        return real(path)

    monkeypatch.setattr(repair, "connect", counting)

    worker._persist_e3(finding["finding_id"], {"path": REPRO_REL, "hash": "abc"}, [])

    assert len(opened) == 1
    row = _one(db, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", finding["finding_id"])
    assert row["evidence_class"] == "E3"
    assert json.loads(row["repro_json"])["path"] == REPRO_REL
    assert _one(
        db,
        "SELECT repro_pending_json FROM finding_executions WHERE exec_id=? AND finding_id=?",
        exec_id,
        finding["finding_id"],
    )["repro_pending_json"] is None


def test_pending_repro_requires_a_path_and_a_hash() -> None:
    """Only a record with a non-empty ``path`` and ``hash`` is a pinned repro (ADR 0015 §3)."""
    assert executor._pending_repro({"repro_pending_json": None}) == (None, False)
    assert executor._pending_repro({"repro_pending_json": "not a record"}) == (None, True)
    assert executor._pending_repro({"repro_pending_json": json.dumps(["a", "list"])}) == (None, True)
    assert executor._pending_repro({"repro_pending_json": json.dumps({"path": REPRO_REL})}) == (None, True)
    assert executor._pending_repro({"repro_pending_json": json.dumps({"path": "", "hash": "abc"})}) == (None, True)
    assert executor._pending_repro({"repro_pending_json": json.dumps({"path": REPRO_REL, "hash": " "})}) == (None, True)
    assert executor._pending_repro(
        {"repro_pending_json": json.dumps({"path": REPRO_REL, "hash": "abc"})}
    ) == ({"path": REPRO_REL, "hash": "abc"}, False)


def test_a_pending_repro_without_a_hash_is_unreadable_on_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pending record that does not carry the pinned path and hash is not evidence (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    # The process died between F-2's fix commit and the row's update, and its pending repro lost the hash.
    _fix_formatter(worktree)
    subprocess.run(["git", "-C", str(worktree), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        [
            "git", "-C", str(worktree), "-c", "user.name=Auditor Test", "-c", "user.email=test@example.com",
            "commit", "-q", "--no-verify", "-m", "audit(F-2): the fix was committed before the crash",
        ],
        check=True,
        capture_output=True,
    )
    with connect(db) as conn:
        conn.execute(
            "UPDATE finding_executions SET repro_pending_json=? WHERE exec_id=? AND finding_id='F-2'",
            (json.dumps({"path": REPRO_REL}), exec_id),
        )
        conn.commit()

    _interrupt(db, job_id)
    writer.inner.script = [{"edit": _fix_third}]
    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    row = _one(
        db,
        "SELECT status, repro_pending_json FROM finding_executions WHERE exec_id=? AND finding_id='F-2'",
        exec_id,
    )
    assert row["status"] == "VERIFIED" and row["repro_pending_json"] is None
    # It never became E3: a record without its hash is not a pinned repro.
    assert _one(db, "SELECT evidence_class FROM findings WHERE finding_id='F-2'")["evidence_class"] != "E3"
    details = json.loads(
        _one(db, "SELECT details FROM audit_events WHERE event_type='EXECUTION_FINDING_RESUMED'")["details"]
    )
    assert details["finding_id"] == "F-2" and details["repro_pending_unreadable"] is True


def test_the_lost_exec_id_recovery_respects_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recovered ``exec_id`` is authorized exactly as the ``exec_id`` branch authorizes it (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    # The process died between the execution's commit and the payload write: the payload lost the exec_id and the
    # heartbeat it had recorded, so the window is measured from the execution's own record.
    payload = _payload(db, job_id)
    payload.pop(execution_kind.EXEC_ID_KEY, None)
    payload.pop(execution_kind.LAST_HEARTBEAT_KEY, None)
    jobs.update_payload(db, job_id, payload)
    when = (jobs.utcnow() - timedelta(hours=25)).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET heartbeat_at=? WHERE exec_id=?", (when, exec_id))
        conn.commit()

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_NEEDS_ATTENTION
    assert "24-hour window" in (outcome["reason"] or "")
    assert outcome["command"] == f"agimaestro approve --exec {exec_id}"
    # The recovery recorded the exec_id and no heartbeat: the window is still measured from the interruption.
    recovered = _payload(db, job_id)
    assert recovered[execution_kind.EXEC_ID_KEY] == exec_id
    assert execution_kind.LAST_HEARTBEAT_KEY not in recovered

# --- the third review round: the fence, the heartbeats and the approvals ----------------------------------------------

@pytest.mark.parametrize("refused", [{"stale": True}, None])
def test_a_fenced_payload_write_stops_the_lost_exec_id_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refused: Any
) -> None:
    """A recovery whose fenced write was refused stops instead of resuming an execution it did not record."""
    db, job_id, _exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    payload = _payload(db, job_id)
    payload.pop(execution_kind.EXEC_ID_KEY, None)
    jobs.update_payload(db, job_id, payload)
    monkeypatch.setattr(execution_kind.jobs, "update_payload", lambda *args, **kwargs: refused)

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["state"]) == jobs.FAILED
    assert str(outcome["job"]["error"]) == "this attempt was superseded"
    # Nothing was recorded, so the attempt that holds the job is the one that decides what happens next.
    assert execution_kind.EXEC_ID_KEY not in _payload(db, job_id)


def test_a_fenced_start_write_stops_the_fresh_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An attempt that cannot record the execution it started stops instead of running it unrecorded."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    _install_repair_factory(
        monkeypatch, db, tmp_path, writer=FakeWriter([{"edit": _fix_calculator}]), tests=FakeTests([_passed()] * 4)
    )
    monkeypatch.setattr(execution_kind.jobs, "update_payload", lambda *args, **kwargs: {"stale": True})

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["state"]) == jobs.FAILED
    assert str(outcome["job"]["error"]) == "this attempt was superseded"
    assert not _payload(db, job["job_id"]).get(execution_kind.EXEC_ID_KEY)


def test_the_resume_claims_the_execution_only_after_the_fenced_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fenced attempt never records itself as the execution's owner (ADR 0015 §2, §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET engine_job_id=NULL WHERE exec_id=?", (exec_id,))
        conn.commit()
    monkeypatch.setattr(execution_kind.jobs, "update_payload", lambda *args, **kwargs: {"stale": True})

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["error"]) == "this attempt was superseded"
    assert _one(db, "SELECT engine_job_id FROM execution_runs WHERE exec_id=?", exec_id)["engine_job_id"] is None


def test_resume_authorization_checks_the_exec_id_it_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty payload never skips the window for an execution the caller names (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    payload = _payload(db, job_id)
    payload.pop(execution_kind.EXEC_ID_KEY, None)
    payload.pop(execution_kind.LAST_HEARTBEAT_KEY, None)
    jobs.update_payload(db, job_id, payload)
    when = (jobs.utcnow() - timedelta(hours=25)).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET heartbeat_at=? WHERE exec_id=?", (when, exec_id))
        conn.commit()
    job = jobs.get_job(db, job_id)

    # `jobs resume` passes no exec_id: the payload says the job never started an execution, so it is allowed.
    assert execution_kind.resume_authorization(db, job)[0] is True
    # The handler passes the one it resumes, and the window is checked.
    allowed, reason, _approval = execution_kind.resume_authorization(db, job, exec_id=exec_id)
    assert allowed is False
    assert "24-hour window" in reason


def test_authorize_execution_keeps_a_resume_approval(tmp_path: Path) -> None:
    """A new project approval never revokes the approval that authorizes a resume (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids,
                   base_commit, working_tree_hash, status, authorized_by, expires_at, execution_id
               ) VALUES('APPR-RESUME', ?, ?, 'agya_resume', '[]', '', '', 'AUTHORIZED', 'user', ?, 'EXEC-1')""",
            (PROJECT, RUN, (jobs.utcnow() + timedelta(hours=1)).isoformat()),
        )
        conn.commit()

    renewed = authorize_execution(
        db, project_key=PROJECT, run_id=RUN, confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION"
    )

    assert renewed["approval_id"] != "APPR-RESUME"
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_id='APPR-RESUME'")["status"] == "AUTHORIZED"
    # The older project approval is revoked, as before.
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_token=?", token)["status"] == "REVOKED"


@pytest.mark.parametrize("form", ["approval_id", "approval_token"])
def test_resolve_execution_approval_refuses_a_resume_approval(tmp_path: Path, form: str) -> None:
    """`approve --exec` records an approval that can never start a fresh execution (ADR 0015 §3)."""
    from agi_maestro.mcp_server import resolve_execution_approval

    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        conn.execute("UPDATE execution_approvals SET execution_id='EXEC-1' WHERE approval_id=?", (approval_id,))
        conn.commit()
    named = {form: approval_id if form == "approval_id" else token}

    with pytest.raises(RuntimeError, match="approve --exec EXEC-1"):
        resolve_execution_approval(db, tmp_path, PROJECT, **named)


def test_execute_approved_background_refuses_a_resume_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`execute-approved --background` shares the resolution, so it refuses the same approval (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        conn.execute("UPDATE execution_approvals SET execution_id='EXEC-1' WHERE approval_id=?", (approval_id,))
        conn.commit()
    _cli_env(monkeypatch, db, tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "agimaestro", "execute-approved", "--project", PROJECT,
            "--approval-id", approval_id, "--background", "--json",
        ],
    )

    with pytest.raises(RuntimeError, match="approve --exec EXEC-1"):
        cli.main()

    assert jobs.list_jobs(db, kind=execution_kind.EXECUTION_KIND) == []


def test_the_child_context_carries_the_attempt_it_was_started_for(tmp_path: Path) -> None:
    """The attempt the child was started for is what fences its writes (ADR 0015 §2, §4)."""
    from agi_maestro.engine import child

    db = _db(tmp_path)
    seen: list[Any] = []

    def handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
        seen.append(ctx.attempt)
        return kinds.succeeded({"attempt": ctx.attempt})

    kinds.register("attempt_probe", handler)
    try:
        job = jobs.enqueue(db, "attempt_probe")
        jobs.claim(db, "owner-1", lease_seconds=60)
        # The row is at attempt 1; the child was started for attempt 2, so its write is fenced by that attempt.
        result = child.run_job(db, job["job_id"], owner="owner-1", attempt=2, sleep=lambda seconds: None)
    finally:
        kinds.unregister("attempt_probe")

    assert seen == [2]
    assert result.get("stale") is True
    assert str(jobs.get_job(db, job["job_id"])["state"]) == jobs.RUNNING


def test_the_attempt_comes_from_the_context_when_it_is_set(tmp_path: Path) -> None:
    """`_attempt` reads the attempt the child was started for, and the row only as the fallback."""
    ctx = kinds.JobContext(job={"attempts": 1}, db_path=tmp_path, app_home=tmp_path, attempt=3)
    assert execution_kind._attempt(ctx) == 3
    fallback = kinds.JobContext(job={"attempts": 1}, db_path=tmp_path, app_home=tmp_path)
    assert execution_kind._attempt(fallback) == 1


def test_a_superseded_heartbeat_leaves_the_execution_heartbeat_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`on_progress` returning False means the attempt was fenced, so the execution's heartbeat is not written.

    The foreground path (no ``on_progress``) still touches it at every boundary, which
    ``test_every_repair_attempt_refreshes_the_execution_heartbeat`` covers.
    """
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    beats: list[str] = []
    real = executor._touch_execution_heartbeat

    def counting(db_path: Path, exec_id: str) -> None:
        beats.append(exec_id)
        real(db_path, exec_id)

    monkeypatch.setattr(executor, "_touch_execution_heartbeat", counting)

    result = execute_approved_findings(
        db,
        project_key=PROJECT,
        approval_token=token,
        remediation_fn=lambda worktree, finding, attempt: _fix_calculator(worktree),
        happy_test_fn=lambda *args: (True, "happy ok"),
        adversarial_test_fn=lambda *args: (True, "adversarial ok"),
        integration_test_fn=lambda worktree: (True, "integration green"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
        on_progress=lambda step: False,
    )

    assert result["status"] == "COMPLETED"
    assert beats == []


def test_a_failing_heartbeat_write_is_not_a_fence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A database error while recording the heartbeat is best effort, not a superseded attempt (ADR 0015 §3)."""
    db, job_id, _exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    ctx = kinds.JobContext(job={"job_id": job_id, "attempts": 1}, db_path=db, app_home=tmp_path, attempt=1)

    def locked(*args: Any, **kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(execution_kind.jobs, "update_payload", locked)
    assert execution_kind._heartbeat(ctx, "finding:F-1") is True

    # A real fence is reported as one, so the executor stops refreshing the execution's heartbeat.
    monkeypatch.setattr(execution_kind.jobs, "update_payload", lambda *args, **kwargs: {"stale": True})
    assert execution_kind._heartbeat(ctx, "finding:F-1") is False


def test_a_failing_progress_callback_does_not_stop_the_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A heartbeat that raises is best effort: the work goes on and the execution heartbeat is still written."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    beats: list[str] = []
    real = executor._touch_execution_heartbeat

    def counting(db_path: Path, exec_id: str) -> None:
        beats.append(exec_id)
        real(db_path, exec_id)

    def failing(step: str) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(executor, "_touch_execution_heartbeat", counting)

    result = execute_approved_findings(
        db,
        project_key=PROJECT,
        approval_token=token,
        remediation_fn=lambda worktree, finding, attempt: _fix_calculator(worktree),
        happy_test_fn=lambda *args: (True, "happy ok"),
        adversarial_test_fn=lambda *args: (True, "adversarial ok"),
        integration_test_fn=lambda worktree: (True, "integration green"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
        on_progress=failing,
    )

    assert result["status"] == "COMPLETED"
    assert beats


def test_a_failing_worker_callback_does_not_stop_the_repair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The repair worker's own heartbeat calls are best effort too (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    calls: list[str] = []

    def failing(step: str) -> None:
        calls.append(step)
        raise RuntimeError("the heartbeat failed")

    def factory(session: dict[str, Any]) -> RepairWorker:
        return RepairWorker(
            db,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            settings=RepairSettings(),
            dispatch=FakeWriter([{"edit": _fix_calculator}]),
            run_tests=FakeTests([_passed()] * 6),
            clock=lambda: 0.0,
            review_fn=_approving_review,
            checkpoints_root=tmp_path / "checkpoints",
            on_progress=failing,
        )

    result = execute_approved_findings(
        db,
        project_key=PROJECT,
        approval_token=token,
        remediation_factory=factory,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )

    assert result["status"] == "COMPLETED"
    assert calls  # the worker called the callback, and went on when it raised


@pytest.mark.parametrize("max_attempts, consumed", [(2, True), (5, False)])
def test_the_last_failed_attempt_consumes_the_resume_approvals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, max_attempts: int, consumed: bool
) -> None:
    """A retry the queue turns into ``FAILED`` ends the execution, so its approvals are spent (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids,
                   base_commit, working_tree_hash, status, authorized_by, expires_at, execution_id
               ) VALUES('APPR-RESUME', ?, ?, 'agya_resume', '[]', '', '', 'AUTHORIZED', 'user', ?, ?)""",
            (PROJECT, RUN, (jobs.utcnow() + timedelta(hours=1)).isoformat(), exec_id),
        )
        conn.execute("UPDATE engine_jobs SET max_attempts=? WHERE job_id=?", (max_attempts, job_id))
        conn.commit()

    def crashed(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the resume crashed")

    monkeypatch.setattr(executor, "resume_isolated_execution", crashed)

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    status = _one(db, "SELECT status FROM execution_approvals WHERE approval_id='APPR-RESUME'")["status"]
    assert status == ("CONSUMED" if consumed else "AUTHORIZED")


def test_a_worker_callback_is_chained_not_replaced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A repair worker that already has a callback keeps it, and the execution heartbeat is refreshed too."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    seen: list[str] = []
    beats: list[str] = []
    real = executor._touch_execution_heartbeat

    def counting(db_path: Path, exec_id: str) -> None:
        beats.append(exec_id)
        real(db_path, exec_id)

    def factory(session: dict[str, Any]) -> RepairWorker:
        return RepairWorker(
            db,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            settings=RepairSettings(),
            dispatch=FakeWriter([{"edit": _fix_calculator}]),
            run_tests=FakeTests([_passed()] * 6),
            clock=lambda: 0.0,
            review_fn=_approving_review,
            checkpoints_root=tmp_path / "checkpoints",
            on_progress=lambda step: seen.append(step),
        )

    monkeypatch.setattr(executor, "_touch_execution_heartbeat", counting)

    result = execute_approved_findings(
        db,
        project_key=PROJECT,
        approval_token=token,
        remediation_factory=factory,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )

    assert result["status"] == "COMPLETED"
    assert seen  # the worker's own callback still ran
    assert beats  # and the execution's heartbeat was refreshed as well


# --- the fourth review round: the ownership, the enqueue, the fence and the repro -------------------------------------

def test_start_isolated_execution_records_the_engine_job_in_its_transaction(tmp_path: Path) -> None:
    """The ownership is written by the transaction that consumes the approval and inserts the row (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])

    session = start_isolated_execution(
        db,
        project_key=PROJECT,
        approval_token=token,
        worktrees_root=tmp_path / "worktrees",
        min_free_mb=1,
        engine_job_id="JOB-1",
    )

    row = _one(db, "SELECT engine_job_id, status FROM execution_runs WHERE exec_id=?", session["exec_id"])
    assert row["engine_job_id"] == "JOB-1"
    assert row["status"] == "RUNNING"
    # The same transaction consumed the approval: the two writes cannot disagree.
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_token=?", token)["status"] == "CONSUMED"


def test_the_lost_exec_id_recovery_never_claims_another_jobs_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only an execution this job owns is recovered, so a foreground run is never resumed by a job (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    # A foreground execution of the same approval: it consumed the approval and owns the row itself.
    session = start_isolated_execution(
        db, project_key=PROJECT, approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1
    )
    assert _one(db, "SELECT engine_job_id FROM execution_runs WHERE exec_id=?", session["exec_id"])[
        "engine_job_id"
    ] is None

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["state"]) == jobs.FAILED
    assert "not AUTHORIZED" in str(outcome["job"]["error"])
    # Nothing was recorded: the job never claimed the foreground execution.
    assert not _payload(db, str(job["job_id"])).get(execution_kind.EXEC_ID_KEY)


@pytest.mark.parametrize("state", ["CONSUMED", "REVOKED", "EXPIRED"])
def test_execute_approved_background_refuses_an_approval_it_cannot_use(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """An enqueue path refuses a consumed, revoked or expired approval before queueing anything (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        if state == "EXPIRED":
            conn.execute(
                "UPDATE execution_approvals SET expires_at=? WHERE approval_id=?",
                ((jobs.utcnow() - timedelta(hours=1)).isoformat(), approval_id),
            )
        else:
            conn.execute("UPDATE execution_approvals SET status=? WHERE approval_id=?", (state, approval_id))
        conn.commit()
    _cli_env(monkeypatch, db, tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "agimaestro", "execute-approved", "--project", PROJECT,
            "--approval-id", approval_id, "--background", "--json",
        ],
    )

    with pytest.raises(RuntimeError, match="cannot start an execution"):
        cli.main()

    assert jobs.list_jobs(db, kind=execution_kind.EXECUTION_KIND) == []


def test_the_headless_mcp_tool_refuses_a_consumed_approval(tmp_path: Path) -> None:
    """The headless tool queues a job, so it refuses the approval the foreground path would refuse (ADR 0015 §3)."""
    from agi_maestro.mcp_server import AuditorMCPDispatcher

    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        conn.execute("UPDATE execution_approvals SET status='CONSUMED' WHERE approval_id=?", (approval_id,))
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)

    with pytest.raises(RuntimeError, match="not AUTHORIZED"):
        dispatcher.call_tool("agimaestro_start_execution", {"project_key": PROJECT, "approval_id": approval_id})

    assert jobs.list_jobs(db, kind=execution_kind.EXECUTION_KIND) == []


def test_the_chat_path_keeps_the_executors_own_approval_check(tmp_path: Path) -> None:
    """The chat path is unchanged: `start_isolated_execution` is what refuses the approval (ADR 0015 §3)."""
    from agi_maestro.mcp_server import AuditorMCPDispatcher
    from agi_maestro.project_settings import set_settings

    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        set_settings(conn, PROJECT, fix_mode="chat")
        conn.execute("UPDATE execution_approvals SET status='CONSUMED' WHERE approval_id=?", (approval_id,))
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)

    with pytest.raises(ApprovalRefused, match="not active"):
        dispatcher.call_tool("agimaestro_start_execution", {"project_key": PROJECT, "approval_id": approval_id})


def test_a_fenced_fresh_start_creates_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The fresh start proves it holds the job before it creates the worktree or consumes the approval."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    monkeypatch.setattr(execution_kind.jobs, "update_payload", lambda *args, **kwargs: {"stale": True})

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["error"]) == "this attempt was superseded"
    # Nothing was started: no execution, no worktree, and the approval is still the user's.
    assert _one(db, "SELECT COUNT(*) AS n FROM execution_runs")["n"] == 0
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_token=?", token)["status"] == "AUTHORIZED"
    assert not (tmp_path / "worktrees").exists()


def test_a_superseded_attempt_never_ends_the_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A superseded attempt did no work, so it never ends the execution or spends its authorization (ADR 0015 §3)."""
    ctx = kinds.JobContext(
        job={"attempts": 1, "max_attempts": 1}, db_path=tmp_path, app_home=tmp_path, attempt=1
    )
    assert execution_kind._ends_execution(
        kinds.failed(execution_kind.SUPERSEDED_REASON, retry=False), ctx
    ) is False
    # A real failure on the job's last attempt is still the end of the execution.
    assert execution_kind._ends_execution(kinds.failed("the resume crashed", retry=False), ctx) is True

    # And the handler's own superseded attempt leaves the resume approval unspent.
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    _set_heartbeat(db, job_id, hours_ago=25)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids,
                   base_commit, working_tree_hash, status, authorized_by, expires_at, execution_id
               ) VALUES('APPR-RESUME', ?, ?, 'agya_resume', '[]', '', '', 'AUTHORIZED', 'user', ?, ?)""",
            (PROJECT, RUN, (jobs.utcnow() + timedelta(hours=1)).isoformat(), exec_id),
        )
        conn.commit()
    monkeypatch.setattr(execution_kind.jobs, "update_payload", lambda *args, **kwargs: {"stale": True})

    outcome = _run_handler(db, tmp_path, job_id)

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["error"]) == "this attempt was superseded"
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_id='APPR-RESUME'")["status"] == "AUTHORIZED"


def test_a_failing_worker_callback_still_refreshes_the_execution_heartbeat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker's own callback is isolated: its failure never skips this execution's heartbeat (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    steps: list[str] = []

    def failing(step: str) -> None:
        raise RuntimeError("the worker's heartbeat failed")

    def factory(session: dict[str, Any]) -> RepairWorker:
        return RepairWorker(
            db,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=Path(str(session["worktree_path"])),
            settings=RepairSettings(),
            dispatch=FakeWriter([{"edit": _fix_calculator}]),
            run_tests=FakeTests([_passed()] * 6),
            clock=lambda: 0.0,
            review_fn=_approving_review,
            checkpoints_root=tmp_path / "checkpoints",
            on_progress=failing,
        )

    result = execute_approved_findings(
        db,
        project_key=PROJECT,
        approval_token=token,
        remediation_factory=factory,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
        on_progress=lambda step: steps.append(step),
    )

    assert result["status"] == "COMPLETED"
    # The worker's own callback raised, and the execution's heartbeat was still refreshed for its cycle.
    assert any(step.startswith("repair:") for step in steps)


def test_an_unreadable_execution_row_never_authorizes_a_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The window fails closed: an unreadable execution row is an error, never an authorized resume (ADR 0015 §3)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    job = jobs.get_job(db, job_id)
    real_connect = execution_kind.connect

    def unreadable(*args: Any, **kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(execution_kind, "connect", unreadable)

    with pytest.raises(sqlite3.Error):
        execution_kind.interrupted_at(db, job, exec_id=exec_id)
    with pytest.raises(sqlite3.Error):
        execution_kind.resume_authorization(db, job, exec_id=exec_id)

    # An execution row that was read and genuinely has no heartbeat, with none in the payload either, still allows
    # the resume: the job was interrupted before its first boundary, and the execution's own record is all there is.
    monkeypatch.setattr(execution_kind, "connect", real_connect)
    payload = _payload(db, job_id)
    payload.pop(execution_kind.LAST_HEARTBEAT_KEY, None)
    jobs.update_payload(db, job_id, payload)
    with connect(db) as conn:
        conn.execute("UPDATE execution_runs SET heartbeat_at=NULL WHERE exec_id=?", (exec_id,))
        conn.commit()

    allowed, reason, approval = execution_kind.resume_authorization(
        db, jobs.get_job(db, job_id), exec_id=exec_id
    )

    assert allowed is True and reason == "" and approval is None


def _interrupted_with_repro(
    tmp_path: Path, *, record_base: bool = True
) -> tuple[Path, str, Path, Path, Path]:
    """An execution whose F-1 was interrupted after its repro: ``(db, exec_id, worktree, base, post)``.

    The worktree is the real one the executor created. Before the repro: a file the finding never touched. Then the
    base checkpoint, the untracked repro and an edit to ``calculator.py``, and the post-repro checkpoint the row holds.
    """
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    session = start_isolated_execution(
        db, project_key=PROJECT, approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1
    )
    exec_id = str(session["exec_id"])
    worktree = Path(str(session["worktree_path"]))
    (worktree / "notes.txt").write_bytes(b"kept\n")
    (tmp_path / "calculator.orig").write_bytes((worktree / "calculator.py").read_bytes())
    base = Path(str(executor.create_finding_checkpoint(worktree, tmp_path / "checkpoints", exec_id, "F-1")["checkpoint_path"]))
    (worktree / REPRO_REL).parent.mkdir(parents=True, exist_ok=True)
    (worktree / REPRO_REL).write_bytes(REPRO_TEST.encode("utf-8"))
    (worktree / "calculator.py").write_bytes(b"# edited by the fix\n")
    post = Path(str(executor.create_finding_checkpoint(worktree, tmp_path / "checkpoints", exec_id, "F-1")["checkpoint_path"]))
    with connect(db) as conn:
        conn.execute(
            """UPDATE finding_executions
               SET status='IN_PROGRESS', checkpoint_path=?, repro_pending_json=?, repro_base_checkpoint=?
               WHERE exec_id=? AND finding_id='F-1'""",
            (
                str(post),
                json.dumps({"path": REPRO_REL, "hash": hashlib.sha256(REPRO_TEST.encode("utf-8")).hexdigest()}),
                str(base) if record_base else None,
                exec_id,
            ),
        )
        conn.commit()
    return db, exec_id, worktree, base, post


def _untouched(worktree: Path) -> None:
    assert (worktree / REPRO_REL).read_bytes() == REPRO_TEST.encode("utf-8")
    assert (worktree / "calculator.py").read_bytes() == b"# edited by the fix\n"


def test_a_resume_rolls_an_interrupted_repro_back_to_before_it(tmp_path: Path) -> None:
    """The finding goes back to its checkpoint from before the repro, and the record is cleared (ADR 0015 §3)."""
    db, exec_id, worktree, _base, _post = _interrupted_with_repro(tmp_path)

    executor._resume_session(db, exec_id=exec_id)

    assert not (worktree / REPRO_REL).exists()
    assert (worktree / "calculator.py").read_bytes() == (tmp_path / "calculator.orig").read_bytes()
    assert (worktree / "notes.txt").read_bytes() == b"kept\n"
    row = _one(
        db,
        "SELECT status, checkpoint_path, repro_pending_json, repro_base_checkpoint FROM finding_executions "
        "WHERE finding_id='F-1'",
    )
    assert row["status"] == "PENDING" and row["checkpoint_path"] is None
    assert row["repro_pending_json"] is None and row["repro_base_checkpoint"] is None


def test_a_resume_without_a_base_checkpoint_waits_for_the_user(tmp_path: Path) -> None:
    db, exec_id, worktree, _base, _post = _interrupted_with_repro(tmp_path, record_base=False)

    with pytest.raises(executor.WorktreeUnavailable, match="no checkpoint"):
        executor._resume_session(db, exec_id=exec_id)
    _untouched(worktree)


@pytest.mark.parametrize("damage", ["another_finding", "another_execution", "unreadable", "missing", "no_head"])
def test_a_resume_refuses_a_base_checkpoint_that_is_not_this_findings(tmp_path: Path, damage: str) -> None:
    """A checkpoint of another finding or execution, one that cannot be read, or one with no recorded HEAD."""
    db, exec_id, worktree, base, _post = _interrupted_with_repro(tmp_path)
    if damage == "unreadable":
        base.write_bytes(b"not json")
    elif damage == "missing":
        base.unlink()
    else:
        manifest = json.loads(base.read_text(encoding="utf-8"))
        key = {"another_finding": "finding_id", "another_execution": "exec_id", "no_head": "head_commit"}[damage]
        manifest[key] = "" if damage == "no_head" else "OTHER"
        base.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(executor.WorktreeUnavailable):
        executor._resume_session(db, exec_id=exec_id)
    _untouched(worktree)


@pytest.mark.parametrize("pinned", [True, False])
def test_a_resume_refuses_a_rollback_once_head_moved(tmp_path: Path, pinned: bool) -> None:
    """A commit since the checkpoint: the rollback would undo it in the working tree, so the job waits instead."""
    db, exec_id, worktree, _base, _post = _interrupted_with_repro(tmp_path)
    if not pinned:
        with connect(db) as conn:
            conn.execute("UPDATE finding_executions SET repro_pending_json=NULL, repro_base_checkpoint=NULL")
            conn.commit()
    (worktree / "other.py").write_bytes(b"x = 1\n")
    for args in (
        ["add", "--", "other.py"],
        ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "another finding"],
    ):
        subprocess.run(["git", "-C", str(worktree), *args], check=True, capture_output=True)

    with pytest.raises(executor.WorktreeUnavailable, match="HEAD"):
        executor._resume_session(db, exec_id=exec_id)
    assert (worktree / "other.py").read_bytes() == b"x = 1\n"
    _untouched(worktree)


def test_a_resume_refuses_a_worktree_that_is_no_longer_a_linked_worktree(tmp_path: Path) -> None:
    db, exec_id, worktree, _base, _post = _interrupted_with_repro(tmp_path)
    (worktree / ".git").unlink()

    with pytest.raises(executor.WorktreeUnavailable):
        executor._resume_session(db, exec_id=exec_id)
    _untouched(worktree)


def test_the_guarded_rollback_refuses_a_worktree_the_execution_did_not_record(tmp_path: Path) -> None:
    db, exec_id, _worktree, base, _post = _interrupted_with_repro(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "keep.txt").write_bytes(b"mine\n")

    with pytest.raises(executor.WorktreeUnavailable, match="not the one the execution recorded"):
        executor._guarded_finding_rollback(
            db, exec_id=exec_id, finding_id="F-1", worktree_path=elsewhere, checkpoint=base, what="a test"
        )
    assert (elsewhere / "keep.txt").read_bytes() == b"mine\n"


def test_the_resume_event_names_the_checkpoint_it_restored(tmp_path: Path) -> None:
    db, exec_id, _worktree, base, _post = _interrupted_with_repro(tmp_path)

    executor._resume_session(db, exec_id=exec_id)

    details = json.loads(
        _one(db, "SELECT details FROM audit_events WHERE event_type='EXECUTION_FINDING_RESUMED'")["details"]
    )
    assert details["checkpoint_path"] == str(base)
    assert details["rolled_back"] is True and details["repro_redone"] is True


def test_a_checkpoint_that_fails_its_integrity_check_waits_for_the_user(tmp_path: Path) -> None:
    """A rollback the checkpoint restore refuses is WorktreeUnavailable (the job waits), never a retried failure."""
    db, exec_id, worktree, base, _post = _interrupted_with_repro(tmp_path)
    manifest = json.loads(base.read_text(encoding="utf-8"))
    first = sorted(manifest["files"])[0]
    (base.parent / "files" / first).write_bytes(b"tampered\n")

    with pytest.raises(executor.WorktreeUnavailable, match="rollback failed"):
        executor._resume_session(db, exec_id=exec_id)


def test_the_guarded_rollback_refuses_a_linked_git_entry(tmp_path: Path) -> None:
    db, exec_id, worktree, base, _post = _interrupted_with_repro(tmp_path)
    original_git = (worktree / ".git").read_bytes()
    (worktree / ".git").unlink()
    target = tmp_path / "elsewhere.git"
    target.write_bytes(original_git)
    try:
        (worktree / ".git").symlink_to(target)
    except OSError:
        pytest.skip("symlinks cannot be created here")

    with pytest.raises(executor.WorktreeUnavailable):
        executor._guarded_finding_rollback(
            db, exec_id=exec_id, finding_id="F-1", worktree_path=worktree, checkpoint=base, what="a test"
        )
    _untouched(worktree)


@pytest.mark.parametrize("action", ["begin", "verify", "rollback"])
def test_the_mcp_step_refuses_a_finding_interrupted_after_a_headless_repro(tmp_path: Path, action: str) -> None:
    """Only the resume may roll such a finding back to before its repro; a chat step never starts from it."""
    from agi_maestro.executor import update_finding_execution_step

    db, exec_id, worktree, _base, _post = _interrupted_with_repro(tmp_path)

    with pytest.raises(RuntimeError, match="interrupted after a headless repro"):
        update_finding_execution_step(
            db, project_key=PROJECT, exec_id=exec_id, finding_id="F-1", action=action
        )
    _untouched(worktree)


def test_the_mcp_step_refuses_a_sibling_of_a_finding_interrupted_after_its_repro(tmp_path: Path) -> None:
    """The worktree is shared: a sibling finding's step would snapshot or commit the unverified repro."""
    from agi_maestro.executor import update_finding_execution_step

    db, token, _repo, _head = _prepare(
        tmp_path,
        [
            _finding("F-1", "calculator.py"),
            _finding(
                "F-2", "third.py", symbol="triple", line_start=1, line_end=2,
                evidence="return x * 3", recommendation="Name the multiplication",
            ),
        ],
    )
    session = start_isolated_execution(
        db, project_key=PROJECT, approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1
    )
    exec_id = str(session["exec_id"])
    with connect(db) as conn:
        conn.execute(
            "UPDATE finding_executions SET status='IN_PROGRESS', repro_pending_json=? WHERE exec_id=? AND finding_id='F-1'",
            (json.dumps({"path": REPRO_REL, "hash": "0" * 64}), exec_id),
        )
        conn.commit()

    with pytest.raises(RuntimeError, match="interrupted after a headless repro"):
        update_finding_execution_step(db, project_key=PROJECT, exec_id=exec_id, finding_id="F-2", action="begin")


def test_a_checkpoint_records_the_commit_the_worktree_stood_on(tmp_path: Path) -> None:
    _db, _exec_id, worktree, base, _post = _interrupted_with_repro(tmp_path)
    head = subprocess.run(
        ["git", "-C", str(worktree), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    assert json.loads(base.read_text(encoding="utf-8"))["head_commit"] == head


def test_a_checkpoint_outside_a_git_worktree_records_no_head(tmp_path: Path) -> None:
    folder = tmp_path / "plain"
    folder.mkdir()
    (folder / "a.txt").write_bytes(b"a\n")
    made = executor.create_finding_checkpoint(folder, tmp_path / "checkpoints", "EXEC-X", "F-X")
    assert json.loads(Path(str(made["checkpoint_path"])).read_text(encoding="utf-8"))["head_commit"] == ""


def test_a_skipped_finding_clears_its_repro_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """SKIPPED_RECONCILIATION clears the pending record and its base with the status."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])

    def on_started(session: dict[str, Any]) -> None:
        with connect(db) as conn:
            conn.execute(
                """UPDATE finding_executions SET repro_pending_json=?, repro_base_checkpoint='x'
                   WHERE exec_id=? AND finding_id='F-1'""",
                (json.dumps({"path": REPRO_REL, "hash": "0" * 64}), session["exec_id"]),
            )
            conn.commit()

    monkeypatch.setattr(
        executor,
        "revalidate_finding_against_repo",
        lambda *args, **kwargs: {"valid": False, "status": "SKIPPED_RECONCILIATION", "reason": "the file moved"},
    )
    execute_approved_findings(
        db,
        project_key=PROJECT,
        approval_token=token,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
        on_started=on_started,
    )

    row = _one(db, "SELECT status, repro_pending_json, repro_base_checkpoint FROM finding_executions WHERE finding_id='F-1'")
    assert row["status"] == "SKIPPED_RECONCILIATION"
    assert row["repro_pending_json"] is None and row["repro_base_checkpoint"] is None


def test_migration_30_adds_the_base_checkpoint_column(tmp_path: Path) -> None:
    db, _token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    with connect(db) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(finding_executions)")}
    assert {"repro_pending_json", "repro_base_checkpoint"} <= columns


def test_the_start_transaction_refuses_a_superseded_attempt(tmp_path: Path) -> None:
    """The start transaction consumes no approval and creates no worktree when the job is not at that attempt."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    claimed = jobs.claim(db, "test-engine", kinds=[execution_kind.EXECUTION_KIND])
    assert claimed is not None and str(claimed["job_id"]) == str(job["job_id"])

    with pytest.raises(executor.AttemptSuperseded):
        execute_approved_findings(
            db,
            project_key=PROJECT,
            approval_token=token,
            worktrees_root=tmp_path / "worktrees",
            min_free_mb=1,
            engine_job_id=str(job["job_id"]),
            expected_attempt=int(claimed["attempts"]) + 1,
        )

    assert _one(db, "SELECT COUNT(*) AS n FROM execution_runs")["n"] == 0
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_token=?", token)["status"] == "AUTHORIZED"
    assert not (tmp_path / "worktrees").exists()


def test_the_start_transaction_refuses_a_cancelled_job(tmp_path: Path) -> None:
    """A cancellation the user asked for is never overridden by a start."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    claimed = jobs.claim(db, "test-engine", kinds=[execution_kind.EXECUTION_KIND])
    assert claimed is not None
    with connect(db) as conn:
        conn.execute("UPDATE engine_jobs SET cancel_requested=1 WHERE job_id=?", (job["job_id"],))
        conn.commit()

    with pytest.raises(executor.AttemptSuperseded):
        start_isolated_execution(
            db,
            project_key=PROJECT,
            approval_token=token,
            worktrees_root=tmp_path / "worktrees",
            min_free_mb=1,
            engine_job_id=str(job["job_id"]),
            expected_attempt=int(claimed["attempts"]),
        )

    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_token=?", token)["status"] == "AUTHORIZED"
    assert not (tmp_path / "worktrees").exists()


def test_the_start_transaction_accepts_the_attempt_that_holds_the_job(tmp_path: Path) -> None:
    """The attempt the row is RUNNING at starts the execution, and the job owns it."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    claimed = jobs.claim(db, "test-engine", kinds=[execution_kind.EXECUTION_KIND])
    assert claimed is not None

    session = start_isolated_execution(
        db,
        project_key=PROJECT,
        approval_token=token,
        worktrees_root=tmp_path / "worktrees",
        min_free_mb=1,
        engine_job_id=str(job["job_id"]),
        expected_attempt=int(claimed["attempts"]),
    )

    assert Path(str(session["worktree_path"])).is_dir()
    owner = _one(db, "SELECT engine_job_id FROM execution_runs WHERE exec_id=?", session["exec_id"])
    assert owner["engine_job_id"] == str(job["job_id"])
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_token=?", token)["status"] == "CONSUMED"


def test_a_fenced_start_through_the_handler_creates_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The handler's fresh start is fenced inside the transaction: a superseded attempt starts nothing."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    job = _enqueue(db, tmp_path, token)
    claimed = jobs.claim(db, "test-engine", kinds=[execution_kind.EXECUTION_KIND])
    assert claimed is not None
    # The payload write is accepted, and the row has moved on before the start transaction reads it.
    monkeypatch.setattr(execution_kind.jobs, "update_payload", lambda *args, **kwargs: {"job_id": job["job_id"]})
    ctx = kinds.JobContext(
        job=claimed,
        db_path=db,
        app_home=tmp_path,
        owner="test-engine",
        attempt=int(claimed["attempts"]) + 1,
        set_step=lambda step: None,
        is_cancel_requested=lambda: False,
        sleep=lambda seconds: None,
    )
    handler = kinds.get(execution_kind.EXECUTION_KIND)
    assert handler is not None

    result = handler.run(ctx)

    assert result.outcome == kinds.OUTCOME_FAILED
    assert result.error == execution_kind.SUPERSEDED_REASON
    assert result.retry is False
    assert _one(db, "SELECT COUNT(*) AS n FROM execution_runs")["n"] == 0
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_token=?", token)["status"] == "AUTHORIZED"
    assert not (tmp_path / "worktrees").exists()


def test_consuming_the_resume_approvals_is_fenced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The approvals are spent only by the attempt that still holds the job (ADR 0015 §2, §4)."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids,
                   base_commit, working_tree_hash, status, authorized_by, expires_at, execution_id
               ) VALUES('APPR-RESUME', ?, ?, 'agya_resume', '[]', '', '', 'AUTHORIZED', 'user', ?, ?)""",
            (PROJECT, RUN, (jobs.utcnow() + timedelta(hours=1)).isoformat(), exec_id),
        )
        conn.commit()
    claimed = jobs.claim(db, "test-engine", kinds=[execution_kind.EXECUTION_KIND])
    assert claimed is not None
    attempt = int(claimed["attempts"])

    # An attempt the row no longer holds spends nothing.
    assert execution_kind._consume_resume_approvals(
        db, exec_id, job_id=job_id, expected_attempt=attempt + 1
    ) is False
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_id='APPR-RESUME'")["status"] == "AUTHORIZED"

    # A cancellation the user asked for is never overridden.
    with connect(db) as conn:
        conn.execute("UPDATE engine_jobs SET cancel_requested=1 WHERE job_id=?", (job_id,))
        conn.commit()
    assert execution_kind._consume_resume_approvals(
        db, exec_id, job_id=job_id, expected_attempt=attempt
    ) is False
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_id='APPR-RESUME'")["status"] == "AUTHORIZED"

    # The attempt that holds the job spends it.
    with connect(db) as conn:
        conn.execute("UPDATE engine_jobs SET cancel_requested=0 WHERE job_id=?", (job_id,))
        conn.commit()
    assert execution_kind._consume_resume_approvals(
        db, exec_id, job_id=job_id, expected_attempt=attempt
    ) is True
    assert _one(db, "SELECT status FROM execution_approvals WHERE approval_id='APPR-RESUME'")["status"] == "CONSUMED"


def test_a_transient_database_error_is_a_retry_not_a_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable approval or execution is a retryable failure, never a job that fails for good (ADR 0015 §3)."""
    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    approval_id = _approval_id(db, token)
    real_connect = execution_kind.connect

    def unreadable(*args: Any, **kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(execution_kind, "connect", unreadable)
    with pytest.raises(sqlite3.Error):
        execution_kind._approval_row(db, project_key=PROJECT, approval_id=approval_id)
    with pytest.raises(sqlite3.Error):
        execution_kind._execution_of_approval(db, project_key=PROJECT, approval_id=approval_id, job_id="JOB-1")
    monkeypatch.setattr(execution_kind, "connect", real_connect)

    # The handler turns it into a retry: the job goes back to QUEUED instead of FAILED.
    job = _enqueue(db, tmp_path, token)
    monkeypatch.setattr(execution_kind, "_approval_row", unreadable)
    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    assert str(outcome["job"]["state"]) == jobs.QUEUED
    assert "database is locked" in str(outcome["job"]["error"])


def test_a_refused_approval_never_echoes_the_token(tmp_path: Path) -> None:
    """A refusal names the project (and the approval_id once known), never the user's token (ADR 0015 §3)."""
    from agi_maestro.mcp_server import _refuse_unusable_approval

    db, token, _repo, _head = _prepare(tmp_path, [_finding("F-1", "calculator.py")])
    unknown = "agya_" + "0" * 40

    with pytest.raises(RuntimeError) as unknown_error:
        _refuse_unusable_approval(db, PROJECT, unknown)
    assert unknown not in str(unknown_error.value)
    assert PROJECT in str(unknown_error.value)

    approval_id = _approval_id(db, token)
    with connect(db) as conn:
        conn.execute("UPDATE execution_approvals SET status='CONSUMED' WHERE approval_id=?", (approval_id,))
        conn.commit()

    with pytest.raises(RuntimeError) as consumed_error:
        _refuse_unusable_approval(db, PROJECT, token)
    assert token not in str(consumed_error.value)
    assert approval_id in str(consumed_error.value)
# --- a job that is over never leaves its execution active (ADR 0015 §2, §3) -------------------------------------------

def _active_rows(db: Path) -> list[Any]:
    with connect(db) as conn:
        return conn.execute(
            "SELECT exec_id FROM execution_runs WHERE status IN ('PREFLIGHT','RUNNING','VERIFYING')"
        ).fetchall()


def test_cancelling_the_job_closes_its_execution_and_removes_its_worktree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancelled execution job closes the ``execution_runs`` row it owns at once, not after the 6-hour idle rule."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "RUNNING"
    assert worktree.is_dir()

    jobs.cancel(db, job_id)

    row = _one(db, "SELECT status, error FROM execution_runs WHERE exec_id=?", exec_id)
    assert row["status"] == "FAILED"
    assert str(row["error"]).startswith("EXECUTION_JOB_CANCELLED")
    assert not worktree.exists()
    # Nothing holds the project any more, so the next execution is not refused by ux_active_execution_per_project.
    assert _active_rows(db) == []
    # The unfinished work is kept for the user before the worktree goes.
    assert list((paths.quarantine_dir(paths.app_home()) / "stale-executions").glob(f"{exec_id}.patch"))
    # The hook is idempotent: a second call changes nothing and does not raise.
    execution_kind.execution_on_cancelled(db, jobs.get_job(db, job_id))
    assert _one(db, "SELECT status FROM execution_runs WHERE exec_id=?", exec_id)["status"] == "FAILED"


def test_recover_stale_runs_closes_a_cancelled_execution_without_the_idle_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The owning job is ``CANCELLED`` and its hook never ran: the stale pass closes the row now, not in 6 hours."""
    db, job_id, exec_id, _repo, _writer = _interrupted(tmp_path, monkeypatch)
    worktree = Path(_one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)["worktree_path"])
    # The runner died before it could notify the kind: the job row says CANCELLED, the execution still RUNNING.
    with connect(db) as conn:
        conn.execute("UPDATE engine_jobs SET state='CANCELLED' WHERE job_id=?", (job_id,))
        conn.commit()
    heartbeat = _one(db, "SELECT heartbeat_at FROM execution_runs WHERE exec_id=?", exec_id)["heartbeat_at"]
    assert heartbeat  # fresh: the 6-hour idle rule alone would never close it

    recover_stale_runs(db)

    row = _one(db, "SELECT status, error FROM execution_runs WHERE exec_id=?", exec_id)
    assert row["status"] == "STALE"
    assert "EXECUTION_JOB_CANCELLED" in str(row["error"])
    assert not worktree.exists()
    assert _active_rows(db) == []


def test_a_permission_refusal_ends_the_job_without_a_retry_and_frees_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An auto-approval limit no attempt can lift fails the job once, closes the row and names the human command."""
    findings = [_finding("F-1", "calculator.py")]
    db, token, _repo, _head = _prepare(tmp_path, findings)
    job = _enqueue(db, tmp_path, token)
    _install_repair_factory(
        monkeypatch, db, tmp_path, writer=FakeWriter([{"edit": _fix_calculator}]), tests=FakeTests([_passed()] * 5)
    )
    refusal = (
        "Auto-approved delivery refused: the diff review of 'F-1' reached only LINE independence. A human can "
        "approve in a terminal: agimaestro authorize-execution --project calc --run-id RUN-EXEC-1"
    )

    def refuse(*args: Any, **kwargs: Any) -> None:
        raise PermissionError(refusal)

    monkeypatch.setattr(executor, "_check_auto_approval_limits", refuse)

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_FAILED
    # No retry: the same attempt would meet the same refusal (it used to loop until the attempts ran out).
    assert str(outcome["job"]["state"]) == jobs.FAILED
    assert int(outcome["job"]["attempts"]) == 1
    assert refusal in str(outcome["job"]["error"])
    exec_id = str(_payload(db, str(job["job_id"]))["exec_id"])
    row = _one(db, "SELECT status, error, worktree_path FROM execution_runs WHERE exec_id=?", exec_id)
    assert row["status"] == "FAILED"
    assert "authorize-execution" in str(row["error"])
    assert not Path(str(row["worktree_path"])).exists()
    # The instruction the refusal names works at once: no active execution blocks the project any more.
    assert _active_rows(db) == []


def _crash_the_control_plane_tests(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Make the first control-plane test run die the way a killed process does, and let the later ones run."""
    real = executor._run_control_plane_tests
    calls: list[int] = []

    def crash_once(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) == 1:
            raise KeyboardInterrupt("the process was killed during the control-plane tests")
        return real(*args, **kwargs)

    monkeypatch.setattr(executor, "_run_control_plane_tests", crash_once)
    return calls


def test_a_crash_during_the_control_plane_tests_resumes_at_the_delivery_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The finalize transaction is committed before the tests run: a crash there must not strand the execution."""
    findings = [_finding("F-1", "calculator.py")]
    db, token, _repo, _head = _prepare(tmp_path, findings)
    job = _enqueue(db, tmp_path, token)
    _install_repair_factory(
        monkeypatch, db, tmp_path, writer=FakeWriter([{"edit": _fix_calculator}]), tests=FakeTests([_passed()] * 5)
    )
    calls = _crash_the_control_plane_tests(monkeypatch)

    with pytest.raises(KeyboardInterrupt):
        _run_handler(db, tmp_path, str(job["job_id"]))

    exec_id = str(_payload(db, str(job["job_id"]))["exec_id"])
    crashed = _one(db, "SELECT status, review_branch, tests_json, delivery_json, worktree_path "
                        "FROM execution_runs WHERE exec_id=?", exec_id)
    assert crashed["status"] == "COMPLETED" and crashed["review_branch"]
    assert crashed["tests_json"] is None and crashed["delivery_json"] is None
    worktree = Path(str(crashed["worktree_path"]))
    assert worktree.is_dir()

    _interrupt(db, str(job["job_id"]))
    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    assert outcome["result"]["status"] == "COMPLETED"
    assert len(calls) == 2  # the tests ran once more, on the branch the finalize had committed
    after = _one(db, "SELECT status, tests_json, review_branch FROM execution_runs WHERE exec_id=?", exec_id)
    assert after["status"] == "COMPLETED"
    assert json.loads(str(after["tests_json"]))["status"]
    assert not worktree.exists()  # the worktree was dropped as the finalize does
    # The delivery stage is done: a third resume has nothing left to finish and is refused as before.
    with pytest.raises(RuntimeError, match="not PREFLIGHT, RUNNING or VERIFYING"):
        resume_isolated_execution(db, exec_id=exec_id)


def test_a_crash_after_the_control_plane_tests_queues_the_delivery_it_never_queued(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other half of the window: the tests are recorded, and only the queued delivery is missing."""
    findings = [_finding("F-1", "calculator.py")]
    db, token, _repo, _head = _prepare(tmp_path, findings)
    with connect(db) as conn:
        conn.execute("UPDATE projects SET delivery_mode='pull_request' WHERE project_key=?", (PROJECT,))
        conn.commit()
    job = _enqueue(db, tmp_path, token)
    _install_repair_factory(
        monkeypatch, db, tmp_path, writer=FakeWriter([{"edit": _fix_calculator}]), tests=FakeTests([_passed()] * 5)
    )
    real = executor._run_control_plane_tests

    def record_then_crash(*args: Any, **kwargs: Any) -> Any:
        result = real(*args, **kwargs)  # the tests really run and are recorded
        raise KeyboardInterrupt("the process was killed before the delivery was queued")

    # The queued delivery never starts an Engine here: the job row is what the test reads.
    from agi_maestro import auto_delivery

    monkeypatch.setattr(auto_delivery, "_ensure_engine", lambda *args, **kwargs: None)
    monkeypatch.setattr(executor, "_run_control_plane_tests", record_then_crash)
    with pytest.raises(KeyboardInterrupt):
        _run_handler(db, tmp_path, str(job["job_id"]))
    exec_id = str(_payload(db, str(job["job_id"]))["exec_id"])
    crashed = _one(db, "SELECT status, tests_json, delivery_json FROM execution_runs WHERE exec_id=?", exec_id)
    assert crashed["tests_json"] and crashed["delivery_json"] is None

    monkeypatch.setattr(executor, "_run_control_plane_tests", real)
    _interrupt(db, str(job["job_id"]))
    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED
    after = _one(db, "SELECT delivery_json FROM execution_runs WHERE exec_id=?", exec_id)
    assert after["delivery_json"], "the delivery the crash lost was never queued"
    state = json.loads(str(after["delivery_json"]))
    assert state["status"] == "QUEUED" and state["exec_id"] == exec_id and state["mode"] == "pull_request"
    assert state["job_id"]


@pytest.mark.parametrize("recorded", [True, False])
def test_a_resumed_delivery_without_a_worktree_reports_an_error_and_never_touches_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorded: bool
) -> None:
    """The worktree can be gone when the delivery resumes: its tests did not run, and nothing else stands in for it."""
    findings = [_finding("F-1", "calculator.py")]
    db, token, repo, _head = _prepare(tmp_path, findings)
    job = _enqueue(db, tmp_path, token)
    _install_repair_factory(
        monkeypatch, db, tmp_path, writer=FakeWriter([{"edit": _fix_calculator}]), tests=FakeTests([_passed()] * 5)
    )
    calls = _crash_the_control_plane_tests(monkeypatch)
    with pytest.raises(KeyboardInterrupt):
        _run_handler(db, tmp_path, str(job["job_id"]))
    exec_id = str(_payload(db, str(job["job_id"]))["exec_id"])
    row = _one(db, "SELECT worktree_path FROM execution_runs WHERE exec_id=?", exec_id)
    executor_worktree = Path(str(row["worktree_path"]))
    subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(executor_worktree)], check=True,
                   capture_output=True)
    if not recorded:
        with connect(db) as conn:
            conn.execute("UPDATE execution_runs SET worktree_path='' WHERE exec_id=?", (exec_id,))
            conn.commit()
    (repo / "calculator.py").write_text("the user's own unsaved edit", encoding="utf-8")

    result = resume_isolated_execution(db, exec_id=exec_id)

    assert result["review"]["tests"]["status"] == "ERROR"
    assert "worktree is gone" in result["review"]["tests"]["error"]
    assert len(calls) == 1  # only the run that crashed: no test run started in another folder
    assert (repo / "calculator.py").read_text(encoding="utf-8") == "the user's own unsaved edit"
