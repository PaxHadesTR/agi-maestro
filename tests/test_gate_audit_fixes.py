"""The audit defects the phase 6 gate found, and the review of their first fix (ADR 0015 §2, §3, §8).

1. **A cancelled audit job's run is closed at the cancellation.** The runner kills the child and marks the job
   ``CANCELLED``, but the run it owned stayed ``VERIFICATION_DISPATCHING`` with its verification queue items
   ``CLAIMED`` by the dead child, so the next audit adopted it and failed at once with ``VERIFICATION_NOT_SUBMITTED``.
   The kind's ``on_cancelled`` hook now closes the run, its verification run and its queue items at that moment, and
   ``_resumable_verification_run`` never adopts it.
2. **An audit whose passes the budget refused succeeded with a partial report.** A pass the per-job budget refused
   now stops the audit before verification: the job waits for the user, naming the setting to raise, and the run keeps
   its finished passes so ``agimaestro jobs resume`` re-runs only the passes that did not finish.
3. **The close happens where the cancelled job is the run's only owner.** The runner calls the hook once the child's
   process tree is gone, and the CLI calls it for a job that had no child at all. The stale pass no longer closes a
   cancelled job's run, so it needs no transaction tricks, no pid probe and no superseded restore that could collide
   with a newer run.
4. **A finished report is never touched**, and a run handed to another worker by ``recover-verification`` no longer
   names the job, so the hook leaves it alone.
5. **A cancelled replacing audit restores the report it superseded**, exactly as a failed replacing audit does.
6. **A budget-paused audit is visible as waiting, not running**: the guards answer with the job and the commands that
   resume or cancel it, and the status row carries the job's state.

The review of that fix found five more, and they are the tests of sections 7-10:

- **The hook only closes what the cancelled job owned.** A run whose queue item holds an unexpired lease owned by
  another process (a ``VerificationWorker`` names itself ``verifier-worker-<pid>-<hex>``, and the pid is compared
  with the child the runner killed), or whose verification is ``RUNNING`` with an attached conversation, is left
  entirely alone and nothing is recorded for it.
- **Every non-terminal queue state is closed**, ``BLOCKED_CONFIGURATION`` and ``DISPATCH_UNCERTAIN`` included.
- **No cancellation skips the hook**: the runner's reap, the recovery pass and the child's own terminal write call
  it too, and a second call on a closed run changes nothing and records nothing.
- **"Waits for the user" is read from the job**, whatever the run's status, and a restore never undoes the close.
- **A job parked on a verification budget resumes its verification**: the run is adopted and the worker is scoped
  to it, so raising ``[budget.verification]`` continues that run instead of starting a new audit.

Every test uses a throw-away database and repository under ``tmp_path`` (the suite's ``AGI_MAESTRO_HOME`` isolation)
and the shared dispatch fakes: no agent CLI runs, no model is called and the Engine is never started.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import audit_launcher, budget, cli  # noqa: E402
from agi_maestro.backends.base import DispatchStatus  # noqa: E402
from agi_maestro.db import connect, recover_stale_runs  # noqa: E402
from agi_maestro.engine import audit as engine_audit  # noqa: E402
from agi_maestro.engine import child, jobs, kinds, runner  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from dispatch_fakes import PromptBackend, install_dispatcher, make_result  # noqa: E402
from test_engine_audit import (  # noqa: E402
    FINDING_B,
    PRIMARY_VIBE,
    SNAPSHOT_MODELS,
    V2_TABLE,
    VIBE_KWARGS,
    _FakeWorker,
    _install_worker,
)
from test_model_router_phase2 import _seed_db  # noqa: E402
from test_structured_delivery import FINDING  # noqa: E402


# --- fixtures and helpers -------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _fresh_budget_scope(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Every test starts without a job's budget scope and with a fresh foreground scope."""
    monkeypatch.delenv(budget.SCOPE_ENV, raising=False)
    monkeypatch.delenv(budget.KIND_ENV, raising=False)
    budget.reset_scope()
    yield
    budget.reset_scope()


def _cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project with a git repository and a completed run, wired to the CLI's module globals."""
    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    return db_path


def _one(db_path: Path, sql: str, *args: Any) -> Any:
    with connect(db_path) as conn:
        return conn.execute(sql, args).fetchone()


def _events(db_path: Path, event_type: str) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [
            json.loads(row[0] or "{}")
            for row in conn.execute(
                "SELECT details FROM audit_events WHERE event_type=? ORDER BY event_id", (event_type,)
            )
        ]


# The pid of the fake child `_fake_child` builds: the runner hands it to the hook, and a `VerificationWorker` lease
# owner embeds the pid of the process that runs it (`verifier-worker-<pid>-<hex>`).
CHILD_PID = 4242


def _own_lease_owner(pid: int = CHILD_PID) -> str:
    """The lease owner of a worker running in the cancelled job's own child."""
    return f"verifier-worker-{pid}-abc123"


def _claimed_audit_job(db_path: Path) -> dict[str, Any]:
    """One ``audit`` job of project ``p2``, claimed by ``owner-1`` and therefore ``RUNNING``."""
    # The dedupe key every real audit job carries (`enqueue_audit_job`): the parked job is what holds it.
    job = jobs.enqueue(db_path, engine_audit.AUDIT_KIND, project_key="p2",
                       payload={"project_key": "p2", "trigger": "mcp"}, dedupe_key="audit:p2")
    claimed = jobs.claim(db_path, "owner-1", lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job["job_id"]
    return claimed


def _new_run_id(db_path: Path) -> str:
    """The run the pipeline created (the seeded RUN-OLD is not it)."""
    row = _one(db_path, "SELECT run_id FROM audit_runs WHERE run_id != 'RUN-OLD' ORDER BY rowid DESC LIMIT 1")
    assert row is not None
    return str(row["run_id"])


def _pass_rows(db_path: Path) -> dict[str, str]:
    """``pass_name -> status`` of every saved primary pass."""
    with connect(db_path) as conn:
        return {
            str(row["pass_name"]): str(row["status"])
            for row in conn.execute("SELECT pass_name, status FROM audit_primary_passes ORDER BY rowid")
        }


def _run_row(
    db_path: Path,
    run_id: str,
    status: str,
    *,
    job_id: str | None,
    supersedes_json: str | None = None,
) -> None:
    """One run of project ``p2`` in ``status``, owned by ``job_id`` when one is given, with a heartbeat of now.

    It starts a second after now, so it is the project's latest run even next to a run seeded in the same second.
    """
    stamp = (datetime.now(timezone.utc) + timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash,
                                      started_at, heartbeat_at, engine_job_id, supersedes_json)
               VALUES(?, 'p2', ?, 'abc', 'clean', ?, ?, ?, ?)""",
            (run_id, status, stamp, stamp, job_id, supersedes_json),
        )
        conn.commit()


def _verification_run(
    db_path: Path,
    run_id: str,
    *,
    job_id: str | None,
    status: str = "VERIFICATION_DISPATCHING",
    queue_status: str | None = "CLAIMED",
    lease_owner: str | None = "dead-child",
    lease_expires_at: str | None = None,
    attempt_count: int = 1,
    max_attempts: int = 3,
    submission_count: int = 0,
    next_attempt_at: str | None = None,
    supersedes_json: str | None = None,
) -> None:
    """A run with one verification run and, unless ``queue_status`` is ``None``, one queue item.

    The heartbeat is now and the lease is in the future by default, so the idle timeout and the lease recovery would
    both leave it alone: only the state of the job that owns it can close it. The default owner names no pid, so it
    is another worker's lease; a test that expects the close passes ``_own_lease_owner()``.
    """
    now = datetime.now(timezone.utc)
    lease = lease_expires_at or (now + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
    _run_row(db_path, run_id, status, job_id=job_id, supersedes_json=supersedes_json)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO audit_verification_runs(verification_run_id, audit_run_id, project_key, snapshot_id,
                                                  base_commit_sha, status, idempotency_key, submission_count)
               VALUES(?, ?, 'p2', 'S1', 'abc', ?, ?, ?)""",
            (f"V-{run_id}", run_id, "RUNNING" if status == "VERIFICATION_RUNNING" else "PENDING",
             f"iv-{run_id}", submission_count),
        )
        if queue_status is not None:
            conn.execute(
                """INSERT INTO verification_dispatch_queue(job_id, audit_run_id, verification_run_id, project_key,
                        snapshot_id, idempotency_key, status, attempt_count, max_attempts, lease_owner, lease_token,
                        lease_expires_at, next_attempt_at)
                   VALUES(?, ?, ?, 'p2', 'S1', ?, ?, ?, ?, ?, ?, ?, ?)""",
                (f"Q-{run_id}", run_id, f"V-{run_id}", f"k-{run_id}", queue_status, attempt_count, max_attempts,
                 lease_owner, "tok-1" if lease_owner else None, lease if lease_owner else None, next_attempt_at),
            )
        conn.commit()


def _budget_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, max_requests: int) -> Path:
    """``[budget.audit."*"] max_requests`` in a config file the pipeline reads on every dispatch."""
    config = tmp_path / "config.toml"
    config.write_text(f'[budget.audit."*"]\nmax_requests = {max_requests}\n', encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    return config


def _two_pass_backend() -> PromptBackend:
    """A backend that answers both lens passes with one candidate each."""
    return PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING_B]}, session_id="conv-pass-2"),
    }, **VIBE_KWARGS)


# --- 1. a cancelled job's run is closed at the cancellation ---------------------------------------------------------

class _FakeProcess:
    """The ``Popen`` of a child: the kill is recorded and ``wait`` returns at once."""

    def __init__(self, exit_code: int | None = None) -> None:
        self.killed = False
        self.waited: list[int] = []
        self.exit_code = exit_code

    def poll(self) -> int | None:
        return self.exit_code

    def wait(self, timeout: int | None = None) -> int:
        self.waited.append(int(timeout or 0))
        return 0


class _FakeLog:
    """An ``EngineLog`` that keeps its lines in memory."""

    def __init__(self) -> None:
        self.lines: list[tuple[str, dict[str, Any]]] = []

    def write(self, event: str, **fields: Any) -> None:
        self.lines.append((event, fields))

    def events(self) -> list[str]:
        return [event for event, _fields in self.lines]


@pytest.fixture()
def registry() -> Any:
    """Restore the kind registry after a test that registers its own hook."""
    saved = kinds.snapshot()
    try:
        yield
    finally:
        kinds.restore(saved)


def _fake_child(job: Mapping[str, Any], *, exit_code: int | None = None) -> Any:
    """A child of ``job`` whose process tree a fake kill stops, so ``_cancel`` runs without a real process."""
    now = datetime.now(timezone.utc)
    return runner._Child(
        job_id=str(job["job_id"]),
        kind=str(job["kind"]),
        pid=CHILD_PID,
        attempt=int(job["attempts"]),
        started_at=now,
        last_renewed=now,
        proc=_FakeProcess(exit_code),
    )


def _cancel_job(db_path: Path, job: Mapping[str, Any]) -> _FakeLog:
    """Ask for ``job`` to be cancelled, then let the runner's ``_cancel`` kill its (fake) child."""
    jobs.request_cancel(db_path, str(job["job_id"]))  # a RUNNING job only gets the flag
    log = _FakeLog()
    runner._cancel(
        db_path,
        {str(job["job_id"]): _fake_child(job)},
        "owner-1",
        log,
        lambda proc: setattr(proc, "killed", True),
        lambda pid: None,
    )
    return log


def _cancel_through_the_cli(job_id: str) -> None:
    """``agimaestro jobs cancel <job_id>``: the path that cancels a job with no child."""
    cli.jobs_command(argparse.Namespace(jobs_command="cancel", job_id=job_id))


def test_cancelling_a_running_audit_job_closes_its_run_and_releases_its_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    # The lease is the cancelled child's own: its worker ran in the process the runner killed.
    _verification_run(db_path, "R-CANCEL", job_id=job["job_id"], lease_owner=_own_lease_owner())

    log = _cancel_job(db_path, job)

    assert jobs.get_job(db_path, job["job_id"])["state"] == jobs.CANCELLED
    assert "JOB_CANCELLED" in log.events()
    run = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-CANCEL'")
    assert run["status"] == "FAILED"
    assert "cancelled" in str(run["error"])
    queue = _one(
        db_path,
        "SELECT status, lease_owner, lease_token, lease_expires_at, last_error_code "
        "FROM verification_dispatch_queue WHERE audit_run_id='R-CANCEL'",
    )
    assert queue["status"] == "FAILED"
    assert queue["lease_owner"] is None and queue["lease_token"] is None and queue["lease_expires_at"] is None
    assert queue["last_error_code"] == engine_audit.AUDIT_JOB_CANCELLED
    vrun = _one(db_path, "SELECT status FROM audit_verification_runs WHERE audit_run_id='R-CANCEL'")
    assert vrun["status"] == "STALE"
    events = _events(db_path, engine_audit.AUDIT_JOB_CANCELLED)
    assert len(events) == 1
    assert events[0]["reason"] == engine_audit.AUDIT_JOB_CANCELLED
    assert events[0]["previous_status"] == "VERIFICATION_DISPATCHING"


def test_the_next_audit_never_adopts_a_cancelled_jobs_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-CANCEL", job_id=job["job_id"], lease_owner=_own_lease_owner())
    _cancel_job(db_path, job)

    assert cli._resumable_verification_run("p2") is None
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-CANCEL'")["status"] == "FAILED"


def test_resumable_verification_run_refuses_a_cancelled_jobs_run_by_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defence in depth: the job's own state refuses the run even when the hook did not run."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-CANCEL", job_id=job["job_id"])
    jobs.request_cancel(db_path, job["job_id"], force=True)  # no hook: the run is still open
    monkeypatch.setattr(cli, "recover_stale_runs", lambda *args, **kwargs: {})

    assert cli._resumable_verification_run("p2") is None
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-CANCEL'")["status"] == (
        "VERIFICATION_DISPATCHING"
    )


def test_cancelling_a_parked_audit_job_through_the_cli_closes_its_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A job that waits for the user has no child: the CLI cancels it and calls the hook itself."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-PARKED", job_id=job["job_id"], status="VERIFICATION_PENDING",
                      queue_status="RETRYABLE_FAILURE", lease_owner=None, attempt_count=1, max_attempts=3)
    jobs.needs_attention(db_path, job["job_id"], "raise the budget", "raise the budget")

    _cancel_through_the_cli(job["job_id"])

    assert jobs.get_job(db_path, job["job_id"])["state"] == jobs.CANCELLED
    run = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-PARKED'")
    assert run["status"] == "FAILED" and "cancelled" in str(run["error"])
    queue = _one(db_path, "SELECT status, lease_owner FROM verification_dispatch_queue WHERE audit_run_id='R-PARKED'")
    assert queue["status"] == "FAILED" and queue["lease_owner"] is None
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


def test_a_job_that_was_not_cancelled_never_runs_the_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-LIVE", job_id=job["job_id"])
    log = _FakeLog()

    runner._cancel(db_path, {job["job_id"]: _fake_child(job)}, "owner-1", log, lambda proc: None, lambda pid: None)

    assert log.events() == []
    assert jobs.get_job(db_path, job["job_id"])["state"] == jobs.RUNNING
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-LIVE'")["status"] == (
        "VERIFICATION_DISPATCHING"
    )
    assert _events(db_path, engine_audit.AUDIT_JOB_CANCELLED) == []


def test_a_hook_that_raises_does_not_stop_the_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: Any
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)

    def boom(db_path: Path, job: Mapping[str, Any]) -> None:
        raise RuntimeError("token=supersecretvalue123")

    kinds.register(engine_audit.AUDIT_KIND, engine_audit.audit_handler, on_cancelled=boom)

    log = _cancel_job(db_path, job)

    assert jobs.get_job(db_path, job["job_id"])["state"] == jobs.CANCELLED
    assert "JOB_CANCELLED" in log.events()
    assert "JOB_CANCEL_HOOK_FAILED" in log.events()
    assert "supersecretvalue123" not in json.dumps([fields for _event, fields in log.lines])


# --- 2. what the hook never touches ----------------------------------------------------------------------------------

def test_a_run_handed_over_by_recover_verification_job_is_not_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A recovery command hands the run to another worker: the cancelled job no longer owns it."""
    from agi_maestro.verification import recover_verification_job

    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-HANDOVER", job_id=job["job_id"], status="VERIFICATION_PENDING",
                      queue_status="RETRYABLE_FAILURE", lease_owner=None, attempt_count=1, max_attempts=3)
    jobs.request_cancel(db_path, job["job_id"], force=True)

    out = recover_verification_job(db_path, project_key="p2", audit_run_id="R-HANDOVER", action="requeue")

    assert out["status"] == "VERIFICATION_PENDING"
    assert _one(db_path, "SELECT engine_job_id FROM audit_runs WHERE run_id='R-HANDOVER'")["engine_job_id"] is None
    # The run is no longer the cancelled job's: the hook leaves it to the worker that now has it.
    _cancel_through_the_cli(job["job_id"])
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-HANDOVER'")["status"] == "VERIFICATION_PENDING"
    assert _events(db_path, engine_audit.AUDIT_JOB_CANCELLED) == []


def test_a_run_attached_to_a_conversation_is_not_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro.verification import recover_verification_job

    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-ATTACH", job_id=job["job_id"], status="VERIFICATION_PENDING",
                      queue_status="DISPATCH_UNCERTAIN", lease_owner=None)
    jobs.request_cancel(db_path, job["job_id"], force=True)

    out = recover_verification_job(db_path, project_key="p2", audit_run_id="R-ATTACH",
                                   action="attach-conversation", verifier_conversation_id="conv-123")

    assert out["status"] == "VERIFICATION_RUNNING"
    assert _one(db_path, "SELECT engine_job_id FROM audit_runs WHERE run_id='R-ATTACH'")["engine_job_id"] is None
    _cancel_through_the_cli(job["job_id"])
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ATTACH'")["status"] == "VERIFICATION_RUNNING"


@pytest.mark.parametrize("status", ["READY_FOR_REVIEW", "PENDING_APPROVAL"])
def test_a_finalized_report_of_the_job_is_not_touched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-REPORT", job_id=job["job_id"], status=status, queue_status="COMPLETED",
                      lease_owner=None)

    _cancel_job(db_path, job)

    run = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-REPORT'")
    assert run["status"] == status and run["error"] is None
    assert _events(db_path, engine_audit.AUDIT_JOB_CANCELLED) == []


# --- 3. a cancelled replacing audit restores the report it superseded ------------------------------------------------

def _superseded_report(db_path: Path) -> dict[str, Any]:
    """RUN-OLD archived by a manual audit, with one APPLY decision the supersede marked, as the rollback state."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity,
                                    confidence, evidence, impact, recommendation)
               VALUES('F-1', 'p2', 'RUN-OLD', 'fp-1', 'a finding', 'correctness', 'HIGH', 'CONFIRMED',
                      'evidence', 'impact', 'recommendation')"""
        )
        conn.execute(
            "INSERT INTO decisions(finding_id, run_id, decision, superseded) VALUES('F-1', 'RUN-OLD', 'APPLY', 1)"
        )
        rowid = int(conn.execute("SELECT rowid FROM decisions WHERE finding_id='F-1'").fetchone()[0])
        conn.execute(
            "UPDATE audit_runs SET status='ARCHIVED', error='SUPERSEDED_BY_MANUAL_AUDIT', "
            "finished_at=CURRENT_TIMESTAMP WHERE run_id='RUN-OLD'"
        )
        conn.commit()
    return {"run_id": "RUN-OLD", "status": "READY_FOR_REVIEW", "error": None, "decision_rowids": [rowid]}


def test_a_cancelled_replacing_audit_restores_the_superseded_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    superseded = _superseded_report(db_path)
    _verification_run(db_path, "R-REPLACE", job_id=job["job_id"], lease_owner=_own_lease_owner(),
                      supersedes_json=json.dumps(superseded))

    _cancel_job(db_path, job)

    restored = _one(db_path, "SELECT status, error, finished_at FROM audit_runs WHERE run_id='RUN-OLD'")
    assert restored["status"] == "READY_FOR_REVIEW"
    assert restored["error"] is None and restored["finished_at"] is None
    assert _one(db_path, "SELECT superseded FROM decisions WHERE finding_id='F-1'")["superseded"] == 0
    assert len(_events(db_path, "AUDIT_RUN_SUPERSEDE_REVERTED")) == 1


# --- 4. the stale pass keeps the behaviour it had before the close ---------------------------------------------------

def test_recover_stale_runs_keeps_the_behaviour_it_had_before_the_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stale pass no longer closes a cancelled job's run: the cancellation does (ADR 0015 §2)."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-OPEN", job_id=job["job_id"])
    jobs.request_cancel(db_path, job["job_id"], force=True)  # no hook ran: the run is still open

    assert recover_stale_runs(db_path, project_key="p2")["recovered_audit_runs"] == []
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-OPEN'")["status"] == (
        "VERIFICATION_DISPATCHING"
    )
    assert _events(db_path, engine_audit.AUDIT_JOB_CANCELLED) == []

    # Past its idle timeout it is recovered as STALE, exactly as before: the job's state no longer decides.
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET heartbeat_at=?, started_at=? WHERE run_id='R-OPEN'", (old, old))
        # The dead child's lease expired too: the lease recovery hands the item back as QUEUED, and the 30-day
        # verification wait must not keep a cancelled job's run open.
        conn.execute(
            "UPDATE verification_dispatch_queue SET lease_expires_at=? WHERE audit_run_id='R-OPEN'",
            ((datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),),
        )
        conn.commit()

    assert recover_stale_runs(db_path, project_key="p2")["recovered_audit_runs"] == ["R-OPEN"]
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-OPEN'")["status"] == "STALE"


def test_a_held_jobs_run_is_still_exempt_from_the_stale_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)  # RUNNING: the job's lease decides
    _verification_run(db_path, "R-LIVE", job_id=job["job_id"])
    old = (datetime.now(timezone.utc) - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET heartbeat_at=?, started_at=? WHERE run_id='R-LIVE'", (old, old))
        conn.commit()

    out = recover_stale_runs(db_path, project_key="p2")

    assert out["recovered_audit_runs"] == []
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-LIVE'")["status"] == (
        "VERIFICATION_DISPATCHING"
    )
    queue = _one(db_path, "SELECT status FROM verification_dispatch_queue WHERE audit_run_id='R-LIVE'")
    assert queue["status"] == "CLAIMED"


# --- 5. a budget-paused audit is visible as waiting ------------------------------------------------------------------

def test_audit_now_guards_report_a_parked_audit_with_the_resume_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _run_row(db_path, "R-PARKED", "PRIMARY_AUDIT_RUNNING", job_id=job["job_id"])
    jobs.needs_attention(db_path, job["job_id"], 'raise [budget.audit."*"] max_requests',
                         'raise [budget.audit."*"] max_requests in config.toml')

    answer = audit_launcher.audit_now_guards(db_path, tmp_path, project_key="p2")

    assert answer["status"] == "AUDIT_WAITING_FOR_USER", answer
    assert answer["job_id"] == job["job_id"]
    assert answer["run_id"] == "R-PARKED" and answer["run_status"] == "PRIMARY_AUDIT_RUNNING"
    assert answer["resume_command"] == f"agimaestro jobs resume {job['job_id']}"
    assert answer["cancel_command"] == f"agimaestro jobs cancel {job['job_id']}"
    assert f"agimaestro jobs resume {job['job_id']}" in answer["hint"]
    assert "already running" not in answer["hint"].lower()


def test_enqueue_audit_job_reports_a_parked_audit_with_the_resume_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _run_row(db_path, "R-PARKED", "PRIMARY_AUDIT_RUNNING", job_id=job["job_id"])
    jobs.needs_attention(db_path, job["job_id"], "raise the budget", "raise the budget")

    answer = audit_launcher.enqueue_audit_job(db_path, tmp_path, project_key="p2", trigger="cli")

    assert answer["status"] == "AUDIT_WAITING_FOR_USER", answer
    assert answer["job_id"] == job["job_id"] and answer["run_id"] == "R-PARKED"
    assert answer["resume_command"] == f"agimaestro jobs resume {job['job_id']}"


def test_the_foreground_dispatch_refusal_names_the_parked_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _run_row(db_path, "R-PARKED", "PRIMARY_AUDIT_RUNNING", job_id=job["job_id"])
    jobs.needs_attention(db_path, job["job_id"], "raise the budget", "raise the budget")

    answer = cli.dispatch("p2")

    assert answer["status"] == "SKIPPED" and answer["reason"] == "AUDIT_WAITING_FOR_USER", answer
    assert answer["job_id"] == job["job_id"] and answer["run_id"] == "R-PARKED"
    assert answer["resume_command"] == f"agimaestro jobs resume {job['job_id']}"
    assert answer["cancel_command"] == f"agimaestro jobs cancel {job['job_id']}"


def test_the_status_row_shows_the_engine_job_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _run_row(db_path, "R-PARKED", "PRIMARY_AUDIT_RUNNING", job_id=job["job_id"])
    jobs.needs_attention(db_path, job["job_id"], "raise the budget", "raise the budget")

    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path)
    status = dispatcher.call_tool("agimaestro_get_status", {"project_key": "p2"})

    row = status["projects"][0]
    assert row["engine_job_id"] == job["job_id"]
    assert row["engine_job_state"] == "NEEDS_ATTENTION"
    assert "budget" in str(row["engine_job_reason"])


def test_the_status_row_has_no_reason_for_a_running_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _run_row(db_path, "R-RUNNING", "PRIMARY_AUDIT_RUNNING", job_id=job["job_id"])

    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path)
    status = dispatcher.call_tool("agimaestro_get_status", {"project_key": "p2"})

    row = status["projects"][0]
    assert row["engine_job_id"] == job["job_id"] and row["engine_job_state"] == "RUNNING"
    assert "engine_job_reason" not in row


# --- 6. a pass the budget refused -----------------------------------------------------------------------------------

def test_an_audit_whose_pass_the_budget_refused_needs_attention_and_resumes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    config = _budget_config(tmp_path, monkeypatch, 1)
    job = _claimed_audit_job(db_path)
    vibe = _two_pass_backend()
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    _install_worker(monkeypatch, _FakeWorker(db_path))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    # The audit stopped before verification and waits for the user, naming the setting to raise.
    assert result["status"] == "NEEDS_ATTENTION", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.NEEDS_ATTENTION
    assert "budget" in str(row["error"])
    command = json.loads(str(row["result_json"]))["command"]
    assert "[budget.audit" in command and "max_requests" in command
    # The run is not a finished report: it keeps the pass that finished and stays resumable.
    run_id = _new_run_id(db_path)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", run_id)["status"] == (
        "PRIMARY_AUDIT_RUNNING"
    )
    assert sorted(_pass_rows(db_path).values()) == ["FAILED", "FINISHED"]
    assert len(vibe.requests) == 1  # the refused pass never reached a provider

    # The user raises the limit and resumes: only the pass that did not finish is dispatched again.
    config.write_text('[budget.audit."*"]\nmax_requests = 5\n', encoding="utf-8")
    jobs.requeue(db_path, job["job_id"])
    claimed = jobs.claim(db_path, "owner-1", lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job["job_id"] and claimed["attempts"] == 2
    resumed = _two_pass_backend()
    install_dispatcher(db_path, monkeypatch, backends={"vibe": resumed}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    _install_worker(monkeypatch, _FakeWorker(db_path, run_id=run_id))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=2)

    assert result["status"] == "SUCCEEDED", result
    assert len(resumed.requests) == 1  # the finished pass was reused, not dispatched again
    assert sorted(_pass_rows(db_path).values()) == ["FINISHED", "FINISHED"]
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", run_id)["status"] == (
        "VERIFICATION_PENDING"
    )


def test_a_pass_that_failed_for_another_reason_still_publishes_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a budget refusal stops the audit: any other failed pass keeps today's partial report."""
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    job = _claimed_audit_job(db_path)
    vibe = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                status=DispatchStatus.AUTH_REQUIRED, error_message="not signed in"),
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    _install_worker(monkeypatch, _FakeWorker(db_path))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "SUCCEEDED", result
    assert sorted(_pass_rows(db_path).values()) == ["FAILED", "FINISHED"]
    run_id = _new_run_id(db_path)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", run_id)["status"] == (
        "VERIFICATION_PENDING"
    )


# --- 7. the review of the cancel hook: what it closes, and what it leaves alone --------------------------------------

@pytest.mark.parametrize("owner", ["dead-child", "verifier-worker-abc-123", "verifier-worker--123", "someone-else"])
def test_a_run_another_worker_holds_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owner: str
) -> None:
    """An unexpired lease whose owner is not the cancelled child's pid is another worker's: nothing is recorded."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-FOREIGN", job_id=job["job_id"], lease_owner=owner)

    log = _cancel_job(db_path, job)

    assert "JOB_CANCELLED" in log.events()
    run = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-FOREIGN'")
    assert run["status"] == "VERIFICATION_DISPATCHING" and run["error"] is None
    queue = _one(
        db_path, "SELECT status, lease_owner FROM verification_dispatch_queue WHERE audit_run_id='R-FOREIGN'"
    )
    assert queue["status"] == "CLAIMED" and queue["lease_owner"] == owner
    assert _events(db_path, engine_audit.AUDIT_JOB_CANCELLED) == []


def test_a_job_with_no_child_leaves_every_unexpired_lease_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A job that had no child at the cancellation has no own lease, even one that names its old pid."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-NOCHILD", job_id=job["job_id"], lease_owner=_own_lease_owner())
    jobs.needs_attention(db_path, job["job_id"], "raise the budget", "raise the budget")

    _cancel_through_the_cli(job["job_id"])

    assert jobs.get_job(db_path, job["job_id"])["state"] == jobs.CANCELLED
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-NOCHILD'")["status"] == (
        "VERIFICATION_DISPATCHING"
    )
    assert _events(db_path, engine_audit.AUDIT_JOB_CANCELLED) == []


def test_the_hook_closes_the_run_its_own_child_holds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The runner hands the pid of the child it killed, and that child's own lease is what the hook closes."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-OWN", job_id=job["job_id"], lease_owner=_own_lease_owner())
    cancelled = jobs.request_cancel(db_path, job["job_id"], force=True)

    engine_audit.audit_on_cancelled(db_path, {**cancelled, "pid": CHILD_PID})

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-OWN'")["status"] == "FAILED"
    queue = _one(
        db_path,
        "SELECT status, lease_owner, lease_token, lease_expires_at, last_error_code "
        "FROM verification_dispatch_queue WHERE audit_run_id='R-OWN'",
    )
    assert queue["status"] == "FAILED" and queue["lease_owner"] is None and queue["lease_token"] is None
    assert queue["lease_expires_at"] is None
    assert queue["last_error_code"] == engine_audit.AUDIT_JOB_CANCELLED


def test_a_verification_attached_to_a_conversation_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`attach-conversation` leaves a verifier working on the run: the cancelled job never started it."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-ATTACHED", job_id=job["job_id"], status="VERIFICATION_RUNNING",
                      queue_status="RUNNING", lease_owner=None)
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_verification_runs SET status='RUNNING', verifier_conversation_id='conv-9' "
            "WHERE audit_run_id='R-ATTACHED'"
        )
        conn.commit()

    _cancel_job(db_path, job)

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ATTACHED'")["status"] == (
        "VERIFICATION_RUNNING"
    )
    assert _events(db_path, engine_audit.AUDIT_JOB_CANCELLED) == []


@pytest.mark.parametrize("queue_status", ["BLOCKED_CONFIGURATION", "DISPATCH_UNCERTAIN", "QUEUED",
                                          "RETRYABLE_FAILURE", "RUNNING"])
def test_every_non_terminal_queue_state_is_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, queue_status: str
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-STATE", job_id=job["job_id"], status="VERIFICATION_BLOCKED",
                      queue_status=queue_status, lease_owner=None, attempt_count=0, max_attempts=3)
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE verification_dispatch_queue SET last_error_code='BUDGET_EXHAUSTED' WHERE audit_run_id='R-STATE'"
        )
        conn.commit()

    _cancel_job(db_path, job)

    queue = _one(
        db_path, "SELECT status, last_error_code FROM verification_dispatch_queue WHERE audit_run_id='R-STATE'"
    )
    assert queue["status"] == "FAILED" and queue["last_error_code"] == engine_audit.AUDIT_JOB_CANCELLED
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-STATE'")["status"] == "FAILED"


@pytest.mark.parametrize("queue_status", ["COMPLETED", "FAILED"])
def test_a_terminal_queue_state_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, queue_status: str
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-TERMINAL", job_id=job["job_id"], status="VERIFICATION_PENDING",
                      queue_status=queue_status, lease_owner=None)

    _cancel_job(db_path, job)

    queue = _one(
        db_path, "SELECT status, last_error_code FROM verification_dispatch_queue WHERE audit_run_id='R-TERMINAL'"
    )
    assert queue["status"] == queue_status and queue["last_error_code"] is None


def test_the_reap_runs_the_hook_when_the_child_exited_after_the_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-REAP", job_id=job["job_id"], lease_owner=_own_lease_owner())
    jobs.request_cancel(db_path, job["job_id"], force=True)  # the child exited before the runner killed it
    log = _FakeLog()

    runner._reap(db_path, {job["job_id"]: _fake_child(job, exit_code=0)}, "owner-1", log)

    assert "JOB_FINISHED" in log.events()
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-REAP'")["status"] == "FAILED"
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


def test_the_reap_runs_the_hook_when_its_fail_found_the_job_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cancel request arrives between the reap's read and its write: `fail` marks the job CANCELLED."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-REAP-FAIL", job_id=job["job_id"], lease_owner=_own_lease_owner())
    real_fail = jobs.fail

    def fail_after_a_cancel(db: Path, job_id: str, error: str, **kwargs: Any) -> Any:
        jobs.request_cancel(db, job_id)
        return real_fail(db, job_id, error, **kwargs)

    monkeypatch.setattr(runner.jobs, "fail", fail_after_a_cancel)
    log = _FakeLog()

    runner._reap(db_path, {job["job_id"]: _fake_child(job, exit_code=3)}, "owner-1", log)

    assert jobs.get_job(db_path, job["job_id"])["state"] == jobs.CANCELLED
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-REAP-FAIL'")["status"] == "FAILED"
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


def test_the_recovery_pass_runs_the_hook_for_a_job_it_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = jobs.enqueue(db_path, engine_audit.AUDIT_KIND, project_key="p2",
                       payload={"project_key": "p2"}, dedupe_key="audit:p2")
    jobs.claim(db_path, "engine-old", now=datetime.now(timezone.utc) - timedelta(hours=1), lease_seconds=60)
    jobs.attach_process(db_path, job["job_id"], "engine-old", 999_999, 1)  # no such process
    jobs.request_cancel(db_path, job["job_id"])
    _verification_run(db_path, "R-RECOVER", job_id=job["job_id"], status="VERIFICATION_PENDING",
                      queue_status="RETRYABLE_FAILURE", lease_owner=None, attempt_count=1, max_attempts=3)
    log = _FakeLog()

    runner._recover(db_path, "engine-new", lambda: datetime.now(timezone.utc), log, {})

    assert jobs.get_job(db_path, job["job_id"])["state"] == jobs.CANCELLED
    assert "JOB_CANCELLED" in log.events()
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-RECOVER'")["status"] == "FAILED"
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


def test_the_child_runs_the_hook_when_its_own_write_found_the_job_cancelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: Any
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-CHILD", job_id=job["job_id"], status="VERIFICATION_PENDING",
                      queue_status="QUEUED", lease_owner=None)
    jobs.request_cancel(db_path, job["job_id"])  # a RUNNING job only gets the flag
    kinds.register(engine_audit.AUDIT_KIND, lambda ctx: kinds.succeeded({"ok": True}),
                   on_cancelled=engine_audit.audit_on_cancelled)

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "CANCELLED", result
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-CHILD'")["status"] == "FAILED"
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


def test_a_second_call_of_the_hook_changes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-TWICE", job_id=job["job_id"], lease_owner=_own_lease_owner())
    cancelled = jobs.request_cancel(db_path, job["job_id"], force=True)
    engine_audit.audit_on_cancelled(db_path, {**cancelled, "pid": CHILD_PID})
    run_before = dict(_one(db_path, "SELECT status, error, finished_at FROM audit_runs WHERE run_id='R-TWICE'"))
    queue_before = dict(_one(
        db_path,
        "SELECT status, updated_at, last_error_code FROM verification_dispatch_queue WHERE audit_run_id='R-TWICE'",
    ))

    engine_audit.audit_on_cancelled(db_path, {**cancelled, "pid": CHILD_PID})

    assert dict(_one(db_path, "SELECT status, error, finished_at FROM audit_runs WHERE run_id='R-TWICE'")) == (
        run_before
    )
    assert dict(_one(
        db_path,
        "SELECT status, updated_at, last_error_code FROM verification_dispatch_queue WHERE audit_run_id='R-TWICE'",
    )) == queue_before
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


# --- 8. the parked audit is read from the job, whatever the run's status ---------------------------------------------

def test_the_guards_report_a_verification_blocked_run_as_waiting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-BLOCKED", job_id=job["job_id"], status="VERIFICATION_BLOCKED",
                      queue_status="BLOCKED_CONFIGURATION", lease_owner=None, attempt_count=0, max_attempts=3)
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE verification_dispatch_queue SET last_error_code='BUDGET_EXHAUSTED' WHERE audit_run_id='R-BLOCKED'"
        )
        conn.commit()
    jobs.needs_attention(db_path, job["job_id"], "raise [budget.verification] max_requests", "raise it")

    answer = audit_launcher.audit_now_guards(db_path, tmp_path, project_key="p2")

    assert answer["status"] == "AUDIT_WAITING_FOR_USER", answer
    assert answer["job_id"] == job["job_id"]
    assert answer["run_id"] == "R-BLOCKED" and answer["run_status"] == "VERIFICATION_BLOCKED"
    assert answer["resume_command"] == f"agimaestro jobs resume {job['job_id']}"

    refused = cli.dispatch("p2")

    assert refused["status"] == "SKIPPED" and refused["reason"] == "AUDIT_WAITING_FOR_USER", refused
    assert refused["job_id"] == job["job_id"] and refused["run_id"] == "R-BLOCKED"
    assert refused["run_status"] == "VERIFICATION_BLOCKED"


# --- 9. a restore never undoes the close -----------------------------------------------------------------------------

def test_a_restore_conflict_leaves_the_cancelled_run_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    superseded = _superseded_report(db_path)
    _verification_run(db_path, "R-CONFLICT", job_id=job["job_id"], lease_owner=_own_lease_owner(),
                      supersedes_json=json.dumps(superseded))

    def conflict(conn: Any, project_key: str, info: dict[str, Any], *, jsonl_path: Any = None) -> None:
        raise sqlite3.IntegrityError("UNIQUE constraint failed: audit_runs.project_key")

    monkeypatch.setattr(engine_audit, "restore_superseded_run", conflict)

    _cancel_job(db_path, job)

    run = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-CONFLICT'")
    assert run["status"] == "FAILED" and "cancelled" in str(run["error"])
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='RUN-OLD'")["status"] == "ARCHIVED"
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


def test_a_restore_is_skipped_when_a_newer_run_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    superseded = _superseded_report(db_path)
    _verification_run(db_path, "R-REPLACE", job_id=job["job_id"], lease_owner=_own_lease_owner(),
                      supersedes_json=json.dumps(superseded))
    _run_row(db_path, "R-NEWER", "FAILED", job_id=None)

    _cancel_job(db_path, job)

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-REPLACE'")["status"] == "FAILED"
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='RUN-OLD'")["status"] == "ARCHIVED"
    assert _events(db_path, "AUDIT_RUN_SUPERSEDE_REVERTED") == []


# --- 10. a verification-budget resume continues the same run ---------------------------------------------------------

def test_a_verification_budget_resume_continues_the_same_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    _verification_run(db_path, "R-BUDGET", job_id=None, status="VERIFICATION_BLOCKED",
                      queue_status="BLOCKED_CONFIGURATION", lease_owner=None, attempt_count=0, max_attempts=3)
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE verification_dispatch_queue SET last_error_code='BUDGET_EXHAUSTED' WHERE audit_run_id='R-BUDGET'"
        )
        conn.commit()

    resumed = cli._resumable_verification_run("p2")

    assert resumed is not None and resumed["run_id"] == "R-BUDGET", resumed
    assert resumed["status"] == "VERIFICATION_PENDING" and resumed["resumed"] is True

    seen: list[dict[str, Any]] = []

    class _RecordingWorker:
        """A worker that records how the pipeline scoped it and submits one verdict."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            seen.append(dict(kwargs))
            self.last_submitted_job: dict[str, Any] = {}
            self._done = False

        def process_one_job(self) -> dict[str, Any] | None:
            if self._done:
                return None
            self._done = True
            self.last_submitted_job = {"audit_run_id": "R-BUDGET", "status": "SUBMITTED",
                                       "structured_submission": "SUBMITTED",
                                       "finalize": {"status": "FINALIZED"}}
            return self.last_submitted_job

    monkeypatch.setattr(cli, "VerificationWorker", _RecordingWorker)

    summary = cli.scheduled_audit("p2", manual=True)

    assert summary["primary"]["run_id"] == "R-BUDGET", summary
    assert summary["result"] == "FINALIZED", summary
    assert seen and seen[0]["audit_run_id"] == "R-BUDGET"
    # The resume continued the run: no new audit run was created.
    assert _one(db_path, "SELECT COUNT(*) FROM audit_runs")[0] == 2


# --- the final review: stale leases on finished rows, and parked scheduled audits ------------------------------------

def test_an_old_lease_on_a_finished_queue_row_does_not_block_the_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A COMPLETED round-1 row keeps its lease columns: only an active lease (CLAIMED, DISPATCHING, RUNNING) is
    another worker's, so the cancel still closes the run."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _verification_run(db_path, "R-DONE-ROW", job_id=job["job_id"], status="VERIFICATION_PENDING",
                      queue_status="COMPLETED", lease_owner="verifier-worker-999999-abcdef")
    jobs.needs_attention(db_path, job["job_id"], "raise the budget", "raise the budget")

    _cancel_through_the_cli(job["job_id"])

    run = _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-DONE-ROW'")
    assert run["status"] == "FAILED"
    assert len(_events(db_path, engine_audit.AUDIT_JOB_CANCELLED)) == 1


def test_a_parked_scheduled_audit_is_found_whatever_its_dedupe_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scheduled audit's dedupe key is schedule:audit:<key>: it still answers as the parked audit, and no second
    job is enqueued beside it."""
    db_path = _cli_env(tmp_path, monkeypatch)
    queued = jobs.enqueue(db_path, engine_audit.AUDIT_KIND, project_key="p2",
                          payload={"project_key": "p2", "trigger": "schedule"}, dedupe_key="schedule:audit:p2")
    claimed = jobs.claim(db_path, "owner-1", lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == queued["job_id"]
    _run_row(db_path, "R-SCHED", "VERIFICATION_BLOCKED", job_id=claimed["job_id"])
    jobs.needs_attention(db_path, claimed["job_id"], "raise the budget", "raise the budget")

    answer = audit_launcher.enqueue_audit_job(db_path, tmp_path, project_key="p2", trigger="cli")

    assert answer["status"] == "AUDIT_WAITING_FOR_USER", answer
    assert answer["job_id"] == claimed["job_id"] and answer["run_id"] == "R-SCHED"
    with connect(db_path) as conn:
        audit_jobs = conn.execute("SELECT COUNT(*) FROM engine_jobs WHERE kind='audit'").fetchone()[0]
    assert audit_jobs == 1
