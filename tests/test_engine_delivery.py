"""ADR 0015 §3, step 3b: the delivery as an Engine job (push, PR, CI, merge).

Every test uses the throw-away database and repository of ``tests/test_auto_delivery.py`` (its ``env`` fixture and
its ``FakeGh``), so nothing starts a real Engine, runs a real ``gh`` or pushes to a real remote. The job is claimed
and run in this process through ``engine.child.run_job``, which is exactly what the Engine's child does, and the
clock is the fixture's fake one, so no test waits.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import auto_delivery, paths  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.engine import child, jobs, kinds, runner  # noqa: E402
from agi_maestro.engine.delivery import DELIVERY_KIND  # noqa: E402
from test_auto_delivery import BRANCH, _git, _set_blockers, _stored, env  # noqa: E402,F401  (fixture)

OWNER = "owner-1"
BASE = datetime(2030, 1, 1, 3, 0, tzinfo=timezone.utc)


# --- helpers ---------------------------------------------------------------------------------------------------------

def _queue(env: dict[str, Any], tmp_path: Path, *, mode: str = auto_delivery.AUTO_MERGE_MODE) -> dict[str, Any]:
    """Queue the delivery of the fixture's execution and return the stored state (with its job id)."""
    review = {"branch": BRANCH, "commit": env["sha"], "tests": {"status": "PASSED"}, "files_changed": ["a.py"]}
    return auto_delivery.queue_delivery(
        env["db"], tmp_path, project_key="p", run_id="R1", exec_id="E1",
        review=review, final_status="COMPLETED", mode=mode,
    )


def _claim(db: Path, job_id: str, *, at: datetime | None = None) -> dict[str, Any]:
    """Claim the job as the Engine would, and return the claimed row."""
    claimed = jobs.claim(db, OWNER, now=at or BASE, lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job_id, claimed
    return claimed


def _run(db: Path, job_id: str, *, attempt: int) -> dict[str, Any]:
    """Run the claimed job in this process, as `agimaestro _job <id>` does."""
    return child.run_job(db, job_id, owner=OWNER, attempt=attempt, sleep=lambda seconds: None)


def _wake(db: Path, job_id: str, *, at: datetime) -> dict[str, Any]:
    """Wake a parked job at ``at``: a claim of a due WAITING job counts a wake, not an attempt."""
    claimed = _claim(db, job_id, at=at)
    assert claimed["state"] == jobs.RUNNING
    return claimed


def _job(db: Path, job_id: str) -> dict[str, Any]:
    row = jobs.get_job(db, job_id)
    assert row is not None
    return row


def _set_ci_started(env: dict[str, Any], started: datetime) -> None:
    """Backdate the delivery's CI start, as several wakes of real waiting would."""
    state = _stored(env)
    state["ci_started_at"] = jobs.stamp(started)
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id='E1'", (json.dumps(state),))
        conn.commit()


# --- enqueue instead of spawn ----------------------------------------------------------------------------------------

def test_queue_delivery_enqueues_a_job_and_never_spawns(env: dict[str, Any], tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    ensured: list[tuple[Any, Any]] = []
    monkeypatch.setattr(auto_delivery, "_ensure_engine",
                        lambda app_home, db_path, ensure: ensured.append((app_home, db_path)) or None)

    state = _queue(env, tmp_path)

    assert state["status"] == auto_delivery.QUEUED
    assert state["job_id"].startswith("JOB-")
    assert "pid" not in state and "process_start" not in state  # the pid fields are the job's
    job = _job(env["db"], state["job_id"])
    assert job["kind"] == DELIVERY_KIND and job["state"] == jobs.QUEUED
    assert job["dedupe_key"] == "delivery:E1"
    assert json.loads(job["payload_json"]) == {"exec_id": "E1", "project_key": "p", "run_id": "R1"}
    assert ensured == [(tmp_path, env["db"])]  # the Engine is started, not a `deliver --exec` process
    assert not hasattr(auto_delivery, "SPAWN") and not hasattr(auto_delivery, "_spawn_deliver")


# --- push, then ci waiting -------------------------------------------------------------------------------------------

def test_the_push_step_opens_the_pr_and_parks_the_job_for_the_ci_step(env: dict[str, Any],
                                                                     tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)

    result = _run(env["db"], job_id, attempt=claimed["attempts"])

    assert result["outcome"] == "waiting" and result["status"] == jobs.WAITING
    row = _job(env["db"], job_id)
    assert row["step"] == auto_delivery.STEP_CI
    assert row["not_before"] is not None
    not_before = jobs.parse_timestamp(row["not_before"])
    assert not_before is not None
    assert timedelta(seconds=25) <= not_before - jobs.utcnow() <= timedelta(seconds=35)
    assert row["attempts"] == 1 and row["wake_count"] == 0  # a park is not a crash
    stored = _stored(env)
    assert stored["status"] == auto_delivery.RUNNING and stored["step"] == auto_delivery.STEP_CI
    assert stored["pr_number"] == 7 and stored["job_id"] == job_id
    assert stored["pid"] == os.getpid()  # the delivery records the job's own process
    assert env["gh"].called("pr", "create") and not env["gh"].called("pr", "checks")
    assert "pushed" in stored["steps"] and "pr_opened" in stored["steps"]


def test_the_ci_step_parks_again_while_ci_runs(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    env["gh"].checks = [[{"name": "test", "bucket": "pending"}]]

    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=30))
    assert woken["wake_count"] == 1 and woken["attempts"] == 1
    result = _run(env["db"], job_id, attempt=woken["attempts"])

    assert result["outcome"] == "waiting"
    row = _job(env["db"], job_id)
    assert row["state"] == jobs.WAITING and row["step"] == auto_delivery.STEP_CI
    stored = _stored(env)
    assert stored["status"] == auto_delivery.RUNNING
    assert stored["ci_started_at"] and stored["ci_green_polls"] == 0
    assert stored.get("ci_green_seen") in (None, False)


# --- CI green --------------------------------------------------------------------------------------------------------

def test_green_ci_merges_in_auto_merge_mode(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])

    # The first green poll only counts; the second confirms it (a slower workflow may register its check late).
    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=30))
    assert _run(env["db"], job_id, attempt=woken["attempts"])["outcome"] == "waiting"
    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=60))
    result = _run(env["db"], job_id, attempt=woken["attempts"])

    assert result["outcome"] == "succeeded" and result["status"] == jobs.SUCCEEDED
    stored = _stored(env)
    assert stored["status"] == auto_delivery.MERGED and stored["ci_green_seen"] is True
    assert stored["local_sync"] == {"pulled": True, "branch_deleted": True}
    assert env["gh"].called("pr", "merge")
    row = _job(env["db"], job_id)
    assert row["state"] == jobs.SUCCEEDED
    assert json.loads(row["result_json"])["status"] == auto_delivery.MERGED
    assert not _git(env["remote"], "branch", "--list", BRANCH)


def test_green_ci_leaves_the_pr_open_in_pull_request_mode(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path, mode=auto_delivery.PULL_REQUEST_MODE)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=30))
    _run(env["db"], job_id, attempt=woken["attempts"])
    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=60))

    result = _run(env["db"], job_id, attempt=woken["attempts"])

    assert result["outcome"] == "succeeded"
    stored = _stored(env)
    assert stored["status"] == auto_delivery.PR_OPEN and stored["ci"] == "PASSED"
    assert "merging is your decision" in stored["reason"]
    assert not env["gh"].called("pr", "merge")
    assert _git(env["repo"], "branch", "--list", BRANCH)  # the local branch is kept


def test_a_merge_blocker_ends_the_delivery_at_the_push_step(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    _set_blockers(env, ["the fix changes CI/GitHub configuration (.github/workflows/ci.yml); merge it yourself"])
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)

    result = _run(env["db"], job_id, attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded"
    stored = _stored(env)
    assert stored["status"] == auto_delivery.PR_OPEN and ".github" in stored["reason"]
    assert not env["gh"].called("pr", "checks") and not env["gh"].called("pr", "merge")


# --- the CI timeout, measured from ci_started_at across wakes --------------------------------------------------------

def test_the_ci_timeout_is_measured_from_ci_started_at_across_wakes(env: dict[str, Any],
                                                                   tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    env["gh"].checks = [[{"name": "test", "bucket": "pending"}]]

    # A wake 29 minutes after the first poll: still inside the 30-minute timeout, so the job parks again.
    _set_ci_started(env, jobs.utcnow() - timedelta(minutes=29))
    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=30))
    assert _run(env["db"], job_id, attempt=woken["attempts"])["outcome"] == "waiting"
    assert _stored(env)["status"] == auto_delivery.RUNNING

    # A wake 31 minutes after it: the timeout is measured from `ci_started_at`, not from this wake.
    _set_ci_started(env, jobs.utcnow() - timedelta(minutes=31))
    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=60))
    result = _run(env["db"], job_id, attempt=woken["attempts"])

    assert result["outcome"] == "succeeded"
    stored = _stored(env)
    assert stored["status"] == auto_delivery.PR_OPEN
    assert "CI did not finish within 30 minutes" in stored["reason"]
    assert not env["gh"].called("pr", "merge")


def test_the_ci_appear_timeout_is_measured_from_ci_started_at(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    env["gh"].checks = [[]]
    _set_ci_started(env, jobs.utcnow() - timedelta(minutes=6))

    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=30))
    result = _run(env["db"], job_id, attempt=woken["attempts"])

    assert result["outcome"] == "succeeded"
    assert "no CI check was reported" in _stored(env)["reason"]


# --- the gh errors, counted across wakes -----------------------------------------------------------------------------

def test_gh_errors_are_counted_across_wakes(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    env["gh"].checks_error = "HTTP 401: Bad credentials ghp_abcdefghijklmnopqrstuvwxyz0123456789"

    # Two wakes: two errors, each recorded on the delivery, and the job parks again.
    for seconds in (30, 60):
        woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=seconds))
        assert _run(env["db"], job_id, attempt=woken["attempts"])["outcome"] == "waiting"
    assert _stored(env)["ci_errors"] == 2

    # The third error is the one that stops the wait, so the count survived the parks.
    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=90))
    result = _run(env["db"], job_id, attempt=woken["attempts"])

    assert result["outcome"] == "succeeded"
    stored = _stored(env)
    assert stored["status"] == auto_delivery.PR_OPEN
    assert "could not read the PR checks" in stored["reason"]
    assert stored["ci_errors"] == 3
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in json.dumps(stored)


# --- recovery --------------------------------------------------------------------------------------------------------

def test_recovery_leaves_a_held_job_alone(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])  # the job is WAITING for CI now
    before = _stored(env)

    assert auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path) == []

    assert _stored(env) == before
    assert len(jobs.list_jobs(env["db"], kind=DELIVERY_KIND)) == 1


def test_recovery_requeues_a_delivery_whose_job_ended(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    # The job ended without the delivery recording a result (a crash, not a cancellation: that one is final).
    jobs.fail(env["db"], job_id, "the process died", retry=False)

    out = auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path)

    assert len(out) == 1 and out[0]["exec_id"] == "E1"
    assert out[0]["status"] == auto_delivery.QUEUED and out[0]["attempt"] == 1
    stored = _stored(env)
    assert stored["status"] == auto_delivery.QUEUED and stored["recovery_attempts"] == 1
    assert stored["interrupted_status"] == auto_delivery.RUNNING
    assert stored["job_id"] == out[0]["job_id"] and stored["job_id"] != job_id
    new_job = _job(env["db"], stored["job_id"])
    assert new_job["state"] == jobs.QUEUED and new_job["kind"] == DELIVERY_KIND
    with connect(env["db"]) as conn:
        events = [r[0] for r in conn.execute("SELECT event_type FROM audit_events ORDER BY event_id")]
    assert "DELIVERY_RECOVERED" in events


def test_recovery_requeues_a_delivery_whose_job_vanished(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    with connect(env["db"]) as conn:  # the job row is gone (a database restored from a backup, say)
        conn.execute("DELETE FROM engine_jobs")
        conn.commit()

    out = auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path)

    assert out[0]["status"] == auto_delivery.QUEUED
    assert _stored(env)["recovery_attempts"] == 1


def test_recovery_marks_a_delivery_failed_after_the_last_recovery(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    jobs.fail(env["db"], job_id, "the process died", retry=False)
    stored = _stored(env)
    stored["recovery_attempts"] = auto_delivery.MAX_DELIVERY_RECOVERIES
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id='E1'", (json.dumps(stored),))
        conn.commit()

    out = auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path)

    assert out == [{"exec_id": "E1", "status": auto_delivery.FAILED}]
    assert _stored(env)["status"] == auto_delivery.FAILED
    assert len(jobs.list_jobs(env["db"], kind=DELIVERY_KIND)) == 1  # no new job


def test_a_delivery_without_a_job_keeps_the_pid_rule(env: dict[str, Any], tmp_path: Path) -> None:
    state = _stored(env)
    state.update(status=auto_delivery.RUNNING, pid=999_999_99, process_start=1,
                 started_at="2026-01-01T00:00:00Z")
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id='E1'", (json.dumps(state),))
        conn.commit()

    out = auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path)

    assert out[0]["status"] == auto_delivery.QUEUED
    assert auto_delivery.describe(state)["status"] == "INTERRUPTED"


# --- the foreground `deliver --exec` ---------------------------------------------------------------------------------

def test_deliver_exec_in_the_foreground_still_finishes(env: dict[str, Any], tmp_path: Path) -> None:
    _queue(env, tmp_path)
    sleeps: list[float] = []
    now = [0.0]

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    def clock() -> datetime:
        return BASE + timedelta(seconds=now[0])

    result = auto_delivery.run_delivery(env["db"], "E1", sleep=sleep, clock=clock)

    assert result["status"] == auto_delivery.MERGED
    assert sleeps and set(sleeps) == {auto_delivery.CI_POLL_SECONDS}  # the same 30 s sleeps
    assert len(sleeps) == 2  # push, then one green poll, then the confirming poll
    assert _stored(env)["status"] == auto_delivery.MERGED


def test_deliver_exec_refuses_a_delivery_that_already_ended(env: dict[str, Any], tmp_path: Path) -> None:
    _queue(env, tmp_path)
    auto_delivery.run_delivery(env["db"], "E1", sleep=lambda seconds: None,
                               clock=lambda: BASE)

    with pytest.raises(RuntimeError, match="not queued"):
        auto_delivery.run_delivery(env["db"], "E1", sleep=lambda seconds: None, clock=lambda: BASE)


# --- a cancelled job is final (review finding 1) ---------------------------------------------------------------------

def test_a_cancelled_job_ends_the_delivery_as_cancelled_and_never_requeues(env: dict[str, Any],
                                                                          tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])  # the job is WAITING for CI now
    jobs.request_cancel(env["db"], job_id)  # the user cancelled it

    shown = auto_delivery.describe(_stored(env), db_path=env["db"])
    assert shown["status"] == "CANCELLED" and shown["reason"] == auto_delivery.CANCELLED_BY_USER

    out = auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path)

    assert out == [{"exec_id": "E1", "status": auto_delivery.FAILED}]
    stored = _stored(env)
    assert stored["status"] == auto_delivery.FAILED and stored["reason"] == auto_delivery.CANCELLED_BY_USER
    assert "recovery_attempts" not in stored  # a cancellation is not a recovery attempt
    assert len(jobs.list_jobs(env["db"], kind=DELIVERY_KIND)) == 1  # no new job was enqueued
    assert auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path) == []  # and it stays final


def test_the_kinds_cancel_hook_closes_the_waiting_delivery(env: dict[str, Any], tmp_path: Path) -> None:
    """The runner calls the kind's hook once the job is CANCELLED, and the delivery ends right there (ADR 0015 §2).

    Without the hook the delivery kept the `RUNNING` its last step wrote, so the status query and the GUI reported a
    delivery that would never move until the next audit's own recovery pass.
    """
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])  # waiting for CI: the delivery says RUNNING
    assert _stored(env)["status"] == auto_delivery.RUNNING
    cancelled = jobs.request_cancel(env["db"], job_id)  # a WAITING job is cancelled at once
    assert cancelled is not None and cancelled["state"] == jobs.CANCELLED

    kinds.notify_cancelled(env["db"], cancelled)  # exactly what `runner._reap` does for a cancelled child

    stored = _stored(env)
    assert stored["status"] == auto_delivery.FAILED and stored["reason"] == auto_delivery.CANCELLED_BY_USER
    assert "pid" not in stored and "process_start" not in stored
    # Idempotent: a second cancellation of the same job changes nothing, and the pass has nothing left to do.
    kinds.notify_cancelled(env["db"], cancelled)
    assert auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path) == []
    assert len(jobs.list_jobs(env["db"], kind=DELIVERY_KIND)) == 1  # no new job was enqueued


def test_the_cancel_hook_leaves_a_delivery_that_already_ended(env: dict[str, Any], tmp_path: Path) -> None:
    """A cancellation that arrives after the delivery ended never rewrites its result (ADR 0015 §3)."""
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    merged = _stored(env)
    merged.update(status=auto_delivery.MERGED, finished_at="2030-01-01T03:05:00Z")
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id='E1'", (json.dumps(merged),))
        conn.commit()
    cancelled = jobs.request_cancel(env["db"], job_id)  # a QUEUED job is cancelled at once
    assert cancelled is not None and cancelled["state"] == jobs.CANCELLED

    kinds.notify_cancelled(env["db"], cancelled)

    assert _stored(env)["status"] == auto_delivery.MERGED


def test_the_delivery_handler_stops_at_once_when_the_job_is_cancelled(env: dict[str, Any],
                                                                     tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    jobs.request_cancel(env["db"], job_id)  # a RUNNING job only gets the flag; the runner kills it

    result = _run(env["db"], job_id, attempt=claimed["attempts"])

    assert result["status"] == child.STATUS_CANCELLED
    assert _stored(env)["status"] == auto_delivery.QUEUED  # the delivery was never touched
    assert not env["gh"].called("pr", "create") and not env["gh"].called("pr", "checks")


# --- the guards never start the Engine (review finding 4) ------------------------------------------------------------

# --- the Engine's own periodic pass (ADR 0015 §2) ---------------------------------------------------------------------

def test_the_engines_recovery_pass_restarts_a_delivery_whose_job_ended(env: dict[str, Any], tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    """`runner._recover` runs `recover_interrupted_deliveries`, so the Engine recovers by itself (ADR 0015 §2).

    Until it did, a delivery whose job ended stayed `RUNNING` in `delivery_json` until the next audit of the project or
    a manual `agimaestro recover`: `agimaestro_get_status` and the GUI reported a delivery that would never move.
    """
    ensured: list[Any] = []
    monkeypatch.setattr(auto_delivery, "_ensure_engine",
                        lambda *args, **kwargs: ensured.append(args))
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])  # parked, waiting for CI: the delivery says RUNNING
    jobs.fail(env["db"], job_id, "the process died", retry=False)
    home = tmp_path / "home"
    log = runner.EngineLog(home, jobs.utcnow)
    ensured.clear()  # queuing the delivery started the Engine; only the recovery is under test

    runner._recover(env["db"], "owner-1", jobs.utcnow, log, {}, home=home)

    assert ensured == []  # the Engine running the pass never starts another one
    stored = _stored(env)
    assert stored["status"] == auto_delivery.QUEUED  # requeued for the Engine's next claim
    assert [job["state"] for job in jobs.list_jobs(env["db"], kind=DELIVERY_KIND)].count(jobs.QUEUED) == 1
    lines = (paths.engine_logs_dir(home) / log.path().name).read_text(encoding="utf-8")
    assert "DELIVERY_RECOVERED" in lines


def test_the_engines_recovery_pass_closes_a_cancelled_delivery(env: dict[str, Any], tmp_path: Path) -> None:
    """A delivery whose job the user cancelled ends `FAILED` on the pass, and is never requeued (ADR 0015 §3)."""
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    jobs.request_cancel(env["db"], job_id)
    home = tmp_path / "home"

    runner._recover(env["db"], "owner-1", jobs.utcnow, runner.EngineLog(home, jobs.utcnow), {}, home=home)

    stored = _stored(env)
    assert stored["status"] == auto_delivery.FAILED and stored["reason"] == auto_delivery.CANCELLED_BY_USER
    assert len(jobs.list_jobs(env["db"], kind=DELIVERY_KIND)) == 1  # no second job


def test_recovery_can_requeue_without_starting_the_engine(env: dict[str, Any], tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    ensured: list[Any] = []
    monkeypatch.setattr(auto_delivery, "_ensure_engine",
                        lambda app_home, db_path, ensure: ensured.append((app_home, db_path)) or None)
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])
    jobs.fail(env["db"], job_id, "the process died", retry=False)

    ensured.clear()  # queuing the delivery started the Engine; only the recovery is under test
    out = auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path, start_engine=False)

    assert out[0]["status"] == auto_delivery.QUEUED and not ensured  # requeued, and no process was spawned
    assert _job(env["db"], out[0]["job_id"])["state"] == jobs.QUEUED


def test_the_audit_guards_recover_deliveries_without_starting_the_engine(
        env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import audit_launcher

    seen: list[dict[str, Any]] = []

    def fake_recover(db_path: Path, app_home: Path | None = None, **kwargs: Any) -> list[dict[str, Any]]:
        seen.append({"db_path": db_path, "app_home": app_home, **kwargs})
        return []

    monkeypatch.setattr(auto_delivery, "recover_interrupted_deliveries", fake_recover)

    audit_launcher.audit_now_guards(env["db"], tmp_path, project_key="p")

    assert seen and seen[0]["start_engine"] is False


# --- an unreadable job row is not a lost delivery (review finding 5) -------------------------------------------------

def test_an_unreadable_job_row_never_marks_a_live_delivery_interrupted(env: dict[str, Any], tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])  # RUNNING, waiting for CI
    before = _stored(env)

    def broken(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("database is locked")

    monkeypatch.setattr(jobs, "get_job", broken)

    assert auto_delivery._job_state(env["db"], job_id) is auto_delivery._JOB_UNKNOWN
    assert auto_delivery._job_state(None, job_id) is auto_delivery._JOB_UNKNOWN
    assert auto_delivery.describe(before, db_path=env["db"])["status"] == auto_delivery.RUNNING
    assert auto_delivery.recover_interrupted_deliveries(env["db"], tmp_path) == []
    assert _stored(env) == before


# --- one runner per delivery (review finding 6) ----------------------------------------------------------------------

def test_deliver_exec_refuses_a_delivery_an_engine_job_is_running(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])  # RUNNING, the job is WAITING for CI

    with pytest.raises(RuntimeError, match=f"agimaestro jobs show {job_id}"):
        auto_delivery.run_delivery(env["db"], "E1", sleep=lambda seconds: None, clock=lambda: BASE)
    # The step itself refuses a runner that is not the job recorded in the delivery.
    with pytest.raises(RuntimeError, match="not running it again"):
        auto_delivery.run_delivery_step(env["db"], "E1", sleep=lambda seconds: None)
    assert _stored(env)["status"] == auto_delivery.RUNNING


def test_a_running_delivery_without_a_job_is_advanced_only_by_the_process_that_claimed_it(
        env: dict[str, Any], tmp_path: Path) -> None:
    state = _stored(env)
    state.update(status=auto_delivery.RUNNING, pid=999_999_99, process_start=1, step=auto_delivery.STEP_CI)
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id='E1'", (json.dumps(state),))
        conn.commit()

    with pytest.raises(RuntimeError, match="another process"):
        auto_delivery.run_delivery_step(env["db"], "E1", sleep=lambda seconds: None)


# --- a retry looks for what the previous attempt already did (review finding 9) --------------------------------------

def test_an_engine_retry_does_not_push_again_when_the_pr_is_already_merged(env: dict[str, Any],
                                                                          tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    # The first attempt claimed the delivery and died in the push step: the delivery is RUNNING, step `push`.
    stored = _stored(env)
    stored.update(status=auto_delivery.RUNNING, step=auto_delivery.STEP_PUSH, steps=[], job_id=job_id,
                  pid=os.getpid(), process_start=0)
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id='E1'", (json.dumps(stored),))
        conn.commit()
    jobs.fail(env["db"], job_id, jobs.LEASE_EXPIRED, retry=True)  # the lease expired: the job is queued again
    retried = _claim(env["db"], job_id)
    assert retried["attempts"] == 2
    env["gh"].prs = [{"number": 7, "url": "https://github.com/me/proj/pull/7", "headRefOid": env["sha"],
                      "isCrossRepository": False}]

    result = _run(env["db"], job_id, attempt=retried["attempts"])

    assert result["outcome"] == "succeeded"
    stored = _stored(env)
    assert stored["status"] == auto_delivery.MERGED and "already_merged" in stored["steps"]
    assert not env["gh"].called("pr", "create") and not env["gh"].called("pr", "merge")


def test_a_merged_pr_found_by_the_ci_step_ends_the_delivery_merged(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _run(env["db"], job_id, attempt=claimed["attempts"])  # the push step opened the PR; the job waits for CI
    stored = _stored(env)
    stored["ci_green_polls"] = 1  # the next green poll is the confirming one
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id='E1'", (json.dumps(stored),))
        conn.commit()
    env["gh"].state = "MERGED"  # the merge happened, but the delivery never recorded it

    woken = _wake(env["db"], job_id, at=BASE + timedelta(seconds=30))
    result = _run(env["db"], job_id, attempt=woken["attempts"])

    assert result["outcome"] == "succeeded"
    stored = _stored(env)
    assert stored["status"] == auto_delivery.MERGED and "already_merged" in stored["steps"]
    assert not env["gh"].called("pr", "merge")


# --- a failed delivery is a failed job (review finding 10) -----------------------------------------------------------

def test_a_failed_delivery_ends_the_job_failed(env: dict[str, Any], tmp_path: Path) -> None:
    state = _queue(env, tmp_path)
    job_id = state["job_id"]
    claimed = _claim(env["db"], job_id)
    _git(env["repo"], "switch", "-q", BRANCH)  # someone moved the review branch after the fix
    (env["repo"] / "a.py").write_text("x = 3\n", encoding="utf-8")
    _git(env["repo"], "commit", "-q", "-am", "someone else")
    _git(env["repo"], "switch", "-q", "main")

    result = _run(env["db"], job_id, attempt=claimed["attempts"])

    assert result["outcome"] == "failed" and result["status"] == jobs.FAILED
    row = _job(env["db"], job_id)
    assert row["state"] == jobs.FAILED and "review branch changed" in str(row["error"])
    assert _stored(env)["status"] == auto_delivery.FAILED
