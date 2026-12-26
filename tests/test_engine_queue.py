"""ADR 0015 §2: the Engine's job queue — migration 25 and `agi_maestro.engine.jobs`.

Every test here uses a throw-away database under `tmp_path` (the suite's `AGI_MAESTRO_HOME` isolation) and a fixed
clock, so nothing waits and nothing touches a real installation. The one concurrency test uses two threads on the
real SQLite file, which is what `BEGIN IMMEDIATE` exists for.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version
from agi_maestro.engine import jobs

BASE = datetime(2030, 1, 1, 3, 0, tzinfo=timezone.utc)


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _at(minutes: float = 0) -> datetime:
    return BASE + timedelta(minutes=minutes)


# --- migration 25 ----------------------------------------------------------------------------------------------------

def test_migration_25_adds_the_engine_jobs_table(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert SCHEMA_VERSION >= 25
    with connect(db) as conn:
        conn.execute("DROP TABLE engine_jobs")
        conn.execute("PRAGMA user_version = 24")
        conn.commit()
    assert schema_version(db) == 24

    out = initialize(db, backup=False)

    assert [migration["version"] for migration in out["applied"]] == list(range(25, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(engine_jobs)")}
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(engine_jobs)")}
    assert columns == {
        "job_id", "kind", "project_key", "payload_json", "state", "step", "priority", "not_before",
        "attempts", "max_attempts", "lease_owner", "lease_expires_at", "heartbeat_at", "pid", "process_start",
        "dedupe_key", "parent_job_id", "schedule_id", "budget_json", "result_json", "error", "cancel_requested",
        "created_at", "updated_at", "started_at", "finished_at", "wake_count",
    }
    assert {"ux_engine_jobs_active_dedupe", "idx_engine_jobs_claim"} <= indexes


def test_migration_25_is_idempotent(tmp_path: Path) -> None:
    db = _db(tmp_path)
    out = initialize(db, backup=False)
    assert out["applied"] == []
    assert schema_version(db) == SCHEMA_VERSION


def test_the_state_check_refuses_an_unknown_state(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        with connect(db) as conn:
            conn.execute("INSERT INTO engine_jobs(job_id, kind, state) VALUES('J1', 'selftest', 'BOGUS')")


def test_the_dedupe_index_lets_a_finished_job_key_be_reused(tmp_path: Path) -> None:
    db = _db(tmp_path)
    first = jobs.enqueue(db, "selftest", dedupe_key="audit:svc")
    second = jobs.enqueue(db, "selftest", dedupe_key="audit:svc")
    assert second["job_id"] == first["job_id"]
    assert second["deduplicated"] is True

    jobs.complete(db, first["job_id"], {"ok": True})
    third = jobs.enqueue(db, "selftest", dedupe_key="audit:svc")
    assert third["job_id"] != first["job_id"]
    assert third["deduplicated"] is False


def test_the_dedupe_index_refuses_a_second_active_row(tmp_path: Path) -> None:
    db = _db(tmp_path)
    jobs.enqueue(db, "selftest", dedupe_key="k")
    with pytest.raises(sqlite3.IntegrityError):
        with connect(db) as conn:
            conn.execute(
                "INSERT INTO engine_jobs(job_id, kind, state, dedupe_key) VALUES('J2', 'selftest', 'QUEUED', 'k')"
            )


# --- enqueue and claim -----------------------------------------------------------------------------------------------

def test_enqueue_stores_the_payload_and_the_defaults(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest", project_key="svc", payload={"seconds": 0}, priority=3)
    assert job["state"] == jobs.QUEUED
    assert job["kind"] == "selftest" and job["project_key"] == "svc"
    assert job["payload_json"] == '{"seconds": 0}'
    assert job["priority"] == 3
    assert job["attempts"] == 0 and job["max_attempts"] == jobs.DEFAULT_MAX_ATTEMPTS
    assert job["job_id"].startswith("JOB-") and len(job["job_id"]) == len("JOB-20261207T030000Z-") + 8
    assert job["deduplicated"] is False


def test_claim_takes_the_highest_priority_then_the_oldest(tmp_path: Path) -> None:
    db = _db(tmp_path)
    low = jobs.enqueue(db, "selftest", priority=0)
    high = jobs.enqueue(db, "selftest", priority=5)
    middle = jobs.enqueue(db, "selftest", priority=1)

    first = jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    second = jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    third = jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    assert [job["job_id"] for job in (first, second, third)] == [
        high["job_id"], middle["job_id"], low["job_id"],
    ]
    assert jobs.claim(db, "owner-1", now=_at(), lease_seconds=60) is None


def test_claim_sets_the_lease_the_start_and_one_attempt(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    claimed = jobs.claim(db, "owner-1", now=_at(), lease_seconds=120)
    assert claimed is not None
    assert claimed["job_id"] == job["job_id"]
    assert claimed["state"] == jobs.RUNNING
    assert claimed["lease_owner"] == "owner-1"
    assert claimed["attempts"] == 1
    assert claimed["started_at"] == jobs.stamp(_at())
    assert claimed["lease_expires_at"] == jobs.stamp(_at(minutes=2))
    assert claimed["heartbeat_at"] == jobs.stamp(_at())


def test_claim_respects_not_before(tmp_path: Path) -> None:
    db = _db(tmp_path)
    jobs.enqueue(db, "selftest", not_before=_at(minutes=10))
    assert jobs.claim(db, "owner-1", now=_at(), lease_seconds=60) is None
    claimed = jobs.claim(db, "owner-1", now=_at(minutes=11), lease_seconds=60)
    assert claimed is not None and claimed["not_before"] is None


def test_a_due_waiting_job_is_claimable(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    claimed = jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    assert claimed is not None
    parked = jobs.wait(db, job["job_id"], _at(minutes=30), "quota")
    assert parked is not None and parked["state"] == jobs.WAITING
    assert jobs.claim(db, "owner-1", now=_at(minutes=10), lease_seconds=60) is None

    again = jobs.claim(db, "owner-1", now=_at(minutes=31), lease_seconds=60)

    assert again is not None and again["job_id"] == job["job_id"]
    assert again["state"] == jobs.RUNNING
    # A park is not a crash: the wake is counted, the attempt is not (ADR 0015 §2).
    assert again["attempts"] == 1 and again["wake_count"] == 1


def test_claim_of_a_waiting_job_counts_a_wake_not_an_attempt(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    first = jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    assert first is not None and first["attempts"] == 1 and first["wake_count"] == 0

    for park in range(1, 4):
        jobs.wait(db, job["job_id"], _at(minutes=10 * park), "quota")
        again = jobs.claim(db, "owner-1", now=_at(minutes=10 * park + 1), lease_seconds=60)
        assert again is not None and again["state"] == jobs.RUNNING
        assert again["attempts"] == 1  # three parks, still the first attempt
        assert again["wake_count"] == park

    # A crash after the parks still has the whole crash budget: the requeue counts the attempt, not the park.
    jobs.fail(db, job["job_id"], "the child died", retry=True)
    requeued = jobs.claim(db, "owner-1", now=_at(minutes=120), lease_seconds=60)
    assert requeued is not None and requeued["attempts"] == 2 and requeued["wake_count"] == 3


def test_claim_filters_by_kind(tmp_path: Path) -> None:
    db = _db(tmp_path)
    jobs.enqueue(db, "audit")
    wanted = jobs.enqueue(db, "selftest")
    claimed = jobs.claim(db, "owner-1", kinds=["selftest"], now=_at(), lease_seconds=60)
    assert claimed is not None and claimed["job_id"] == wanted["job_id"]
    assert jobs.claim(db, "owner-1", kinds=[], now=_at(), lease_seconds=60) is None


def test_two_owners_claiming_at_the_same_time_never_get_the_same_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job_ids = {jobs.enqueue(db, "selftest")["job_id"] for _ in range(2)}
    claimed: list[str] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(2)

    def worker(owner: str) -> None:
        try:
            barrier.wait(timeout=30)
            for _ in range(5):
                job = jobs.claim(db, owner, lease_seconds=60)
                if job is not None:
                    claimed.append(str(job["job_id"]))
        except BaseException as exc:  # noqa: BLE001 - a thread's failure must fail the test
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(f"owner-{index}",)) for index in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert errors == []
    assert sorted(claimed) == sorted(job_ids)  # each job exactly once, and no job twice
    assert len(claimed) == len(set(claimed)) == 2


# --- the lease -------------------------------------------------------------------------------------------------------

def test_renew_is_refused_for_a_foreign_owner(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    assert jobs.renew(db, job["job_id"], "owner-2", 60) is None
    renewed = jobs.renew(db, job["job_id"], "owner-1", 60)
    assert renewed is not None and renewed["lease_owner"] == "owner-1"


def test_attach_process_records_the_child(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    attached = jobs.attach_process(db, job["job_id"], "owner-1", 4242, 99)
    assert attached is not None and attached["pid"] == 4242 and attached["process_start"] == 99
    assert jobs.attach_process(db, job["job_id"], "owner-2", 1, 1) is None


def test_set_step_is_recorded_until_the_job_finishes(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    assert jobs.set_step(db, job["job_id"], "middle")["step"] == "middle"
    jobs.complete(db, job["job_id"], {})
    assert jobs.set_step(db, job["job_id"], "end") is None


# --- fencing by attempt ----------------------------------------------------------------------------------------------

def _second_attempt(db: Path, job_id: str, owner: str = "owner-1") -> None:
    """Requeue a running job and claim it again, so the row is at attempt 2 under the same owner."""
    jobs.fail(db, job_id, "requeued", retry=True)
    claimed = jobs.claim(db, owner, now=jobs.utcnow() + timedelta(minutes=5), lease_seconds=60)
    assert claimed is not None and claimed["job_id"] == job_id and claimed["attempts"] == 2


def test_a_write_from_an_earlier_attempt_is_a_no_op(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    _second_attempt(db, job["job_id"])

    assert jobs.set_step(db, job["job_id"], "end", expected_attempt=1) == {"stale": True}
    assert jobs.complete(db, job["job_id"], {"ok": True}, expected_attempt=1) == {"stale": True}
    assert jobs.fail(db, job["job_id"], "late", retry=True, expected_attempt=1) == {"stale": True}
    assert jobs.wait(db, job["job_id"], _at(minutes=30), "late", expected_attempt=1) == {"stale": True}
    assert jobs.needs_attention(db, job["job_id"], "late", None, expected_attempt=1) == {"stale": True}

    unchanged = jobs.get_job(db, job["job_id"])
    assert unchanged is not None
    assert unchanged["state"] == jobs.RUNNING
    assert unchanged["attempts"] == 2
    assert unchanged["step"] is None
    assert unchanged["result_json"] is None
    assert unchanged["error"] == "requeued"  # the stale failure did not overwrite it


def test_a_write_from_the_current_attempt_applies(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    _second_attempt(db, job["job_id"])

    assert jobs.set_step(db, job["job_id"], "middle", expected_attempt=2)["step"] == "middle"
    done = jobs.complete(db, job["job_id"], {"ok": True}, expected_attempt=2)

    assert done is not None and done["state"] == jobs.SUCCEEDED


def test_a_write_from_a_child_of_a_finished_job_answers_as_before(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.complete(db, job["job_id"], {})

    # A finished row answers as it always did: a repeat of the same ending returns the row, another one is refused.
    assert jobs.set_step(db, job["job_id"], "end", expected_attempt=1) is None
    assert jobs.wait(db, job["job_id"], _at(minutes=30), "late", expected_attempt=1) is None
    assert jobs.complete(db, job["job_id"], {"again": True}, expected_attempt=1)["state"] == jobs.SUCCEEDED


# --- ending a job ----------------------------------------------------------------------------------------------------

def test_fail_with_a_retry_backs_off_then_fails_at_max_attempts(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest", max_attempts=2)
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    retried = jobs.fail(db, job["job_id"], "boom", retry=True)
    assert retried is not None
    assert retried["state"] == jobs.QUEUED
    assert retried["error"] == "boom"
    assert retried["finished_at"] is None
    # The backoff is measured from the real clock (`fail` has no `now`), so it is checked as a window.
    not_before = jobs.parse_timestamp(retried["not_before"])
    assert not_before is not None
    assert 25 <= (not_before - jobs.utcnow()).total_seconds() <= 35

    jobs.claim(db, "owner-1", now=_at(minutes=5), lease_seconds=60)
    failed = jobs.fail(db, job["job_id"], "boom again", retry=True)
    assert failed is not None
    assert failed["state"] == jobs.FAILED
    assert failed["attempts"] == 2 and failed["finished_at"] is not None


def test_fail_without_a_retry_fails_at_once(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    failed = jobs.fail(db, job["job_id"], "no retry", retry=False)
    assert failed is not None and failed["state"] == jobs.FAILED


def test_wait_parks_the_job_with_its_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    parked = jobs.wait(db, job["job_id"], _at(minutes=20), "quota until 04:00")
    assert parked is not None
    assert parked["state"] == jobs.WAITING
    assert parked["not_before"] == jobs.stamp(_at(minutes=20))
    assert parked["error"] == "quota until 04:00"
    assert parked["lease_owner"] is None and parked["pid"] is None


def test_needs_attention_keeps_the_reason_and_the_command(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    parked = jobs.needs_attention(db, job["job_id"], "BUDGET_EXHAUSTED", "agimaestro jobs cancel JOB-1")
    assert parked is not None
    assert parked["state"] == jobs.NEEDS_ATTENTION
    assert parked["error"] == "BUDGET_EXHAUSTED"
    document = jobs.job_document(parked)
    assert document["command"] == "agimaestro jobs cancel JOB-1"
    assert document["result"] == {"command": "agimaestro jobs cancel JOB-1"}


def test_resuming_a_job_starts_its_park_count_again(tmp_path: Path) -> None:
    """`jobs resume` clears `wake_count` and the payload's reserve counter (ADR 0015 §5, ADR 0016 §2).

    A job that waits for the user after `[engine] max_quota_parks` parks has `wake_count` at the cap. If the user's
    resume left it there, the very first transient park after resuming would move the job straight back to
    `NEEDS_ATTENTION` instead of retrying.
    """
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest", payload={"reserve_parks": 3, "project_key": "p"})
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.needs_attention(db, job["job_id"], "the provider quota is still exhausted after 8 parks",
                         "agimaestro jobs show JOB-1")
    with connect(db) as conn:  # the eight parks the cap counts, plus three the payload counts as reserve ones
        conn.execute("UPDATE engine_jobs SET wake_count=8 WHERE job_id=?", (job["job_id"],))
        conn.commit()

    resumed = jobs.requeue(db, job["job_id"], now=_at(minutes=5))

    assert resumed is not None and resumed["state"] == jobs.QUEUED
    assert resumed["wake_count"] == 0
    assert resumed["attempts"] == 1  # the user's decision is not a crash
    payload = json.loads(str(resumed["payload_json"]))
    assert "reserve_parks" not in payload and payload["project_key"] == "p"
    # The job runs again, and the first park after the resume counts one, not the ninth: it parks instead of bouncing
    # straight back to NEEDS_ATTENTION.
    claimed = jobs.claim(db, "owner-1", now=_at(minutes=6), lease_seconds=60)
    assert claimed is not None and claimed["attempts"] == 2 and claimed["wake_count"] == 0
    parked = jobs.wait(db, job["job_id"], _at(minutes=30), "the provider quota is exhausted")
    assert parked is not None and parked["state"] == jobs.WAITING and parked["wake_count"] == 0
    woken = jobs.claim(db, "owner-1", now=_at(minutes=31), lease_seconds=60)
    assert woken is not None and woken["state"] == jobs.RUNNING and woken["wake_count"] == 1


def test_fail_scrubs_the_error(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    failed = jobs.fail(db, job["job_id"], "the call failed with token=supersecretvalue123", retry=False)

    assert failed is not None
    assert "supersecretvalue123" not in str(failed["error"])
    assert "<REDACTED>" in str(failed["error"])


def test_wait_and_needs_attention_scrub_the_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)
    parked = jobs.enqueue(db, "selftest")
    human = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    waiting = jobs.wait(db, parked["job_id"], _at(minutes=30), "quota: api_key=sk-abcdefghijklmnopqrstuvwx")
    assert waiting is not None
    assert "sk-abcdefghijklmnopqrstuvwx" not in str(waiting["error"])
    assert "<REDACTED>" in str(waiting["error"])

    attention = jobs.needs_attention(db, human["job_id"], "password=hunter2hunter2", "agimaestro jobs show J1")
    assert attention is not None
    assert "hunter2hunter2" not in str(attention["error"])
    assert "<REDACTED>" in str(attention["error"])


def test_completion_is_idempotent_and_refuses_another_ending(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    first = jobs.complete(db, job["job_id"], {"answer": 42})
    second = jobs.complete(db, job["job_id"], {"answer": 43})
    assert first is not None and second is not None
    assert second["state"] == jobs.SUCCEEDED
    assert second["result_json"] == '{"answer": 42}'  # the first result stands
    assert jobs.fail(db, job["job_id"], "late", retry=False) is None

    other = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.fail(db, other["job_id"], "boom", retry=False)
    assert jobs.complete(db, other["job_id"], {}) is None


def test_complete_honours_a_cancellation(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "owner-1", 4242, 99)
    jobs.request_cancel(db, job["job_id"])

    done = jobs.complete(db, job["job_id"], {"ok": True})

    assert done is not None
    assert done["state"] == jobs.CANCELLED
    assert done["cancel_requested"] == 1
    assert done["finished_at"] is not None
    assert done["pid"] is None and done["process_start"] is None
    assert done["result_json"] is None  # a handler's result never replaces the cancellation


def test_an_ending_function_refuses_an_unknown_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert jobs.complete(db, "JOB-NOPE", {}) is None
    assert jobs.fail(db, "JOB-NOPE", "x", retry=True) is None
    assert jobs.wait(db, "JOB-NOPE", _at(), "x") is None
    assert jobs.needs_attention(db, "JOB-NOPE", "x", None) is None
    assert jobs.request_cancel(db, "JOB-NOPE") is None


# --- cancellation ----------------------------------------------------------------------------------------------------

def test_request_cancel_cancels_a_queued_job_at_once(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    cancelled = jobs.request_cancel(db, job["job_id"])
    assert cancelled is not None
    assert cancelled["state"] == jobs.CANCELLED
    assert cancelled["finished_at"] is not None
    assert jobs.claim(db, "owner-1", now=_at(), lease_seconds=60) is None


def test_request_cancel_cancels_a_waiting_job_at_once(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.wait(db, job["job_id"], _at(minutes=30), "quota")
    cancelled = jobs.request_cancel(db, job["job_id"])
    assert cancelled is not None and cancelled["state"] == jobs.CANCELLED


def test_request_cancel_cancels_a_job_that_needs_attention(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.needs_attention(db, job["job_id"], "BUDGET_EXHAUSTED", "agimaestro jobs show JOB-1")
    cancelled = jobs.request_cancel(db, job["job_id"])
    assert cancelled is not None and cancelled["state"] == jobs.CANCELLED


def test_request_cancel_only_flags_a_running_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    flagged = jobs.request_cancel(db, job["job_id"])
    assert flagged is not None
    assert flagged["state"] == jobs.RUNNING
    assert flagged["cancel_requested"] == 1

    forced = jobs.request_cancel(db, job["job_id"], force=True)
    assert forced is not None and forced["state"] == jobs.CANCELLED


def test_request_cancel_leaves_a_finished_job_alone(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.complete(db, job["job_id"], {})
    unchanged = jobs.request_cancel(db, job["job_id"])
    assert unchanged is not None and unchanged["state"] == jobs.SUCCEEDED


def test_a_cancelled_job_is_never_requeued_by_a_late_failure(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.request_cancel(db, job["job_id"])
    assert jobs.fail(db, job["job_id"], "the child died", retry=True)["state"] == jobs.CANCELLED


# --- recover_expired -------------------------------------------------------------------------------------------------

def test_recover_expired_adopts_a_live_process(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "owner-1", 4242, 99)

    result = jobs.recover_expired(
        db, now=_at(minutes=5), is_alive=lambda pid, start: (pid, start) == (4242, 99), owner="owner-2"
    )

    assert result == {"adopted": [job["job_id"]], "requeued": [], "failed": [], "cancelled": []}
    adopted = jobs.get_job(db, job["job_id"])
    assert adopted is not None
    assert adopted["state"] == jobs.RUNNING
    assert adopted["lease_owner"] == "owner-2"
    assert adopted["lease_expires_at"] == jobs.stamp(_at(minutes=7))


def test_recover_expired_requeues_a_dead_process(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "owner-1", 4242, 99)

    result = jobs.recover_expired(db, now=_at(minutes=5), is_alive=lambda pid, start: False, owner="owner-2")

    assert result == {"adopted": [], "requeued": [job["job_id"]], "failed": [], "cancelled": []}
    requeued = jobs.get_job(db, job["job_id"])
    assert requeued is not None
    assert requeued["state"] == jobs.QUEUED
    assert requeued["attempts"] == 1  # the attempt was counted at claim time
    assert requeued["lease_owner"] is None and requeued["pid"] is None
    assert requeued["error"] == jobs.LEASE_EXPIRED


def test_recover_expired_fails_a_job_out_of_attempts(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest", max_attempts=1)
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    result = jobs.recover_expired(db, now=_at(minutes=5), is_alive=lambda pid, start: False)

    assert result == {"adopted": [], "requeued": [], "failed": [job["job_id"]], "cancelled": []}
    failed = jobs.get_job(db, job["job_id"])
    assert failed is not None and failed["state"] == jobs.FAILED
    assert jobs.LEASE_EXPIRED in str(failed["error"])


def test_recover_expired_leaves_a_live_lease_alone(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=600)
    result = jobs.recover_expired(db, now=_at(minutes=1), is_alive=lambda pid, start: False)
    assert result == {"adopted": [], "requeued": [], "failed": [], "cancelled": []}
    assert jobs.get_job(db, job["job_id"])["state"] == jobs.RUNNING


def test_recover_expired_survives_a_probe_that_raises(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    def boom(pid: Any, start: Any) -> bool:
        raise OSError("the process table is unreadable")

    result = jobs.recover_expired(db, now=_at(minutes=5), is_alive=boom)
    assert result["requeued"] == [job["job_id"]]


def test_recover_expired_cancels_a_dead_cancelled_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "owner-1", 4242, 99)
    jobs.request_cancel(db, job["job_id"])

    result = jobs.recover_expired(db, now=_at(minutes=5), is_alive=lambda pid, start: False, owner="owner-2")

    assert result == {"adopted": [], "requeued": [], "failed": [], "cancelled": [job["job_id"]]}
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.CANCELLED
    assert row["cancel_requested"] == 1
    assert row["finished_at"] is not None
    assert row["pid"] is None and row["process_start"] is None
    # Never requeued, so the queue cannot run it again.
    assert jobs.claim(db, "owner-2", now=_at(minutes=6), lease_seconds=60) is None


def test_recover_expired_adopts_a_live_cancelled_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.attach_process(db, job["job_id"], "owner-1", 4242, 99)
    jobs.request_cancel(db, job["job_id"])

    result = jobs.recover_expired(
        db, now=_at(minutes=5), is_alive=lambda pid, start: (pid, start) == (4242, 99), owner="owner-2"
    )

    assert result == {"adopted": [job["job_id"]], "requeued": [], "failed": [], "cancelled": []}
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.RUNNING  # adopted, so the runner kills it on its next pass
    assert row["lease_owner"] == "owner-2"
    assert row["cancel_requested"] == 1


# --- reading ---------------------------------------------------------------------------------------------------------

def test_list_jobs_filters_and_orders(tmp_path: Path) -> None:
    db = _db(tmp_path)
    first = jobs.enqueue(db, "selftest", project_key="svc")
    second = jobs.enqueue(db, "audit", project_key="other")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)

    everything = jobs.list_jobs(db)
    assert {job["job_id"] for job in everything} == {first["job_id"], second["job_id"]}
    assert [job["job_id"] for job in jobs.list_jobs(db, state="running")] == [first["job_id"]]
    assert [job["job_id"] for job in jobs.list_jobs(db, kind="audit")] == [second["job_id"]]
    assert [job["job_id"] for job in jobs.list_jobs(db, project_key="svc")] == [first["job_id"]]
    assert len(jobs.list_jobs(db, limit=1)) == 1


def test_list_jobs_refuses_an_unknown_state(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with pytest.raises(ValueError, match="Unknown job state"):
        jobs.list_jobs(db, state="BOGUS")


def test_state_counts_and_running_jobs(tmp_path: Path) -> None:
    db = _db(tmp_path)
    running = jobs.enqueue(db, "selftest")
    jobs.claim(db, "owner-1", now=_at(), lease_seconds=60)
    jobs.enqueue(db, "selftest")

    counts = jobs.state_counts(db)
    assert counts[jobs.QUEUED] == 1 and counts[jobs.RUNNING] == 1
    assert counts[jobs.SUCCEEDED] == 0 and set(counts) == set(jobs.STATES)
    assert [job["job_id"] for job in jobs.running_jobs(db)] == [running["job_id"]]


def test_get_job_returns_none_for_an_unknown_id(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert jobs.get_job(db, "JOB-NOPE") is None


def test_the_backoff_grows_and_is_capped() -> None:
    assert jobs.backoff_seconds(1) == 30
    assert jobs.backoff_seconds(2) == 60
    assert jobs.backoff_seconds(3) == 120
    assert jobs.backoff_seconds(20) == jobs.BACKOFF_MAX_SECONDS


def test_stamp_normalizes_every_timestamp_to_one_format() -> None:
    assert jobs.stamp("2026-12-07 03:00:00") == "2026-12-07T03:00:00.000000+00:00"
    assert jobs.stamp("2026-12-07T03:00:00Z") == "2026-12-07T03:00:00.000000+00:00"
    assert jobs.stamp(BASE) == "2030-01-01T03:00:00.000000+00:00"
    assert jobs.stamp(None) is None
