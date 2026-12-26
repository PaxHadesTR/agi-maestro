"""The journal of the program's own actions (ADR 0025 §6)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agi_maestro.db import initialize
from agi_maestro.upkeep import journal

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "database" / "agi-maestro.db"
    initialize(path)
    return path


def _record(db, **changes):
    fields = {"kind": journal.REPAIR, "code": "audit_retry", "subject": "JOB-1", "reason": "the verifier did not answer",
              "now": NOW}
    return journal.record(db, **{**fields, **changes})


def test_an_action_is_stored_and_read_back(db):
    action = _record(db, before={"path": "a"}, after={"path": "b"}, undo={"operation": "move_back"}, project_key=None)
    found = journal.get(db, action)
    assert found["before"] == {"path": "a"} and found["after"] == {"path": "b"}
    assert found["status"] == journal.DONE and found["can_undo"] is True
    assert journal.get(db, "UPK-none") is None


def test_the_newest_action_comes_first_and_filters_apply(db):
    first = _record(db)
    second = _record(db, code="holder_missing", subject="ruff", now=NOW + timedelta(hours=1))
    assert [row["action_id"] for row in journal.recent(db)] == [second, first]
    assert [row["action_id"] for row in journal.recent(db, code="audit_retry")] == [first]
    assert [row["action_id"] for row in journal.recent(db, since=NOW + timedelta(minutes=1))] == [second]


def test_a_limit_counts_per_code_and_subject_and_failed_attempts_count(db):
    _record(db, status=journal.FAILED)
    assert journal.already_done(db, "audit_retry", "JOB-1", now=NOW)
    assert not journal.already_done(db, "audit_retry", "JOB-2", now=NOW)
    assert not journal.already_done(db, "audit_retry", "JOB-1", times=2, now=NOW)


def test_a_limit_inside_a_window_ends_with_the_window(db):
    _record(db)
    day = timedelta(days=1)
    assert journal.already_done(db, "audit_retry", "JOB-1", within=day, now=NOW + timedelta(hours=23))
    assert not journal.already_done(db, "audit_retry", "JOB-1", within=day, now=NOW + timedelta(hours=25))


def test_an_undone_action_is_refused_for_good_and_keeps_its_status(db):
    action = _record(db, undo={"operation": "x"})
    assert journal.set_status(db, action, journal.UNDONE, now=NOW)
    assert journal.already_done(db, "audit_retry", "JOB-1", within=timedelta(days=1), now=NOW + timedelta(days=90))
    assert not journal.set_status(db, action, journal.KEPT)
    assert journal.get(db, action)["can_undo"] is False


def test_an_undone_row_is_only_taken_from_done_or_kept(db):
    """`settle` reverts a change another writer already reverted: the owner's undo never overwrites that."""
    reverted = _record(db, status=journal.REVERTED, undo={"operation": "x"})
    assert journal.set_status(db, reverted, journal.UNDONE, now=NOW) is False
    assert journal.get(db, reverted)["status"] == journal.REVERTED
    failed = _record(db, status=journal.FAILED, undo={"operation": "x"})
    assert journal.set_status(db, failed, journal.UNDONE, now=NOW) is False
    assert journal.get(db, failed)["status"] == journal.FAILED
    kept = _record(db, status=journal.KEPT, undo={"operation": "x"})
    assert journal.set_status(db, kept, journal.UNDONE, now=NOW) is True


def test_claiming_an_undo_is_one_move_and_only_one_caller_makes_it(db):
    """The claim is what decides who undoes: two callers cannot both believe the row was theirs."""
    action = _record(db, undo={"operation": "x"})
    assert journal.claim_undone(db, action, now=NOW) is True
    assert journal.claim_undone(db, action, now=NOW) is False
    assert journal.get(db, action)["status"] == journal.UNDONE
    reverted = _record(db, status=journal.REVERTED, undo={"operation": "x"})
    assert journal.claim_undone(db, reverted, now=NOW) is False
    assert journal.get(db, reverted)["status"] == journal.REVERTED


def test_a_released_claim_puts_the_row_back_with_its_error(db):
    action = _record(db, undo={"operation": "x"})
    assert journal.claim_undone(db, action, now=NOW)
    assert journal.release_undone(db, action, journal.DONE, error="the operation refused", now=NOW)
    row = journal.get(db, action)
    assert row["status"] == journal.DONE and row["error"] == "the operation refused"
    assert journal.release_undone(db, action, journal.DONE, now=NOW) is False  # only the claim is released


def test_an_unknown_value_is_refused(db):
    with pytest.raises(ValueError):
        _record(db, kind="MAGIC")
    with pytest.raises(ValueError):
        journal.set_status(db, "UPK-1", "MAYBE")
