"""Unit tests for agi_maestro.model_outcomes (ADR 0024 §4)."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agi_maestro import db
from agi_maestro.backends.base import Eligibility, ModelInfo
from agi_maestro.dispatcher import Candidate
from agi_maestro.model_outcomes import (
    BROKEN_FAILURE_THRESHOLD,
    HALF_LIFE_DAYS,
    PRIOR_STRENGTH,
    PRIOR_SUCCESS_RATE,
    RECENT_WINDOW,
    Outcome,
    broke_now,
    broken,
    candidate_on_trial,
    on_trial,
    outcomes,
    trial_checker,
)


def _insert_dispatch(
    db_path: Path,
    *,
    requested_model: str,
    observed_model: str | None = None,
    dispatch_status: str = "OK",
    task_type: str = "PRIMARY_AUDIT",
    budget_kind: str | None = "audit",
    created_at: str = "2026-12-22T12:00:00+00:00",
    execution_duration: float = 0.0,
    total_tokens: int = 0,
    cost_usd: float | None = None,
    error_code: str | None = None,
) -> None:
    with db.connect(db_path) as conn:
        conn.execute(
            """INSERT INTO model_dispatches (
                dispatch_id, task_type, task_risk, requested_model, observed_model,
                routing_policy_version, total_tokens, execution_duration, cost_usd,
                error_code, dispatch_status, budget_kind, created_at
            ) VALUES (?, ?, 'NORMAL', ?, ?, 'v2', ?, ?, ?, ?, ?, ?, ?)""",
            (
                f"d-{uuid.uuid4().hex}",
                task_type,
                requested_model,
                observed_model,
                total_tokens,
                execution_duration,
                cost_usd,
                error_code,
                dispatch_status,
                budget_kind,
                created_at,
            ),
        )


def _insert_quality_metric(
    db_path: Path,
    *,
    observed_model: str,
    confirmed: int,
    partial: int,
    rejected: int,
    created_at: str = "2026-12-22T12:00:00+00:00",
) -> None:
    project_key = "proj-outcomes"
    run_id = f"run-{uuid.uuid4().hex}"
    with db.connect(db_path) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO projects (project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES (?, ?, ?, ?)",
            (project_key, "repo", "/tmp/repo", "proj-id"),
        )
        conn.execute(
            "INSERT INTO audit_runs (run_id, project_key, status) VALUES (?, ?, 'COMPLETED')",
            (run_id, project_key),
        )
        conn.execute(
            """INSERT INTO audit_quality_metrics (
                project_key, audit_run_id, observed_model,
                confirmed_findings, partially_confirmed_findings, rejected_findings,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (project_key, run_id, observed_model, confirmed, partial, rejected, created_at),
        )


def _candidate(ref: str, *, line: str = "gemini-4-neon", family: str = "gemini") -> Candidate:
    return Candidate(
        ref=ref,
        info=ModelInfo(
            ref=ref,
            provider_model_id=ref.partition(":")[2] or ref,
            family=family,
            line=line,
        ),
        eligibility=Eligibility.ACTIVE,
    )


def test_outcomes_missing_db_returns_empty_without_creating_file(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.sqlite3"
    assert outcomes(missing) == {}
    assert not missing.exists()


def test_status_groups_success_failure_and_ignored(tmp_path: Path) -> None:
    db_path = tmp_path / "maestro.db"
    db.initialize(db_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    ts = now.isoformat()

    for status in ("OK", "SUCCESS"):
        _insert_dispatch(
            db_path,
            requested_model="agy:gemini-4-neon-high",
            observed_model="gemini-4-neon-high",
            dispatch_status=status,
            budget_kind="audit",
            created_at=ts,
            execution_duration=10.0,
            total_tokens=1000,
        )
    for status in ("FAILED", "TIMEOUT", "SCHEMA_INVALID", "CLI_EXECUTION_FAILED"):
        _insert_dispatch(
            db_path,
            requested_model="agy:gemini-4-neon-high",
            observed_model="gemini-4-neon-high",
            dispatch_status=status,
            budget_kind="audit",
            created_at=ts,
            execution_duration=20.0,
            total_tokens=2000,
        )
    for ignored in (
        "QUOTA_EXHAUSTED",
        "AUTH_REQUIRED",
        "UNAVAILABLE",
        "MODEL_UNAVAILABLE",
        "POLICY_DENIED",
        "BUDGET_EXHAUSTED",
        "SKIPPED",
        "PENDING",
        "MODEL_SUBSTITUTED",
    ):
        _insert_dispatch(
            db_path,
            requested_model="agy:gemini-4-neon-high",
            observed_model="gemini-4-neon-high",
            dispatch_status=ignored,
            budget_kind="audit",
            created_at=ts,
            execution_duration=999.0,
            total_tokens=999999,
        )

    result = outcomes(db_path, now=now)
    assert list(result.keys()) == [("gemini-4-neon-high", "audit")]
    out = result[("gemini-4-neon-high", "audit")]
    assert out.successes == 2
    assert out.failures == 4
    # The last six counted statuses — one more than the broken window — and no ignored status among them.
    assert out.recent_statuses == ("OK", "SUCCESS", "FAILED", "TIMEOUT", "SCHEMA_INVALID", "CLI_EXECUTION_FAILED")
    assert out.median_seconds == pytest.approx(20.0)
    assert out.mean_tokens == pytest.approx((2 * 1000 + 4 * 2000) / 6)
    assert out.last_seen == now


def test_legacy_rows_without_budget_kind_and_non_real_work_skipped(tmp_path: Path) -> None:
    db_path = tmp_path / "maestro.db"
    db.initialize(db_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    ts = now.isoformat()

    # Legacy rows (budget_kind IS NULL) map by task_type and fall back to requested_model slug.
    _insert_dispatch(
        db_path,
        requested_model="agy:gemini-4-neon-high",
        observed_model=None,
        dispatch_status="OK",
        task_type="PRIMARY_AUDIT",
        budget_kind=None,
        created_at=ts,
    )
    _insert_dispatch(
        db_path,
        requested_model="vibe:glm-5-3",
        observed_model=None,
        dispatch_status="SUCCESS",
        task_type="CRITICAL_VERIFICATION",
        budget_kind=None,
        created_at=ts,
    )
    _insert_dispatch(
        db_path,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        dispatch_status="OK",
        task_type="REPAIR_PLANNING",
        budget_kind="",
        created_at=ts,
    )

    # Non-real work must be skipped, even if task_type looks like an audit.
    for bk, tt in (
        ("model_measure", "PRIMARY_AUDIT"),
        ("model_sync", "PRIMARY_AUDIT"),
        ("advisor_report", "PRIMARY_AUDIT"),
        ("cli", "PRIMARY_AUDIT"),
        (None, "ROUTINE_VERIFICATION"),
        (None, "MODEL_BENCHMARK"),
    ):
        _insert_dispatch(
            db_path,
            requested_model="agy:ignored-model",
            observed_model="ignored-model",
            dispatch_status="OK",
            task_type=tt,
            budget_kind=bk,
            created_at=ts,
        )

    result = outcomes(db_path, now=now)
    assert set(result.keys()) == {
        ("gemini-4-neon-high", "audit"),
        ("glm-5-3", "verification"),
        ("claude-opus-5-6", "repair"),
    }


def test_decay_with_fixed_now_and_smoothing(tmp_path: Path) -> None:
    db_path = tmp_path / "maestro.db"
    db.initialize(db_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    # 1) Single fresh failure: smoothed toward 0.8 with strength 4 -> 3.2 / 5 = 0.64.
    _insert_dispatch(
        db_path,
        requested_model="agy:one-fail",
        observed_model="one-fail",
        dispatch_status="FAILED",
        budget_kind="audit",
        created_at=now.isoformat(),
    )
    # 2) Single fresh success: (1 + 3.2) / 5 = 0.84.
    _insert_dispatch(
        db_path,
        requested_model="agy:one-ok",
        observed_model="one-ok",
        dispatch_status="OK",
        budget_kind="audit",
        created_at=now.isoformat(),
    )
    # 3) Mixed ages: 1 success 30 days ago (weight 0.5) + 1 failure 60 days ago (weight 0.25).
    _insert_dispatch(
        db_path,
        requested_model="agy:decayed",
        observed_model="decayed",
        dispatch_status="OK",
        budget_kind="verification",
        created_at=(now - timedelta(days=HALF_LIFE_DAYS)).isoformat(),
    )
    _insert_dispatch(
        db_path,
        requested_model="agy:decayed",
        observed_model="decayed",
        dispatch_status="TIMEOUT",
        budget_kind="verification",
        created_at=(now - timedelta(days=2 * HALF_LIFE_DAYS)).isoformat(),
    )

    result = outcomes(db_path, now=now)
    assert result[("one-fail", "audit")].success_rate == pytest.approx(
        (0.0 + PRIOR_STRENGTH * PRIOR_SUCCESS_RATE) / (1.0 + PRIOR_STRENGTH)
    )
    assert result[("one-ok", "audit")].success_rate == pytest.approx(
        (1.0 + PRIOR_STRENGTH * PRIOR_SUCCESS_RATE) / (1.0 + PRIOR_STRENGTH)
    )
    expected_decayed = (0.5 + PRIOR_STRENGTH * PRIOR_SUCCESS_RATE) / (0.5 + 0.25 + PRIOR_STRENGTH)
    assert result[("decayed", "verification")].success_rate == pytest.approx(expected_decayed)
    assert result[("decayed", "verification")].last_seen == now - timedelta(days=HALF_LIFE_DAYS)


def test_audit_precision_from_quality_metrics(tmp_path: Path) -> None:
    db_path = tmp_path / "maestro.db"
    db.initialize(db_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    _insert_dispatch(
        db_path,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        dispatch_status="OK",
        budget_kind="audit",
        created_at=now.isoformat(),
    )
    _insert_dispatch(
        db_path,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        dispatch_status="OK",
        budget_kind="verification",
        created_at=now.isoformat(),
    )
    # 3 confirmed, 2 partial, 1 rejected -> (3 + 0.5*2) / 6 = 4/6 = 2/3, 6 findings.
    _insert_quality_metric(
        db_path,
        observed_model="claude-opus-5-6",
        confirmed=3,
        partial=2,
        rejected=1,
        created_at=now.isoformat(),
    )

    result = outcomes(db_path, now=now)
    audit_out = result[("claude-opus-5-6", "audit")]
    assert audit_out.precision == pytest.approx(4.0 / 6.0)
    assert audit_out.precision_findings == 6

    # Non-audit kinds have no precision attached.
    verif_out = result[("claude-opus-5-6", "verification")]
    assert verif_out.precision is None
    assert verif_out.precision_findings is None


def test_broken_at_two_and_three_failures_of_five() -> None:
    assert RECENT_WINDOW == 5
    assert BROKEN_FAILURE_THRESHOLD == 3

    two_fails = Outcome(
        model_id="m",
        kind="audit",
        successes=3,
        failures=2,
        success_rate=0.7,
        recent_statuses=("OK", "FAILED", "OK", "TIMEOUT", "SUCCESS"),
    )
    three_fails = Outcome(
        model_id="m",
        kind="audit",
        successes=2,
        failures=3,
        success_rate=0.5,
        recent_statuses=("OK", "FAILED", "SCHEMA_INVALID", "TIMEOUT", "OK"),
    )
    recovered = Outcome(
        model_id="m",
        kind="audit",
        successes=3,
        failures=5,
        success_rate=0.5,
        recent_statuses=("FAILED", "FAILED", "OK", "OK", "OK"),
    )

    assert broken(two_fails) is False
    assert broken(three_fails) is True
    assert broken(recovered) is False


def test_a_model_broken_in_the_previous_window_did_not_just_break(tmp_path: Path) -> None:
    """ADR 0024 §4: only the dispatch that crosses the threshold demotes, and the previous window has to be known.

    Six counted dispatches — `[FAILED, FAILED, SUCCEEDED, FAILED, SUCCEEDED, FAILED]` — leave three failures in the
    last five, so the model broke at dispatch five and was demoted then. The sixth drops the oldest failure out of
    five, and a window read from five statuses alone can only see four of the window before it: it would call this a
    fresh break and rebuild a table that is already the broken one's.
    """
    db_path = tmp_path / "maestro.db"
    db.initialize(db_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
    ts = now.isoformat()

    for index, status in enumerate(("FAILED", "FAILED", "SUCCESS", "FAILED", "SUCCESS", "FAILED")):
        _insert_dispatch(
            db_path,
            requested_model="agy:gemini-4-neon-high",
            observed_model="gemini-4-neon-high",
            dispatch_status=status,
            budget_kind="audit",
            created_at=(now - timedelta(minutes=6 - index)).isoformat(),
        )

    out = outcomes(db_path, now=now)[("gemini-4-neon-high", "audit")]
    assert len(out.recent_statuses) == RECENT_WINDOW + 1
    assert broken(out) is True
    assert broke_now(out.recent_statuses) is False
    # The same statuses with the previous window completed by the dispatch that just left it: it broke there.
    assert broke_now(tuple(out.recent_statuses[1:])) is True


def test_on_trial_and_candidate_lookup(tmp_path: Path) -> None:
    db_path = tmp_path / "maestro.db"
    db.initialize(db_path)
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)

    # Model A: only failures in audit -> still on trial.
    _insert_dispatch(
        db_path,
        requested_model="agy:model-a",
        observed_model="model-a",
        dispatch_status="FAILED",
        budget_kind="audit",
        created_at=now.isoformat(),
    )
    # Model B: succeeded in verification -> no longer on trial (even for audit).
    _insert_dispatch(
        db_path,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        dispatch_status="OK",
        budget_kind="verification",
        created_at=now.isoformat(),
    )

    out_map = outcomes(db_path, now=now)
    assert on_trial(out_map, "never-seen") is True
    assert on_trial(out_map, "model-a") is True
    assert on_trial(out_map, "claude-opus-5-6") is False

    # Candidate lookup checks both ref slug ("opus") and line ("claude-opus-5-6").
    c_proven_by_line = _candidate("claude:opus", line="claude-opus-5-6", family="claude")
    c_trial_only_fails = _candidate("agy:model-a", line="model-a")
    c_trial_unseen = _candidate("vibe:glm-5-3", line="glm-5-3", family="glm")

    assert candidate_on_trial(out_map, c_proven_by_line) is False
    assert candidate_on_trial(out_map, c_trial_only_fails) is True
    assert candidate_on_trial(out_map, c_trial_unseen) is True

    checker = trial_checker(db_path, now=now)
    assert checker(c_proven_by_line) is False
    assert checker(c_trial_only_fails) is True
    assert checker(c_trial_unseen) is True


def test_a_cli_that_never_started_is_not_the_models_failure_and_old_failures_do_not_break_it(tmp_path: Path) -> None:
    """On the real installation three 7 ms SUBPROCESS_ERROR rows of last month marked a working model as broken."""
    from datetime import timedelta

    db = tmp_path / "outcomes.db"
    now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE model_dispatches (requested_model TEXT, observed_model TEXT, dispatch_status TEXT, "
            "task_type TEXT, budget_kind TEXT, created_at TEXT, execution_duration REAL, total_tokens INTEGER, "
            "cost_usd REAL, error_code TEXT)"
        )
        rows = [("agy:host", "SUBPROCESS_ERROR", 1)] * 3 + [("agy:old", "NONZERO_EXIT", 40)] * 3
        rows += [("agy:bad", "NONZERO_EXIT", 1)] * 3
        for ref, code, days in rows:
            conn.execute(
                "INSERT INTO model_dispatches VALUES (?, NULL, 'CLI_EXECUTION_FAILED', NULL, 'audit', ?, 1.0, 0, "
                "NULL, ?)", (ref, (now - timedelta(days=days)).isoformat(), code),
            )
    result = outcomes(db, now=now)
    assert ("host", "audit") not in result
    assert not broken(result[("old", "audit")])
    assert broken(result[("bad", "audit")])


def test_an_alias_is_judged_by_the_exact_model_it_runs_now() -> None:
    """``claude:opus`` succeeded as 5.5; when the alias moves to 5.6 the new model is on trial again."""
    from agi_maestro.model_outcomes import candidate_on_trial

    candidate = _candidate("claude:opus", line="opus", family="claude")
    done = {("claude-opus-5-5", "audit"): Outcome(model_id="claude-opus-5-5", kind="audit", successes=2, failures=0,
                                                  success_rate=0.9)}
    assert not candidate_on_trial(done, candidate, {"claude:opus": "claude-opus-5-5"})
    assert candidate_on_trial(done, candidate, {"claude:opus": "claude-opus-5-6"})
