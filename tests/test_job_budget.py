"""ADR 0015 §8: the per-job budget for each quota pool.

The budget is a *scope* (one Engine job, or one foreground CLI process) crossed with a *quota pool*. Every test here
uses a throw-away database under ``tmp_path`` (the suite's ``AGI_MAESTRO_HOME`` isolation) and the shared dispatcher
fakes of ``tests/dispatch_fakes.py``: no test starts a real agent CLI, runs a real Engine or touches a real
installation.

What is covered:

- migration 29 (the two columns, the index, the fault hook);
- the scope and the pool a dispatch is recorded under, for a job child and for a foreground run;
- each limit (requests, tokens, cost), ``"*"`` and a specific pool, and no limit at all;
- the verification share: an audit that exhausted its discovery budget still verifies;
- ``BUDGET_EXHAUSTED``: no fallback within the pool, another pool still tried, the event and the notification, the
  job's ``NEEDS_ATTENTION`` and the CLI's exit 4;
- the advisor turns, counted and checked;
- the validation of ``[budget]``;
- ``budget show`` and the usage ``jobs show`` prints.
"""

from __future__ import annotations

import argparse
import itertools
import json
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agi_maestro import advisor, budget, cli, cli_exit
from agi_maestro.backends.base import (
    DispatchStatus,
    Eligibility,
    EligibilityRow,
    ModelInfo,
    canonical_line,
)
from agi_maestro.backends.claude import ClaudeBackend
from agi_maestro.db import (
    SCHEMA_VERSION,
    connect,
    initialize,
    record_model_dispatch,
    schema_version,
)
from agi_maestro.discovery import HostFacts, Snapshot, save_snapshot
from agi_maestro.dispatch_bridge import record_attempt
from agi_maestro.dispatcher import Candidate, Dispatcher, DispatchTask
from agi_maestro.engine import jobs, kinds
from agi_maestro.engine import audit as audit_kind
from agi_maestro.engine import api as engine_api
from agi_maestro.model_policy import TaskType
from agi_maestro.model_registry import model_family

from dispatch_fakes import agy_backend, make_result, vibe_backend

AGY = "agy:gemini-4-hydrogen-high"
AGY_OTHER = "agy:gemini-4-hydrogen-medium"
VIBE = "vibe:glm-5-3"
POOL_GEMINI = "Gemini Models"
POOL_VIBE = "Mistral API"


# --- fixtures and helpers --------------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    """A throw-away database at the current schema version."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _one(db: Path, sql: str, *args: Any) -> Any:
    with connect(db) as conn:
        return conn.execute(sql, args).fetchone()


def _events(db: Path, event_type: str) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [
            json.loads(row[0] or "{}")
            for row in conn.execute(
                "SELECT details FROM audit_events WHERE event_type=? ORDER BY event_id", (event_type,)
            )
        ]


def _notifications(db: Path, event: str) -> int:
    with connect(db) as conn:
        return int(
            conn.execute("SELECT COUNT(*) FROM notification_outbox WHERE event=?", (event,)).fetchone()[0]
        )


def _candidate(
    ref: str,
    pool: str | None,
    *,
    family: str | None = None,
    line: str | None = None,
    eligibility: Eligibility = Eligibility.ACTIVE,
) -> Candidate:
    """One dispatcher candidate with a known pool (``None`` leaves the pool unknown)."""
    _backend, _, slug = ref.partition(":")
    info = ModelInfo(
        ref=ref,
        provider_model_id=slug,
        family=family or model_family(ref),
        line=line or canonical_line(ref),
        quota_pool=pool,
    )
    return Candidate(ref=ref, info=info, eligibility=eligibility)


def _task(cwd: Path) -> DispatchTask:
    return DispatchTask(
        task_type=TaskType.PRIMARY_AUDIT,
        prompt="audit this repository",
        cwd=cwd,
        timeout_seconds=30,
    )


def _result(ref: str, *, family: str, line: str, cost_usd: float | None = None) -> Any:
    """A scripted OK answer whose observed family and line match the candidate it is for."""
    result = make_result(ref, family=family, line=line, payload={"findings": []})
    return replace(result, cost_usd=cost_usd) if cost_usd is not None else result


def _run(
    db: Path,
    backends: Any,
    *,
    kind: str | None,
    cwd: Path,
    config: Mapping[str, Any] | None = None,
    candidates: Sequence[Candidate] | None = None,
) -> Any:
    """Dispatch one task through a real ``Dispatcher`` with the budget gate and the real recorder."""
    mapping = dict(backends) if isinstance(backends, Mapping) else {backends.name: backends}
    ranked = list(candidates or [_candidate(AGY, POOL_GEMINI)])

    def _record(task: DispatchTask, candidate: Candidate, result: Any, attempt: Any) -> None:
        record_attempt(db, task=task, candidate=candidate, result=result, attempt=attempt, budget_kind=kind)

    dispatcher = Dispatcher(
        mapping,
        recorder=_record,
        budget=budget.gate(db, kind, config=config),
    )
    return dispatcher.dispatch(_task(cwd), ranked)


def _seed_dispatch(
    db: Path,
    *,
    scope: str,
    pool: str,
    tokens: int = 0,
    cost_usd: float = 0.0,
    status: str = "OK",
    kind: str = "audit",
) -> None:
    """One already-recorded dispatch of a scope, pool and kind, as the budget counts it."""
    with connect(db) as conn:
        disp_id = record_model_dispatch(
            conn,
            task_type="PRIMARY_AUDIT",
            task_risk="NORMAL",
            requested_model=AGY,
            total_tokens=tokens,
            dispatch_status=status,
            budget_scope_id=scope,
            quota_pool=pool,
            budget_kind=kind,
        )
        conn.execute(
            "UPDATE model_dispatches SET cost_usd=? WHERE dispatch_id=?",
            (cost_usd, disp_id),
        )
        conn.commit()


def _snapshot_with_pool(db: Path, ref: str, pool: str) -> None:
    """A discovery snapshot whose model draws from ``pool``, so a backend resolves to that pool."""
    _backend, _, slug = ref.partition(":")
    info = ModelInfo(
        ref=ref,
        provider_model_id=slug,
        family=model_family(ref),
        line=canonical_line(ref),
        quota_pool=pool,
    )
    save_snapshot(
        db,
        Snapshot(
            taken_at="2026-12-07T00:00:00.000000Z",
            host=HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            models=[info],
            eligibility=[EligibilityRow(ref=ref, state=Eligibility.ACTIVE)],
            quota=[],
        ),
    )


@pytest.fixture(autouse=True)
def _fresh_scope(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Every test starts without a job's scope and with a fresh foreground scope."""
    monkeypatch.delenv(budget.SCOPE_ENV, raising=False)
    monkeypatch.delenv(budget.KIND_ENV, raising=False)
    budget.reset_scope()
    yield
    budget.reset_scope()


# --- migration 29 ----------------------------------------------------------------------------------------------------

def test_migration_29_adds_the_budget_columns_and_the_index(tmp_path: Path) -> None:
    db = _db(tmp_path)
    assert SCHEMA_VERSION >= 29
    with connect(db) as conn:
        dispatch_columns = {row["name"] for row in conn.execute("PRAGMA table_info(model_dispatches)")}
        turn_columns = {row["name"] for row in conn.execute("PRAGMA table_info(advisor_turns)")}
        dispatch_indexes = {row["name"] for row in conn.execute("PRAGMA index_list(model_dispatches)")}
        turn_indexes = {row["name"] for row in conn.execute("PRAGMA index_list(advisor_turns)")}
    assert {"budget_scope_id", "quota_pool", "budget_kind", "reservation_timeout_seconds"} <= dispatch_columns
    assert {"budget_scope_id", "quota_pool", "input_tokens", "output_tokens", "total_tokens"} <= turn_columns
    assert "idx_model_dispatches_budget" in dispatch_indexes
    assert "idx_advisor_turns_budget" in turn_indexes


def test_migration_29_is_idempotent(tmp_path: Path) -> None:
    db = _db(tmp_path)
    out = initialize(db, backup=False)
    assert out["applied"] == []
    assert schema_version(db) == SCHEMA_VERSION


def test_migration_29_reapplies_over_an_existing_column(tmp_path: Path) -> None:
    """The columns cannot be dropped, so the migration must be a no-op over them and recreate the index."""
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute("DROP INDEX IF EXISTS idx_model_dispatches_budget")
        conn.execute("PRAGMA user_version = 28")
        conn.commit()
    assert schema_version(db) == 28

    out = initialize(db, backup=False)

    assert [migration["version"] for migration in out["applied"]] == list(range(29, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(model_dispatches)")}
    assert "idx_model_dispatches_budget" in indexes


def test_migration_29_rolls_back_on_a_fault(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute("DROP INDEX IF EXISTS idx_model_dispatches_budget")
        conn.execute("PRAGMA user_version = 28")
        conn.commit()

    def fail(_conn: Any, stage: str) -> None:
        if stage == "before_commit":
            raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        initialize(db, _migration_fault_hook=fail, backup=False)

    assert schema_version(db) == 28
    with connect(db) as conn:
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(model_dispatches)")}
    assert "idx_model_dispatches_budget" not in indexes


# --- the scope and the pool ------------------------------------------------------------------------------------------

def test_a_job_child_records_the_job_scope_and_the_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "audit", project_key="svc")
    monkeypatch.setenv(budget.SCOPE_ENV, job["job_id"])
    monkeypatch.setenv(budget.KIND_ENV, "audit")
    agy = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])

    outcome = _run(db, agy, kind=None, cwd=tmp_path)

    assert outcome.ok is True
    row = _one(db, "SELECT budget_scope_id, quota_pool FROM model_dispatches")
    assert (row["budget_scope_id"], row["quota_pool"]) == (job["job_id"], POOL_GEMINI)


def test_a_foreground_run_records_its_own_scope_once_per_process(tmp_path: Path) -> None:
    db = _db(tmp_path)
    agy = agy_backend([
        _result(AGY, family="gemini", line="gemini-4-hydrogen"),
        _result(AGY, family="gemini", line="gemini-4-hydrogen"),
    ])

    assert _run(db, agy, kind="audit", cwd=tmp_path).ok is True
    assert _run(db, agy, kind="audit", cwd=tmp_path).ok is True

    with connect(db) as conn:
        scopes = [row[0] for row in conn.execute("SELECT budget_scope_id FROM model_dispatches ORDER BY rowid")]
    assert len(scopes) == 2
    assert scopes[0].startswith("CLI-")
    assert scopes[0] == scopes[1] == budget.scope_id()


def test_a_candidate_without_a_pool_records_its_backend(tmp_path: Path) -> None:
    db = _db(tmp_path)
    agy = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])

    outcome = _run(db, agy, kind="audit", cwd=tmp_path, candidates=[_candidate(AGY, None)])

    assert outcome.ok is True
    assert _one(db, "SELECT quota_pool FROM model_dispatches")["quota_pool"] == "agy"


def test_a_skipped_attempt_is_not_a_request(tmp_path: Path) -> None:
    """A skip never reached a provider, so the budget does not count it."""
    db = _db(tmp_path)
    _seed_dispatch(db, scope=budget.scope_id(), pool=POOL_GEMINI, status="SKIPPED")
    _seed_dispatch(db, scope=budget.scope_id(), pool=POOL_GEMINI, status="BUDGET_EXHAUSTED")

    usage = budget.usage_for(db, kind="audit", scope=budget.scope_id(), pool=POOL_GEMINI)

    assert usage.requests == 0


# --- the limits ------------------------------------------------------------------------------------------------------

def test_the_request_limit_stops_the_next_dispatch(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    first = _run(
        db, agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")]),
        kind="audit", cwd=tmp_path, config=config,
    )
    assert first.ok is True

    second_backend = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    second = _run(db, second_backend, kind="audit", cwd=tmp_path, config=config)

    assert second.ok is False
    assert second.result is not None and second.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert second_backend.requests == []


def test_the_token_limit_stops_the_next_dispatch(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_tokens": 5}}}}
    # The fake answer reports 10 input and 20 output tokens: 30 in total, over the limit of 5.
    first = _run(
        db, agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")]),
        kind="audit", cwd=tmp_path, config=config,
    )
    assert first.ok is True

    second_backend = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    second = _run(db, second_backend, kind="audit", cwd=tmp_path, config=config)

    assert second.result is not None and second.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert second_backend.requests == []
    assert "max_tokens" in (second.result.error_message or "")


def test_the_cost_limit_stops_the_next_dispatch(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_cost_usd": 0.5}}}}
    first = _run(
        db,
        agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen", cost_usd=1.25)]),
        kind="audit", cwd=tmp_path, config=config,
    )
    assert first.ok is True

    second_backend = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    second = _run(db, second_backend, kind="audit", cwd=tmp_path, config=config)

    assert second.result is not None and second.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert second_backend.requests == []
    assert "max_cost_usd" in (second.result.error_message or "")


def test_the_wildcard_applies_to_every_pool(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {"*": {"max_requests": 1}}}}
    assert _run(
        db, agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")]),
        kind="audit", cwd=tmp_path, config=config,
    ).ok is True

    second_backend = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    second = _run(db, second_backend, kind="audit", cwd=tmp_path, config=config)

    assert second.result is not None and second.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert second_backend.requests == []


def test_a_specific_pool_overrides_the_wildcard(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {"*": {"max_requests": 1}, POOL_GEMINI: {"max_requests": 5}}}}
    for _ in range(3):
        outcome = _run(
            db, agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")]),
            kind="audit", cwd=tmp_path, config=config,
        )
        assert outcome.ok is True, outcome.reason


def test_a_kind_without_a_limit_is_unlimited(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {}}}}
    for _ in range(3):
        outcome = _run(
            db, agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")]),
            kind="audit", cwd=tmp_path, config=config,
        )
        assert outcome.ok is True, outcome.reason


def test_the_defaults_are_generous_and_documented() -> None:
    settings = budget.settings_from_config({})

    assert settings.limit_for("audit", POOL_GEMINI).max_requests == 200
    assert settings.limit_for("audit", POOL_GEMINI).max_cost_usd == 10.0
    assert settings.limit_for("model_measure", POOL_GEMINI).max_requests == 400
    for kind in ("verification", "repair", "model_sync", "advisor_report", "cli"):
        assert settings.limit_for(kind, POOL_GEMINI).is_unlimited is True


# --- the verification share ------------------------------------------------------------------------------------------

def test_an_audit_that_exhausted_its_budget_still_verifies(tmp_path: Path) -> None:
    """``[budget.audit]`` and ``[budget.verification]`` are independent (ADR 0014 §5 keeps its share)."""
    db = _db(tmp_path)
    config = {
        "budget": {
            "audit": {POOL_GEMINI: {"max_requests": 1}},
            "verification": {POOL_GEMINI: {"max_requests": 1}},
        }
    }
    assert _run(
        db, agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")]),
        kind="audit", cwd=tmp_path, config=config,
    ).ok is True

    refused_backend = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    refused = _run(db, refused_backend, kind="audit", cwd=tmp_path, config=config)
    assert refused.result is not None and refused.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert refused_backend.requests == []

    # The verification share is its own scope, so the audit's refusal does not reach it.
    verifier = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    verified = _run(db, verifier, kind="verification", cwd=tmp_path, config=config)

    assert verified.ok is True
    assert [request.model_ref for request in verifier.requests] == [AGY]
    with connect(db) as conn:
        scopes = {
            row[0]
            for row in conn.execute("SELECT DISTINCT budget_scope_id FROM model_dispatches")
        }
    assert scopes == {budget.scope_id(), f"{budget.scope_id()}{budget.VERIFICATION_SUFFIX}"}


def test_the_verification_scope_is_the_audit_scope_with_a_suffix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(budget.SCOPE_ENV, "JOB-7")

    assert budget.scope_for("audit") == "JOB-7"
    assert budget.scope_for("verification") == "JOB-7:verification"
    assert budget.scope_for("repair") == "JOB-7"


# --- BUDGET_EXHAUSTED ------------------------------------------------------------------------------------------------

def test_a_refusal_is_not_a_fallback_within_the_pool(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    _seed_dispatch(db, scope=budget.scope_id(), pool=POOL_GEMINI)
    agy = agy_backend([])
    candidates = [_candidate(AGY, POOL_GEMINI), _candidate(AGY_OTHER, POOL_GEMINI)]

    outcome = _run(db, agy, kind="audit", cwd=tmp_path, config=config, candidates=candidates)

    assert outcome.ok is False
    assert agy.requests == []  # neither candidate of the exhausted pool was dispatched
    assert [attempt.status for attempt in outcome.attempts] == [DispatchStatus.BUDGET_EXHAUSTED, None]
    assert "BUDGET_EXHAUSTED" in (outcome.attempts[1].skipped_reason or "")


def test_another_pools_candidate_is_still_tried(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    _seed_dispatch(db, scope=budget.scope_id(), pool=POOL_GEMINI)
    agy = agy_backend([])
    vibe = vibe_backend([_result(VIBE, family="glm", line="glm-5-3")])
    candidates = [
        _candidate(AGY, POOL_GEMINI),
        _candidate(VIBE, POOL_VIBE, family="glm", line="glm-5-3"),
    ]

    outcome = _run(db, {"agy": agy, "vibe": vibe}, kind="audit", cwd=tmp_path, config=config, candidates=candidates)

    assert outcome.ok is True
    assert outcome.ref == VIBE
    assert agy.requests == []
    assert [request.model_ref for request in vibe.requests] == [VIBE]


def test_the_refusal_records_the_event_and_the_notification(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    _seed_dispatch(db, scope=budget.scope_id(), pool=POOL_GEMINI, tokens=40, cost_usd=0.25)

    outcome = _run(db, agy_backend([]), kind="audit", cwd=tmp_path, config=config)

    assert outcome.result is not None and outcome.result.status is DispatchStatus.BUDGET_EXHAUSTED
    events = _events(db, "BUDGET_EXHAUSTED")
    assert len(events) == 1
    details = events[0]
    assert details["scope"] == budget.scope_id()
    assert details["pool"] == POOL_GEMINI
    assert details["kind"] == "audit"
    assert details["limit"]["max_requests"] == 1
    assert details["usage"]["requests"] == 1
    assert details["usage"]["tokens"] == 40
    assert details["setting"] == f'[budget.audit."{POOL_GEMINI}"] max_requests'
    assert _notifications(db, "BUDGET_EXHAUSTED") == 1


def test_the_refusal_is_recorded_as_a_dispatch_row(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    _seed_dispatch(db, scope=budget.scope_id(), pool=POOL_GEMINI)

    _run(db, agy_backend([]), kind="audit", cwd=tmp_path, config=config)

    row = _one(
        db,
        "SELECT dispatch_status, fallback_reason FROM model_dispatches "
        "WHERE dispatch_status='BUDGET_EXHAUSTED'",
    )
    assert row is not None
    assert "max_requests" in (row["fallback_reason"] or "")


def test_the_audit_handler_turns_a_refusal_into_needs_attention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    job = jobs.get_job(db, jobs.enqueue(db, "audit", project_key="svc", payload={"project_key": "svc"})["job_id"])
    assert job is not None
    ctx = kinds.JobContext(job=job, db_path=db, app_home=tmp_path)
    decision = budget.BudgetDecision(
        allowed=False,
        kind="audit",
        scope=job["job_id"],
        pool=POOL_GEMINI,
        limit=budget.BudgetLimit(max_requests=1),
        usage=budget.Usage(requests=1),
        reason=f'the audit budget for pool {POOL_GEMINI!r} is exhausted: raise '
               f'[budget.audit."{POOL_GEMINI}"] max_requests',
        setting=f'[budget.audit."{POOL_GEMINI}"] max_requests',
        limit_key="max_requests",
    )

    def _refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise budget.BudgetExhausted(
            decision.reason,
            command=f'raise {decision.setting} in config.toml',
            decision=decision,
        )

    monkeypatch.setattr(cli, "scheduled_audit", _refuse)

    result = audit_kind.audit_handler(ctx)

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "max_requests" in (result.reason or "")
    assert result.command is not None and "raise" in result.command
    assert f'[budget.audit."{POOL_GEMINI}"] max_requests' in result.command


def test_the_cli_exits_4_on_a_budget_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse() -> None:
        raise budget.BudgetExhausted(
            "the audit budget is exhausted", command="raise [budget.audit] max_requests"
        )

    monkeypatch.setattr(cli, "main", _refuse)

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == cli_exit.REFUSED == 4


def test_the_refusal_is_a_cli_exit_with_the_documented_code() -> None:
    exc = budget.BudgetExhausted("refused", command="raise it")

    assert isinstance(exc, cli_exit.CliExit)
    assert exc.code == 4
    assert exc.command == "raise it"


# --- the advisor turns -----------------------------------------------------------------------------------------------

def test_advisor_turns_are_counted_and_checked(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"advisor_report": {"claude": {"max_requests": 1, "max_tokens": 500}}}}
    settings = budget.settings_from_config(config)
    advisor.record_turn(
        db,
        advisor.AdvisorTurn(
            turn_id="TURN-1",
            created_at="2026-12-07T10:00:00+00:00",
            backend="claude",
            model="opus",
            question="why?",
            answer="because",
            cost_usd=0.25,
            input_tokens=100,
            output_tokens=200,
            total_tokens=300,
            budget_scope_id="JOB-9",
            quota_pool="claude",
        ),
    )

    decision = budget.check(db, kind="advisor_report", pool="claude", scope="JOB-9", settings=settings)

    assert decision.allowed is False
    assert decision.usage.requests == 1
    assert decision.usage.tokens == 300
    assert decision.usage.cost_usd == pytest.approx(0.25)
    assert decision.setting == '[budget.advisor_report."claude"] max_requests'


def test_an_advisor_turn_under_its_limit_is_allowed(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"budget": {"advisor_report": {"claude": {"max_requests": 2}}}}
    settings = budget.settings_from_config(config)
    advisor.record_turn(
        db,
        advisor.AdvisorTurn(
            turn_id="TURN-1",
            created_at="2026-12-07T10:00:00+00:00",
            backend="claude",
            model="opus",
            question="why?",
            answer="because",
            budget_scope_id="JOB-9",
            quota_pool="claude",
        ),
    )

    assert budget.check(db, kind="advisor_report", pool="claude", scope="JOB-9", settings=settings).allowed is True


def test_ask_refuses_before_it_starts_the_advisor_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    config = {"advisor": {"backend": "claude", "model": "opus"},
              "budget": {"advisor_report": {"claude": {"max_requests": 1}}}}
    monkeypatch.setenv(budget.SCOPE_ENV, "JOB-9")
    advisor.record_turn(
        db,
        advisor.AdvisorTurn(
            turn_id="TURN-1",
            created_at="2026-12-07T10:00:00+00:00",
            backend="claude",
            model="opus",
            question="why?",
            answer="because",
            budget_scope_id="JOB-9",
            quota_pool="claude",
        ),
    )
    started: list[Any] = []

    def runner(argv: list[str], **kwargs: Any) -> Any:  # pragma: no cover - it must never be called
        started.append(argv)
        raise AssertionError("the advisor CLI must not start when the budget refuses the turn")

    with pytest.raises(budget.BudgetExhausted) as raised:
        advisor.ask(
            "why?",
            db_path=db,
            app_home=tmp_path,
            config=config,
            runner=runner,
            backend=ClaudeBackend(executable="/opt/bin/claude"),
            executable="/opt/bin/claude",
            cwd=tmp_path,
        )

    assert started == []
    assert raised.value.code == 4
    assert "max_requests" in str(raised.value)


def test_a_recorded_turn_carries_its_scope_and_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    monkeypatch.setenv(budget.SCOPE_ENV, "JOB-9")
    turn = advisor.AdvisorTurn(
        turn_id="TURN-2",
        created_at="2026-12-07T10:00:00+00:00",
        backend="claude",
        model="opus",
        question="why?",
        answer="because",
        total_tokens=42,
        budget_scope_id=budget.scope_id(),
        quota_pool="claude",
    )

    advisor.record_turn(db, turn)
    stored = advisor.get_turn(db, "TURN-2")

    assert stored is not None
    assert (stored.budget_scope_id, stored.quota_pool, stored.total_tokens) == ("JOB-9", "claude", 42)


# --- the validation of [budget] --------------------------------------------------------------------------------------

def test_validation_refuses_an_unknown_kind() -> None:
    with pytest.raises(budget.BudgetConfigError, match="unknown kind"):
        budget.validate({"budget": {"audits": {"*": {"max_requests": 1}}}})


def test_validation_refuses_an_unknown_limit_key() -> None:
    with pytest.raises(budget.BudgetConfigError, match="max_request"):
        budget.validate({"budget": {"audit": {"*": {"max_request": 1}}}})


@pytest.mark.parametrize("value", [0, -1, "many", True])
def test_validation_refuses_a_non_positive_value(value: Any) -> None:
    with pytest.raises(budget.BudgetConfigError, match="positive"):
        budget.validate({"budget": {"audit": {"*": {"max_requests": value}}}})


def test_validation_accepts_the_documented_table() -> None:
    settings = budget.validate(
        {"budget": {"audit": {POOL_GEMINI: {"max_requests": 60, "max_tokens": 4_000_000, "max_cost_usd": 5.0}}}}
    )

    limit = settings.limit_for("audit", POOL_GEMINI)
    assert (limit.max_requests, limit.max_tokens, limit.max_cost_usd) == (60, 4_000_000, 5.0)
    # The kind's wildcard default still applies to every other pool.
    assert settings.limit_for("audit", "Claude and GPT models").max_requests == 200


def test_a_lenient_read_drops_a_typo_instead_of_failing_a_dispatch() -> None:
    settings = budget.settings_from_config({"budget": {"audit": {"*": {"max_request": 1}}}})

    assert settings.limit_for("audit", POOL_GEMINI).max_requests == 200  # the default, not the typo


# --- the visibility ---------------------------------------------------------------------------------------------------

def test_budget_show_prints_the_effective_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config.toml"
    config.write_text(
        f'[budget.audit."{POOL_GEMINI}"]\nmax_requests = 60\nmax_tokens = 4000000\nmax_cost_usd = 5.0\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    monkeypatch.setattr(cli, "DB_PATH", _db(tmp_path))
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *a, **k: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "budget", "show", "--json"])

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["budget"]["audit"][POOL_GEMINI] == {
        "max_requests": 60, "max_tokens": 4_000_000, "max_cost_usd": 5.0,
    }
    assert document["budget"]["audit"]["*"]["max_requests"] == 200
    assert document["budget"]["model_measure"]["*"]["max_requests"] == 400
    assert document["budget"]["verification"] == {}
    assert document["kinds"] == list(budget.KINDS)


def test_budget_show_refuses_a_bad_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "config.toml"
    config.write_text(f'[budget.audit."{POOL_GEMINI}"]\nmax_request = 60\n', encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    monkeypatch.setattr(cli, "DB_PATH", _db(tmp_path))
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *a, **k: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "budget", "show"])

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 1
    assert "max_request" in capsys.readouterr().err


def test_jobs_show_prints_the_usage_per_pool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "audit", project_key="svc")
    _seed_dispatch(db, scope=job["job_id"], pool=POOL_GEMINI, tokens=120, cost_usd=0.25)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *a, **k: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "jobs", "show", job["job_id"], "--json"])

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["budget"]["scope"] == job["job_id"]
    assert document["budget"]["kind"] == "audit"
    pools = {pool["pool"]: pool for pool in document["budget"]["pools"]}
    assert pools[POOL_GEMINI]["requests"] == 1
    assert pools[POOL_GEMINI]["tokens"] == 120
    assert pools[POOL_GEMINI]["cost_usd"] == pytest.approx(0.25)
    assert pools[POOL_GEMINI]["limits"]["max_requests"] == 200
    assert pools[POOL_GEMINI]["limits"]["max_cost_usd"] == 10.0


def test_the_api_job_document_carries_the_same_usage(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "audit", project_key="svc")
    _seed_dispatch(db, scope=job["job_id"], pool=POOL_GEMINI, tokens=7)
    api = engine_api.EngineApi(home=tmp_path, db_path=db)

    document = api.job_document(job["job_id"])

    assert document["budget"] == jobs.job_document(jobs.get_job(db, job["job_id"]), db_path=db)["budget"]
    assert document["budget"]["scope"] == job["job_id"]
    pools = {pool["pool"]: pool for pool in document["budget"]["pools"]}
    assert pools[POOL_GEMINI]["tokens"] == 7


def test_the_usage_document_lists_the_limits_of_a_job_that_spent_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = budget.usage_document(db, scope="JOB-EMPTY", kind="audit")

    assert document["scope"] == "JOB-EMPTY"
    assert document["pools"] == []
    assert document["default_limits"] is not None
    assert document["default_limits"]["max_requests"] == 200


# --- the measurement paths --------------------------------------------------------------------------------------------

def test_a_measurement_dispatch_is_counted_under_its_kind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The measurement paths dispatch directly, so they record their own row for the budget to count."""
    db = _db(tmp_path)
    _snapshot_with_pool(db, AGY, POOL_GEMINI)
    monkeypatch.setenv(budget.SCOPE_ENV, "JOB-MEASURE")
    monkeypatch.setenv(budget.KIND_ENV, "model_measure")
    result = _result(AGY, family="gemini", line="gemini-4-hydrogen", cost_usd=0.5)

    pool = budget.check_measurement(db, backend="agy", model="gemini-4-hydrogen-high")
    budget.record_measurement(db, pool=pool, model_ref=AGY, result=result, duration_seconds=1.5)

    assert pool == POOL_GEMINI
    usage = budget.usage_for(db, kind="model_measure", scope="JOB-MEASURE", pool=POOL_GEMINI)
    assert usage.requests == 1
    assert usage.tokens == 30
    assert usage.cost_usd == pytest.approx(0.5)
    row = _one(db, "SELECT task_type, budget_scope_id, quota_pool FROM model_dispatches")
    assert (row["task_type"], row["budget_scope_id"], row["quota_pool"]) == (
        "MODEL_MEASUREMENT", "JOB-MEASURE", POOL_GEMINI,
    )


def test_a_measurement_over_its_limit_raises_before_the_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _snapshot_with_pool(db, AGY, POOL_GEMINI)
    monkeypatch.setenv(budget.SCOPE_ENV, "JOB-MEASURE")
    monkeypatch.setenv(budget.KIND_ENV, "model_measure")
    config = tmp_path / "config.toml"
    config.write_text('[budget.model_measure."*"]\nmax_requests = 1\n', encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    _seed_dispatch(db, scope="JOB-MEASURE", pool=POOL_GEMINI, kind="model_measure")

    with pytest.raises(budget.BudgetExhausted) as raised:
        budget.check_measurement(db, backend="agy", model="gemini-4-hydrogen-high")

    assert raised.value.code == 4
    assert "max_requests" in str(raised.value)


def test_the_measurement_kind_follows_the_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(budget.KIND_ENV, "model_sync")
    assert budget.measurement_kind() == "model_sync"
    monkeypatch.setenv(budget.KIND_ENV, "audit")
    assert budget.measurement_kind() == "model_measure"
    monkeypatch.delenv(budget.KIND_ENV, raising=False)
    assert budget.measurement_kind() == "model_measure"


# --- review fixes (items 1-14) ---------------------------------------------------------------------------------------

def _exhausted_outcome(kind: str, pool: str, key: str = "max_requests") -> Any:
    """Build a synthetic ``DispatchOutcome`` carrying a ``BUDGET_EXHAUSTED`` decision."""
    from agi_maestro.backends.base import DispatchResult
    from agi_maestro.dispatcher import Attempt, DispatchOutcome

    setting = budget.setting_name(kind, pool, key)
    decision = budget.BudgetDecision(
        allowed=False,
        kind=kind,
        scope=budget.scope_for(kind),
        pool=pool,
        limit=budget.BudgetLimit(max_requests=1),
        usage=budget.Usage(requests=1),
        reason=f"the {kind} budget for pool {pool!r} is exhausted: 1 requests, 0 tokens and $0.00 used against "
               f"1 requests; raise {setting}",
        setting=setting,
        limit_key=key,
    )
    res = DispatchResult(
        status=DispatchStatus.BUDGET_EXHAUSTED,
        requested_model=AGY,
        error_message=decision.reason,
        details=decision.to_dict(),
    )
    attempt = Attempt(
        ref=AGY,
        status=DispatchStatus.BUDGET_EXHAUSTED,
        skipped_reason=decision.reason,
    )
    return DispatchOutcome(
        ok=False,
        result=res,
        ref=None,
        independence=None,
        attempts=(attempt,),
        reason=f"budget exhausted: {decision.reason}",
    )


def _git_repo_for_budget(repo_dir: Path) -> str:
    """Create a minimal git repository with one committed file and return its HEAD commit."""
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True, text=True)
    subprocess.run(["git", "config", "user.email", "budget@example.com"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Budget"], cwd=repo_dir, check=True, capture_output=True)
    (repo_dir / "calculator.py").write_text(
        "def divide(a: float, b: float) -> float:\n    return a / b\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial"], cwd=repo_dir, check=True, capture_output=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True
    ).stdout.strip()


def test_routed_dispatch_checks_budget_and_records_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 1: ``dispatch_routed_task`` checks/reserves the budget and records its dispatch row."""
    db = _db(tmp_path)
    _snapshot_with_pool(db, AGY, POOL_GEMINI)
    config = tmp_path / "config.toml"
    config.write_text(f'[budget.cli."{POOL_GEMINI}"]\nmax_requests = 1\n', encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))

    fake_decision = SimpleNamespace(
        is_blocked=False,
        backend="agy",
        selected_model=SimpleNamespace(value="gemini-4-hydrogen-high"),
        blocked_reason=None,
        decision_reason="routed",
        to_dict=lambda: {"selected_model": AGY},
    )
    backend = agy_backend([
        _result(AGY, family="gemini", line="gemini-4-hydrogen", cost_usd=0.2),
        _result(AGY, family="gemini", line="gemini-4-hydrogen", cost_usd=0.2),
    ])
    monkeypatch.setattr(cli, "route_model", lambda *_a, **_k: fake_decision)
    monkeypatch.setattr("agi_maestro.backends.registry.backend_by_name", lambda _name: backend)

    first = cli.dispatch_routed_task(
        prompt="analyze this",
        task_type=TaskType.REPOSITORY_EXPLORATION,
        cwd=tmp_path,
        db_path=db,
    )
    assert first["ok"] is True
    assert len(backend.requests) == 1
    row = _one(db, "SELECT budget_scope_id, quota_pool, dispatch_status FROM model_dispatches")
    assert (row["budget_scope_id"], row["quota_pool"], row["dispatch_status"]) == (
        budget.scope_id(), POOL_GEMINI, "OK"
    )

    with pytest.raises(budget.BudgetExhausted) as raised:
        cli.dispatch_routed_task(
            prompt="analyze again",
            task_type=TaskType.REPOSITORY_EXPLORATION,
            cwd=tmp_path,
            db_path=db,
        )
    assert raised.value.code == cli_exit.REFUSED == 4
    assert len(backend.requests) == 1  # second call was never dispatched


def test_executor_reraises_budget_exhausted_without_retrying(tmp_path: Path) -> None:
    """Item 2: ``execute_approved_findings`` re-raises ``BudgetExhausted`` at once: no retry, the finding rolled back."""
    from test_executor_and_recovery import _create_isolated_git_repo, _setup_project_with_findings

    from agi_maestro import budget
    from agi_maestro.executor import execute_approved_findings

    repo_dir = tmp_path / "repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    finding = {
        "finding_id": "F-CALC-1",
        "fingerprint": "fp-calc-budget",
        "title": "ZeroDivisionError in divide",
        "category": "V3",
        "severity": "CRITICAL",
        "confidence": "CONFIRMED",
        "file_path": "calculator.py",
        "symbol": "divide",
        "line_start": 4,
        "line_end": 5,
        "evidence": "return a / b",
        "impact": "Unhandled ZeroDivisionError crash",
        "recommendation": "Raise ValueError when b == 0",
    }
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head_commit, [finding])
    calls: list[int] = []

    def remediation_fn(wt_path: Path, finding: dict, attempt: int) -> None:
        calls.append(attempt)
        (wt_path / "calculator.py").write_text("partial edit\n", encoding="utf-8")
        raise budget.BudgetExhausted(
            "the repair budget is exhausted", command='raise [budget.repair."*"] max_requests in config.toml'
        )

    with pytest.raises(budget.BudgetExhausted):
        execute_approved_findings(
            db_path,
            project_key="calc",
            approval_token=token,
            remediation_fn=remediation_fn,
            happy_test_fn=lambda *args: (True, "ok"),
            adversarial_test_fn=lambda *args: (True, "ok"),
            integration_test_fn=lambda wt: (True, "ok"),
            worktrees_root=tmp_path / "worktrees",
            checkpoints_root=tmp_path / "checkpoints",
            quarantine_root=tmp_path / "quarantine",
            min_free_mb=1,
        )

    assert calls == [0]  # one attempt: a budget refusal is never retried


def test_verification_handler_and_foreground_worker_handle_budget_exhausted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 3: standalone verification Engine job returns ``NEEDS_ATTENTION``; foreground worker raises exit 4."""
    from agi_maestro.engine import verification as verification_kind

    db = _db(tmp_path)
    job = jobs.get_job(db, jobs.enqueue(db, "verification", project_key="svc", payload={"project_key": "svc"})["job_id"])
    assert job is not None
    ctx = kinds.JobContext(job=job, db_path=db, app_home=tmp_path)
    refusal_item = {
        "job_id": "vq-1",
        "audit_run_id": "RUN-1",
        "status": "FAILED",
        "error_code": "BUDGET_EXHAUSTED",
        "error_message": f"the verification budget for pool {POOL_GEMINI!r} is exhausted",
        "budget_setting": f'[budget.verification."{POOL_GEMINI}"] max_requests',
    }

    class _StubWorker:
        def __init__(self, *_a: Any, **_k: Any) -> None:
            self._done = False

        def process_one_job(self) -> dict[str, Any] | None:
            if self._done:
                return None
            self._done = True
            return refusal_item

        def run_loop(self, **_k: Any) -> list[dict[str, Any]]:
            return [refusal_item]

    monkeypatch.setattr("agi_maestro.verification.VerificationWorker", _StubWorker)
    result = verification_kind.verification_handler(ctx)
    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert POOL_GEMINI in (result.reason or "")
    assert f'[budget.verification."{POOL_GEMINI}"] max_requests' in (result.command or "")

    monkeypatch.setattr(cli, "VerificationWorker", _StubWorker)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *a, **k: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "verifier-worker", "--once"])

    with pytest.raises(budget.BudgetExhausted) as raised:
        cli.main()
    assert raised.value.code == cli_exit.REFUSED == 4
    assert f'[budget.verification."{POOL_GEMINI}"] max_requests' in raised.value.command


def test_jobs_show_reports_usage_for_verification_jobs(tmp_path: Path) -> None:
    """Item 4: ``jobs.job_document`` reads ``<job_id>:verification`` for ``verification`` jobs."""
    db = _db(tmp_path)
    job = jobs.enqueue(db, "verification", project_key="svc")
    vscope = f"{job['job_id']}{budget.VERIFICATION_SUFFIX}"
    _seed_dispatch(db, scope=vscope, pool=POOL_GEMINI, tokens=88, cost_usd=0.4, kind="verification")

    document = jobs.job_document(jobs.get_job(db, job["job_id"]), db_path=db)

    assert document["budget"]["scope"] == vscope
    assert document["budget"]["kind"] == "verification"
    pools = {pool["pool"]: pool for pool in document["budget"]["pools"]}
    assert pools[POOL_GEMINI]["requests"] == 1
    assert pools[POOL_GEMINI]["tokens"] == 88
    assert pools[POOL_GEMINI]["cost_usd"] == pytest.approx(0.4)


def test_parallel_dispatches_respect_request_limit_atomically(tmp_path: Path) -> None:
    """Item 5: two concurrent threads against ``max_requests = 1`` allow only one dispatch and leak no PENDING row."""
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    barrier = threading.Barrier(2)

    def _slow_reply(_req: Any) -> Any:
        time.sleep(0.15)
        return _result(AGY, family="gemini", line="gemini-4-hydrogen")

    backend = agy_backend([_slow_reply, _slow_reply])

    def _worker() -> Any:
        barrier.wait(timeout=5)
        return _run(db, backend, kind="audit", cwd=tmp_path, config=config)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = [fut.result() for fut in (pool.submit(_worker), pool.submit(_worker))]

    ok_count = sum(1 for o in outcomes if o.ok)
    refused_count = sum(
        1 for o in outcomes if o.result is not None and o.result.status is DispatchStatus.BUDGET_EXHAUSTED
    )
    assert ok_count == 1
    assert refused_count == 1
    assert len(backend.requests) == 1
    assert _one(db, "SELECT COUNT(*) AS c FROM model_dispatches WHERE dispatch_status=?", budget.PENDING_STATUS)["c"] == 0


def test_a_recorder_failure_keeps_the_reserved_slot_counted(tmp_path: Path) -> None:
    """A recorder that raises must not free the budget slot: the request was made, only its row was not written.

    The reservation stays counted until it expires, so ``max_requests = 1`` still allows exactly one dispatch even
    when the recorder fails (ADR 0015 §8). Without the fix the ``PENDING`` row is deleted with nothing recorded, the
    pool reads zero usage, and the next dispatch overspends it.
    """
    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    backend = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])

    def _failing_recorder(_task: DispatchTask, _candidate: Candidate, _result: Any, _attempt: Any) -> None:
        raise sqlite3.OperationalError("database is locked")

    first = Dispatcher(
        {"agy": backend},
        recorder=_failing_recorder,
        budget=budget.gate(db, "audit", config=config),
    ).dispatch(_task(tmp_path), [_candidate(AGY, POOL_GEMINI)])

    assert first.ok is True
    assert len(backend.requests) == 1
    # The dispatch ran, so the pool spent one request: the reservation is what counts it until it expires.
    assert budget.usage_for(db, kind="audit", scope=budget.scope_id(), pool=POOL_GEMINI).requests == 1
    assert (
        _one(db, "SELECT COUNT(*) AS c FROM model_dispatches WHERE dispatch_status=?", budget.PENDING_STATUS)["c"] == 1
    )

    second_backend = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    second = _run(db, second_backend, kind="audit", cwd=tmp_path, config=config)

    assert second.ok is False
    assert second.result is not None and second.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert second_backend.requests == []


def test_two_threads_initialize_one_foreground_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two threads that enter ``scope_id()`` together get one scope, never two: a split scope splits the budget."""
    budget.reset_scope()
    barrier = threading.Barrier(2)
    counter = itertools.count()
    calls: list[str] = []

    def token_hex(_n: int) -> str:
        value = f"{next(counter):08x}"
        calls.append(value)
        try:
            barrier.wait(timeout=0.1)  # both threads are inside the initialization window at once
        except threading.BrokenBarrierError:
            pass
        return value

    monkeypatch.setattr(budget, "secrets", SimpleNamespace(token_hex=token_hex))
    seen: list[str] = []
    lock = threading.Lock()

    def _worker() -> None:
        value = budget.scope_id()
        with lock:
            seen.append(value)

    threads = [threading.Thread(target=_worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert len(seen) == 2
    assert len(calls) == 1  # one id was generated, so the second thread reused it
    assert len(set(seen)) == 1


def test_pool_for_backend_accepts_already_qualified_model_ref(tmp_path: Path) -> None:
    """Item 6: ``pool_for_backend`` does not double-prefix an already qualified ``backend:model`` ref."""
    db = _db(tmp_path)
    _snapshot_with_pool(db, AGY, POOL_GEMINI)

    assert budget.pool_for_backend(db, "agy", AGY) == POOL_GEMINI


def test_repair_reviewers_use_repair_kind_and_raise_on_budget_exhausted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 7: repair repro and diff reviewers pass ``budget_kind='repair'`` and raise ``BudgetExhausted``."""
    from agi_maestro.backends.base import AttestationLevel, AttestedModel
    from agi_maestro.repair import RepairWorker

    db = _db(tmp_path)
    (tmp_path / "test_repro.py").write_text("def test_x():\n    assert False\n", encoding="utf-8")
    worker = RepairWorker(db, run_id="RUN-R1", exec_id="EXEC-R1", worktree=tmp_path)
    fake_decision = SimpleNamespace(
        is_blocked=False,
        selected_model=SimpleNamespace(value="gemini-4-hydrogen-high"),
        backend="agy",
        blocked_reason=None,
        decision_reason="routed",
    )
    seen_kinds: list[str | None] = []

    def _fake_dispatch_structured(*_a: Any, **kwargs: Any) -> Any:
        seen_kinds.append(kwargs.get("budget_kind"))
        return _exhausted_outcome(budget.KIND_REPAIR, POOL_GEMINI)

    monkeypatch.setattr("agi_maestro.model_policy.route_model", lambda *_a, **_k: fake_decision)
    monkeypatch.setattr("agi_maestro.dispatch_bridge.dispatch_structured", _fake_dispatch_structured)
    monkeypatch.setattr(
        "agi_maestro.repair.writer_attested_model",
        lambda *_a, **_k: AttestedModel(family="glm", line="glm-5-3", attestation=AttestationLevel.CLI_STREAM),
    )
    monkeypatch.setattr("agi_maestro.repair._review_diff", lambda *_a, **_k: "diff --git a/x b/x\n+1\n")
    monkeypatch.setattr("agi_maestro.repair._review_files", lambda *_a, **_k: {"x.py": "1\n"})

    finding = {"finding_id": "F-1", "fingerprint": "fp-1", "severity": "HIGH", "category": "V3"}
    with pytest.raises(budget.BudgetExhausted):
        worker._dispatch_repro_review(finding, "test_repro.py", outcome=SimpleNamespace(ref=VIBE, result=None))
    with pytest.raises(budget.BudgetExhausted):
        worker._dispatch_review(
            finding,
            {"changed_files": ["x.py"], "notes": ""},
            {"passed": True, "summary": "ok"},
            writer=VIBE,
            outcome=SimpleNamespace(ref=VIBE, result=None),
        )
    assert seen_kinds == [budget.KIND_REPAIR, budget.KIND_REPAIR]


def test_run_model_work_propagates_budget_exhausted_from_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 8: ``evidence_job`` in ``_run_model_work`` re-raises ``BudgetExhausted``."""
    db = _db(tmp_path)
    monkeypatch.setattr("agi_maestro.model_evidence.evidence_due", lambda _db: True)

    def _exhaust(_db: Path) -> dict[str, Any]:
        raise budget.BudgetExhausted("evidence budget exhausted", command='raise [budget.model_measure."*"] max_requests')

    monkeypatch.setattr("agi_maestro.model_evidence.run_evidence", _exhaust)
    args = argparse.Namespace(probe=False, research_new=False, evidence=True, measure=False)

    with pytest.raises(budget.BudgetExhausted, match="evidence budget exhausted"):
        cli._run_model_work(args, {}, None, db_path=db, progress=lambda _m: None)


def test_replan_dispatch_passes_budget_kind_and_raises_budget_exhausted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 9: remediation replan passes explicit ``budget_kind`` and raises ``BudgetExhausted`` (and CLI re-raises)."""
    from agi_maestro import remediation_replan

    db = _db(tmp_path)
    seen_kinds: list[str | None] = []

    def _fake_dispatch_structured(*_a: Any, **kwargs: Any) -> Any:
        seen_kinds.append(kwargs.get("budget_kind"))
        return _exhausted_outcome(budget.KIND_AUDIT, POOL_GEMINI)

    monkeypatch.setattr("agi_maestro.dispatch_bridge.dispatch_structured", _fake_dispatch_structured)
    with pytest.raises(budget.BudgetExhausted) as raised:
        remediation_replan._dispatch_via_dispatcher(
            db,
            "prompt",
            schema={"type": "object"},
            schema_name="remediation-proposals",
            repo_path=tmp_path,
            task_type=TaskType.REPAIR_PLANNING,
            decision=SimpleNamespace(),
            run_id="RUN-1",
            snapshot=None,
            backends=None,
            allow_reserve=False,
        )
    assert seen_kinds == [budget.KIND_AUDIT]
    assert raised.value.code == cli_exit.REFUSED == 4

    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr("agi_maestro.remediation_replan.unsafe_remediation_findings", lambda *_a, **_k: [{"finding_id": "F-1"}])
    monkeypatch.setattr(
        "agi_maestro.remediation_replan.replan_unsafe_remediations",
        lambda *_a, **_k: (_ for _ in ()).throw(budget.BudgetExhausted("replan exhausted", command="raise it")),
    )
    with pytest.raises(budget.BudgetExhausted, match="replan exhausted"):
        cli._replan_after_finalize("svc", "RUN-1")


def test_audit_and_verification_refusals_preserve_message_and_setting() -> None:
    """Item 10: primary audit and verification refusals keep the specific pool/limit setting and error message."""
    from agi_maestro.backends.base import IndependenceLevel
    from agi_maestro.verification import _dispatcher_dispatch_result

    audit_outcome = _exhausted_outcome(budget.KIND_AUDIT, POOL_GEMINI)
    primary_res = cli._primary_dispatch_result(audit_outcome)
    assert primary_res.error_code == "BUDGET_EXHAUSTED"
    assert primary_res.budget_decision is not None
    assert primary_res.budget_decision.setting == f'[budget.audit."{POOL_GEMINI}"] max_requests'

    verif_outcome = _exhausted_outcome(budget.KIND_VERIFICATION, POOL_GEMINI)
    verif_res = _dispatcher_dispatch_result(verif_outcome, required_independence=IndependenceLevel.LINE)
    assert verif_res.error_code == "BUDGET_EXHAUSTED"
    assert verif_res.budget_setting == f'[budget.verification."{POOL_GEMINI}"] max_requests'

    class _OneShotWorker:
        def __init__(self) -> None:
            self._called = False

        def process_one_job(self) -> dict[str, Any] | None:
            if self._called:
                return None
            self._called = True
            return {
                "audit_run_id": "RUN-1",
                "status": "FAILED",
                "error_code": "BUDGET_EXHAUSTED",
                "error_message": verif_res.error_message,
                "budget_setting": verif_res.budget_setting,
            }

    collected: list[dict[str, Any]] = []
    submitted = cli._run_verification_jobs(_OneShotWorker(), "RUN-1", collected, max_verification_jobs=1)
    assert submitted is False
    assert collected[0]["error"] == verif_res.error_message
    assert collected[0]["budget_setting"] == f'[budget.verification."{POOL_GEMINI}"] max_requests'


def test_claude_advisor_one_shot_parser_extracts_token_usage() -> None:
    """Item 11: ``parse_advisor_one_shot`` populates ``input_tokens``, ``output_tokens`` and ``total_tokens``."""
    from agi_maestro.backends.claude import parse_advisor_one_shot

    stdout = json.dumps({
        "type": "result",
        "subtype": "success",
        "result": "all clear",
        "total_cost_usd": 0.12,
        "usage": {"input_tokens": 120, "output_tokens": 45, "thinking_tokens": 15},
    })
    parsed = parse_advisor_one_shot(stdout, "", 0)

    assert parsed.input_tokens == 120
    assert parsed.output_tokens == 45
    assert parsed.total_tokens == 180
    assert parsed.cost_usd == pytest.approx(0.12)


@pytest.mark.parametrize(
    "config",
    [
        {"budget": {"audit": {"*": {"max_requests": 1.9}}}},
        {"budget": {"audit": {"*": {"max_requests": "10"}}}},
        {"budget": {"audit": {"*": {"max_cost_usd": float("inf")}}}},
        {"budget": "bad"},
    ],
)
def test_validation_rejects_floats_strings_infinity_and_non_mapping_budget(config: Mapping[str, Any]) -> None:
    """Item 12: strict validation rejects floats/strings for ints, infinity for floats, and non-mapping ``budget``."""
    with pytest.raises(budget.BudgetConfigError):
        budget.validate(config)


def test_exact_token_and_cost_limits_block_next_dispatch(tmp_path: Path) -> None:
    """Item 13: reaching exact ``max_tokens`` or ``max_cost_usd`` (``>=``) stops the next dispatch."""
    db = _db(tmp_path)
    _seed_dispatch(db, scope="JOB-BOUNDARY", pool=POOL_GEMINI, tokens=100, cost_usd=2.5)

    tok_decision = budget.check(
        db,
        kind="audit",
        pool=POOL_GEMINI,
        scope="JOB-BOUNDARY",
        settings=budget.settings_from_config({"budget": {"audit": {POOL_GEMINI: {"max_tokens": 100}}}}),
    )
    assert tok_decision.allowed is False
    assert tok_decision.limit_key == "max_tokens"

    cost_decision = budget.check(
        db,
        kind="audit",
        pool=POOL_GEMINI,
        scope="JOB-BOUNDARY",
        settings=budget.settings_from_config({"budget": {"audit": {POOL_GEMINI: {"max_cost_usd": 2.5}}}}),
    )
    assert cost_decision.allowed is False
    assert cost_decision.limit_key == "max_cost_usd"


def test_chat_refuses_before_starting_interactive_advisor_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 14: ``advisor.chat`` checks ``[budget.advisor_report]`` before launching the interactive CLI."""
    db = _db(tmp_path)
    config = {
        "advisor": {"backend": "claude", "model": "opus"},
        "budget": {"advisor_report": {"claude": {"max_requests": 1}}},
    }
    monkeypatch.setenv(budget.SCOPE_ENV, "JOB-CHAT-1")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    advisor.record_turn(
        db,
        advisor.AdvisorTurn(
            turn_id="TURN-CHAT-1",
            created_at="2026-12-07T10:00:00+00:00",
            backend="claude",
            model="opus",
            question="hi",
            answer="hello",
            budget_scope_id="JOB-CHAT-1",
            quota_pool="claude",
        ),
    )
    started: list[Any] = []

    def _runner(argv: list[str], **_kwargs: Any) -> Any:  # pragma: no cover - must never run
        started.append(argv)
        raise AssertionError("interactive advisor CLI must not start when budget is exhausted")

    with pytest.raises(budget.BudgetExhausted) as raised:
        advisor.chat(
            db_path=db,
            app_home=tmp_path,
            config=config,
            runner=_runner,
            backend=ClaudeBackend(executable="/opt/bin/claude"),
            executable="/opt/bin/claude",
            cwd=tmp_path,
        )

    assert started == []
    assert raised.value.code == cli_exit.REFUSED == 4
    assert "max_requests" in str(raised.value)


# --- second review fixes ---------------------------------------------------------------------------------------------

def test_run_weekly_reraises_budget_exhausted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``weekly_scheduler.run_weekly`` re-raises ``BudgetExhausted`` instead of recording a skipped report."""
    from agi_maestro import weekly_scheduler

    db = _db(tmp_path)

    def _exhaust(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise budget.BudgetExhausted("weekly advisor budget exhausted", command="raise [budget.advisor_report] max_requests")

    monkeypatch.setattr(weekly_scheduler, "advisor_report", _exhaust)

    with pytest.raises(budget.BudgetExhausted, match="weekly advisor budget exhausted") as raised:
        weekly_scheduler.run_weekly(
            tmp_path,
            db,
            runner=lambda *_a, **_k: subprocess.CompletedProcess([], 0),
        )
    assert raised.value.code == cli_exit.REFUSED == 4


def test_one_pass_reraises_budget_exhausted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``_one_pass`` inside ``_run_primary_passes`` re-raises ``BudgetExhausted`` instead of swallowing it."""
    from dispatch_fakes import DEFAULT_V2_TABLE, _models_from_table, add_routing_table, add_snapshot

    db = _db(tmp_path)
    add_routing_table(db, DEFAULT_V2_TABLE)
    add_snapshot(db, _models_from_table(DEFAULT_V2_TABLE))
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise budget.BudgetExhausted("budget store unavailable", command="raise it")

    monkeypatch.setattr(Dispatcher, "dispatch", _boom)

    with pytest.raises(budget.BudgetExhausted, match="budget store unavailable"):
        cli._run_primary_passes(
            "svc",
            "RUN-PASS-1",
            repo=tmp_path,
            resolved={"discovery_tier": "STANDARD", "passes": [], "checks": []},
            budget_seconds=600,
            prompt="audit this repository",
            backends={"agy": agy_backend([]), "vibe": vibe_backend([])},
            superseded=None,
            on_step=None,
            resume=False,
        )


def test_budget_reserve_fails_closed_on_raising_gate(tmp_path: Path) -> None:
    """``_budget_reserve`` re-raises ``BudgetExhausted`` and fails closed on any other gate exception."""

    class _RaisingExhaustedGate:
        def reserve(self, _task: Any, _candidate: Any) -> Any:
            raise budget.BudgetExhausted("custom gate refused", command="raise it")

        def __call__(self, _task: Any, _candidate: Any) -> Any:
            raise budget.BudgetExhausted("custom gate refused", command="raise it")

    class _BrokenGate:
        def reserve(self, _task: Any, _candidate: Any) -> Any:
            raise RuntimeError("gate crashed")

        def __call__(self, _task: Any, _candidate: Any) -> Any:
            raise RuntimeError("gate crashed")

    agy_a = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    dispatcher_a = Dispatcher({"agy": agy_a}, budget=_RaisingExhaustedGate())
    with pytest.raises(budget.BudgetExhausted, match="custom gate refused"):
        dispatcher_a.dispatch(_task(tmp_path), [_candidate(AGY, POOL_GEMINI)])
    assert agy_a.requests == []

    agy_b = agy_backend([_result(AGY, family="gemini", line="gemini-4-hydrogen")])
    dispatcher_b = Dispatcher({"agy": agy_b}, budget=_BrokenGate())
    outcome = dispatcher_b.dispatch(_task(tmp_path), [_candidate(AGY, POOL_GEMINI)])
    assert outcome.ok is False
    assert outcome.result is not None and outcome.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert "budget gate unavailable" in (outcome.result.error_message or "")
    assert agy_b.requests == []


def test_engine_child_turns_uncaught_budget_exhausted_into_needs_attention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``engine.child.run_job`` turns an uncaught ``BudgetExhausted`` into ``NEEDS_ATTENTION``, never a retry."""
    from agi_maestro.engine import child

    db = _db(tmp_path)
    enqueued = jobs.enqueue(db, "audit", project_key="svc", payload={"project_key": "svc"})
    claimed = jobs.claim(db, "engine-owner-1")
    assert claimed is not None and claimed["job_id"] == enqueued["job_id"]

    def _exploding_handler(_ctx: kinds.JobContext) -> kinds.HandlerResult:
        raise budget.BudgetExhausted(
            "uncaught budget exhaustion",
            command='raise [budget.audit."Gemini Models"] max_requests in config.toml',
        )

    monkeypatch.setattr(kinds, "get", lambda _kind: kinds.Handler(kind="audit", run=_exploding_handler))

    out = child.run_job(db, enqueued["job_id"], owner="engine-owner-1", attempt=claimed["attempts"])

    assert out["status"] == child.STATUS_NEEDS_ATTENTION
    stored = jobs.get_job(db, enqueued["job_id"])
    assert stored is not None
    assert stored["state"] == jobs.NEEDS_ATTENTION
    assert "uncaught budget exhaustion" in str(stored.get("error") or "")


def test_stale_pending_reservation_is_ignored_and_cleared_at_job_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crashed ``PENDING`` reservation expires after timeout+margin (or 2h) and is cleared on job start."""
    from agi_maestro.engine import child

    db = _db(tmp_path)
    config = {"budget": {"audit": {POOL_GEMINI: {"max_requests": 1}}}}
    settings = budget.settings_from_config(config)

    # 1) Reservation with known dispatch timeout (30s): counted while fresh, ignored after 30s + 300s margin.
    decision, res = budget.reserve(
        db, kind="audit", pool=POOL_GEMINI, scope="JOB-CRASH-1", timeout_seconds=30, settings=settings
    )
    assert decision.allowed is True and res is not None
    assert budget.usage_for(db, kind="audit", scope="JOB-CRASH-1", pool=POOL_GEMINI).requests == 1

    with connect(db) as conn:
        conn.execute(
            "UPDATE model_dispatches SET created_at = datetime('now', '-600 seconds') WHERE dispatch_id=?",
            (res.dispatch_id,),
        )
        conn.commit()
    assert budget.usage_for(db, kind="audit", scope="JOB-CRASH-1", pool=POOL_GEMINI).requests == 0
    decision_after, res_after = budget.reserve(
        db, kind="audit", pool=POOL_GEMINI, scope="JOB-CRASH-1", timeout_seconds=30, settings=settings
    )
    assert decision_after.allowed is True and res_after is not None
    budget.release(res_after)

    # 2) Reservation with unknown timeout: ignored after 2 hours.
    decision_unk, res_unk = budget.reserve(
        db, kind="audit", pool=POOL_GEMINI, scope="JOB-CRASH-2", settings=settings
    )
    assert decision_unk.allowed is True and res_unk is not None
    with connect(db) as conn:
        conn.execute(
            "UPDATE model_dispatches SET created_at = datetime('now', '-3 hours') WHERE dispatch_id=?",
            (res_unk.dispatch_id,),
        )
        conn.commit()
    assert budget.usage_for(db, kind="audit", scope="JOB-CRASH-2", pool=POOL_GEMINI).requests == 0

    # 3) Job start deletes leftover PENDING reservations for the same scope.
    enqueued = jobs.enqueue(db, "audit", project_key="svc", payload={"project_key": "svc"})
    claimed = jobs.claim(db, "engine-owner-2")
    assert claimed is not None
    _, crashed_res = budget.reserve(
        db, kind="audit", pool=POOL_GEMINI, scope=enqueued["job_id"], settings=settings
    )
    assert crashed_res is not None
    assert (
        _one(
            db,
            "SELECT COUNT(*) AS c FROM model_dispatches WHERE budget_scope_id=? AND dispatch_status=?",
            enqueued["job_id"],
            budget.PENDING_STATUS,
        )["c"]
        == 1
    )

    seen_pending_inside_handler: list[int] = []

    def _ok_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
        seen_pending_inside_handler.append(
            _one(
                ctx.db_path,
                "SELECT COUNT(*) AS c FROM model_dispatches WHERE budget_scope_id=? AND dispatch_status=?",
                ctx.job_id,
                budget.PENDING_STATUS,
            )["c"]
        )
        return kinds.succeeded({"ok": True})

    monkeypatch.setattr(kinds, "get", lambda _kind: kinds.Handler(kind="audit", run=_ok_handler))
    out = child.run_job(db, enqueued["job_id"], owner="engine-owner-2", attempt=claimed["attempts"])
    assert out["status"] == child.STATUS_SUCCEEDED
    assert seen_pending_inside_handler == [0]


def test_audit_job_document_and_jobs_show_report_both_budget_scopes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An audit job reports both ``budget`` (discovery) and ``verification_budget`` in API and ``jobs show``."""
    db = _db(tmp_path)
    job = jobs.enqueue(db, "audit", project_key="svc")
    job_id = job["job_id"]
    vscope = f"{job_id}{budget.VERIFICATION_SUFFIX}"
    _seed_dispatch(db, scope=job_id, pool=POOL_GEMINI, tokens=100, cost_usd=0.2, kind="audit")
    _seed_dispatch(db, scope=vscope, pool=POOL_VIBE, tokens=50, cost_usd=0.1, kind="verification")

    api = engine_api.EngineApi(home=tmp_path, db_path=db)
    api_doc = api.job_document(job_id)

    assert api_doc["budget"]["scope"] == job_id
    assert api_doc["budget"]["kind"] == "audit"
    assert [p["pool"] for p in api_doc["budget"]["pools"]] == [POOL_GEMINI]
    assert api_doc["verification_budget"]["scope"] == vscope
    assert api_doc["verification_budget"]["kind"] == "verification"
    assert [p["pool"] for p in api_doc["verification_budget"]["pools"]] == [POOL_VIBE]

    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *a, **k: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "jobs", "show", job_id, "--json"])
    cli.main()
    cli_doc = json.loads(capsys.readouterr().out)
    assert cli_doc["budget"] == api_doc["budget"]
    assert cli_doc["verification_budget"] == api_doc["verification_budget"]


def test_verification_budget_refusal_parks_and_resumes_after_raising_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verification refused by budget is parked (``BLOCKED_CONFIGURATION``), never failed, and resumes once raised."""
    from agi_maestro.verification import VerificationWorker
    from dispatch_fakes import DEFAULT_V2_TABLE, _models_from_table, add_routing_table, add_snapshot
    from test_verification_stuck_states import F1, RUN, _seed, _verdict

    db_path = _seed(tmp_path, [F1])
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    add_snapshot(db_path, _models_from_table(DEFAULT_V2_TABLE))

    config_file = tmp_path / "config.toml"
    config_file.write_text('[budget.verification."*"]\nmax_requests = 1\n', encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config_file))
    monkeypatch.setenv(budget.SCOPE_ENV, "JOB-VERIF-PARK")
    vscope = budget.scope_for("verification")
    _seed_dispatch(db_path, scope=vscope, pool="vibe", kind="verification")
    _seed_dispatch(db_path, scope=vscope, pool="agy", kind="verification")

    payload = {"verification_results": [_verdict("F-ST-1")]}
    worker_park = VerificationWorker(
        db_path, backends={"vibe": vibe_backend([payload]), "agy": agy_backend([payload])}
    )
    first = worker_park.process_one_job()
    assert first is not None
    assert first["status"] == "BLOCKED"
    assert first["error_code"] == "BUDGET_EXHAUSTED"

    q_row = _one(db_path, "SELECT status, last_error_code, attempt_count FROM verification_dispatch_queue")
    assert (q_row["status"], q_row["last_error_code"], q_row["attempt_count"]) == (
        "BLOCKED_CONFIGURATION", "BUDGET_EXHAUSTED", 0
    )
    v_row = _one(db_path, "SELECT status, error_code FROM audit_verification_runs")
    assert (v_row["status"], v_row["error_code"]) == ("BLOCKED", "BUDGET_EXHAUSTED")
    r_row = _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", RUN)
    assert r_row["status"] == "VERIFICATION_BLOCKED"

    # Raise the limit and run verification again: the parked row is claimed and completed.
    config_file.write_text('[budget.verification."*"]\nmax_requests = 5\n', encoding="utf-8")
    worker_resume = VerificationWorker(
        db_path, backends={"vibe": vibe_backend([payload]), "agy": agy_backend([payload])}
    )
    resumed = worker_resume.process_one_job()
    assert resumed is not None
    assert resumed.get("structured_submission") == "SUBMITTED"
    q_after = _one(db_path, "SELECT status FROM verification_dispatch_queue")
    assert q_after["status"] == "COMPLETED"
    r_after = _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", RUN)
    assert r_after["status"] == "READY_FOR_REVIEW"


def test_schema_retry_reserves_and_counts_as_its_own_request(tmp_path: Path) -> None:
    """A schema retry reserves its own budget slot and counts as a second request in ``model_dispatches``."""
    schema = {
        "type": "object",
        "required": ["count"],
        "properties": {"count": {"type": "integer"}},
    }
    task = DispatchTask(
        task_type=TaskType.PRIMARY_AUDIT,
        prompt="return a count",
        cwd=tmp_path,
        timeout_seconds=30,
        json_schema=schema,
    )
    cand = _candidate(VIBE, POOL_VIBE, family="glm", line="glm-5-3")

    # Part A: max_requests = 1 allows the first request but refuses the schema retry.
    db_a = _db(tmp_path / "a")
    cfg_a = {"budget": {"audit": {POOL_VIBE: {"max_requests": 1}}}}
    vibe_a = vibe_backend([
        make_result(VIBE, family="glm", line="glm-5-3", payload={"count": "bad"}),
        make_result(VIBE, family="glm", line="glm-5-3", payload={"count": 1}),
    ])

    def _rec_a(t: DispatchTask, c: Candidate, r: Any, a: Any) -> None:
        record_attempt(db_a, task=t, candidate=c, result=r, attempt=a, budget_kind="audit")

    out_a = Dispatcher({"vibe": vibe_a}, recorder=_rec_a, budget=budget.gate(db_a, "audit", config=cfg_a)).dispatch(
        task, [cand]
    )
    assert out_a.ok is False
    assert out_a.result is not None and out_a.result.status is DispatchStatus.BUDGET_EXHAUSTED
    assert len(vibe_a.requests) == 1
    assert budget.usage_for(db_a, kind="audit", scope=budget.scope_id(), pool=POOL_VIBE).requests == 1

    # Part B: max_requests = 2 allows both requests and counts 2 requests in model_dispatches.
    db_b = _db(tmp_path / "b")
    cfg_b = {"budget": {"audit": {POOL_VIBE: {"max_requests": 2}}}}
    vibe_b = vibe_backend([
        make_result(VIBE, family="glm", line="glm-5-3", payload={"count": "bad"}),
        make_result(VIBE, family="glm", line="glm-5-3", payload={"count": 1}),
    ])

    def _rec_b(t: DispatchTask, c: Candidate, r: Any, a: Any) -> None:
        record_attempt(db_b, task=t, candidate=c, result=r, attempt=a, budget_kind="audit")

    out_b = Dispatcher({"vibe": vibe_b}, recorder=_rec_b, budget=budget.gate(db_b, "audit", config=cfg_b)).dispatch(
        task, [cand]
    )
    assert out_b.ok is True
    assert len(vibe_b.requests) == 2
    assert out_b.attempts[0].retried_for_schema is True
    assert budget.usage_for(db_b, kind="audit", scope=budget.scope_id(), pool=POOL_VIBE).requests == 2


def test_usage_query_filters_by_budget_kind(tmp_path: Path) -> None:
    """Two kinds in the same ``(scope, pool)`` keep independent counters via ``model_dispatches.budget_kind``."""
    db = _db(tmp_path)
    _seed_dispatch(db, scope="JOB-KIND", pool=POOL_GEMINI, tokens=10, kind="audit")
    _seed_dispatch(db, scope="JOB-KIND", pool=POOL_GEMINI, tokens=20, kind="repair")
    _seed_dispatch(db, scope="JOB-KIND", pool=POOL_GEMINI, tokens=30, kind="repair")

    audit_usage = budget.usage_for(db, kind="audit", scope="JOB-KIND", pool=POOL_GEMINI)
    repair_usage = budget.usage_for(db, kind="repair", scope="JOB-KIND", pool=POOL_GEMINI)
    cli_usage = budget.usage_for(db, kind="cli", scope="JOB-KIND", pool=POOL_GEMINI)

    assert (audit_usage.requests, audit_usage.tokens) == (1, 10)
    assert (repair_usage.requests, repair_usage.tokens) == (2, 50)
    assert (cli_usage.requests, cli_usage.tokens) == (0, 0)


def test_reserve_refuses_with_budget_store_unavailable_on_sqlite_error(tmp_path: Path) -> None:
    """``reserve()`` fails closed with ``BudgetExhausted`` when the atomic reservation path fails."""
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute("DROP TABLE model_dispatches")
        conn.commit()

    with pytest.raises(budget.BudgetExhausted, match="budget store unavailable") as raised:
        budget.reserve(db, kind="audit", pool=POOL_GEMINI, scope="JOB-SQLERR")
    assert raised.value.code == cli_exit.REFUSED == 4


def test_dispatch_bridge_passes_project_key_to_budget_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``dispatch_bridge`` passes ``project_key`` to ``budget.gate`` so refusals record under the project."""
    from agi_maestro.dispatch_bridge import dispatch_structured
    from agi_maestro.model_policy import ModelRef, ModelRoutingDecision, ReasoningLevel, TaskRisk

    db = _db(tmp_path)
    _snapshot_with_pool(db, AGY, POOL_GEMINI)
    config_file = tmp_path / "config.toml"
    config_file.write_text(f'[budget.repair."{POOL_GEMINI}"]\nmax_requests = 1\n', encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config_file))
    _seed_dispatch(db, scope=budget.scope_id(), pool=POOL_GEMINI, kind="repair")

    decision = ModelRoutingDecision(
        selected_model=ModelRef(AGY),
        reasoning_level=ReasoningLevel.HIGH,
        task_type=TaskType.DIFF_REVIEW,
        task_risk=TaskRisk.NORMAL,
        decision_reason="test",
        alternatives=(),
    )
    outcome = dispatch_structured(
        db,
        task_type=TaskType.DIFF_REVIEW,
        decision=decision,
        prompt="review this",
        cwd=tmp_path,
        schema=None,
        timeout_seconds=30,
        audit_run_id=None,
        snapshot=None,
        backends={"agy": agy_backend([])},
        allow_reserve=False,
        budget_kind=budget.KIND_REPAIR,
        project_key="billing-svc",
    )

    assert outcome.ok is False
    assert outcome.result is not None and outcome.result.status is DispatchStatus.BUDGET_EXHAUSTED
    event_row = _one(db, "SELECT project_key FROM audit_events WHERE event_type='BUDGET_EXHAUSTED'")
    assert event_row is not None and event_row["project_key"] == "billing-svc"
    notif_row = _one(db, "SELECT project_key FROM notification_outbox WHERE event='BUDGET_EXHAUSTED'")
    assert notif_row is not None and notif_row["project_key"] == "billing-svc"


def test_usage_document_omits_wildcard_pool_and_exposes_default_limits(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``usage_document`` never lists ``"*"`` as a pool; wildcard limits appear as ``default_limits`` / fallback."""
    db = _db(tmp_path)
    _seed_dispatch(db, scope="JOB-WC", pool=POOL_GEMINI, tokens=42, cost_usd=0.5, kind="audit")

    doc = budget.usage_document(db, scope="JOB-WC", kind="audit")

    assert [p["pool"] for p in doc["pools"]] == [POOL_GEMINI]
    assert "*" not in [p["pool"] for p in doc["pools"]]
    assert doc["default_limits"] == {"max_requests": 200, "max_tokens": None, "max_cost_usd": 10.0}

    cli._print_job_budget(doc)
    printed = capsys.readouterr().out
    assert "    *:" not in printed
    assert "default (other pools):" in printed


def test_adr_0015_section_8_names_migration_29() -> None:
    """ADR 0015 §8 documents migration 29 (not 25)."""
    adr = Path(__file__).resolve().parents[1] / "docs" / "adr" / "0015-engine.md"
    text = adr.read_text(encoding="utf-8")
    assert "migration 29" in text
    assert "migration 25 adds `budget_scope_id`" not in text
