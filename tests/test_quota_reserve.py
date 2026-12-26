"""ADR 0016 §2: the reservation for scarce models.

A pool can keep a share of its remaining window for the budget kinds that need it most. The reserve is enforced on
the pool's tightest known window, read again when its last sample is stale or its window has reset; a candidate of a
pool that is at or below its reserve is skipped for every other kind with ``QUOTA_RESERVED``, and a skip that was the
only reason no candidate ran parks the job instead of failing it. A reserve park does not count toward
``[engine] max_quota_parks``, the repair worker and the ``execution`` kind park the same way, a measurement is
postponed rather than failed, and the dashboard says which state the reserve is in.

Every test uses a throw-away database under ``tmp_path`` and a fixed clock. No test starts an Engine, an agent CLI or
Docker: the dispatcher's backends are fakes, the audit pipeline is monkeypatched, and the repair loop's writer and
tests are the shared fakes.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import budget, cli, paths, quota_reserve, usage  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    IndependenceLevel,
    ModelInfo,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.dispatcher import (  # noqa: E402
    Attempt,
    Candidate,
    Dispatcher,
    DispatchOutcome,
    DispatchTask,
)
from agi_maestro.engine import audit as engine_audit  # noqa: E402
from agi_maestro.engine import child, jobs, kinds  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from agi_maestro.model_policy import TaskType  # noqa: E402
from test_dispatcher import FakeBackend, _ok_result  # noqa: E402
from test_engine_audit import _claimed_audit_job, _cli_env  # noqa: E402
from test_engine_execution import (  # noqa: E402
    _enqueue,
    _formatter_finding,
    _install_repair_factory,
    _prepare as _prepare_execution,
    _run_handler,
)
from test_repair_loop import (  # noqa: E402
    FakeTests,
    FakeWriter,
    _finding,
    _fix_calculator,
    _fix_formatter,
    _one,
    _passed,
    _prepare,
    _review_outcome,
    _run,
)

NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
# A reset time far enough ahead that no test depends on the day the suite runs.
RESET = "2030-01-01T00:00:00+00:00"
POOL = "Gemini Models"
OTHER_POOL = "Claude and GPT models"
# The reserve every test configures: 20% of the pool, kept for verification and repair.
RESERVE_TABLE: dict[str, Any] = {POOL: {"percent": 20, "for": ["verification", "repair"]}}
CONFIG: dict[str, Any] = {
    "retention": {"record_days": 180},
    "quota": {"reserve": RESERVE_TABLE},
}
SKIP_REASON = f"QUOTA_RESERVED ({POOL} 5% <= 20% reserved for verification, repair)"
OTHER_SKIP_REASON = f"QUOTA_RESERVED ({OTHER_POOL} 5% <= 20% reserved for verification, repair)"


# --- helpers ---------------------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _isolated_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No test reads the machine's own ``config.toml``, and none leaks the budget scope a job exports.

    ``child.run_job`` writes ``AGI_MAESTRO_BUDGET_SCOPE`` and ``AGI_MAESTRO_BUDGET_KIND`` into ``os.environ``; a test
    that ran a job would otherwise leave its kind behind for the next one.
    """
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "no-config.toml"))
    for name in (budget.SCOPE_ENV, budget.KIND_ENV):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _lenient_disk_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test machine's free space is not what is under test (the execution kind checks it before a worktree)."""
    monkeypatch.setattr("agi_maestro.executor.check_disk_space", lambda *args, **kwargs: {"ok": True})


def _db(tmp_path: Path) -> Path:
    """A throw-away database with the current schema."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _sample(
    db: Path,
    *,
    pool: str = POOL,
    window: str | None = "5h",
    percent_left: float | None,
    reset_at: str | None = RESET,
    read_at: datetime = NOW,
    source: str = "agy /usage",
) -> None:
    """One ``quota_samples`` row, dated the way the readers write it."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES(?, ?, ?, ?, ?, ?)""",
            (pool, window, percent_left, reset_at, read_at.astimezone(timezone.utc).isoformat(), source),
        )
        conn.commit()


def _candidate(ref: str = "agy:gemini-4-neon", *, pool: str = POOL) -> Candidate:
    info = ModelInfo(
        ref=ref,
        provider_model_id=ref.partition(":")[2],
        family="gemini",
        line="gemini-4-neon",
        quota_pool=pool,
    )
    return Candidate(ref=ref, info=info, eligibility=Eligibility.ACTIVE)


def _task(*, budget_kind: str | None = "audit") -> DispatchTask:
    return DispatchTask(
        task_type=TaskType.ROUTINE_VERIFICATION,
        prompt="Audit this repository.",
        cwd=Path("."),
        timeout_seconds=60,
        budget_kind=budget_kind,
    )


def _config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, table: str) -> Path:
    """Point ``AGI_MAESTRO_CONFIG`` at a config.toml holding ``table`` (the ``[quota.reserve]`` body)."""
    config = tmp_path / "config.toml"
    config.write_text(f"[quota.reserve]\n{table}\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    return config


def _claim_and_run(db_path: Path, job_id: str, *, now: Any = None) -> dict[str, Any]:
    """Claim the job (a due ``WAITING`` one counts a wake) and run its handler the way the child does."""
    claimed = jobs.claim(db_path, "owner-1", lease_seconds=600, now=now)
    assert claimed is not None and str(claimed["job_id"]) == job_id
    return child.run_job(db_path, job_id, owner="owner-1", attempt=int(claimed["attempts"] or 0))


def _reserve_skipped_outcome(reason: str = SKIP_REASON, ref: str = "agy:gemini-4-neon") -> DispatchOutcome:
    """The outcome of a dispatch every candidate of which the reserve skipped: nothing ran."""
    return DispatchOutcome(
        ok=False,
        result=None,
        ref=None,
        independence=None,
        attempts=(Attempt(ref=ref, status=None, skipped_reason=reason),),
        reason="no candidate left",
    )


def _reserve_skipped_outcome_with_primary(reason: str = SKIP_REASON) -> DispatchOutcome:
    """The outcome of a dispatch whose only eligible candidate the reserve skipped, the primary model being ineligible.

    The real verification and diff-review dispatches offer the primary/writer model too, and the dispatcher records it
    as ``NOT_INDEPENDENT`` before it tries the independent candidates (``dispatcher._prepare_tier``): that structural
    skip is not another reason the dispatch did not run (ADR 0016 §2).
    """
    return DispatchOutcome(
        ok=False,
        result=None,
        ref=None,
        independence=None,
        attempts=(
            Attempt(ref="vibe:glm-5-3", status=None, skipped_reason="NOT_INDEPENDENT"),
            Attempt(ref="agy:gemini-4-neon", status=None, skipped_reason=reason),
        ),
        reason="no candidate left",
    )


def _primary_park_summary(outcome: DispatchOutcome) -> dict[str, Any]:
    """The summary ``scheduled_audit`` returns for a primary pass the dispatcher refused, from the real outcome.

    The pipeline maps the outcome with ``cli._primary_dispatch_result`` and records the pools the reserve skipped, so
    the audit kind reads the attribution the real pipeline writes, not a hand-written one.
    """
    result = cli._primary_dispatch_result(outcome)
    assert result.status == "PROVIDER_QUOTA_EXHAUSTED", result
    return {
        "project_key": "p2",
        "result": "PRIMARY_WAITING_PROVIDER_QUOTA",
        "primary": {
            "status": "FAILED",
            "error": f"PROVIDER_QUOTA_EXHAUSTED: {result.error_message}"[:500],
            "retry_after_seconds": result.retry_after_seconds,
            "reserve_pools": list(result.reserve_pools),
        },
    }


def _provider_park_summary() -> dict[str, Any]:
    """The pipeline summary of a primary audit the provider refused: no reserve skipped anything."""
    return {
        "project_key": "p2",
        "result": "PRIMARY_WAITING_PROVIDER_QUOTA",
        "primary": {"status": "FAILED", "error": "PROVIDER_QUOTA_EXHAUSTED: rate limited",
                    "retry_after_seconds": 120},
    }


# --- the skip --------------------------------------------------------------------------------------------------------

def test_a_reserve_skips_a_non_reserved_kind_and_lets_a_reserved_kind_through(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0)
    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW)

    # A kind the reserve does not name is skipped before dispatch, with the documented reason.
    agy = FakeBackend("agy", [])
    outcome = Dispatcher({"agy": agy}, reserve=gate).dispatch(_task(budget_kind="audit"), [_candidate()])
    assert outcome.ok is False
    assert outcome.result is None
    assert [(a.ref, a.status, a.skipped_reason) for a in outcome.attempts] == [
        ("agy:gemini-4-neon", None, SKIP_REASON)
    ]
    assert agy.requests == []

    # A kind the reserve names goes through: the same pool, the same window, the same gate.
    agy_reserved = FakeBackend("agy", [_ok_result("agy:gemini-4-neon")])
    outcome = Dispatcher({"agy": agy_reserved}, reserve=gate).dispatch(
        _task(budget_kind="verification"), [_candidate()]
    )
    assert outcome.ok is True
    assert len(agy_reserved.requests) == 1


def test_the_task_budget_kind_decides_and_a_missing_one_falls_back_to_the_gate(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0)
    gate = quota_reserve.gate(db, "repair", config=CONFIG, now=NOW)

    # The task names no kind: the gate's own kind decides, and `repair` is reserved.
    assert gate(_task(budget_kind=None), _candidate()) is None
    # The task names `audit`: not reserved, so the candidate is skipped.
    assert gate(_task(budget_kind="audit"), _candidate()) == SKIP_REASON


def test_a_window_above_the_reserve_skips_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=45.0)
    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW)
    assert gate(_task(), _candidate()) is None


def test_the_tightest_known_window_decides(tmp_path: Path) -> None:
    db = _db(tmp_path)
    # Two windows of one pool: the tightest one is the one the reserve is enforced on, never a mix of the two.
    _sample(db, window="5h", percent_left=80.0)
    _sample(db, window="daily", percent_left=5.0)
    reading = quota_reserve.latest_window(db, POOL)
    assert reading is not None
    assert (reading.window, reading.percent_left) == ("daily", 5.0)
    assert quota_reserve.gate(db, "audit", config=CONFIG, now=NOW)(_task(), _candidate()) == SKIP_REASON


def test_a_pool_without_a_reserve_is_never_skipped(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, pool="Other Pool", percent_left=1.0)
    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW)
    assert gate(_task(), _candidate(pool="Other Pool")) is None


# --- the reading -----------------------------------------------------------------------------------------------------

def test_an_unreadable_quota_leaves_the_reserve_off_and_the_dashboard_says_so(tmp_path: Path) -> None:
    db = _db(tmp_path)
    # The reader ran and reported no percentage: a window exists, but its quota is unknown.
    _sample(db, percent_left=None, reset_at=None)
    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW)
    assert gate(_task(), _candidate()) is None
    assert quota_reserve.latest_window(db, POOL) is None

    document = usage.build_usage(db, period="today", group_by="project", now=NOW, config=CONFIG)
    windows = document["quota"]["windows"]
    assert len(windows) == 1
    reserve = windows[0]["reserve"]
    assert reserve["percent"] == 20
    assert reserve["for"] == ["verification", "repair"]
    assert reserve["state"] == "off"
    assert reserve["reason"] == "the quota is unknown, so the reserve is not enforced"


def test_a_pool_with_no_sample_at_all_is_not_read_and_skips_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    calls: list[str] = []

    def reader(_db_path: Any, pool: str) -> int:
        calls.append(pool)
        return 0

    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW, reader=reader)
    assert gate(_task(), _candidate()) is None
    assert calls == []  # no sample is not a stale sample: the reserve is not enforced on a guess


def test_a_stale_sample_triggers_a_re_read(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=60.0, read_at=NOW - timedelta(minutes=10))
    calls: list[str] = []

    def reader(_db_path: Any, pool: str) -> int:
        calls.append(pool)
        _sample(db, percent_left=5.0, read_at=NOW)
        return 1

    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW, reader=reader)
    assert gate(_task(), _candidate()) == SKIP_REASON
    assert calls == [POOL]

    # The sample the re-read wrote is fresh: the next check does not read again.
    assert gate(_task(), _candidate()) == SKIP_REASON
    assert calls == [POOL]


def test_a_stale_sample_whose_re_read_fails_leaves_the_reserve_off(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0, read_at=NOW - timedelta(minutes=10))
    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW, reader=lambda _db, _pool: 0)
    assert gate(_task(), _candidate()) is None


def test_a_fresh_sample_is_not_read_again(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0, read_at=NOW - timedelta(minutes=1))
    calls: list[str] = []

    def reader(_db_path: Any, pool: str) -> int:
        calls.append(pool)
        return 0

    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW, reader=reader)
    assert gate(_task(), _candidate()) == SKIP_REASON
    assert calls == []


def test_a_sample_whose_reset_has_passed_is_read_again(tmp_path: Path) -> None:
    """A job that wakes at the window's reset must see the new window, not the sample it parked on (ADR 0016 §2)."""
    db = _db(tmp_path)
    # Read a minute ago, so it is not stale, but its window reset a minute ago: the sample is the old window.
    _sample(db, percent_left=5.0, reset_at=(NOW - timedelta(minutes=1)).isoformat(), read_at=NOW - timedelta(minutes=1))
    calls: list[str] = []

    def reader(_db_path: Any, pool: str) -> int:
        calls.append(pool)
        _sample(db, percent_left=90.0, reset_at=(NOW + timedelta(hours=5)).isoformat(), read_at=NOW)
        return 1

    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW, reader=reader)
    assert gate(_task(), _candidate()) is None  # the new window is above the reserve
    assert calls == [POOL]


def test_a_post_reset_sample_whose_re_read_writes_nothing_newer_leaves_the_reserve_off(tmp_path: Path) -> None:
    """A job that wakes after the reset is never enforced on the pre-reset sample (ADR 0016 §2)."""
    db = _db(tmp_path)
    # Read two minutes before the reset, so the sample is not stale when the job wakes five seconds after it: only
    # the passed reset time makes the re-read due.
    reset = NOW - timedelta(seconds=5)
    _sample(db, percent_left=5.0, reset_at=reset.isoformat(), read_at=NOW - timedelta(minutes=2))
    calls: list[str] = []

    def reader(_db_path: Any, pool: str) -> int:
        calls.append(pool)
        return 0  # the reader ran and wrote nothing: the pre-reset sample is all the database holds

    assert quota_reserve.window_reading(db, POOL, now=NOW, reader=reader) is None
    assert calls == [POOL]
    # The reserve is not enforced on the old sample: the gate lets the candidate run.
    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW, reader=reader)
    assert gate(_task(), _candidate()) is None

    # A reader that writes a new sample still reporting the old window is not a reading of the new one either.
    calls.clear()

    def stale_reader(_db_path: Any, pool: str) -> int:
        calls.append(pool)
        _sample(db, percent_left=5.0, reset_at=reset.isoformat(), read_at=NOW)
        return 1

    assert quota_reserve.window_reading(db, POOL, now=NOW, reader=stale_reader) is None
    assert calls == [POOL]


def test_a_post_reset_re_read_without_a_reset_time_is_a_valid_reading(tmp_path: Path) -> None:
    """A newer sample the re-read wrote is a reading even when the reader reports no reset time (ADR 0016 §2)."""
    db = _db(tmp_path)
    reset = NOW - timedelta(seconds=5)
    _sample(db, percent_left=5.0, reset_at=reset.isoformat(), read_at=NOW - timedelta(minutes=2))
    calls: list[str] = []

    def reader(_db_path: Any, pool: str) -> int:
        calls.append(pool)
        _sample(db, percent_left=90.0, reset_at=None, read_at=NOW)
        return 1

    reading = quota_reserve.window_reading(db, POOL, now=NOW, reader=reader)
    assert reading is not None
    assert reading.percent_left == 90.0
    assert reading.reset_at is None
    assert calls == [POOL]

    # The next call reads the same sample: a newer sample without a reset time is fresh, so it is not read again.
    assert quota_reserve.window_reading(db, POOL, now=NOW, reader=reader) is not None
    assert calls == [POOL]
    # The reserve is not enforced on the old 5% sample: the new window is above it, so the candidate may run.
    gate = quota_reserve.gate(db, "audit", config=CONFIG, now=NOW, reader=reader)
    assert gate(_task(), _candidate()) is None


def test_the_re_read_forwards_the_config_to_the_reader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The default reader is ``read_pool_quota``, and it must read the backend with the caller's configuration."""
    db = _db(tmp_path)
    _sample(db, percent_left=5.0, read_at=NOW - timedelta(minutes=10))
    seen: dict[str, Any] = {}

    class _Reader:
        def read_quota(self) -> list[Any]:
            return []

    def backend_by_name(name: str, config: Any = None) -> Any:
        seen["name"], seen["config"] = name, config
        return _Reader()

    monkeypatch.setattr(quota_reserve, "backend_for_pool", lambda *args, **kwargs: "agy")
    monkeypatch.setattr("agi_maestro.backends.registry.backend_by_name", backend_by_name)

    # The re-read wrote nothing newer, so the quota is unknown; the point is the configuration it was read with.
    assert quota_reserve.window_reading(db, POOL, now=NOW, config=CONFIG) is None
    assert seen == {"name": "agy", "config": CONFIG}


# --- the park --------------------------------------------------------------------------------------------------------

def test_a_sole_candidate_skip_parks_the_job_and_it_resumes_after_the_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification", "repair"] }}')
    _sample(db_path, percent_left=5.0)
    job = _claimed_audit_job(db_path)
    # The real dispatcher skips the only candidate, and the pipeline's own mapping is what the job reads.
    gate = quota_reserve.gate(db_path, budget.KIND_AUDIT, config=CONFIG, now=NOW)
    outcome = Dispatcher({"agy": FakeBackend("agy", [])}, reserve=gate).dispatch(
        _task(budget_kind="audit"), [_candidate()]
    )
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: _primary_park_summary(outcome))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.WAITING
    # The park is the window's reset time, not the provider's default wait.
    assert row["not_before"] == jobs.stamp(RESET)
    assert "reserved" in str(row["error"])
    # The park is counted on the job, so it never counts toward `max_quota_parks`.
    assert quota_reserve.reserve_parks(row) == 1

    # The window reset: a new sample above the reserve, and the job wakes after its park and finishes.
    _sample(db_path, percent_left=90.0, reset_at="2030-01-02T00:00:00+00:00")
    monkeypatch.setattr(
        cli, "scheduled_audit", lambda *args, **kwargs: {"project_key": "p2", "result": "FINALIZED", "run_id": "R-1"}
    )
    later = jobs.parse_timestamp(RESET) + timedelta(minutes=1)
    result = _claim_and_run(db_path, job["job_id"], now=later)

    assert result["status"] == "SUCCEEDED", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.SUCCEEDED


def test_the_reserve_park_does_not_count_toward_max_quota_parks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification", "repair"] }}')
    _sample(db_path, percent_left=5.0)
    job = _claimed_audit_job(db_path)
    with connect(db_path) as conn:  # the job already parked `max_quota_parks` times
        conn.execute(
            "UPDATE engine_jobs SET wake_count=? WHERE job_id=?",
            (engine_audit.DEFAULT_MAX_QUOTA_PARKS, job["job_id"]),
        )
        conn.commit()
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: _primary_park_summary(_reserve_skipped_outcome()))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    # A provider-quota park at the cap waits for the user; a reserve park never does.
    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.WAITING
    assert row["not_before"] == jobs.stamp(RESET)


def test_reserve_wakes_do_not_push_a_later_ordinary_park_over_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`wake_count - reserve_parks` is what the limit bounds: earlier reserve wakes never count."""
    db_path = _cli_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification", "repair"] }}')
    _sample(db_path, percent_left=5.0)  # a reserve is active on the pool, but this park is not a reserve one
    job = _claimed_audit_job(db_path)
    with connect(db_path) as conn:  # every wake so far was a reserve park
        conn.execute(
            "UPDATE engine_jobs SET wake_count=?, payload_json=? WHERE job_id=?",
            (
                engine_audit.DEFAULT_MAX_QUOTA_PARKS,
                json.dumps({"project_key": "p2", "reserve_parks": engine_audit.DEFAULT_MAX_QUOTA_PARKS}),
                job["job_id"],
            ),
        )
        conn.commit()
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: _provider_park_summary())

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.WAITING


def test_a_provider_quota_park_is_not_a_reserve_park_even_when_a_reserve_is_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reserve changes nothing when the dispatch did not skip anything: the cap still applies."""
    db_path = _cli_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification", "repair"] }}')
    _sample(db_path, percent_left=5.0)  # the reserve is active on the pool
    job = _claimed_audit_job(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE engine_jobs SET wake_count=? WHERE job_id=?",
            (engine_audit.DEFAULT_MAX_QUOTA_PARKS, job["job_id"]),
        )
        conn.commit()
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: _provider_park_summary())

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "NEEDS_ATTENTION", result


def test_a_reserve_park_waits_for_the_skipped_pools_reset_not_another_pools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The park is the reset of the pool the dispatch skipped, never the earliest reset of every reserved pool."""
    db_path = _cli_env(tmp_path, monkeypatch)
    _config_file(
        tmp_path,
        monkeypatch,
        f'"{POOL}" = {{ percent = 20, for = ["verification", "repair"] }}\n'
        f'"{OTHER_POOL}" = {{ percent = 20, for = ["verification", "repair"] }}',
    )
    # The other pool resets first, but the dispatch skipped the Gemini pool: its reset is the one to wait for.
    _sample(db_path, pool=OTHER_POOL, percent_left=5.0, reset_at="2030-01-01T00:00:00+00:00")
    _sample(db_path, pool=POOL, percent_left=5.0, reset_at="2030-01-01T06:00:00+00:00")
    job = _claimed_audit_job(db_path)
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: _primary_park_summary(_reserve_skipped_outcome()))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["not_before"] == jobs.stamp("2030-01-01T06:00:00+00:00")


def test_the_audit_parks_a_verification_reserve_park_at_the_rows_own_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The audit job waits for the queue row's `next_attempt_at`, never for a fresh read of the reserve."""
    db_path = _cli_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification", "repair"] }}')
    # The window's reset has just passed and the queue row is parked 30 s further on: a fresh read of the reserve
    # would answer the 15-minute default, so the audit must keep the row's own time (ADR 0016 §2).
    now = jobs.utcnow()
    reset = jobs.stamp(now - timedelta(seconds=5))
    retry_at = jobs.stamp(now + timedelta(seconds=30))
    _sample(db_path, percent_left=5.0, reset_at=reset)
    job = _claimed_audit_job(db_path)
    summary = {
        "project_key": "p2",
        "result": "VERIFICATION_WAITING_PROVIDER_QUOTA",
        "retry_at": retry_at,
        "reserve_pools": [POOL],
        "verification": [{"status": "WAITING_PROVIDER_QUOTA", "retry_at": retry_at, "reserve_pools": [POOL]}],
    }
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: summary)

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["not_before"] == jobs.stamp(retry_at)
    # The park is a reserve park: it never counts toward `max_quota_parks`.
    assert quota_reserve.reserve_parks(row) == 1


# --- the multi-lens primary audit ------------------------------------------------------------------------------------

def _multi_lens_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project with a completed run, wired to the CLI's globals, with three primary lenses."""
    from test_model_router_phase2 import _seed_db

    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "3")
    return db_path


def _lens_gate(reasons: dict[str, str]) -> Any:
    """A reserve gate that answers per lens: the pass marker in the prompt decides the reason."""
    def factory(_db_path: Any, _kind: str | None = None, **_kwargs: Any) -> Any:
        def check(task: Any, _candidate: Any) -> str | None:
            prompt = str(getattr(task, "prompt", ""))
            for marker, reason in reasons.items():
                if marker in prompt:
                    return reason
            return None
        return check
    return factory


def test_a_multi_lens_audit_with_one_real_quota_failure_is_not_a_reserve_park(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One lens on a real provider quota makes the whole audit a provider quota park (ADR 0016 §2)."""
    from dispatch_fakes import (
        DEFAULT_PRIMARY,
        DEFAULT_VERIFIER,
        agy_backend,
        install_dispatcher,
        make_result,
        vibe_backend,
    )

    db_path = _multi_lens_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0, read_at=datetime.now(timezone.utc))
    # Lens 1 is reserve-skipped on the Gemini pool; the other lenses' provider refuses with a real quota error.
    monkeypatch.setattr(quota_reserve, "gate", _lens_gate({"PASS 1/3": SKIP_REASON}))
    agy = agy_backend(
        [make_result(DEFAULT_PRIMARY, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota")],
        repeat_last=True,
    )
    vibe = vibe_backend(
        [make_result(DEFAULT_VERIFIER, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota")],
        repeat_last=True,
    )
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})

    with pytest.raises(cli.ProviderQuotaExhausted) as raised:
        cli.dispatch("p2")

    # The reserve skipped one lens only: the audit is a provider quota park, never a reserve park on that pool.
    assert raised.value.reserve_pools == ()


def test_a_multi_lens_audit_parks_for_every_reserve_skipped_lens_pool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two lenses reserve-skipped on different pools: the park names both, so it waits for the earliest reset."""
    from dispatch_fakes import (
        DEFAULT_PRIMARY,
        DEFAULT_VERIFIER,
        agy_backend,
        install_dispatcher,
        make_result,
        vibe_backend,
    )

    db_path = _multi_lens_env(tmp_path, monkeypatch)
    _config_file(
        tmp_path,
        monkeypatch,
        f'"{POOL}" = {{ percent = 20, for = ["verification"] }}\n'
        f'"{OTHER_POOL}" = {{ percent = 20, for = ["verification"] }}',
    )
    _sample(db_path, percent_left=5.0, reset_at="2030-01-01T06:00:00+00:00", read_at=datetime.now(timezone.utc))
    _sample(
        db_path, pool=OTHER_POOL, percent_left=5.0, reset_at="2030-01-01T00:00:00+00:00",
        read_at=datetime.now(timezone.utc),
    )
    monkeypatch.setattr(
        quota_reserve,
        "gate",
        _lens_gate({"PASS 1/3": SKIP_REASON, "PASS 2/3": OTHER_SKIP_REASON, "PASS 3/3": SKIP_REASON}),
    )
    agy = agy_backend(
        [make_result(DEFAULT_PRIMARY, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota")],
        repeat_last=True,
    )
    vibe = vibe_backend(
        [make_result(DEFAULT_VERIFIER, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota")],
        repeat_last=True,
    )
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})

    with pytest.raises(cli.ProviderQuotaExhausted) as raised:
        cli.dispatch("p2")

    # Every lens's pool is propagated, not only the first lens's.
    assert raised.value.reserve_pools == (POOL, OTHER_POOL)
    assert agy.requests == [] and vibe.requests == []  # every lens was skipped before dispatch
    # The park waits for the earliest reset among both lenses' pools.
    assert quota_reserve.park_not_before(db_path, pools=raised.value.reserve_pools) == jobs.stamp(
        "2030-01-01T00:00:00+00:00"
    )


def test_a_multi_lens_audit_with_a_reserve_lens_and_a_failed_lens_is_an_ordinary_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lens that failed for another reason is not a reserve park, even next to a reserve lens (ADR 0016)."""
    from dispatch_fakes import (
        DEFAULT_PRIMARY,
        DEFAULT_VERIFIER,
        agy_backend,
        install_dispatcher,
        make_result,
        vibe_backend,
    )

    db_path = _multi_lens_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0, read_at=datetime.now(timezone.utc))
    # Lens 1 is reserve-skipped on the Gemini pool; the other lenses fail with a plain FAILED, not a quota.
    monkeypatch.setattr(quota_reserve, "gate", _lens_gate({"PASS 1/3": SKIP_REASON}))
    agy = agy_backend(
        [make_result(DEFAULT_PRIMARY, status=DispatchStatus.FAILED, error_message="boom")], repeat_last=True
    )
    vibe = vibe_backend(
        [make_result(DEFAULT_VERIFIER, status=DispatchStatus.FAILED, error_message="boom")], repeat_last=True
    )
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})

    with pytest.raises(RuntimeError) as raised:
        cli.dispatch("p2")

    # The reserve skipped one lens only: the audit is an ordinary failure, never a reserve park on that pool.
    assert not isinstance(raised.value, cli.ProviderQuotaExhausted)
    assert "boom" in str(raised.value)


def test_a_multi_lens_audit_mixing_reserve_and_provider_quota_keeps_the_provider_lens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real provider quota lens decides the ordinary park: its message and retry-after, never the reserve lens's."""
    from dispatch_fakes import (
        DEFAULT_PRIMARY,
        DEFAULT_VERIFIER,
        agy_backend,
        install_dispatcher,
        make_result,
        vibe_backend,
    )

    db_path = _multi_lens_env(tmp_path, monkeypatch)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0, read_at=datetime.now(timezone.utc))
    # Lens 1 is reserve-skipped on the Gemini pool; the other lenses hit a real provider quota with a retry-after.
    monkeypatch.setattr(quota_reserve, "gate", _lens_gate({"PASS 1/3": SKIP_REASON}))
    agy = agy_backend(
        [make_result(DEFAULT_PRIMARY, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota",
                     retry_after_seconds=120)],
        repeat_last=True,
    )
    vibe = vibe_backend(
        [make_result(DEFAULT_VERIFIER, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota",
                     retry_after_seconds=120)],
        repeat_last=True,
    )
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})

    with pytest.raises(cli.ProviderQuotaExhausted) as raised:
        cli.dispatch("p2")

    # The reserve lens does not make the audit a reserve park, and the provider lens's wait is the one kept.
    assert raised.value.reserve_pools == ()
    assert raised.value.retry_after_seconds == 120
    assert "(QUOTA_EXHAUSTED)" in str(raised.value)
    assert "QUOTA_RESERVED" not in str(raised.value)


def test_park_for_outcome_only_parks_a_sole_candidate_reserve_skip(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0)
    skip = Attempt(ref="agy:gemini-4-neon", status=None, skipped_reason=SKIP_REASON)

    park = quota_reserve.park_for_outcome(
        DispatchOutcome(
            ok=False, result=None, ref=None, independence=None, attempts=(skip,), reason="no candidate left"
        ),
        db,
        now=NOW,
        config=CONFIG,
    )
    assert park is not None
    assert park.reason == SKIP_REASON
    assert park.not_before == jobs.stamp(RESET)
    # The pool the skip named is the one the park waits for.
    assert quota_reserve.sole_reserve_skip(
        DispatchOutcome(
            ok=False, result=None, ref=None, independence=None, attempts=(skip,), reason="no candidate left"
        )
    ) == (POOL,)

    # A structural skip next to the reserve skip is not another reason: the primary model is in the candidate list
    # and is recorded NOT_INDEPENDENT before the dispatcher tries the independent ones (ADR 0016 §2).
    other = Attempt(ref="vibe:glm-5-3", status=None, skipped_reason="NOT_INDEPENDENT")
    structural = quota_reserve.park_for_outcome(
        DispatchOutcome(
            ok=False, result=None, ref=None, independence=None, attempts=(other, skip), reason="no candidate left"
        ),
        db,
        now=NOW,
        config=CONFIG,
    )
    assert structural is not None
    assert structural.reason == SKIP_REASON  # the reserve's own reason, never the structural skip's
    assert structural.not_before == jobs.stamp(RESET)
    # A skip next to another reason is that reason, not a park.
    low = Attempt(ref="vibe:glm-5-3", status=None, skipped_reason=f"QUOTA_LOW (3.0% left in {POOL!r})")
    assert quota_reserve.park_for_outcome(
        DispatchOutcome(
            ok=False, result=None, ref=None, independence=None, attempts=(skip, low), reason="no candidate left"
        ),
        db,
        now=NOW,
        config=CONFIG,
    ) is None
    # A candidate that ran is not a park either.
    ran = Attempt(ref="agy:gemini-4-neon", status=DispatchStatus.FAILED)
    assert quota_reserve.park_for_outcome(
        DispatchOutcome(ok=False, result=None, ref=None, independence=None, attempts=(ran,), reason="stopped"),
        db,
        now=NOW,
        config=CONFIG,
    ) is None


def test_park_not_before_is_fifteen_minutes_without_a_reset_time(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0, reset_at=None)
    assert quota_reserve.park_not_before(db, now=NOW, config=CONFIG) == jobs.stamp(
        NOW + timedelta(seconds=quota_reserve.RESERVE_PARK_SECONDS)
    )


class _ReserveSkippedWriter:
    """A write dispatch every candidate of which the reserve skipped: nothing ran, nothing was written."""

    def __init__(self, reason: str = SKIP_REASON) -> None:
        self.reason = reason
        self.calls = 0

    def __call__(
        self, *, prompt: str, decision: Any, cwd: Path, finding: dict[str, Any], escalation: bool = False
    ) -> DispatchOutcome:
        self.calls += 1
        return _reserve_skipped_outcome(self.reason)


def test_the_repair_worker_parks_instead_of_failing_and_rolling_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = _ReserveSkippedWriter()
    tests = FakeTests([_passed()] * 5)

    with pytest.raises(quota_reserve.ReservePark) as raised:
        _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert raised.value.reason == SKIP_REASON
    assert raised.value.not_before == jobs.stamp(RESET)
    assert writer.calls == 1
    # The finding is not rolled back and the execution is still active: the job waits, it does not give up.
    assert _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-CALC-1'")[0] == "IN_PROGRESS"
    assert _one(db_path, "SELECT status FROM execution_runs")[0] == "RUNNING"


def test_a_review_the_reserve_skipped_parks_the_job_instead_of_rolling_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A review no independent model could run because of the reserve is a park, not an unavailable review."""
    from agi_maestro import dispatch_bridge

    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = FakeWriter([{"edit": _fix_calculator}])
    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", lambda *args, **kwargs: _reserve_skipped_outcome())

    with pytest.raises(quota_reserve.ReservePark) as raised:
        _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]), review_fn=None)

    assert raised.value.reason == SKIP_REASON
    # The fix is not rolled back: the finding is still being repaired and the execution is still running.
    assert _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-CALC-1'")[0] == "IN_PROGRESS"
    assert _one(db_path, "SELECT status FROM execution_runs")[0] == "RUNNING"


def test_a_diff_review_skip_next_to_a_structural_skip_parks_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The writer's own model is in the review's candidate list and is recorded NOT_INDEPENDENT: still a park."""
    from agi_maestro import dispatch_bridge

    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = FakeWriter([{"edit": _fix_calculator}])
    monkeypatch.setattr(
        dispatch_bridge, "dispatch_structured", lambda *args, **kwargs: _reserve_skipped_outcome_with_primary()
    )

    with pytest.raises(quota_reserve.ReservePark) as raised:
        _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]), review_fn=None)

    assert raised.value.reason == SKIP_REASON
    assert raised.value.not_before == jobs.stamp(RESET)
    # The fix is not rolled back: the finding is still being repaired and the execution is still running.
    assert _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-CALC-1'")[0] == "IN_PROGRESS"
    assert _one(db_path, "SELECT status FROM execution_runs")[0] == "RUNNING"


def test_a_repro_review_the_reserve_skipped_parks_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The repro's independent review is a park too, never an unavailable review that fails the attempt."""
    from agi_maestro import dispatch_bridge
    from test_e3_repro import RED_JUNIT, FakeContainerPytest, _e3_finding, _setup as _setup_e3, _write_repro

    db_path, token, _repo = _setup_e3(
        tmp_path, monkeypatch, _e3_finding(), container=FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT)])
    )
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", lambda *args, **kwargs: _reserve_skipped_outcome())
    writer = FakeWriter([{"edit": _write_repro}])

    with pytest.raises(quota_reserve.ReservePark) as raised:
        _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert raised.value.reason == SKIP_REASON
    assert raised.value.not_before == jobs.stamp(RESET)
    # The repro phase is not rolled back and the finding is still being repaired: the job waits for the window.
    assert _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-CALC-1'")[0] == "IN_PROGRESS"
    assert _one(db_path, "SELECT status FROM execution_runs")[0] == "RUNNING"


def _repro_review_outcome(ref: str = "vibe:glm-5-3") -> DispatchOutcome:
    """An approving ``REPRO_REVIEW`` answer, as the repro's built-in reviewer returns it."""
    answer = {"verdict": "approve", "reason": "the test checks exactly the claimed defect"}
    result = DispatchResult(
        status=DispatchStatus.OK,
        requested_model=ref,
        observed_model=ref,
        observed_family="glm",
        observed_line="glm-5-3",
        attestation=AttestationLevel.CLI_STREAM,
        text=json.dumps(answer),
        structured_output=answer,
        session_id="conv-repro-review-1",
    )
    return DispatchOutcome(
        ok=True,
        result=result,
        ref=ref,
        independence=IndependenceLevel.LINE,
        attempts=(Attempt(ref=ref, status=DispatchStatus.OK),),
        reason=f"accepted {ref}",
    )


def test_a_diff_review_falls_back_to_line_when_the_family_pass_is_reserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The FAMILY pass's reserve park is remembered: an unreserved LINE reviewer still runs (ADR 0016 §2)."""
    from agi_maestro import dispatch_bridge

    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = FakeWriter([{"edit": _fix_calculator}])
    seen: list[Any] = []

    def fake_dispatch_structured(db_path_: Path, **kwargs: Any) -> DispatchOutcome:
        seen.append(kwargs["required_independence"])
        if kwargs["required_independence"] is IndependenceLevel.FAMILY:
            return _reserve_skipped_outcome()
        return _review_outcome()

    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", fake_dispatch_structured)

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]), review_fn=None)

    assert result["status"] == "COMPLETED"
    assert seen == [IndependenceLevel.FAMILY, IndependenceLevel.LINE]


def test_a_diff_review_parks_when_both_the_family_and_line_passes_are_reserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both passes reserve-skipped: the job parks for the window instead of rolling the fix back (ADR 0016 §2)."""
    from agi_maestro import dispatch_bridge

    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = FakeWriter([{"edit": _fix_calculator}])
    seen: list[Any] = []

    def fake_dispatch_structured(db_path_: Path, **kwargs: Any) -> DispatchOutcome:
        seen.append(kwargs["required_independence"])
        return _reserve_skipped_outcome()

    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", fake_dispatch_structured)

    with pytest.raises(quota_reserve.ReservePark) as raised:
        _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]), review_fn=None)

    assert raised.value.reason == SKIP_REASON
    assert raised.value.not_before == jobs.stamp(RESET)
    assert seen == [IndependenceLevel.FAMILY, IndependenceLevel.LINE]
    # The fix is not rolled back: the finding is still being repaired and the execution is still running.
    assert _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-CALC-1'")[0] == "IN_PROGRESS"
    assert _one(db_path, "SELECT status FROM execution_runs")[0] == "RUNNING"


def test_a_diff_review_parks_when_the_line_pass_has_no_eligible_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The FAMILY park is raised when LINE has no candidate eligible to run at all (ADR 0016 §2)."""
    from agi_maestro import dispatch_bridge

    db_path, token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = FakeWriter([{"edit": _fix_calculator}])
    seen: list[Any] = []

    def fake_dispatch_structured(db_path_: Path, **kwargs: Any) -> DispatchOutcome:
        seen.append(kwargs["required_independence"])
        if kwargs["required_independence"] is IndependenceLevel.FAMILY:
            return _reserve_skipped_outcome()
        # The routing table offers only the writer's own line: every LINE candidate is a structural skip.
        return DispatchOutcome(
            ok=False,
            result=None,
            ref=None,
            independence=None,
            attempts=(Attempt(ref="agy:gemini-4-hydrogen-high", status=None, skipped_reason="NOT_INDEPENDENT"),),
            reason="no candidate left",
        )

    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", fake_dispatch_structured)

    with pytest.raises(quota_reserve.ReservePark) as raised:
        _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]), review_fn=None)

    assert raised.value.reason == SKIP_REASON
    assert raised.value.not_before == jobs.stamp(RESET)
    assert seen == [IndependenceLevel.FAMILY, IndependenceLevel.LINE]


def test_a_repro_review_falls_back_to_line_when_the_family_pass_is_reserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The repro review's FAMILY reserve park is remembered: an unreserved LINE reviewer still runs (ADR 0016 §2)."""
    from agi_maestro import dispatch_bridge
    from test_e3_repro import RED_JUNIT, FakeContainerPytest, _e3_finding, _setup as _setup_e3, _write_repro

    db_path, token, _repo = _setup_e3(
        tmp_path, monkeypatch, _e3_finding(), container=FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT)])
    )
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = FakeWriter([{"edit": _write_repro}, {"edit": _fix_calculator}])
    seen: list[Any] = []

    def fake_dispatch_structured(db_path_: Path, **kwargs: Any) -> DispatchOutcome:
        seen.append(kwargs["required_independence"])
        if kwargs["required_independence"] is IndependenceLevel.FAMILY:
            return _reserve_skipped_outcome()
        return _repro_review_outcome()

    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", fake_dispatch_structured)

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert seen == [IndependenceLevel.FAMILY, IndependenceLevel.LINE]


def test_a_repro_review_parks_when_both_the_family_and_line_passes_are_reserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both repro review passes reserve-skipped: the job parks for the window (ADR 0016 §2)."""
    from agi_maestro import dispatch_bridge
    from test_e3_repro import RED_JUNIT, FakeContainerPytest, _e3_finding, _setup as _setup_e3, _write_repro

    db_path, token, _repo = _setup_e3(
        tmp_path, monkeypatch, _e3_finding(), container=FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT)])
    )
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    writer = FakeWriter([{"edit": _write_repro}])
    seen: list[Any] = []

    def fake_dispatch_structured(db_path_: Path, **kwargs: Any) -> DispatchOutcome:
        seen.append(kwargs["required_independence"])
        return _reserve_skipped_outcome()

    monkeypatch.setattr(dispatch_bridge, "dispatch_structured", fake_dispatch_structured)

    with pytest.raises(quota_reserve.ReservePark) as raised:
        _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert raised.value.reason == SKIP_REASON
    assert raised.value.not_before == jobs.stamp(RESET)
    assert seen == [IndependenceLevel.FAMILY, IndependenceLevel.LINE]
    assert _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-CALC-1'")[0] == "IN_PROGRESS"


def test_the_repro_phase_does_not_roll_back_a_reserve_park(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reserve park inside the repro phase leaves the worktree and the finding as they are (ADR 0016 §2)."""
    from test_e3_repro import FakeContainerPytest, _e3_finding, _fake_container, _setup as _setup_e3

    db_path, token, _repo = _setup_e3(tmp_path, monkeypatch, _e3_finding(), container=FakeContainerPytest([]))
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db_path, percent_left=5.0)
    rollbacks: list[Any] = []
    monkeypatch.setattr(
        "agi_maestro.executor.rollback_finding_checkpoint", lambda *args, **kwargs: rollbacks.append(args)
    )
    writer = _ReserveSkippedWriter()

    with pytest.raises(quota_reserve.ReservePark):
        _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed()] * 5))

    assert rollbacks == []
    assert _one(db_path, "SELECT status FROM finding_executions WHERE finding_id='F-CALC-1'")[0] == "IN_PROGRESS"


class _ParkThenWrite:
    """A writer that is reserve-skipped on one finding until ``parking`` is cleared, then writes the fix."""

    def __init__(self, inner: Any, *, park_on: str) -> None:
        self.inner = inner
        self.park_on = park_on
        self.parking = True
        self.calls = 0

    def __call__(
        self, *, prompt: str, decision: Any, cwd: Path, finding: dict[str, Any], escalation: bool = False
    ) -> Any:
        self.calls += 1
        if self.parking and finding["finding_id"] == self.park_on:
            return _reserve_skipped_outcome()
        return self.inner(prompt=prompt, decision=decision, cwd=cwd, finding=finding, escalation=escalation)


def test_the_execution_kind_parks_the_job_and_resumes_it_after_the_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    findings = [_finding("F-1", "calculator.py"), _formatter_finding()]
    db, token, _repo, _head = _prepare_execution(tmp_path, findings)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db, percent_left=5.0)
    job = _enqueue(db, tmp_path, token)
    writer = _ParkThenWrite(FakeWriter([{"edit": _fix_calculator}, {"edit": _fix_formatter}]), park_on="F-2")
    _install_repair_factory(monkeypatch, db, tmp_path, writer=writer, tests=FakeTests([_passed()] * 10))

    outcome = _run_handler(db, tmp_path, str(job["job_id"]))

    assert outcome["outcome"] == kinds.OUTCOME_WAITING, outcome
    assert outcome["reason"] == SKIP_REASON
    row = jobs.get_job(db, str(job["job_id"]))
    assert row is not None and row["state"] == jobs.WAITING
    assert row["not_before"] == jobs.stamp(RESET)
    # The execution keeps its worktree and its state, and the finding it was on is not rolled back.
    assert _one(db, "SELECT status FROM execution_runs")[0] == "RUNNING"
    assert _one(db, "SELECT status FROM finding_executions WHERE finding_id='F-2'")[0] == "IN_PROGRESS"

    # The window reset: the job wakes after its park and finishes the execution it kept.
    writer.parking = False
    later = jobs.parse_timestamp(RESET) + timedelta(minutes=1)
    outcome = _run_handler(db, tmp_path, str(job["job_id"]), now=later)

    assert outcome["outcome"] == kinds.OUTCOME_SUCCEEDED, outcome
    assert outcome["result"]["status"] == "COMPLETED"


# --- the verification kind -------------------------------------------------------------------------------------------

def test_the_verification_worker_parks_a_reserve_skip_for_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reserve skip parks the queue item at the skipped window's reset, not the provider's default wait."""
    from agi_maestro.backends.base import IndependenceLevel
    from agi_maestro.verification import _dispatcher_dispatch_result

    db = _db(tmp_path)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db, percent_left=5.0)

    result = _dispatcher_dispatch_result(
        _reserve_skipped_outcome(), required_independence=IndependenceLevel.LINE, db_path=db
    )

    assert result.status == "PROVIDER_QUOTA_EXHAUSTED"
    assert result.reserve_pools == (POOL,)
    assert result.retry_after_seconds is not None
    target = jobs.utcnow() + timedelta(seconds=int(result.retry_after_seconds))
    assert abs((target - jobs.parse_timestamp(RESET)).total_seconds()) < 120

    # A provider quota park keeps the provider's own wait: it is not a reserve park.
    provider = _dispatcher_dispatch_result(
        DispatchOutcome(
            ok=False,
            result=None,
            ref=None,
            independence=None,
            attempts=(Attempt(ref="agy:gemini-4-neon", status=DispatchStatus.QUOTA_EXHAUSTED),),
            reason="quota",
        ),
        required_independence=IndependenceLevel.LINE,
        db_path=db,
    )
    assert provider.reserve_pools == () and provider.retry_after_seconds is None


def test_a_verification_skip_next_to_a_structural_skip_is_still_a_reserve_park(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The primary model is in the candidate list and is recorded NOT_INDEPENDENT: the reserve park still stands."""
    from agi_maestro.backends.base import IndependenceLevel
    from agi_maestro.verification import _dispatcher_dispatch_result

    db = _db(tmp_path)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db, percent_left=5.0)

    result = _dispatcher_dispatch_result(
        _reserve_skipped_outcome_with_primary(), required_independence=IndependenceLevel.LINE, db_path=db
    )

    assert result.status == "PROVIDER_QUOTA_EXHAUSTED"
    assert result.reserve_pools == (POOL,)
    # The queue row is written with the reserve's exact timestamp, not a number of seconds from an earlier clock.
    assert result.reserve_not_before == jobs.stamp(RESET)
    assert result.retry_after_seconds is not None
    target = jobs.utcnow() + timedelta(seconds=int(result.retry_after_seconds))
    assert abs((target - jobs.parse_timestamp(RESET)).total_seconds()) < 120
    # The message names the quota-blocked candidate only: the structural skip is not a quota block.
    assert "NOT_INDEPENDENT" not in str(result.error_message)
    assert SKIP_REASON in str(result.error_message)


def test_the_verification_worker_writes_the_reserve_park_exactly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The queue row's `next_attempt_at` is the reserve's own timestamp, with the primary model in the tier."""
    from test_verification_dispatcher import (
        PRIMARY,
        SNAPSHOT_MODELS,
        VIBE_VERIFIER,
        _add_snapshot,
        _add_table,
        _agy_backend,
        _seed_run,
        _vibe_backend,
        _worker as _dispatcher_worker,
    )

    db_path = _seed_run(tmp_path)
    # The primary model is in the tier too: the dispatcher records it NOT_INDEPENDENT before it tries the verifier,
    # which is the only candidate the reserve can skip (the real verification dispatch, ADR 0016 §2).
    primary_ref = f"agy:{PRIMARY}"
    _add_table(
        db_path,
        {
            "ENTRY": ["agy:gemini-4-hydrogen-medium"],
            "STANDARD": [primary_ref],
            "CRITICAL": [primary_ref, VIBE_VERIFIER],
            "CATASTROPHIC": [primary_ref, VIBE_VERIFIER],
        },
    )
    _add_snapshot(db_path, SNAPSHOT_MODELS, quota_pool=POOL)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["audit"] }}')
    _sample(db_path, percent_left=5.0, read_at=datetime.now(timezone.utc))
    agy = _agy_backend()
    vibe = _vibe_backend()

    res = _dispatcher_worker(db_path, {"agy": agy, "vibe": vibe}).process_one_job()

    assert res is not None and res["status"] == "WAITING_PROVIDER_QUOTA", res
    assert res["reserve_pools"] == [POOL]
    # The park is the reserve's exact timestamp: no truncation and no clock read before the dispatch.
    assert res["retry_at"] == jobs.stamp(RESET)
    assert agy.requests == [] and vibe.requests == []
    assert _one(db_path, "SELECT status, attempt_count, next_attempt_at FROM verification_dispatch_queue") == (
        "RETRYABLE_FAILURE",
        0,
        jobs.stamp(RESET),
    )


def _parked_verification_row(db_path: Path, *, message: str, next_at: str = RESET) -> None:
    """One verification queue row parked for a later attempt, with the message the worker recorded."""
    with connect(db_path) as conn:
        vrun = conn.execute(
            "SELECT verification_run_id, audit_run_id, project_key FROM audit_verification_runs LIMIT 1"
        ).fetchone()
        assert vrun is not None
        conn.execute(
            """INSERT INTO verification_dispatch_queue(
                   job_id, verification_run_id, audit_run_id, project_key, snapshot_id, status,
                   idempotency_key, attempt_count, max_attempts, next_attempt_at, last_error_code, last_error_message)
               VALUES('VQ-1', ?, ?, ?, 'SNAP-1', 'RETRYABLE_FAILURE', 'IDEM-1', 1, 3, ?,
                      'PROVIDER_QUOTA_EXHAUSTED', ?)
               ON CONFLICT(verification_run_id) DO UPDATE SET
                   status=excluded.status, attempt_count=excluded.attempt_count,
                   next_attempt_at=excluded.next_attempt_at, last_error_code=excluded.last_error_code,
                   last_error_message=excluded.last_error_message""",
            (str(vrun["verification_run_id"]), str(vrun["audit_run_id"]), str(vrun["project_key"]), next_at, message),
        )
        conn.commit()


class _IdleWorker:
    """A verification worker that claims nothing: the queue row is already parked."""

    def __init__(self, db_path: Path, *, project_key: str | None = None, audit_run_id: str | None = None) -> None:
        self.db_path = db_path

    def process_one_job(self, *, now: Any = None) -> None:
        return None


def _verification_job(db_path: Path, *, run_id: str) -> dict[str, Any]:
    """A claimed ``verification`` job for one run, the way ``verifier-worker --background`` enqueues it."""
    job = jobs.enqueue(
        db_path, "verification", project_key="calc", payload={"project_key": "calc", "run_id": run_id}
    )
    claimed = jobs.claim(db_path, "owner-1", kinds=["verification"], lease_seconds=600)
    assert claimed is not None and str(claimed["job_id"]) == job["job_id"]
    return claimed


def test_the_verification_kind_parks_a_reserve_skip_for_the_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verification job parked by a reserve waits for the queue's own time and never counts toward the cap."""
    db_path, _token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _parked_verification_row(
        db_path, message=f"Every candidate was blocked by provider quota: agy:x ({SKIP_REASON})"
    )
    monkeypatch.setattr("agi_maestro.verification.VerificationWorker", _IdleWorker)
    job = _verification_job(db_path, run_id="RUN-EXEC-1")
    with connect(db_path) as conn:  # the job already parked `max_quota_parks` times
        conn.execute(
            "UPDATE engine_jobs SET wake_count=? WHERE job_id=?",
            (engine_audit.DEFAULT_MAX_QUOTA_PARKS, job["job_id"]),
        )
        conn.commit()

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.WAITING
    assert row["not_before"] == jobs.stamp(RESET)
    assert quota_reserve.reserve_parks(row) == 1


def test_the_verification_kind_still_bounds_a_provider_quota_park(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _token, _repo, _base = _prepare(tmp_path, [_finding("F-CALC-1", "calculator.py")])
    _parked_verification_row(
        db_path, message="Every candidate was blocked by provider quota: agy:x (QUOTA_EXHAUSTED)"
    )
    monkeypatch.setattr("agi_maestro.verification.VerificationWorker", _IdleWorker)
    job = _verification_job(db_path, run_id="RUN-EXEC-1")
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE engine_jobs SET wake_count=? WHERE job_id=?",
            (engine_audit.DEFAULT_MAX_QUOTA_PARKS, job["job_id"]),
        )
        conn.commit()

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "NEEDS_ATTENTION", result


# --- the measurement -------------------------------------------------------------------------------------------------

def test_a_measurement_the_reserve_skips_is_postponed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    # The kind a measurement counts under is the process's own: name it, so no earlier job's kind leaks in.
    monkeypatch.setenv(budget.KIND_ENV, budget.KIND_MODEL_MEASURE)
    # Without a discovery snapshot the pool of a backend's model is the backend's own name.
    _config_file(tmp_path, monkeypatch, 'agy = { percent = 20, for = ["verification"] }')
    # Read just now: the reserve is enforced on a fresh sample, and a stale one would be read again.
    _sample(db, pool="agy", percent_left=5.0, read_at=datetime.now(timezone.utc))

    with pytest.raises(quota_reserve.ReservePostponed) as raised:
        budget.reserve_measurement(db, backend="agy", model="gemini-4-hydrogen-high")

    assert str(raised.value) == "QUOTA_RESERVED (agy 5% <= 20% reserved for verification)"


def test_a_measurement_of_a_reserved_kind_is_not_postponed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    monkeypatch.setenv(budget.KIND_ENV, budget.KIND_MODEL_MEASURE)
    _config_file(tmp_path, monkeypatch, 'agy = { percent = 20, for = ["model_measure"] }')
    _sample(db, pool="agy", percent_left=5.0, read_at=datetime.now(timezone.utc))

    pool, reservation = budget.reserve_measurement(db, backend="agy", model="gemini-4-hydrogen-high")

    assert pool == "agy"
    budget.release(reservation)


def _measurement_db(tmp_path: Path) -> Path:
    """A database with the agy catalogue, a passed probe per model and the active routing table."""
    from agi_maestro import model_catalog as cat
    from agi_maestro.model_registry import current_host_app
    from test_model_measurements import MODELS, TABLE, _probe

    db = tmp_path / "home" / "database" / "auditor.db"
    initialize(db)
    cat.sync_catalog(db, listing="".join(f"{model}\t{model}\n" for model in MODELS))
    for model in MODELS:
        _probe(db, model)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at,
                    decided_at, decided_by) VALUES('RT-cur', ?, 'ACTIVE', ?, 't', 't', 'tester')""",
            (current_host_app(), json.dumps(TABLE)),
        )
        conn.commit()
    return db


def test_the_measurement_plan_defers_a_reserved_pool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import model_benchmarks as mb
    from test_model_measurements import MODELS

    monkeypatch.setenv(budget.KIND_ENV, budget.KIND_MODEL_MEASURE)
    db = _measurement_db(tmp_path)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    _sample(db, percent_left=5.0, read_at=datetime.now(timezone.utc))

    plan = mb.measurement_plan(db, quota={POOL: 80.0}, max_models=10)

    assert plan["todo"] == []
    assert plan["deferred"], plan
    assert all(entry["reason"] == "QUOTA_RESERVED" for entry in plan["deferred"])
    # An agy model is named by its bare slug in the plan (the phase 1 rule), never by a qualified ref.
    assert all(entry["model"] in MODELS for entry in plan["deferred"])


def test_the_measurement_plan_reads_the_reserve_at_its_own_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``measurement_plan(now=...)`` decides staleness at that clock, not at the wall clock."""
    from agi_maestro import model_benchmarks as mb

    monkeypatch.setenv(budget.KIND_ENV, budget.KIND_MODEL_MEASURE)
    db = _measurement_db(tmp_path)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification"] }}')
    # Read at the plan's own clock, so it is fresh there and years stale at the wall clock.
    clock = datetime(2020, 1, 1, 12, 0, tzinfo=timezone.utc)
    _sample(db, percent_left=5.0, read_at=clock)
    reads: list[Any] = []
    monkeypatch.setattr(quota_reserve, "read_pool_quota", lambda *args, **kwargs: reads.append(args) or 0)

    plan = mb.measurement_plan(db, quota={POOL: 80.0}, max_models=10, now=clock)

    assert reads == []  # the sample is fresh at the plan's clock: nothing is read again
    assert plan["deferred"] and all(entry["reason"] == "QUOTA_RESERVED" for entry in plan["deferred"])


def test_a_postponed_representative_postpones_its_lines_other_efforts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reserve that postpones a line's representative postpones its siblings too (ADR 0016 §2)."""
    from agi_maestro import model_catalog as cat
    from agi_maestro import model_probes as mp

    db = _db(tmp_path)
    cat.sync_catalog(
        db,
        listing="claude-opus-5-5-low\tclaude-opus-5-5-low\nclaude-opus-5-5-medium\tclaude-opus-5-5-medium\n",
    )

    def postponed(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise quota_reserve.ReservePostponed("QUOTA_RESERVED (agy 5% <= 20% reserved for verification)")

    monkeypatch.setattr(mp, "run_probe", postponed)

    out = mp.probe_models(db)

    assert [row["status"] for row in out["results"]] == ["POSTPONED"]
    assert {"model": "claude-opus-5-5-low", "reason": "QUOTA_RESERVED"} in out["skipped"]


# --- the dashboard ---------------------------------------------------------------------------------------------------

def test_the_dashboard_shows_the_reserve_of_a_pool(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0)
    document = usage.build_usage(db, period="today", group_by="project", now=NOW, config=CONFIG)
    reserve = document["quota"]["windows"][0]["reserve"]
    assert reserve == {
        "percent": 20,
        "for": ["verification", "repair"],
        "state": "active",
        "reason": None,
    }

    # Above the reserve the same pool is `enforced`: configured, known, and not skipping anything yet.
    high = tmp_path / "high"
    high.mkdir()
    db_high = _db(high)
    _sample(db_high, percent_left=45.0)
    document = usage.build_usage(db_high, period="today", group_by="project", now=NOW, config=CONFIG)
    assert document["quota"]["windows"][0]["reserve"]["state"] == "enforced"


def test_the_dashboard_says_a_pool_has_no_reserve(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, pool="Other Pool", percent_left=5.0)
    document = usage.build_usage(db, period="today", group_by="project", now=NOW, config=CONFIG)
    reserve = document["quota"]["windows"][0]["reserve"]
    assert reserve["percent"] is None
    assert reserve["state"] == "off"
    assert reserve["reason"] == "no reserve for this pool"


def test_the_text_table_shows_the_reserve(tmp_path: Path, capsys: Any) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=5.0)
    document = usage.build_usage(db, period="today", group_by="project", now=NOW, config=CONFIG)
    cli._print_usage(document)
    printed = capsys.readouterr().out
    assert "reserve 20% for verification, repair (active)" in printed


def test_the_mcp_usage_tool_returns_a_window_with_its_reserve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The MCP output schema declares the reserve `usage._window_document` writes (ADR 0016 §2)."""
    db = _db(tmp_path)
    _config_file(tmp_path, monkeypatch, f'"{POOL}" = {{ percent = 20, for = ["verification", "repair"] }}')
    _sample(db, percent_left=5.0)

    document = AuditorMCPDispatcher(db_path=db, app_home=tmp_path).call_tool(
        "agimaestro_usage", {"period": "today", "by": "project"}
    )

    window = document["quota"]["windows"][0]
    assert window["reserve"] == {
        "percent": 20,
        "for": ["verification", "repair"],
        "state": "active",
        "reason": None,
    }


# --- the configuration ------------------------------------------------------------------------------------------------

def test_a_good_reserve_loads() -> None:
    settings = quota_reserve.validate({"quota": {"reserve": RESERVE_TABLE}})
    reserve = settings.for_pool(POOL)
    assert reserve is not None
    assert (reserve.percent, reserve.kinds) == (20, ("verification", "repair"))
    assert settings.to_dict() == {POOL: {"percent": 20, "for": ["verification", "repair"]}}


@pytest.mark.parametrize(
    ("table", "message"),
    [
        ({"P": {"percent": 0, "for": ["audit"]}}, "percent must be an integer from 1 to 90"),
        ({"P": {"percent": 91, "for": ["audit"]}}, "percent must be an integer from 1 to 90"),
        ({"P": {"percent": True, "for": ["audit"]}}, "percent must be an integer from 1 to 90"),
        ({"P": {"percent": 20, "for": "audit"}}, "for must be a list of budget kinds"),
        ({"P": {"percent": 20, "for": ["nonsense"]}}, "for names an unknown budget kind"),
        ({"P": {"percent": 20, "for": ["audit"], "extra": 1}}, "unknown key(s) extra"),
        ({"P": {"for": ["audit"]}}, "percent must be an integer from 1 to 90"),
    ],
)
def test_a_bad_reserve_refuses_to_load(table: dict[str, Any], message: str) -> None:
    with pytest.raises(quota_reserve.ReserveConfigError) as raised:
        quota_reserve.validate({"quota": {"reserve": table}})
    assert message in str(raised.value)
    assert isinstance(raised.value, paths.ConfigError)


def test_budget_show_reports_a_bad_reserve() -> None:
    with pytest.raises(paths.ConfigError) as raised:
        budget.validate({"quota": {"reserve": {"P": {"percent": 0, "for": ["audit"]}}}})
    assert "percent must be an integer from 1 to 90" in str(raised.value)


def test_a_bad_reserve_refuses_to_load_on_the_dispatch_path(tmp_path: Path) -> None:
    """A typo in `[quota.reserve]` stops the dispatch with the reason, exactly as another config error does."""
    bad = {"quota": {"reserve": {"P": {"percent": 0, "for": ["audit"]}}}}
    with pytest.raises(quota_reserve.ReserveConfigError) as raised:
        quota_reserve.gate(None, "audit", config=bad)
    assert "percent must be an integer from 1 to 90" in str(raised.value)
    with pytest.raises(paths.ConfigError):
        quota_reserve.active_skips(None, "model_measure", config=bad)


def test_usage_refuses_a_bad_reserve(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with pytest.raises(paths.ConfigError) as raised:
        usage.build_usage(
            db,
            period="today",
            group_by="project",
            now=NOW,
            config={"quota": {"reserve": {"P": {"percent": 0, "for": ["audit"]}}}},
        )
    assert "percent must be an integer from 1 to 90" in str(raised.value)
