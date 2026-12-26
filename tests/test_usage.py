"""ADR 0016 §2: the usage and quota dashboard.

Every test uses a throw-away database under ``tmp_path`` and a fixed clock, so nothing depends on the day the suite
runs. No test starts a backend CLI, an Engine or a real audit: the quota readers are fakes, the Codex session file is
the fixture format ``test_backend_codex`` already uses, and the API test starts the real listener on port 0 with a
fake dispatcher, exactly as ``test_engine_api`` does.
"""

from __future__ import annotations

import argparse
import http.client
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import budget, cli, discovery, model_quota, usage  # noqa: E402
from agi_maestro.backends.agy import AgyBackend  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    DispatchResult,
    DispatchStatus,
    ModelInfo,
)
from agi_maestro.backends.claude import ClaudeBackend  # noqa: E402
from agi_maestro.backends.vibe import VibeBackend  # noqa: E402
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version  # noqa: E402
from agi_maestro.dispatch_bridge import dispatch_structured  # noqa: E402
from agi_maestro.engine import api  # noqa: E402
from agi_maestro.mcp_server import TOOL_DEFINITIONS, AuditorMCPDispatcher  # noqa: E402
from agi_maestro.model_policy import (  # noqa: E402
    ModelRef,
    ModelRoutingDecision,
    ReasoningLevel,
    TaskRisk,
    TaskType,
)
from dispatch_fakes import agy_backend, make_result  # noqa: E402
from test_backend_agy import FakeAdapter  # noqa: E402
from test_backend_codex import FAR_FUTURE, _make as _codex_backend, _two_window_session  # noqa: E402

NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
CONFIG: dict[str, Any] = {"retention": {"record_days": 180}}
# The agy `/usage` line format the parser documents: group, window label, percentage left, reset time.
AGY_USAGE = (
    "Gemini Models\t5h\t42.5%\t2026-12-09T14:08:08+00:00\n"
    "Gemini Models\tdaily\t80%\t2026-12-10T00:00:00+00:00\n"
    "Claude and GPT models\t5h\t10%\t2026-12-09T09:00:00+00:00\n"
)


# --- helpers ---------------------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def _db(tmp_path: Path) -> Path:
    """A throw-away database with the current schema."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _stamp(moment: datetime) -> str:
    """A ``CURRENT_TIMESTAMP``-style stamp, the format ``model_dispatches`` writes."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _dispatch(
    db: Path,
    dispatch_id: str,
    *,
    now: datetime = NOW,
    hours_ago: float = 1.0,
    project_key: str | None = "svc",
    kind: str = "audit",
    pool: str = "Gemini Models",
    model: str = "agy:gemini-4-hydrogen-high",
    input_tokens: int = 10,
    output_tokens: int = 5,
    total_tokens: int = 15,
    cost_usd: float | None = 0.1,
    status: str = "OK",
) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model,
                                            routing_policy_version, dispatch_status, created_at, project_key,
                                            budget_kind, quota_pool, input_tokens, output_tokens, total_tokens,
                                            cost_usd)
               VALUES(?, 'PRIMARY_AUDIT', 'LOW', ?, 'v1', ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                dispatch_id,
                model,
                status,
                _stamp(now - timedelta(hours=hours_ago)),
                project_key,
                kind,
                pool,
                input_tokens,
                output_tokens,
                total_tokens,
                cost_usd,
            ),
        )
        conn.commit()


def _turn(
    db: Path,
    turn_id: str,
    *,
    now: datetime = NOW,
    hours_ago: float = 1.0,
    pool: str = "Mistral API",
    model: str = "mistral-large",
    input_tokens: int = 7,
    output_tokens: int = 3,
    total_tokens: int = 10,
    cost_usd: float | None = 0.05,
) -> None:
    """An advisor turn, dated the way ``advisor._iso`` writes it (ISO 8601 with ``+00:00``)."""
    created = (now - timedelta(hours=hours_ago)).astimezone(timezone.utc).isoformat()
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO advisor_turns(turn_id, created_at, backend, model, question, status, cost_usd,
                                         input_tokens, output_tokens, total_tokens, quota_pool)
               VALUES(?, ?, 'vibe', ?, 'a question', 'OK', ?, ?, ?, ?, ?)""",
            (turn_id, created, model, cost_usd, input_tokens, output_tokens, total_tokens, pool),
        )
        conn.commit()


def _sample(
    db: Path,
    *,
    pool: str = "codex",
    window: str | None = "5h",
    percent_left: float | None,
    reset_at: str | None,
    read_at: datetime,
    source: str = "codex session log",
) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES(?, ?, ?, ?, ?, ?)""",
            (pool, window, percent_left, reset_at, read_at.astimezone(timezone.utc).isoformat(), source),
        )
        conn.commit()


def _seed_usage(db: Path, *, now: datetime = NOW) -> None:
    """The fixed set of rows every totals test reconciles against: four dispatches that ran and one advisor turn."""
    _dispatch(db, "D-1", now=now, hours_ago=1, project_key="svc", kind="audit", pool="Gemini Models",
              model="agy:gemini-4-hydrogen-high", input_tokens=10, output_tokens=5, total_tokens=15, cost_usd=0.1)
    _dispatch(db, "D-2", now=now, hours_ago=2, project_key="svc", kind="verification", pool="Gemini Models",
              model="codex:gpt-6-luna", input_tokens=20, output_tokens=10, total_tokens=30, cost_usd=0.2)
    _dispatch(db, "D-3", now=now, hours_ago=3, project_key="other", kind="repair", pool="codex",
              model="codex:gpt-6-luna", input_tokens=30, output_tokens=15, total_tokens=45, cost_usd=0.3,
              status="FAILED")
    _dispatch(db, "D-4", now=now, hours_ago=4, project_key=None, kind="model_measure", pool="local",
              model="ollama:qwen", input_tokens=5, output_tokens=5, total_tokens=10, cost_usd=0.0)
    # Nothing was sent for these three: a skipped attempt, a refusal and an in-flight reservation.
    _dispatch(db, "D-SKIPPED", now=now, hours_ago=1, status="SKIPPED", input_tokens=100, total_tokens=100, cost_usd=1.0)
    _dispatch(db, "D-REFUSED", now=now, hours_ago=1, status="BUDGET_EXHAUSTED", input_tokens=100, total_tokens=100,
              cost_usd=1.0)
    _dispatch(db, "D-PENDING", now=now, hours_ago=1, status="PENDING", input_tokens=100, total_tokens=100, cost_usd=1.0)
    _turn(db, "T-1", now=now, hours_ago=1)


def _groups_by_key(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {group["key"]: group for group in document["groups"]}


def _samples(db: Path) -> list[dict[str, Any]]:
    """Every ``quota_samples`` row, oldest first."""
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM quota_samples ORDER BY sample_id")]


def _project_key(db: Path, dispatch_id: str) -> Any:
    """The ``project_key`` of one ``model_dispatches`` row."""
    with connect(db) as conn:
        row = conn.execute(
            "SELECT project_key FROM model_dispatches WHERE dispatch_id=?", (dispatch_id,)
        ).fetchone()
    return None if row is None else row["project_key"]


def _build(db: Path, **kwargs: Any) -> dict[str, Any]:
    options: dict[str, Any] = {"period": "today", "group_by": "project", "now": NOW, "config": CONFIG}
    options.update(kwargs)
    return usage.build_usage(db, **options)


# --- the totals ------------------------------------------------------------------------------------------------------

def test_the_totals_reconcile_with_the_dispatches_and_the_advisor_turns(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _seed_usage(db)

    document = _build(db)

    # Four dispatches that ran (D-1..D-4) plus one advisor turn: the skipped, refused and pending rows sent nothing.
    assert document["totals"] == {
        "requests": 5,
        "input_tokens": 72,
        "output_tokens": 38,
        "total_tokens": 110,
        "cost_usd": 0.65,
    }
    assert sum(group["requests"] for group in document["groups"]) == document["totals"]["requests"]
    assert sum(group["total_tokens"] for group in document["groups"]) == document["totals"]["total_tokens"]


def test_a_skipped_refused_or_pending_dispatch_is_not_a_request(tmp_path: Path) -> None:
    db = _db(tmp_path)
    for status in ("SKIPPED", "BUDGET_EXHAUSTED", "PENDING"):
        _dispatch(db, f"D-{status}", status=status, input_tokens=100, total_tokens=100, cost_usd=1.0)

    document = _build(db)

    assert document["totals"]["requests"] == 0
    assert document["totals"]["total_tokens"] == 0
    assert document["groups"] == []


def test_a_row_stamped_exactly_at_now_is_counted(tmp_path: Path) -> None:
    """The period's upper bound is inclusive: ``datetime()`` truncates to whole seconds."""
    db = _db(tmp_path)
    _dispatch(db, "D-NOW", hours_ago=0)
    _turn(db, "T-NOW", hours_ago=0)

    document = _build(db)

    assert document["totals"]["requests"] == 2
    assert _groups_by_key(document)["svc"]["requests"] == 1
    assert _groups_by_key(document)["advisor"]["requests"] == 1


def test_the_advisor_is_its_own_group_and_has_no_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _dispatch(db, "D-1", project_key="svc")
    _turn(db, "T-1")

    document = _build(db, group_by="project")

    groups = _groups_by_key(document)
    assert set(groups) == {"svc", "advisor"}
    assert groups["advisor"]["requests"] == 1
    assert groups["advisor"]["total_tokens"] == 10
    assert groups["advisor"]["cost_usd"] == 0.05


def test_a_dispatch_without_a_project_is_unattributed(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _dispatch(db, "D-1", project_key=None)

    document = _build(db, group_by="project")

    assert [group["key"] for group in document["groups"]] == ["unattributed"]


# --- the groupings ---------------------------------------------------------------------------------------------------

def test_every_grouping_counts_the_same_totals(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _seed_usage(db)

    documents = {group_by: _build(db, group_by=group_by) for group_by in usage.GROUP_BYS}

    for group_by, document in documents.items():
        assert document["group_by"] == group_by
        assert document["totals"] == documents["project"]["totals"], group_by
        assert sum(group["requests"] for group in document["groups"]) == 5, group_by


def test_grouping_by_kind_pool_and_model(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _seed_usage(db)

    by_kind = _groups_by_key(_build(db, group_by="kind"))
    by_pool = _groups_by_key(_build(db, group_by="pool"))
    by_model = _groups_by_key(_build(db, group_by="model"))

    assert set(by_kind) == {"audit", "verification", "repair", "model_measure", "advisor_report"}
    assert by_kind["audit"]["requests"] == 1 and by_kind["audit"]["total_tokens"] == 15
    assert set(by_pool) == {"Gemini Models", "codex", "local", "Mistral API"}
    assert by_pool["Gemini Models"]["requests"] == 2 and by_pool["Gemini Models"]["total_tokens"] == 45
    assert set(by_model) == {"agy:gemini-4-hydrogen-high", "codex:gpt-6-luna", "ollama:qwen", "mistral-large"}
    assert by_model["codex:gpt-6-luna"]["requests"] == 2


def test_the_groups_are_ordered_by_requests_then_key(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _seed_usage(db)

    document = _build(db, group_by="project")

    assert [group["key"] for group in document["groups"]] == ["svc", "advisor", "other", "unattributed"]


def test_an_unknown_period_or_grouping_is_refused(tmp_path: Path) -> None:
    db = _db(tmp_path)

    with pytest.raises(ValueError, match="Unknown period"):
        _build(db, period="yesterday")
    with pytest.raises(ValueError, match="Unknown grouping"):
        _build(db, group_by="backend")


# --- the period ------------------------------------------------------------------------------------------------------

def test_today_counts_the_calendar_day_and_7d_the_last_seven_days(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _dispatch(db, "D-TODAY", hours_ago=1)
    _dispatch(db, "D-YESTERDAY", hours_ago=30)

    today = _build(db, period="today")
    week = _build(db, period="7d")

    assert today["totals"]["requests"] == 1
    assert today["period"]["start"] == "2026-12-09T00:00:00+00:00"
    assert week["totals"]["requests"] == 2
    assert week["period"]["days"] == 7.0
    assert week["period"]["cut_to_days"] is None


def test_a_period_longer_than_the_record_limit_is_cut_and_says_so(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _dispatch(db, "D-RECENT", hours_ago=1)
    _dispatch(db, "D-OLD", hours_ago=24 * 10)

    document = _build(db, period="30d", config={"retention": {"record_days": 7}})

    assert document["period"]["name"] == "30d"
    assert document["period"]["cut_to_days"] == 7
    assert document["period"]["requested_days"] == 30.0
    assert document["period"]["days"] == 7.0
    assert document["retention"] == {"record_days": 7}
    # The row the retention pass would have pruned is not counted: the document never reports what it cannot hold.
    assert document["totals"]["requests"] == 1


def test_a_month_is_the_calendar_month_to_date(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = _build(db, period="month")

    assert document["period"]["start"] == "2026-12-01T00:00:00+00:00"
    assert document["period"]["end"] == NOW.isoformat()


def test_an_aware_now_is_converted_to_utc_before_the_midnights(tmp_path: Path) -> None:
    """``today`` and ``month`` are calendar days in UTC: a ``+03:00`` clock must not shift them."""
    db = _db(tmp_path)
    # 01:30 on the 10th in +03:00 is 22:30 on the 9th in UTC, so the day is the 9th and the month December.
    now = datetime(2026, 12, 10, 1, 30, tzinfo=timezone(timedelta(hours=3)))

    today = _build(db, period="today", now=now)
    month = _build(db, period="month", now=now)
    from_string = _build(db, period="today", now=now.isoformat())

    assert today["period"]["start"] == "2026-12-09T00:00:00+00:00"
    assert today["period"]["end"] == "2026-12-09T22:30:00+00:00"
    assert month["period"]["start"] == "2026-12-01T00:00:00+00:00"
    assert from_string["period"]["start"] == today["period"]["start"]
    assert from_string["period"]["end"] == today["period"]["end"]


# --- the forecast ----------------------------------------------------------------------------------------------------

def test_the_forecast_is_the_time_the_window_runs_out(tmp_path: Path) -> None:
    db = _db(tmp_path)
    reset = "2026-12-09T15:00:00+00:00"
    _sample(db, percent_left=90.0, reset_at=reset, read_at=NOW.replace(hour=0, minute=0))
    _sample(db, percent_left=40.0, reset_at=reset, read_at=NOW.replace(hour=1, minute=0))

    document = _build(db)

    window = document["quota"]["windows"][0]
    assert window["pool"] == "codex" and window["window"] == "5h"
    assert window["percent_left"] == 40.0
    assert window["reset_at"] == reset
    forecast = window["forecast"]
    # 50 points consumed in one hour: 40 points left is 48 minutes, so the window runs out at 01:48.
    assert forecast["status"] == "known"
    assert forecast["percent_per_hour"] == 50.0
    assert forecast["runs_out_at"] == "2026-12-09T01:48:00+00:00"
    # That run-out time is before now (12:00), so the window is estimated to be exhausted: no negative countdown.
    assert forecast["seconds_left"] == 0.0
    assert forecast["exhausted"] is True
    assert forecast["samples"] == 2
    assert forecast["before_reset"] is True


def test_the_forecast_counts_down_from_now_not_from_the_last_sample(tmp_path: Path) -> None:
    db = _db(tmp_path)
    reset = "2026-12-09T15:00:00+00:00"
    _sample(db, percent_left=90.0, reset_at=reset, read_at=NOW.replace(hour=11, minute=0))
    _sample(db, percent_left=70.0, reset_at=reset, read_at=NOW.replace(hour=11, minute=30))

    forecast = _build(db)["quota"]["windows"][0]["forecast"]

    # 20 points consumed in half an hour: 70 points left is 1h45, so the window runs out at 13:15.
    assert forecast["status"] == "known"
    assert forecast["percent_per_hour"] == 40.0
    assert forecast["runs_out_at"] == "2026-12-09T13:15:00+00:00"
    # Measured from now (12:00), not from the last sample (11:30): 1h15 left, not 1h45.
    assert forecast["seconds_left"] == 4500.0
    assert forecast["exhausted"] is False
    assert forecast["before_reset"] is True


def test_the_forecast_is_unknown_with_one_sample(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=40.0, reset_at="2026-12-09T15:00:00+00:00", read_at=NOW)

    forecast = _build(db)["quota"]["windows"][0]["forecast"]

    assert forecast["status"] == "unknown"
    assert forecast["reason"] == usage.REASON_TOO_FEW
    assert forecast["samples"] == 1
    assert forecast["runs_out_at"] is None


def test_the_forecast_is_unknown_without_a_reset_time(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=90.0, reset_at=None, read_at=NOW.replace(hour=0))
    _sample(db, percent_left=40.0, reset_at=None, read_at=NOW.replace(hour=1))

    forecast = _build(db)["quota"]["windows"][0]["forecast"]

    assert forecast["status"] == "unknown"
    assert forecast["reason"] == usage.REASON_NO_RESET


def test_the_forecast_is_unknown_without_consumption(tmp_path: Path) -> None:
    db = _db(tmp_path)
    reset = "2026-12-09T15:00:00+00:00"
    _sample(db, percent_left=40.0, reset_at=reset, read_at=NOW.replace(hour=0))
    _sample(db, percent_left=40.0, reset_at=reset, read_at=NOW.replace(hour=1))

    forecast = _build(db)["quota"]["windows"][0]["forecast"]

    assert forecast["status"] == "unknown"
    assert forecast["reason"] == usage.REASON_NO_CONSUMPTION


def test_a_new_reset_starts_a_new_window(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=90.0, reset_at="2026-12-09T15:00:00+00:00", read_at=NOW.replace(hour=0))
    _sample(db, percent_left=40.0, reset_at="2026-12-09T15:00:00+00:00", read_at=NOW.replace(hour=1))
    # The window reset: this sample belongs to the next one, and it is the only one of it.
    _sample(db, percent_left=100.0, reset_at="2026-12-09T20:00:00+00:00", read_at=NOW.replace(hour=2))

    forecast = _build(db)["quota"]["windows"][0]["forecast"]

    assert forecast["status"] == "unknown"
    assert forecast["reason"] == usage.REASON_TOO_FEW
    assert forecast["samples"] == 1


def test_a_pool_with_no_reader_is_unknown_with_that_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at="2026-12-09T00:00:00.000000Z",
            host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            models=[
                ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5-3", family="glm", line="glm-5-3",
                          quota_pool="Mistral API"),
            ],
        ),
    )

    document = _build(db)

    assert document["quota"]["pools_without_reader"] == ["Mistral API"]
    window = document["quota"]["windows"][0]
    assert window["pool"] == "Mistral API" and window["percent_left"] is None
    assert window["forecast"]["status"] == "unknown"
    assert window["forecast"]["reason"] == usage.REASON_NO_READER


def test_a_pool_whose_reader_has_no_reader_is_reported_as_having_none(tmp_path: Path) -> None:
    """Claude and Vibe have no quota reader: their unknown reading is marked, and the dashboard says so."""
    db = _db(tmp_path)
    claude = ClaudeBackend()
    vibe = VibeBackend()
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at="2026-12-09T00:00:00.000000Z",
            host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            quota=[("claude", claude.read_quota()[0]), ("vibe", vibe.read_quota()[0])],
        ),
    )
    # The snapshot's readings are samples too, so the dashboard reads them back from quota_samples.
    assert {(sample["pool"], sample["percent_left"]) for sample in _samples(db)} == {
        ("claude", None),
        ("Mistral API", None),
    }

    document = _build(db)

    assert document["quota"]["pools_without_reader"] == ["Mistral API", "claude"]
    windows = {window["pool"]: window for window in document["quota"]["windows"]}
    assert set(windows) == {"Mistral API", "claude"}
    for window in windows.values():
        assert window["percent_left"] is None
        assert window["forecast"]["status"] == "unknown"
        assert window["forecast"]["reason"] == usage.REASON_NO_READER


def test_a_reader_that_reported_no_percentage_is_not_a_pool_without_a_reader(tmp_path: Path) -> None:
    """A reader that ran and could not read the pool keeps its own reason: it has a reader."""
    db = _db(tmp_path)
    _sample(db, pool="codex", percent_left=None, reset_at=None, read_at=NOW, source="codex session log")

    document = _build(db)

    assert document["quota"]["pools_without_reader"] == []
    window = document["quota"]["windows"][0]
    assert window["pool"] == "codex"
    assert window["forecast"]["reason"] == usage.REASON_NO_PERCENTAGE


def test_two_codex_windows_are_kept_apart(tmp_path: Path) -> None:
    db = _db(tmp_path)
    session = _two_window_session(primary_reset=FAR_FUTURE, secondary_reset=FAR_FUTURE, reached=None,
                                  primary_used=42.5, secondary_used=100.0)
    backend, runner = _codex_backend(tmp_path, session=session)
    runner.write_session(session)

    readings = backend.read_quota()
    assert [(reading.pool, reading.window) for reading in readings] == [("codex", "5h"), ("codex", "weekly")]
    assert model_quota.record_samples(db, readings, read_at=NOW) == 2

    document = _build(db)

    windows = [window for window in document["quota"]["windows"] if window["pool"] == "codex"]
    # The windows of a pool are listed by their label, and the weekly one is named now where it used to say 10080m.
    assert [window["window"] for window in windows] == ["5h", "weekly"]
    assert [window["percent_left"] for window in windows] == [57.5, 0.0]  # 5h first, then the weekly window
    assert all(window["forecast"]["status"] == "unknown" for window in windows)


# --- the agy parser --------------------------------------------------------------------------------------------------

def test_the_agy_parser_keeps_the_reset_time_and_the_window() -> None:
    windows = model_quota.parse_usage(AGY_USAGE)

    assert [(window.pool, window.window, window.percent_left, window.resets_at) for window in windows] == [
        ("Gemini Models", "5h", 42.5, "2026-12-09T14:08:08+00:00"),
        ("Gemini Models", "daily", 80.0, "2026-12-10T00:00:00+00:00"),
        ("Claude and GPT models", "5h", 10.0, "2026-12-09T09:00:00+00:00"),
    ]
    # The measurement gate still compares the lowest percentage of a group.
    assert model_quota.percentages(windows) == {"Gemini Models": 42.5, "Claude and GPT models": 10.0}


def test_the_agy_parser_keeps_a_line_without_a_reset_time() -> None:
    windows = model_quota.parse_usage("Gemini Models\t5h\t42.5%\n")

    assert [(window.window, window.percent_left, window.resets_at) for window in windows] == [("5h", 42.5, None)]


def test_the_agy_parser_rejects_a_line_with_no_group() -> None:
    windows = model_quota.parse_usage("\t5h\t42.5%\t2026-12-09T14:08:08+00:00\nGemini Models\t5h\t42.5%\n")

    assert [(window.pool, window.window) for window in windows] == [("Gemini Models", "5h")]


def test_the_agy_parser_names_the_source_it_read() -> None:
    windows = model_quota.parse_usage(AGY_USAGE)

    assert {window.source for window in windows} == {"agy /usage"}


def test_a_quota_read_records_the_source_it_was_read_from(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    monkeypatch.setattr(model_quota, "read_quota_windows", lambda *args, **kwargs: model_quota.parse_usage(AGY_USAGE))

    quota = model_quota.read_quota(db_path=db)

    assert quota == {"Gemini Models": 42.5, "Claude and GPT models": 10.0}
    assert {sample["source"] for sample in _samples(db)} == {"agy /usage"}


def test_the_agy_backend_reports_the_reset_time_it_used_to_drop() -> None:
    backend = AgyBackend(adapter=FakeAdapter(), quota_reader=lambda: model_quota.parse_usage(AGY_USAGE))

    readings = backend.read_quota()

    assert [(reading.pool, reading.window, reading.percent_left, reading.resets_at) for reading in readings] == [
        ("Claude and GPT models", "5h", 10.0, "2026-12-09T09:00:00+00:00"),
        ("Gemini Models", "5h", 42.5, "2026-12-09T14:08:08+00:00"),
        ("Gemini Models", "daily", 80.0, "2026-12-10T00:00:00+00:00"),
    ]


def test_the_agy_backend_still_accepts_a_reader_that_answers_percentages() -> None:
    backend = AgyBackend(adapter=FakeAdapter(), quota_reader=lambda: {"Gemini Models": 42.5})

    readings = backend.read_quota()

    assert [(reading.pool, reading.window, reading.percent_left) for reading in readings] == [
        ("Gemini Models", None, 42.5),
    ]


def test_a_quota_read_records_one_sample_per_window(tmp_path: Path) -> None:
    db = _db(tmp_path)

    written = model_quota.record_samples(db, model_quota.parse_usage(AGY_USAGE), read_at=NOW)

    assert written == 3
    with connect(db) as conn:
        rows = [
            dict(row)
            for row in conn.execute(
                "SELECT pool, window, percent_left, reset_at, read_at, source FROM quota_samples ORDER BY sample_id"
            )
        ]
    assert [(row["pool"], row["window"], row["percent_left"]) for row in rows] == [
        ("Gemini Models", "5h", 42.5),
        ("Gemini Models", "daily", 80.0),
        ("Claude and GPT models", "5h", 10.0),
    ]
    assert rows[0]["reset_at"] == "2026-12-09T14:08:08+00:00"
    assert rows[0]["read_at"] == NOW.isoformat()


# --- the migration ---------------------------------------------------------------------------------------------------

def test_migration_31_adds_the_column_and_the_table_to_an_old_database(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute("DROP INDEX IF EXISTS idx_model_dispatches_project")
        conn.execute("ALTER TABLE model_dispatches DROP COLUMN project_key")
        conn.execute("DROP TABLE IF EXISTS quota_samples")
        conn.execute("PRAGMA user_version = 30")
        conn.commit()
    assert schema_version(db) == 30

    out = initialize(db, backup=False)

    assert [migration["version"] for migration in out["applied"]] == list(range(31, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(model_dispatches)")}
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        indexes = {row["name"] for row in conn.execute("PRAGMA index_list(quota_samples)")}
    assert "project_key" in columns
    assert "quota_samples" in tables
    assert "idx_quota_samples_window" in indexes


def test_migration_31_backfills_the_project_from_the_engine_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_jobs(job_id, kind, project_key, state) VALUES('JOB-1', 'audit', 'svc', 'SUCCEEDED')"
        )
        for dispatch_id, scope in (
            ("D-JOB", "JOB-1"),
            ("D-VERIFICATION", "JOB-1:verification"),
            ("D-CLI", "CLI-20261209T020109Z-abcd1234"),
            ("D-NO-SCOPE", None),
        ):
            conn.execute(
                """INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model,
                                                routing_policy_version, dispatch_status, budget_scope_id)
                   VALUES(?, 'PRIMARY_AUDIT', 'LOW', 'agy:x', 'v1', 'OK', ?)""",
                (dispatch_id, scope),
            )
        conn.execute("PRAGMA user_version = 30")
        conn.commit()

    initialize(db, backup=False)

    with connect(db) as conn:
        rows = {
            row["dispatch_id"]: row["project_key"]
            for row in conn.execute("SELECT dispatch_id, project_key FROM model_dispatches")
        }
    # An Engine job's scope names its project, with or without the verification suffix; a CLI scope names none.
    assert rows == {"D-JOB": "svc", "D-VERIFICATION": "svc", "D-CLI": None, "D-NO-SCOPE": None}


# --- the model sync --------------------------------------------------------------------------------------------------

def test_models_sync_records_its_quota_samples_in_the_callers_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`models sync` reads the quota for the database it was given, not for the CLI's own (ADR 0016 §2)."""
    db = _db(tmp_path)
    other = tmp_path / "other" / "agi-maestro.db"
    initialize(other)
    monkeypatch.setattr(cli, "DB_PATH", other)
    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog",
                        lambda *args, **kwargs: {"backend": "agy", "status": "UNCHANGED"})
    monkeypatch.setattr("agi_maestro.model_catalog.routing_table_health",
                        lambda *args, **kwargs: {"status": "HEALTHY", "tiers": []})
    monkeypatch.setattr(cli, "_run_model_work", lambda *args, **kwargs: None)
    monkeypatch.setattr(model_quota, "read_quota_windows",
                        lambda *args, **kwargs: model_quota.parse_usage(AGY_USAGE))
    args = argparse.Namespace(
        models_command="sync", probe=True, research_new=False, measure=False, propose=False, evidence=False,
        probe_max=1, measure_max=1, timeout=5,
    )

    result = cli._models_sync(args, db_path=db)

    assert result["quota"] == {"Gemini Models": 42.5, "Claude and GPT models": 10.0}
    assert len(_samples(db)) == 3
    assert _samples(other) == []


# --- the surfaces ----------------------------------------------------------------------------------------------------

class _FakeDispatcher:
    """The API's dispatcher: the usage endpoint reads the database itself, so nothing is asked of it."""

    jsonl_path = None

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return {}


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _get(server: api.EngineApi, path: str, token: str) -> tuple[int, Any]:
    """One GET with `http.client`, against the listener on its own port."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        connection.request(
            "GET", path, headers={"Host": f"127.0.0.1:{server.port}", "Authorization": f"Bearer {token}"}
        )
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw.decode("utf-8")) if raw else None
    finally:
        connection.close()


def _without_the_clock(document: dict[str, Any]) -> dict[str, Any]:
    """The document without the fields that name the instant it was built at."""
    trimmed = json.loads(json.dumps(document))
    trimmed.pop("generated_at", None)
    trimmed["period"].pop("start", None)
    trimmed["period"].pop("end", None)
    return trimmed


def _clock() -> datetime:
    """The real clock: the CLI, the API and MCP build their document at it, so their rows are dated from it."""
    return datetime.now(timezone.utc)


def test_the_cli_the_api_and_mcp_return_the_same_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["usage", "--period", "7d", "--by", "project", "--json"])
    now = _clock()
    _seed_usage(db, now=now)
    # A reset far in the future, so the forecast is the same whenever the suite runs.
    _sample(db, percent_left=90.0, reset_at="2100-01-01T00:00:00+00:00", read_at=now - timedelta(hours=2))
    _sample(db, percent_left=40.0, reset_at="2100-01-01T00:00:00+00:00", read_at=now - timedelta(hours=1))

    cli.main()
    from_cli = json.loads(capsys.readouterr().out)

    api.ensure_token(tmp_path)
    server = api.start_server(home=tmp_path, db_path=db, dispatcher=_FakeDispatcher(),
                              ensure=lambda *args, **kwargs: {})
    try:
        status, from_api = _get(server, "/api/v1/usage?period=7d&by=project", api.read_token(tmp_path))
    finally:
        server.stop()
    assert status == 200

    from_mcp = AuditorMCPDispatcher(db_path=db, app_home=tmp_path).call_tool(
        "agimaestro_usage", {"period": "7d", "by": "project"}
    )

    assert _without_the_clock(from_cli) == _without_the_clock(from_api) == _without_the_clock(from_mcp)
    assert from_cli["totals"]["requests"] == 5
    assert from_cli["quota"]["windows"][0]["forecast"]["status"] == "known"


def test_the_api_refuses_an_unknown_period(tmp_path: Path) -> None:
    db = _db(tmp_path)
    api.ensure_token(tmp_path)
    server = api.start_server(home=tmp_path, db_path=db, dispatcher=_FakeDispatcher(),
                              ensure=lambda *args, **kwargs: {})
    try:
        status, body = _get(server, "/api/v1/usage?period=yesterday", api.read_token(tmp_path))
    finally:
        server.stop()

    assert status == 400
    assert "Unknown period" in body["error"]


def test_the_cli_prints_a_text_table_without_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["usage", "--period", "7d", "--by", "project"])
    _seed_usage(db, now=_clock())

    cli.main()

    out = capsys.readouterr().out
    assert "Usage " in out and "by project" in out
    assert "requests 5" in out
    assert "svc" in out and "advisor" in out
    assert "Quota" in out


def test_the_text_table_shows_the_percentage_and_the_reset_without_a_forecast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A forecast that cannot be made must not hide the latest reading: both are printed, then the reason."""
    db = _cli(tmp_path, monkeypatch, ["usage", "--period", "7d", "--by", "project"])
    # One sample only: the forecast is unknown, but the percentage and the reset time are facts.
    _sample(db, percent_left=40.0, reset_at="2100-01-01T00:00:00+00:00", read_at=_clock())

    cli.main()

    out = capsys.readouterr().out
    assert "codex [5h]: 40% left, resets 2100-01-01T00:00:00+00:00, unknown" in out
    assert usage.REASON_TOO_FEW in out


def test_the_text_table_says_a_window_is_estimated_to_be_exhausted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["usage", "--period", "7d", "--by", "project"])
    now = _clock()
    reset = "2100-01-01T00:00:00+00:00"
    _sample(db, percent_left=90.0, reset_at=reset, read_at=now - timedelta(hours=2))
    _sample(db, percent_left=10.0, reset_at=reset, read_at=now - timedelta(hours=1))

    cli.main()

    out = capsys.readouterr().out
    # 80 points in one hour: 10 points left is 7.5 minutes, long before now, so the window is exhausted.
    assert "10% left" in out and f"resets {reset}" in out
    assert "estimated exhausted" in out


def test_the_mcp_tool_is_declared_with_the_dashboard_choices() -> None:
    tool = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_usage")

    assert tool["inputSchema"]["properties"]["period"]["enum"] == list(usage.PERIODS)
    assert tool["inputSchema"]["properties"]["by"]["enum"] == list(usage.GROUP_BYS)
    assert tool["outputSchema"]["required"] == [
        "generated_at", "period", "group_by", "totals", "groups", "quota", "retention",
    ]


# --- the live write paths --------------------------------------------------------------------------------------------

def test_the_budget_reservation_and_record_fill_the_project_key(tmp_path: Path) -> None:
    """`budget.reserve` and `budget.record_dispatch` are write paths: both fill `model_dispatches.project_key`."""
    db = _db(tmp_path)

    decision, reservation = budget.reserve(
        db, kind="audit", pool="Gemini Models", scope="JOB-1", project_key="svc"
    )
    assert decision.allowed is True and reservation is not None
    assert _project_key(db, reservation.dispatch_id) == "svc"

    result = DispatchResult(
        status=DispatchStatus.OK,
        requested_model="agy:gemini-4-hydrogen-high",
        input_tokens=10,
        output_tokens=5,
    )
    dispatch_id = budget.record_dispatch(
        db,
        kind="audit",
        pool="Gemini Models",
        model_ref="agy:gemini-4-hydrogen-high",
        result=result,
        scope="JOB-1",
        reservation=reservation,
        project_key="svc",
    )

    assert dispatch_id is not None
    assert _project_key(db, dispatch_id) == "svc"


def test_a_routed_dispatch_fills_the_project_key(tmp_path: Path) -> None:
    """The dispatch bridge's routed dispatch records the project it was made for (ADR 0016 §2)."""
    db = _db(tmp_path)
    ref = "agy:gemini-4-hydrogen-high"
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at="2026-12-09T00:00:00.000000Z",
            host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            models=[
                ModelInfo(ref=ref, provider_model_id="gemini-4-hydrogen-high", family="gemini",
                          line="gemini-4-hydrogen"),
            ],
            eligibility=[discovery.EligibilityRow(ref=ref, state=discovery.Eligibility.ACTIVE)],
        ),
    )
    decision = ModelRoutingDecision(
        selected_model=ModelRef(ref),
        reasoning_level=ReasoningLevel.HIGH,
        task_type=TaskType.PRIMARY_AUDIT,
        task_risk=TaskRisk.NORMAL,
        decision_reason="test",
        backend="agy",
    )
    backend = agy_backend([make_result(ref, family="gemini", line="gemini-4-hydrogen")])

    outcome = dispatch_structured(
        db,
        task_type=TaskType.PRIMARY_AUDIT,
        decision=decision,
        prompt="audit this",
        cwd=tmp_path,
        schema=None,
        timeout_seconds=30,
        audit_run_id=None,
        snapshot=None,
        backends={"agy": backend},
        allow_reserve=False,
        project_key="svc",
    )

    assert outcome.ok is True and outcome.ref == ref
    with connect(db) as conn:
        rows = [dict(row) for row in conn.execute("SELECT requested_model, project_key FROM model_dispatches")]
    assert rows == [{"requested_model": ref, "project_key": "svc"}]


# --- the measured capacity of a quota window (ADR 0023 §3) --------------------------------------------

def _capacity_rows(db: Path, *, now: datetime, pool: str = "Claude and GPT models", window: str = "weekly",
                   samples: list[tuple[float, float]], calls_per_gap: int = 2) -> None:
    """One window's samples ``(hours ago, percent left)`` plus the calls the dispatcher recorded in between.

    ``calls_per_gap`` dispatches land between every two samples, in the same pool: the percentage the samples lost is
    what those calls spent.
    """
    reset = (now + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    ordered = sorted(samples, key=lambda item: item[0], reverse=True)
    for index, (hours_ago, percent) in enumerate(ordered):
        _sample(db, pool=pool, window=window, percent_left=percent, reset_at=reset,
                read_at=now - timedelta(hours=hours_ago), source="agy /usage")
        if index == 0:
            continue
        previous_hours = ordered[index - 1][0]
        for offset in range(calls_per_gap):
            _dispatch(db, f"D-{window}-{index}-{offset}", now=now,
                      hours_ago=previous_hours - (previous_hours - hours_ago) * (offset + 1) / (calls_per_gap + 1),
                      pool=pool, model="agy:claude-opus-5-5")


def test_the_capacity_estimate_divides_the_window_by_what_one_call_spent(tmp_path: Path) -> None:
    from agi_maestro import quota_capacity

    db = _db(tmp_path)
    now = datetime.now(timezone.utc)
    # Three pairs of 5 points, two calls between each: 2.5 points per call, so 40 calls per weekly window.
    _capacity_rows(db, now=now, samples=[(5, 95.0), (4, 90.0), (3, 85.0), (2, 80.0)], calls_per_gap=2)

    estimate = quota_capacity.estimates(db)["Claude and GPT models"]
    weekly = estimate.for_window("weekly")
    assert weekly is not None and weekly.known
    assert weekly.pairs == 3 and weekly.calls == 6
    assert weekly.percent_per_call == pytest.approx(15.0 / 6)
    assert weekly.calls_per_window == pytest.approx(40.0)
    assert estimate.calls_per_window == pytest.approx(40.0)
    assert estimate.detail() == "about 40 calls per weekly window"


def test_the_estimate_is_unknown_with_too_little_data(tmp_path: Path) -> None:
    from agi_maestro import quota_capacity

    db = _db(tmp_path)
    now = datetime.now(timezone.utc)
    # One pair only: a single drop is not a rate.
    _capacity_rows(db, now=now, samples=[(3, 90.0), (2, 85.0)], calls_per_gap=4)
    assert quota_capacity.estimates(db)["Claude and GPT models"].calls_per_window is None

    # Two pairs but one call between them: fewer than the five the rule needs.
    other = _db(tmp_path / "second")
    _capacity_rows(other, now=now, samples=[(5, 95.0), (4, 94.0), (3, 93.0)], calls_per_gap=1)
    estimate = quota_capacity.estimates(other)["Claude and GPT models"]
    assert estimate.calls_per_window is None
    assert "fewer than" in estimate.detail()


def test_a_dispatch_that_sent_nothing_is_not_a_call(tmp_path: Path) -> None:
    from agi_maestro import quota_capacity

    db = _db(tmp_path)
    now = datetime.now(timezone.utc)
    reset = (now + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    for index, hours_ago in enumerate((5, 4, 3)):
        _sample(db, pool="Claude and GPT models", window="weekly", percent_left=90.0 - 5.0 * index,
                reset_at=reset, read_at=now - timedelta(hours=hours_ago), source="agy /usage")
    # Three calls between every pair of samples, and two rows that were recorded but sent nothing.
    for start in (5, 4):
        for offset in (1, 2, 3):
            _dispatch(db, f"D-ok-{start}-{offset}", now=now, hours_ago=start - offset * 0.2,
                      pool="Claude and GPT models", model="agy:claude-opus-5-5")
        for status in ("SKIPPED", "BUDGET_EXHAUSTED"):
            _dispatch(db, f"D-none-{start}-{status}", now=now, hours_ago=start - 0.5,
                      pool="Claude and GPT models", model="agy:claude-opus-5-5", status=status)

    weekly = quota_capacity.estimates(db)["Claude and GPT models"].for_window("weekly")
    assert weekly is not None
    assert weekly.calls == 6  # only the calls that ran
    assert weekly.pairs == 2
    assert weekly.calls_per_window == pytest.approx(100.0 / (10.0 / 6))


def test_the_capacity_is_the_longest_window_never_the_five_hour_one(tmp_path: Path) -> None:
    from agi_maestro import quota_capacity

    db = _db(tmp_path)
    now = datetime.now(timezone.utc)
    # Both windows are read at the same hours and see the same twelve calls between two reads: the weekly window
    # loses 12 points (100 calls), the five-hour one 60 (20 calls). The five-hour window is the smaller, and it is
    # still not the capacity: it is a rate limit.
    _capacity_rows(db, now=now, window="5h", samples=[(5, 80.0), (4, 60.0), (3, 40.0), (2, 20.0)], calls_per_gap=2)
    _capacity_rows(db, now=now, window="weekly", samples=[(5, 92.0), (4, 88.0), (3, 84.0), (2, 80.0)],
                   calls_per_gap=2)

    estimate = quota_capacity.estimates(db)["Claude and GPT models"]
    five_hour = estimate.for_window("5h")
    weekly = estimate.for_window("weekly")
    assert five_hour is not None and weekly is not None
    assert five_hour.calls_per_window == pytest.approx(20.0)
    assert weekly.calls_per_window == pytest.approx(100.0)
    assert estimate.calls_per_window == weekly.calls_per_window
    assert estimate.detail() == "about 100 calls per weekly window"


@pytest.mark.parametrize(
    ("windows", "chosen"),
    [
        (("5h", "daily", "30d", "weekly"), "weekly"),
        (("5h", "daily", "30d"), "30d"),
        (("5h", "daily", "monthly"), "monthly"),
        (("5h", "daily"), "daily"),
        (("5h",), None),
        (("weekly limit remaining", "5h"), "weekly limit remaining"),
    ],
)
def test_the_capacity_window_is_the_longest_known_kind(windows: tuple[str, ...], chosen: str | None) -> None:
    """Weekly over 30d/monthly over daily, and the five-hour window never: a rate limit is not a capacity."""
    from agi_maestro import quota_capacity

    pool = quota_capacity.PoolEstimate(pool="agy", windows=tuple(
        quota_capacity.WindowEstimate(pool="agy", window=window, calls=6, pairs=3, percent_per_call=2.0,
                                      calls_per_window=50.0)
        for window in windows
    ))
    assert (pool.capacity_window.window if pool.capacity_window else None) == chosen
    assert pool.calls_per_window == (50.0 if chosen is not None else None)


def test_a_pool_with_only_a_five_hour_window_has_no_capacity() -> None:
    from agi_maestro import quota_capacity

    pool = quota_capacity.PoolEstimate(pool="agy", windows=(
        quota_capacity.WindowEstimate(pool="agy", window="5h", calls=6, pairs=3, percent_per_call=2.0,
                                      calls_per_window=50.0),
    ))
    assert pool.calls_per_window is None
    assert "unknown" in pool.detail()
    assert "five-hour" in pool.detail()


def test_a_weekly_window_that_could_not_be_estimated_leaves_the_capacity_unknown() -> None:
    """The rule reads the longest window: when it is unmeasured the pool has no capacity, not the daily one."""
    from agi_maestro import quota_capacity

    pool = quota_capacity.PoolEstimate(pool="agy", windows=(
        quota_capacity.WindowEstimate(pool="agy", window="weekly", calls=2, pairs=1,
                                      reason=quota_capacity.REASON_TOO_FEW_PAIRS),
        quota_capacity.WindowEstimate(pool="agy", window="daily", calls=6, pairs=3, percent_per_call=2.0,
                                      calls_per_window=50.0),
    ))
    assert pool.calls_per_window is None
    assert quota_capacity.REASON_TOO_FEW_PAIRS in pool.detail()


def test_the_dashboard_shows_the_estimate_next_to_each_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["usage", "--period", "7d", "--by", "project"])
    now = _clock()
    _capacity_rows(db, now=now, samples=[(5, 95.0), (4, 90.0), (3, 85.0), (2, 80.0)], calls_per_gap=2)

    cli.main()

    out = capsys.readouterr().out
    assert "≈40 calls/window" in out
    document = usage.build_usage(db, period="7d", group_by="project")
    window = next(w for w in document["quota"]["windows"] if w["pool"] == "Claude and GPT models")
    assert window["capacity"]["calls_per_window"] == pytest.approx(40.0)
    assert window["capacity"]["calls"] == 6 and window["capacity"]["pairs"] == 3
    assert window["capacity"]["detail"] == "about 40 calls per weekly window"


def test_an_unmeasured_window_says_so_instead_of_a_number(tmp_path: Path) -> None:
    db = _db(tmp_path)
    now = datetime.now(timezone.utc)
    reset = (now + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    _sample(db, pool="Claude and GPT models", window="weekly", percent_left=64.0, reset_at=reset,
            read_at=now - timedelta(hours=1), source="agy /usage")

    document = usage.build_usage(db, period="7d", group_by="project")
    window = next(w for w in document["quota"]["windows"] if w["pool"] == "Claude and GPT models")
    assert window["capacity"]["calls_per_window"] is None
    assert "unknown" in window["capacity"]["detail"]
