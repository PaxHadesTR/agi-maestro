"""ADR 0025 §1-§4: the settings the program tunes, and the rules that measure them.

Every test here is hermetic: a throw-away database and data directory under ``tmp_path``, a fixed clock, injected rows
in the tables the program itself writes, and no agent CLI, Engine, Docker or network. The records are inserted with the
program's own stamp (:func:`agi_maestro.engine.jobs.stamp`), so a duration and a "ended at the limit" are read exactly
as a real run writes them.

What is pinned:

- ``learned-settings.json`` in the data directory, laid **under** ``config.toml`` by ``paths.load_config``: the owner's
  value wins, an explicit path is the file alone, and a broken document is ignored with one line and no error;
- the closed list: a key outside it, a value outside its bounds and a value the owner set are refused, with a reason;
- the ``time_limit`` rule: raise by half after two of the last five runs ended at the limit, lower one step when the work
  is fast, and never act twice on the same records — the journal's "once per 3 runs" is what stops a limit flapping;
- ``settle``: KEPT, REVERTED for a fall in success, REVERTED for a work that became half as slow again, and "too few
  runs" after a fortnight of nothing;
- what the upkeep job calls: ``pending``, ``run_pending``, ``detect`` and ``run``, and a step that fails without
  stopping the others;
- the Settings screen's view of it: a learned value says ``learned`` with its reason and its date, and ``[limits]`` is
  one table of ``config.toml`` that refuses an unknown key or a value outside 60 s - 4 h.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import (
    benchmarks as benchmarks_package,
    cli,
    config_edit,
    gui_settings,
    limits_settings,
    paths,
    primary_lenses,
    repair,
    repair_settings,
)
from agi_maestro.agy_adapter import VERIFICATION_TIMEOUT_SECONDS
from agi_maestro.db import connect, initialize
from agi_maestro.engine import jobs as job_queue
from agi_maestro.engine import schedules
from agi_maestro.upkeep import journal, learned, tuning

BASE = datetime(2031, 3, 1, 9, 0, tzinfo=timezone.utc)
AUDIT_LIMIT = "limits.audit_pass_seconds"


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    return home


def _at(minutes: float) -> datetime:
    return BASE + timedelta(minutes=minutes)


def _job(
    db: Path,
    number: int,
    *,
    kind: str = "audit",
    state: str = "SUCCEEDED",
    started: datetime = BASE,
    minutes: float = 100.0,
    error: str | None = None,
    project: str = "demo",
) -> str:
    """One finished Engine job, stamped the way the queue stamps one."""
    job_id = f"JOB-{number}"
    finished = started + timedelta(minutes=minutes)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO engine_jobs(job_id, kind, project_key, payload_json, state, error, started_at,
                                       finished_at, created_at, updated_at)
               VALUES(?, ?, ?, '{}', ?, ?, ?, ?, ?, ?)""",
            (
                job_id,
                kind,
                project,
                state,
                error,
                job_queue.stamp(started),
                job_queue.stamp(finished),
                job_queue.stamp(started),
                job_queue.stamp(finished),
            ),
        )
        conn.commit()
    return job_id


def _dispatch(
    db: Path,
    number: int,
    *,
    task_type: str = "PRIMARY_AUDIT",
    status: str = "OK",
    seconds: float = 120.0,
    created: datetime = BASE,
    error: str | None = None,
) -> str:
    """One model dispatch, the only record a foreground run leaves."""
    dispatch_id = f"disp-{number}"
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model,
                   model_identity_source, model_attestation_status, routing_policy_version, execution_duration,
                   dispatch_status, error_message, project_key, created_at, updated_at)
               VALUES(?, ?, 'NORMAL', 'agy:pro', 'UNVERIFIED', 'MODEL_ATTESTATION_INCOMPLETE', '1.0.0-task-model-policy',
                      ?, ?, ?, 'demo', ?, ?)""",
            (
                dispatch_id,
                task_type,
                seconds,
                status,
                error,
                job_queue.stamp(created),
                job_queue.stamp(created),
            ),
        )
        conn.commit()
    return dispatch_id


# --- the closed list -------------------------------------------------------------------------------------------------

def test_the_table_is_the_closed_list_of_the_adr() -> None:
    assert learned.KEYS == (
        "limits.audit_pass_seconds",
        "limits.verification_seconds",
        "limits.repair_cycle_seconds",
        "engine.max_jobs",
        "engine.max_quota_parks",
        "repair.max_attempts",
        "benchmark.lock_wait_seconds",
        "schedules.audit_hour",
    )
    for entry in learned.TUNABLE:
        assert entry.type == "integer"
        assert entry.minimum < entry.maximum
        assert entry.minimum <= entry.default <= entry.maximum, entry.key
        assert entry.step >= 1
        assert entry.affects and set(entry.affects) <= set(learned.KINDS_OF_WORK), entry.key
        assert entry.about.endswith(".") and len(entry.about) < 120, entry.key


def test_every_default_is_the_codes_own_constant() -> None:
    """The numbers repeated in the table are the constants they stand for, or this fails."""
    assert limits_settings.default_seconds(limits_settings.AUDIT_PASS) == primary_lenses.PRIMARY_LENS_TIMEOUT_SECONDS
    assert limits_settings.default_seconds(limits_settings.VERIFICATION) == VERIFICATION_TIMEOUT_SECONDS
    assert limits_settings.default_seconds(limits_settings.REPAIR_CYCLE) == repair.REPAIR_TIMEOUT_SECONDS
    by_key = {entry.key: entry for entry in learned.TUNABLE}
    assert by_key["engine.max_jobs"].default == 2  # engine.runner.DEFAULT_MAX_JOBS
    assert by_key["engine.max_quota_parks"].default == 8  # engine.audit.DEFAULT_MAX_QUOTA_PARKS
    assert by_key["repair.max_attempts"].default == repair_settings.DEFAULT_MAX_ATTEMPTS
    assert by_key["benchmark.lock_wait_seconds"].default == benchmarks_package.settings.DEFAULT_LOCK_WAIT_SECONDS
    assert by_key["benchmark.lock_wait_seconds"].maximum == benchmarks_package.settings.MAX_LOCK_WAIT_SECONDS
    assert by_key["schedules.audit_hour"].default == int(schedules.DEFAULT_AUDIT_CRON.split()[1])


def test_a_key_outside_the_closed_list_is_refused() -> None:
    with pytest.raises(learned.LearnedError, match="may tune"):
        learned.tunable("engine.max_api_ports")
    with pytest.raises(learned.LearnedError, match="may tune"):
        learned.coerce("engine.api", True)
    with pytest.raises(learned.LearnedError):
        learned.coerce("", 1)


def test_the_bounds_hold_in_both_directions() -> None:
    assert learned.coerce("engine.max_jobs", 4) == 4
    with pytest.raises(learned.LearnedError, match="1..4"):
        learned.coerce("engine.max_jobs", 5)
    with pytest.raises(learned.LearnedError):
        learned.coerce("engine.max_jobs", 0)
    with pytest.raises(learned.LearnedError, match="whole number"):
        learned.coerce("engine.max_jobs", "3")
    # A limit never goes past three times the code's own default, whatever `[limits]` would accept.
    with pytest.raises(learned.LearnedError):
        learned.coerce(AUDIT_LIMIT, 2701)
    assert learned.coerce(AUDIT_LIMIT, 2700) == 2700
    with pytest.raises(learned.LearnedError):
        learned.coerce("schedules.audit_hour", 24)


# --- the file --------------------------------------------------------------------------------------------------------

def test_a_missing_file_layers_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _home(tmp_path)
    config = tmp_path / "config" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text('[engine]\nmax_jobs = 3\n', encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))

    assert learned.load(home) == {}
    assert paths.load_config() == {"engine": {"max_jobs": 3}}


def test_a_learned_value_lies_under_the_owner_s_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _home(tmp_path)
    config = tmp_path / "config" / "config.toml"
    config.parent.mkdir(parents=True)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))

    learned.set_value(home, AUDIT_LIMIT, 1350, reason="two of the last five ended at the limit")
    learned.set_value(home, "engine.max_jobs", 3, reason="the queue waits too long")
    assert paths.load_config() == {
        "limits": {"audit_pass_seconds": 1350},
        "engine": {"max_jobs": 3},
    }

    # The owner writes one of the two keys: the file's value wins, for that key only, and the tables are merged.
    config.write_text("[limits]\naudit_pass_seconds = 1000\n\n[mcp]\napply = true\n", encoding="utf-8")
    loaded = paths.load_config()
    assert loaded["limits"] == {"audit_pass_seconds": 1000}
    assert loaded["engine"] == {"max_jobs": 3}
    assert loaded["mcp"] == {"apply": True}
    # An owner's table that holds something else in the key's place keeps its own shape.
    config.write_text('limits = { verification_seconds = 900 }\n', encoding="utf-8")
    assert paths.load_config()["limits"] == {"verification_seconds": 900, "audit_pass_seconds": 1350}


def test_an_explicit_path_is_the_file_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = _home(tmp_path)
    config = tmp_path / "config" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text("[repair]\nmax_attempts = 1\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    learned.set_value(home, "repair.max_attempts", 4, reason="attempts kept failing on the first try")

    assert paths.load_config(config) == {"repair": {"max_attempts": 1}}  # what a writer reads and writes
    assert paths.load_config()["repair"]["max_attempts"] == 1  # the owner's value wins anyway
    assert paths.load_config(config) == paths.load_config(config)


def test_a_broken_document_is_ignored_with_a_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    target = paths.learned_settings_path(home)
    target.parent.mkdir(parents=True, exist_ok=True)

    target.write_text("{not json", encoding="utf-8")
    assert paths.load_config() == {}
    assert "learned-settings" in capsys.readouterr().err

    target.write_text(json.dumps({"version": 99, "values": {}}), encoding="utf-8")
    assert learned.load(home) == {}

    target.write_text(
        json.dumps(
            {
                "version": 1,
                "values": {
                    "engine.max_jobs": {"value": "3"},
                    "repair.max_attempts": {"value": 99},
                    "engine.unknown": {"value": 1},
                    "benchmark.lock_wait_seconds": {"no_value": True},
                    AUDIT_LIMIT: {"value": 1200, "reason": "fine", "decided_by": "rule", "set_at": "2031-03-01"},
                },
            }
        ),
        encoding="utf-8",
    )
    loaded = learned.load(home)
    assert list(loaded) == [AUDIT_LIMIT]  # the one acceptable entry, and nothing else
    assert loaded[AUDIT_LIMIT]["value"] == 1200
    assert paths.load_config() == {"limits": {"audit_pass_seconds": 1200}}
    reason = capsys.readouterr().err
    assert "engine.max_jobs" in reason and "repair.max_attempts" in reason and "engine.unknown" in reason


def test_the_write_is_atomic_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    home = _home(tmp_path)
    learned.set_value(home, AUDIT_LIMIT, 1200, reason="first")
    learned.set_value(home, AUDIT_LIMIT, 1500, reason="second")
    target = paths.learned_settings_path(home)
    assert sorted(p.name for p in home.iterdir()) == [target.name]
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["version"] == 1
    assert document["values"][AUDIT_LIMIT]["value"] == 1500
    assert document["values"][AUDIT_LIMIT]["reason"] == "second"
    assert document["values"][AUDIT_LIMIT]["set_at"].endswith("Z")
    # Emptying the document removes the file, so the next read is one stat.
    assert learned.forget(home, AUDIT_LIMIT) is True
    assert not target.exists()
    assert learned.forget(home, AUDIT_LIMIT) is False


def test_a_text_is_scrubbed_and_cut_before_it_is_stored(tmp_path: Path) -> None:
    home = _home(tmp_path)
    stored = learned.set_value(
        home,
        "engine.max_jobs",
        3,
        reason="token sk-abcdefghijklmnopqrstuvwxyz012345\nnext line " + "x" * 500,
    )
    assert "\n" not in stored["reason"]
    assert len(stored["reason"]) <= learned.MAX_REASON_CHARS


# --- metrics ---------------------------------------------------------------------------------------------------------

def test_metrics_reads_the_engine_jobs(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _job(db, 1, started=_at(0), minutes=10)
    _job(db, 2, started=_at(30), minutes=20)
    _job(db, 3, state="FAILED", started=_at(60), minutes=30, error="TIMEOUT: the pass stopped at the limit")

    record = tuning.metrics(db, [learned.AUDIT], last=10)

    assert record["records"] == "engine_jobs"
    assert record["runs"] == 3
    assert record["ok"] == 2
    assert record["success_rate"] == pytest.approx(0.6667)
    assert record["median_seconds"] == pytest.approx(1200.0)
    assert record["p90_seconds"] == pytest.approx(1800.0)
    assert record["at_limit"] == 1


def test_metrics_counts_a_pass_that_stopped_at_the_limit(tmp_path: Path) -> None:
    """The audit's own records say it even when the job's error does not: a run whose pass timed out."""
    db = _db(tmp_path)
    job_id = _job(db, 1, minutes=30)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('demo', 'Demo', ?, 'ag')""",
            (str(tmp_path / "repo"),),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, engine_job_id, started_at, finished_at)
               VALUES('RUN-1', 'demo', 'FAILED', ?, ?, ?)""",
            (job_id, job_queue.stamp(_at(0)), job_queue.stamp(_at(30))),
        )
        conn.execute(
            """INSERT INTO audit_events(project_key, run_id, event_type, details, created_at)
               VALUES('demo', 'RUN-1', 'PRIMARY_PASS_TIMEOUT', '{}', ?)""",
            (job_queue.stamp(_at(30)),),
        )
        conn.commit()

    assert tuning.metrics(db, [learned.AUDIT], last=5)["at_limit"] == 1


def test_metrics_falls_back_to_the_dispatches(tmp_path: Path) -> None:
    """A run started from the terminal records no job: its dispatches are the only record of it."""
    db = _db(tmp_path)
    _dispatch(db, 1, task_type="ROUTINE_VERIFICATION", seconds=100)
    _dispatch(db, 2, task_type="ROUTINE_VERIFICATION", status="TIMEOUT", seconds=900,
              error="the verifier did not answer")
    _dispatch(db, 3)  # a primary audit, which is no verification record
    # A candidate that was skipped or had no quota did no work, and the older word for a success is one too.
    _dispatch(db, 4, task_type="ROUTINE_VERIFICATION", status="QUOTA_EXHAUSTED", seconds=1)
    _dispatch(db, 5, task_type="ROUTINE_VERIFICATION", status="SKIPPED", seconds=0)
    assert tuning.metrics(db, [learned.VERIFICATION], last=10)["runs"] == 2
    _dispatch(db, 6, task_type="CRITICAL_VERIFICATION", status="SUCCESS", seconds=100, created=_at(-3 * 24 * 60))
    assert tuning.metrics(db, [learned.VERIFICATION], last=10)["ok"] == 2
    with connect(db) as conn:
        conn.execute("DELETE FROM model_dispatches WHERE dispatch_id='disp-6'")
        conn.commit()

    record = tuning.metrics(db, [learned.VERIFICATION], last=10)

    assert record["records"] == "model_dispatches"
    assert record["runs"] == 2 and record["ok"] == 1
    assert record["at_limit"] == 1
    assert record["median_seconds"] == pytest.approx(500.0)


def test_metrics_of_an_unknown_kind_or_a_missing_database_is_empty(tmp_path: Path) -> None:
    empty = tuning.metrics(tmp_path / "nothing.db", [learned.AUDIT])
    assert empty["runs"] == 0 and empty["records"] == "none"
    assert tuning.metrics(_db(tmp_path), ["nonsense"])["runs"] == 0


def test_metrics_reads_one_project_only(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _job(db, 1, project="demo")
    _job(db, 2, project="other")

    assert tuning.metrics(db, [learned.AUDIT], "demo")["runs"] == 1
    assert tuning.metrics(db, [learned.AUDIT])["runs"] == 2


# --- the time_limit rule ---------------------------------------------------------------------------------------------

def _slow_audits(db: Path, *, limit_runs: int = 2, fast: int = 0) -> None:
    """Five past audit jobs, of which ``limit_runs`` ended at the limit, and some fast ones if asked."""
    for index in range(5):
        at_limit = index < limit_runs
        _job(
            db,
            index,
            state="FAILED" if at_limit else "SUCCEEDED",
            started=_at(-600 + index * 60),  # ten hours before BASE, so every `now` below is after them
            minutes=15,
            error="TIMEOUT: the pass stopped at its time limit" if at_limit else None,
        )
    for index in range(fast):
        _job(db, 100 + index, started=_at(-200 + index * 10), minutes=2)


def test_the_rule_raises_a_limit_by_half(tmp_path: Path) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    _slow_audits(db, limit_runs=2)

    plans = tuning.time_limit_plan(db, now=_at(1000))

    assert [plan["key"] for plan in plans] == [AUDIT_LIMIT]
    assert plans[0]["from"] == 900 and plans[0]["to"] == 1380  # half again (1350 s), up to a whole minute
    assert "2 of the last 5" in plans[0]["reason"]
    assert not paths.learned_settings_path(home).exists()  # a plan writes nothing


def test_one_run_at_the_limit_is_not_enough(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _slow_audits(db, limit_runs=1)
    assert tuning.time_limit_plan(db, now=_at(1000)) == []


def test_one_quick_run_is_not_enough_to_lower_a_limit(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _job(db, 0, started=_at(0), minutes=1)  # one one-minute audit, and nothing else

    assert tuning.time_limit_plan(db, now=_at(1000)) == []

    for index in range(1, 5):
        _job(db, index, started=_at(index * 60), minutes=1)

    # Five fast runs are what the rule reads a limit's work from: one would cut 900 s to 600 s and it would come back.
    assert [(plan["from"], plan["to"]) for plan in tuning.time_limit_plan(db, now=_at(1000))] == [(900, 600)]


def test_the_rule_lowers_a_limit_a_quarter_hour_at_a_time(tmp_path: Path) -> None:
    db = _db(tmp_path)
    for index in range(10):
        _job(db, index, started=_at(index * 60), minutes=1)  # ten one-minute audits
    plans = tuning.time_limit_plan(db, now=_at(1000))
    assert [(plan["from"], plan["to"]) for plan in plans] == [(900, 600)]
    assert "under a third of 900" in plans[0]["reason"]


def test_a_git_timeout_is_no_reason_to_raise_the_repair_cycle(tmp_path: Path) -> None:
    db = _db(tmp_path)
    for index in range(2):
        _job(
            db,
            index,
            kind="execution",
            state="FAILED",
            started=_at(index * 60),
            minutes=5,
            error="git -C /home/owner/repo/.worktrees/exec checkout -- . timed out",
        )

    # An execution job's error is the command that crashed, not the writer's time limit: it raises nothing.
    assert tuning.time_limit_plan(db, now=_at(1000)) == []

    for index in range(2, 5):
        _job(db, index, kind="execution", state="FAILED", started=_at(index * 60), minutes=35, error="repair failed")
        _dispatch(db, index, task_type="REPAIR", status="TIMEOUT", seconds=1800, created=_at(index * 60 + 31))

    # A writer that stopped at its time limit is what the rule reads: two of the last five runs raise the limit.
    assert [plan["key"] for plan in tuning.time_limit_plan(db, now=_at(1000))] == [
        "limits.repair_cycle_seconds"
    ]


def test_a_limit_at_its_top_does_not_keep_rising(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _slow_audits(db, limit_runs=3)
    at_the_top = {"limits": {"audit_pass_seconds": 2700}}  # three times the default, the bound of the ADR
    assert tuning.time_limit_plan(db, now=_at(1000), config=at_the_top) == []
    # Half again from 1800 s lands exactly on the top of the bounds, and 2100 s would go past it: no change.
    near_the_top = {"limits": {"audit_pass_seconds": 1800}}
    assert [plan["to"] for plan in tuning.time_limit_plan(db, now=_at(1000), config=near_the_top)] == [2700]
    past_the_top = {"limits": {"audit_pass_seconds": 2100}}
    assert tuning.time_limit_plan(db, now=_at(1000), config=past_the_top) == []


def test_the_same_records_never_move_a_limit_twice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Raise, and then nothing on the same data: no lowering, no second raise, no flapping."""
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    _slow_audits(db, limit_runs=2)
    first = tuning.time_limit_plan(db, now=_at(100))
    assert [plan["to"] for plan in first] == [1380]

    applied = tuning.apply(db, AUDIT_LIMIT, 1380, "two of the last five ended at the limit", home=home, now=_at(101))
    assert applied["applied"] is True
    assert paths.load_config()["limits"]["audit_pass_seconds"] == 1380

    # The same five runs, and a change still being measured.
    assert tuning.time_limit_plan(db, now=_at(110)) == []
    assert tuning.may_change(db, AUDIT_LIMIT, now=_at(110)) == (
        # `_at` is BASE + minutes: the journal stamped the change at 09:01 UTC.
        "the change of 2031-03-01 10:41 UTC is still being measured"
    )

    # Not due yet: a change is measured after five runs, or a fortnight.
    assert tuning.settle(db, home=home, now=_at(120)) == []
    assert tuning.time_limit_plan(db, now=_at(130)) == []

    # A fortnight later with nothing new, it is kept as "too few runs", and the rule still does nothing.
    fortnight = _at(15 * 24 * 60)
    assert tuning.settle(db, home=home, now=fortnight) == [
        {"action_id": applied["action_id"], "key": AUDIT_LIMIT, "status": "KEPT", "reason": "too few runs"}
    ]
    assert tuning.time_limit_plan(db, now=fortnight) == []

    # Nine fast runs fill the last ten: the ADR's lowering rule may act, once, and not on the same records again.
    for index in range(9):
        _job(db, 200 + index, started=_at(200 + index * 10), minutes=1)
    second = tuning.time_limit_plan(db, now=_at(400))
    assert [(plan["from"], plan["to"]) for plan in second] == [(1380, 1080)]
    tuning.apply(db, AUDIT_LIMIT, 1080, "the work is fast", home=home, now=_at(401))
    assert tuning.time_limit_plan(db, now=_at(402)) == []


def test_the_owner_s_word_stops_the_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    learned.set_value(home, AUDIT_LIMIT, 1200, reason="the program chose this")
    tuning.owner_reset(db, AUDIT_LIMIT, home=home, now=_at(0))
    assert learned.entry(AUDIT_LIMIT, home) is None
    assert tuning.owner_spoke(db, AUDIT_LIMIT) is True

    _slow_audits(db, limit_runs=3)
    assert tuning.time_limit_plan(db, now=_at(1000)) == []
    assert "by hand" in (tuning.may_change(db, AUDIT_LIMIT, now=_at(1000)) or "")


def test_a_key_the_owner_wrote_in_config_toml_is_never_planned(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """The file wins (ADR 0025 §2), so a plan for that key would only queue an hourly job that can do nothing."""
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    _slow_audits(db, limit_runs=2)
    assert [plan["key"] for plan in tuning.time_limit_plan(db, now=_at(1000))] == [AUDIT_LIMIT]
    assert tuning.TIME_LIMIT in tuning.pending(db, home=home, now=_at(1000))

    (tmp_path / "config.toml").write_text("[limits]\naudit_pass_seconds = 1200\n", encoding="utf-8")

    assert tuning.time_limit_plan(db, now=_at(1000)) == []
    assert tuning.TIME_LIMIT not in tuning.pending(db, home=home, now=_at(1000))
    # The refusal of `apply` stays what it was: nothing is written for a key the file holds.
    assert tuning.apply(db, AUDIT_LIMIT, 1380, "two of the last five ended at the limit", home=home,
                        now=_at(1001))["applied"] is False
    assert tuning.current_value(AUDIT_LIMIT) == 1200


# --- apply -----------------------------------------------------------------------------------------------------------

def test_apply_writes_the_value_and_the_journal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    _slow_audits(db, limit_runs=2)

    outcome = tuning.apply(db, AUDIT_LIMIT, 1350, "two of the last five ended at the limit", home=home, now=_at(50))

    assert outcome["applied"] is True and outcome["from"] == 900
    assert learned.entry(AUDIT_LIMIT, home)["value"] == 1350
    action = journal.get(db, outcome["action_id"])
    assert action["kind"] == journal.TUNE and action["code"] == tuning.TIME_LIMIT
    assert action["subject"] == AUDIT_LIMIT and action["status"] == journal.DONE
    assert action["decided_by"] == journal.BY_RULE
    assert action["before"] == {"key": AUDIT_LIMIT, "value": 900, "learned": False}
    assert action["after"] == {"key": AUDIT_LIMIT, "value": 1350, "rule": tuning.TIME_LIMIT}
    assert action["metric"]["runs"] == 5 and action["metric"]["at_limit"] == 2  # the baseline §4 measures against
    # Nothing was learned before it, so the undo removes the value instead of writing the default back.
    assert action["undo"] == {"operation": tuning.LEARNED_OPERATION, "key": AUDIT_LIMIT, "value": None}
    assert action["can_undo"] is True


def test_apply_refuses_a_value_the_owner_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    config = tmp_path / "config" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text("[limits]\naudit_pass_seconds = 1200\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))

    outcome = tuning.apply(db, AUDIT_LIMIT, 1350, "the advisor asked", decided_by=journal.BY_ADVISOR, home=home)

    assert outcome["applied"] is False
    assert "the owner set limits.audit_pass_seconds" in outcome["refusal"]
    assert learned.entry(AUDIT_LIMIT, home) is None
    assert journal.recent(db, kind=journal.TUNE) == []


def test_apply_refuses_an_unknown_key_a_bad_value_and_a_bad_decider(tmp_path: Path) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    assert tuning.apply(db, "engine.api", True, "no")["applied"] is False
    assert tuning.apply(db, "engine.max_jobs", 9, "no")["applied"] is False
    assert tuning.apply(db, "engine.max_jobs", 3, "no", decided_by="someone")["applied"] is False
    assert learned.load(home) == {}


def test_undo_puts_the_old_value_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    learned.set_value(home, AUDIT_LIMIT, 1200, reason="chosen earlier")
    applied = tuning.apply(db, AUDIT_LIMIT, 1500, "the advisor asked", decided_by=journal.BY_ADVISOR, home=home)
    assert learned.entry(AUDIT_LIMIT, home)["value"] == 1500

    undone = tuning.undo(db, journal.get(db, applied["action_id"]), home=home)

    assert undone == {"undone": True, "key": AUDIT_LIMIT, "value": 1200}
    assert learned.entry(AUDIT_LIMIT, home)["value"] == 1200
    assert journal.get(db, applied["action_id"])["status"] == journal.UNDONE
    # Nothing was learned before an undo of a first change: the default applies again.
    applied = tuning.apply(db, "engine.max_jobs", 3, "the advisor asked", decided_by=journal.BY_ADVISOR, home=home)
    tuning.undo(db, journal.get(db, applied["action_id"]), home=home)
    assert learned.entry("engine.max_jobs", home) is None
    assert tuning.undo(db, {"undo": {"operation": "delete_everything"}, "action_id": "x"})["undone"] is False


def test_the_owner_s_set_and_reset_are_the_owner_s_word(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    first = tuning.apply(db, AUDIT_LIMIT, 1350, "the rule raised it", home=home, now=_at(0))

    taken = tuning.owner_set(db, AUDIT_LIMIT, 1000, home=home, now=_at(10))

    assert taken["owner"] is True and taken["removed"] is True
    assert learned.entry(AUDIT_LIMIT, home) is None
    assert journal.get(db, first["action_id"])["status"] == journal.UNDONE  # the open change is closed
    assert tuning.owner_spoke(db, AUDIT_LIMIT) is True

    applied = tuning.apply(db, AUDIT_LIMIT, 1500, "the advisor asked", decided_by=journal.BY_ADVISOR, home=home)
    assert applied["applied"] is True  # apply itself does not read the owner's word: the rules do
    reset = tuning.owner_reset(db, AUDIT_LIMIT, home=home, now=_at(20))
    assert reset["removed"] is True and applied["action_id"] in reset["undone"]
    assert learned.entry(AUDIT_LIMIT, home) is None
    assert tuning.owner_set(db, "engine.api", True, home=home)["owner"] is False


def test_the_audit_hour_moves_only_the_schedules_the_owner_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('demo', 'Demo', ?, 'ag'), ('other', 'Other', ?, 'ag2')""",
            (str(tmp_path / "repo"), str(tmp_path / "repo2")),
        )
        conn.commit()
    schedules.sync_schedules(db, now=_at(0))
    default_id = schedules.audit_schedule_id("demo")
    own_id = schedules.audit_schedule_id("other")
    schedules.set_cron(db, own_id, "0 6 * * 1", now=_at(0))  # the owner's own hour

    outcome = tuning.apply(db, "schedules.audit_hour", 2, "the audits run while nobody works", home=home, now=_at(5))

    assert outcome["applied"] is True
    assert [change["schedule_id"] for change in outcome["schedules"]] == [default_id]
    assert schedules.get_schedule(db, default_id)["cron"] == "0 2 * * 1"
    assert schedules.get_schedule(db, own_id)["cron"] == "0 6 * * 1"  # never the owner's
    assert schedules.get_schedule(db, default_id)["user_owned"] == 0

    # A second change moves it again, and undoing that one through the journal puts the first hour back.
    from agi_maestro.upkeep import undo as upkeep_undo

    second = tuning.apply(db, "schedules.audit_hour", 5, "two o'clock was busy too", home=home, now=_at(6))
    assert schedules.get_schedule(db, default_id)["cron"] == "0 5 * * 1"
    answer = upkeep_undo.undo(db, second["action_id"], home=home)
    assert answer["undone"] is True and answer["status"] == journal.UNDONE
    assert schedules.get_schedule(db, default_id)["cron"] == "0 2 * * 1"
    # The owner's reset returns the schedule to the program's own default hour, and still not the other one.
    tuning.owner_reset(db, "schedules.audit_hour", home=home)
    assert schedules.get_schedule(db, default_id)["cron"] == schedules.DEFAULT_AUDIT_CRON
    assert schedules.get_schedule(db, own_id)["cron"] == "0 6 * * 1"


# --- settle ----------------------------------------------------------------------------------------------------------

def _measurable(db: Path, home: Path, *, monkeypatch: pytest.MonkeyPatch, baseline_runs: int = 3) -> str:
    """One applied change, with the runs that justify it before it."""
    for index in range(baseline_runs):
        _job(db, index, started=_at(-300 + index), minutes=10)
    applied = tuning.apply(db, "engine.max_jobs", 4, "the queue waits too long", home=home, now=_at(10))
    assert applied["applied"] is True
    return str(applied["action_id"])


def test_settle_keeps_a_change_that_did_not_get_worse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    action_id = _measurable(db, home, monkeypatch=monkeypatch)
    for index in range(5):
        _job(db, 40 + index, started=_at(20 + index), minutes=10)

    answers = tuning.settle(db, home=home, now=_at(60))

    assert [answer["status"] for answer in answers] == [journal.KEPT]
    assert answers[0]["action_id"] == action_id
    assert journal.get(db, action_id)["status"] == journal.KEPT
    assert journal.get(db, action_id)["metric"]["runs"] == 5
    assert learned.entry("engine.max_jobs", home)["value"] == 4  # the value stays


def test_settle_returns_a_value_whose_success_fell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    action_id = _measurable(db, home, monkeypatch=monkeypatch)
    for index in range(5):
        _job(db, 40 + index, state="SUCCEEDED" if index == 0 else "FAILED", started=_at(20 + index), minutes=10)

    answers = tuning.settle(db, home=home, now=_at(60))

    assert [answer["status"] for answer in answers] == [journal.REVERTED]
    assert "success rate fell" in answers[0]["reason"]
    assert answers[0]["value"] == 2  # the value before the change, which was the built-in default
    assert learned.entry("engine.max_jobs", home) is None  # nothing was learned before it: the default applies
    assert journal.get(db, action_id)["status"] == journal.REVERTED
    revert = journal.recent(db, kind=journal.REVERT)
    assert [row["subject"] for row in revert] == ["engine.max_jobs"]
    assert revert[0]["before"] == {"key": "engine.max_jobs", "value": 4}
    assert revert[0]["after"] == {"key": "engine.max_jobs", "value": 2, "rule": "settle"}


def test_settle_returns_a_value_that_made_the_work_half_as_slow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    for index in range(3):
        _job(db, index, started=_at(-300 + index), minutes=10)
    learned.set_value(home, "engine.max_jobs", 2, reason="the default was learned back on purpose")
    applied = tuning.apply(db, "engine.max_jobs", 4, "the queue waits too long", home=home, now=_at(10))
    for index in range(5):
        _job(db, 40 + index, started=_at(20 + index), minutes=20)  # same success, twice the time

    answers = tuning.settle(db, home=home, now=_at(60))

    assert answers[0]["status"] == journal.REVERTED
    assert "half as slow again" in answers[0]["reason"]
    assert learned.entry("engine.max_jobs", home)["value"] == 2  # the value that was there before the change
    assert journal.get(db, applied["action_id"])["status"] == journal.REVERTED


def test_settle_leaves_a_young_change_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    action_id = _measurable(db, home, monkeypatch=monkeypatch)
    for index in range(2):
        _job(db, 40 + index, state="FAILED", started=_at(20 + index), minutes=10)

    assert tuning.settle(db, home=home, now=_at(30)) == []
    assert journal.get(db, action_id)["status"] == journal.DONE


def test_settle_keeps_a_change_it_could_not_judge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    action_id = _measurable(db, home, monkeypatch=monkeypatch)
    for index in range(2):
        _job(db, 40 + index, state="FAILED", started=_at(20 + index), minutes=10)

    answers = tuning.settle(db, home=home, now=_at(15 * 24 * 60))

    assert answers == [{"action_id": action_id, "key": "engine.max_jobs", "status": "KEPT", "reason": "too few runs"}]
    assert journal.get(db, action_id)["status"] == journal.KEPT
    assert learned.entry("engine.max_jobs", home)["value"] == 4


# --- what the upkeep job calls ---------------------------------------------------------------------------------------

def test_pending_names_the_steps_that_have_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    assert tuning.pending(db, home, None, _at(0)) == []  # a healthy, empty installation

    _slow_audits(db, limit_runs=2)
    assert "time_limit" in tuning.pending(db, home, None, _at(100))


def test_run_pending_applies_the_rule_and_survives_a_failing_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    _slow_audits(db, limit_runs=2)

    monkeypatch.setattr(tuning, "settle", _explode)
    answers = tuning.run_pending(db, home, None, _at(100))

    codes = [answer["code"] for answer in answers]
    # The rule acted, and the review that follows it asked: it found no advisor, which it recorded.
    assert codes == ["time_limit", "review"]
    assert answers[0]["status"] == "done"
    assert answers[0]["actions"][0]["applied"] is True
    assert learned.entry(AUDIT_LIMIT, home)["value"] == 1380
    review = answers[1]["actions"][0]
    assert review["status"] == journal.FAILED and review["error"] == "no advisor is configured"


def test_a_failing_step_is_recorded_as_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    _slow_audits(db, limit_runs=2)
    monkeypatch.setattr(tuning, "settle_due", lambda *args, **kwargs: True)
    monkeypatch.setattr(tuning, "settle", _explode)

    answers = tuning.run_pending(db, home, None, _at(100))

    assert answers[0]["code"] == "settle" and answers[0]["status"] == journal.FAILED
    assert "RuntimeError: settle is broken" in answers[0]["reason"]
    failed = journal.recent(db, kind=journal.TUNE, code="settle")
    assert failed and failed[0]["status"] == journal.FAILED
    assert answers[1]["code"] == "time_limit"  # the next step still ran


def _explode(*args: Any, **kwargs: Any) -> list[Any]:
    raise RuntimeError("settle is broken")


def test_detect_and_run_read_a_job_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    _slow_audits(db, limit_runs=2)
    context = _Context(db, home, {"now": _at(100)})

    assert tuning.detect(context) == ["time_limit", "review"]
    document = tuning.run(context)

    assert document["codes"] == ["time_limit", "review"]
    assert document["steps"][0]["actions"][0]["applied"] is True
    assert learned.entry(AUDIT_LIMIT, home)["value"] == 1380


class _Context:
    """The three attributes of an ``engine.kinds.JobContext`` this part reads."""

    def __init__(self, db_path: Path, app_home: Path, payload: dict[str, Any]) -> None:
        self.db_path = db_path
        self.app_home = app_home
        self.payload = payload


# --- the settings the screen shows -----------------------------------------------------------------------------------

def test_the_settings_screen_shows_a_learned_value_with_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = _home(tmp_path)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(tmp_path / "config.toml"))
    learned.set_value(
        home,
        AUDIT_LIMIT,
        1350,
        reason="Two of the last five passes ended at the limit.",
        decided_by="rule",
        action_id="UPK-1",
        now=_at(0),
    )

    document = gui_settings.settings_document()
    row = next(one for one in document["settings"] if one["key"] == AUDIT_LIMIT)

    assert row["source"] == "learned"
    assert row["value"] == 1350
    assert row["default"] == 900
    assert row["reason"] == "Two of the last five passes ended at the limit."
    assert row["set_at"].startswith("2031-03-01")
    assert "reason" not in next(one for one in document["settings"] if one["key"] == "engine.max_jobs")
    # The owner's own value is the file's, whatever the program chose before it.
    config = tmp_path / "config.toml"
    config.write_text("[limits]\naudit_pass_seconds = 1200\n", encoding="utf-8")
    row = next(one for one in gui_settings.settings_document()["settings"] if one["key"] == AUDIT_LIMIT)
    assert row["source"] == "config" and row["value"] == 1200


def test_the_limits_table_refuses_an_unknown_key_and_a_value_out_of_range(tmp_path: Path) -> None:
    assert limits_settings.limits_from_config({}) == {}
    assert limits_settings.limits_from_config({"limits": {"audit_pass_seconds": 1200}}) == {
        "audit_pass_seconds": 1200
    }
    with pytest.raises(limits_settings.LimitsConfigError, match="unknown key"):
        limits_settings.limits_from_config({"limits": {"audit_seconds": 1200}})
    with pytest.raises(limits_settings.LimitsConfigError, match="60..14400"):
        limits_settings.limits_from_config({"limits": {"audit_pass_seconds": 59}})
    with pytest.raises(limits_settings.LimitsConfigError, match="60..14400"):
        limits_settings.limits_from_config({"limits": {"verification_seconds": 4 * 3600 + 1}})
    with pytest.raises(limits_settings.LimitsConfigError, match="whole number"):
        limits_settings.limits_from_config({"limits": {"repair_cycle_seconds": "900"}})
    with pytest.raises(limits_settings.LimitsConfigError, match="must be a table"):
        limits_settings.limits_from_config({"limits": 5})
    assert limits_settings.limit_seconds(limits_settings.AUDIT_PASS, {}) == 900
    assert limits_settings.limit_seconds(limits_settings.AUDIT_PASS, {"limits": {"audit_pass_seconds": 1200}}) == 1200
    assert limits_settings.limit_seconds(limits_settings.AUDIT_PASS, {"limits": {"audit_pass_seconds": 5}}) == 900


def test_the_limits_table_is_one_settings_group_with_english_and_turkish_text() -> None:
    group = gui_settings.group_for("limits")
    assert [spec.key for spec in group.settings] == [f"limits.{key}" for key in limits_settings.KEYS]
    for spec in group.settings:
        assert spec.minimum == limits_settings.MIN_SECONDS
        assert spec.maximum == limits_settings.MAX_SECONDS
        assert spec.applies == gui_settings.APPLIES_NEXT_JOB
        assert gui_settings.table_loader("limits") is not None
    assert gui_settings.spec_for("limits.audit_pass_seconds").default == 900


def test_config_set_writes_the_limits_table_and_reads_it_back(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text("# my own limits\n[limits]\naudit_pass_seconds = 1000\n", encoding="utf-8")

    config_edit.set_key(
        "limits",
        "verification_seconds",
        2400,
        path=config,
        validate=gui_settings.table_loader("limits"),
    )

    text = config.read_text(encoding="utf-8")
    assert "# my own limits" in text
    assert paths.load_config(config)["limits"] == {"audit_pass_seconds": 1000, "verification_seconds": 2400}
    with pytest.raises(config_edit.ConfigEditError, match="limits"):
        config_edit.set_key(
            "limits", "verification_seconds", 10, path=config, validate=gui_settings.table_loader("limits")
        )


def test_the_repair_worker_takes_its_cycle_limit_from_the_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "config.toml"
    config.write_text("[limits]\nrepair_cycle_seconds = 2400\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(_home(tmp_path)))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    worktree = tmp_path / "repo"
    worktree.mkdir()
    worker = repair.RepairWorker(_db(tmp_path), run_id="RUN", exec_id="EXEC", worktree=worktree)
    assert worker.timeout_seconds == 2400
    named = repair.RepairWorker(_db(tmp_path), run_id="RUN", exec_id="EXEC", worktree=worktree, timeout_seconds=99)
    assert named.timeout_seconds == 99  # a caller that names one keeps it


def test_the_audit_pass_and_verification_read_the_same_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The two readers the CLI and the verification dispatch use: the file, else the code's own constant."""
    config = tmp_path / "config.toml"
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(_home(tmp_path)))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    assert cli_discovery_timeout() == primary_lenses.PRIMARY_LENS_TIMEOUT_SECONDS
    assert limits_settings.limit_seconds(limits_settings.VERIFICATION) == VERIFICATION_TIMEOUT_SECONDS

    config.write_text("[limits]\naudit_pass_seconds = 1800\nverification_seconds = 3600\n", encoding="utf-8")
    assert cli_discovery_timeout() == 1800
    assert limits_settings.limit_seconds(limits_settings.VERIFICATION) == 3600


def cli_discovery_timeout() -> int:
    """The audit pass timeout the run resolves, read through the CLI's own helper."""
    from agi_maestro.audit_scope import discovery_pass_timeout

    return discovery_pass_timeout(3600, limits_settings.limit_seconds(limits_settings.AUDIT_PASS))


def test_the_engine_jobs_table_is_read_by_the_metrics_after_a_real_insert(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        _job(db, 1, state="NOT_A_STATE")
    assert tuning.metrics(db, [learned.AUDIT])["runs"] == 0
