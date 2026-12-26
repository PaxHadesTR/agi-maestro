"""A schedule in words — the machine form of the common cases, and the commands that accept them.

What is pinned:

- ``cron.spec`` and ``cron.from_spec`` are each other's inverse for every common spec (daily, weekdays, weekly with
  one or more days, monthly with a day of the month), and everything else is ``custom``;
- a monthly 29-31 is allowed and ``cron.describe`` says it means the months that have that day;
- ``schedule_document`` carries the spec, so the GUI edits a schedule without a cron line;
- ``schedule set`` takes ``--daily``, ``--weekdays``, ``--weekly <days>`` and ``--monthly <day>`` with ``--at``, refuses
  two of them, and says in words when the next audit runs;
- ``schedule list`` prints the words first and the cron line second, in the machine's own time.

Every test builds a throw-away database under ``tmp_path`` and drives the terminal through ``cli.main()``: no test
starts an Engine, a scheduled task or an agent CLI.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, cli_exit, cli_text
from agi_maestro.db import connect, initialize
from agi_maestro.engine import cron, jobs, schedules

# The specs the GUI edits without a cron line. A weekly spec that names exactly Monday to Friday reads back as
# "weekdays", which is the same schedule written shorter, so it is not in this list.
COMMON_SPECS: tuple[dict[str, Any], ...] = (
    {"kind": "daily", "time": "04:00"},
    {"kind": "daily", "time": "23:59"},
    {"kind": "weekdays", "time": "04:00"},
    {"kind": "weekdays", "time": "00:05"},
    {"kind": "weekly", "days": [1], "time": "04:00"},
    {"kind": "weekly", "days": [0], "time": "12:00"},
    {"kind": "weekly", "days": [0, 6], "time": "02:30"},
    {"kind": "weekly", "days": [1, 4], "time": "04:00"},
    {"kind": "monthly", "day": 1, "time": "04:00"},
    {"kind": "monthly", "day": 15, "time": "06:45"},
    {"kind": "monthly", "day": 29, "time": "04:00"},
    {"kind": "monthly", "day": 31, "time": "04:00"},
)
# The expressions the spec cannot express: two times a day, a step, a month range, two days of the month, a day of
# the month or a weekday.
CUSTOM_EXPRESSIONS: tuple[str, ...] = (
    "0 4,16 * * *",
    "*/15 * * * *",
    "0 4 * 1-6 *",
    "0 4 1,15 * *",
    "0 4 1 * 1",
    "0 4 1-7 * *",
)


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _project(db: Path, key: str = "svc1", *, cron_text: str = "0 4 * * 1") -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, schedule_cron) "
            "VALUES(?, ?, ?, 'ag-1', ?)",
            (key, key, f"/repo/{key}", cron_text),
        )
        conn.commit()


def _stored(db: Path, column: str, schedule_id: str) -> Any:
    with connect(db) as conn:
        row = conn.execute(
            f"SELECT {column} FROM engine_schedules WHERE schedule_id=?", (schedule_id,)
        ).fetchone()
    return None if row is None else row[0]


# --- spec and from_spec -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("machine", COMMON_SPECS)
def test_a_common_spec_reads_back_to_itself(machine: dict[str, Any]) -> None:
    """``spec(from_spec(s)) == s``: what the GUI sends and what the list answers are the same thing."""
    expression = cron.from_spec(machine)

    assert cron.spec(expression) == machine
    cron.validate(expression)  # every one of them can fire


def test_the_five_weekdays_read_as_weekdays() -> None:
    """A weekly spec with exactly Monday to Friday is the "weekdays" schedule, in one word and one line."""
    assert cron.spec(cron.from_spec({"kind": "weekly", "days": [1, 2, 3, 4, 5], "time": "04:00"})) == {
        "kind": "weekdays",
        "time": "04:00",
    }
    assert cron.from_spec({"kind": "weekdays", "time": "04:00"}) == "0 4 * * 1-5"


@pytest.mark.parametrize("expression", CUSTOM_EXPRESSIONS)
def test_everything_else_is_custom(expression: str) -> None:
    assert cron.spec(expression) == {"kind": "custom"}


def test_a_custom_spec_has_no_expression_of_its_own() -> None:
    with pytest.raises(cron.CronError, match="custom"):
        cron.from_spec({"kind": "custom"})


@pytest.mark.parametrize(
    ("machine", "message"),
    [
        ({"kind": "hourly", "time": "04:00"}, "not a schedule kind"),
        ({"kind": "daily", "time": "4"}, "not a time of day"),
        ({"kind": "daily", "time": "24:00"}, "not a time of day"),
        ({"kind": "weekly", "days": [], "time": "04:00"}, "at least one day"),
        ({"kind": "weekly", "days": [9], "time": "04:00"}, "not a day of the week"),
        ({"kind": "monthly", "day": 0, "time": "04:00"}, "not a day of the month"),
        ({"kind": "monthly", "day": 32, "time": "04:00"}, "not a day of the month"),
        ({"kind": "monthly", "time": "04:00"}, "needs a day of the month"),
    ],
)
def test_a_spec_the_engine_cannot_express_is_refused(machine: dict[str, Any], message: str) -> None:
    with pytest.raises(cron.CronError, match=message):
        cron.from_spec(machine)


def test_a_monthly_day_above_twenty_eight_says_which_months_it_means() -> None:
    """Day 29, 30 and 31 are allowed: they run in the months that have that day, and the words say so."""
    assert cron.describe("0 4 31 * *") == (
        "On day 31 of the month at 04:00 (only in the months that have such a day)"
    )
    assert "only in the months" not in cron.describe("0 4 28 * *")


# --- the document -----------------------------------------------------------------------------------------------------

def test_the_schedule_document_carries_the_spec(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _project(db, "svc1", cron_text="0 5 * * 3")
    schedules.sync_schedules(db)

    document = schedules.schedule_document(schedules.get_schedule(db, "audit:svc1") or {})

    assert document["cron"] == "0 5 * * 3"
    assert document["description"] == "Every Wednesday at 05:00"
    assert document["spec"] == {"kind": "weekly", "days": [3], "time": "05:00"}


def test_an_expression_the_spec_cannot_express_is_custom_in_the_document(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _project(db, "svc1", cron_text="0 4,16 * * *")
    schedules.sync_schedules(db)

    document = schedules.schedule_document(schedules.get_schedule(db, "audit:svc1") or {})

    assert document["spec"] == {"kind": "custom"}
    assert document["description"]


# --- schedule set -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("options", "expression", "words"),
    [
        (["--daily"], "0 4 * * *", "Every day at 04:00"),
        (["--daily", "--at", "06:30"], "30 6 * * *", "Every day at 06:30"),
        (["--weekdays", "--at", "23:15"], "15 23 * * 1-5",
         "Every Monday, Tuesday, Wednesday, Thursday and Friday at 23:15"),
        (["--weekly", "mon,thu"], "0 4 * * 1,4", "Every Monday and Thursday at 04:00"),
        (["--weekly", "sun", "--at", "01:00"], "0 1 * * 0", "Every Sunday at 01:00"),
        (["--weekly", "1,4", "--at", "01:00"], "0 1 * * 1,4", "Every Monday and Thursday at 01:00"),
        (["--monthly", "1"], "0 4 1 * *", "On day 1 of the month at 04:00"),
        (["--monthly", "31", "--at", "09:05"], "5 9 31 * *", "On day 31 of the month at 09:05"),
        (["--cron", "15 2 * * 6"], "15 2 * * 6", "Every Saturday at 02:15"),
    ],
)
def test_schedule_set_writes_the_words_it_was_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    options: list[str], expression: str, words: str
) -> None:
    """`schedule set` stores the expressions the words mean and answers with the words and the next run."""
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", *options])
    _project(db)
    schedules.sync_schedules(db, now=datetime(2030, 1, 7, 3, 0, tzinfo=timezone.utc))

    cli.main()

    assert _stored(db, "cron", "audit:svc1") == expression
    with connect(db) as conn:
        assert conn.execute("SELECT schedule_cron FROM projects WHERE project_key='svc1'").fetchone()[0] == expression
    out = capsys.readouterr().out
    assert words in out, out
    assert f"`{expression}`" in out
    assert out.index(words) < out.index(f"`{expression}`"), "the words come first and the cron line second"
    assert "next audit:" in out


def test_schedule_set_json_carries_the_words_the_spec_and_the_next_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", "--monthly", "31", "--json"])
    _project(db)
    schedules.sync_schedules(db)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["cron"] == "0 4 31 * *"
    assert document["spec"] == {"kind": "monthly", "day": 31, "time": "04:00"}
    assert "only in the months that have such a day" in document["description"]
    assert document["next_run_at"]


def test_schedule_set_refuses_two_schedules_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", "--daily", "--cron", "0 4 * * 1"])
    _project(db)
    schedules.sync_schedules(db)

    with pytest.raises(cli_exit.Usage, match="Give one schedule"):
        cli.main()

    assert _stored(db, "cron", "audit:svc1") == "0 4 * * 1", "a refused command writes nothing"


def test_schedule_set_asks_for_one_schedule_when_none_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1"])
    _project(db)
    schedules.sync_schedules(db)

    with pytest.raises(cli_exit.Usage, match="Give the new schedule"):
        cli.main()


def test_schedule_set_refuses_a_time_of_day_that_is_not_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", "--daily", "--at", "4 o'clock"])
    _project(db)
    schedules.sync_schedules(db)

    with pytest.raises(cli_exit.Usage, match="HH:MM"):
        cli.main()


def test_schedule_set_refuses_a_day_name_it_does_not_know(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", "--weekly", "mon,notaday"])
    _project(db)
    schedules.sync_schedules(db)

    with pytest.raises(cli_exit.Usage, match="not a day"):
        cli.main()


def test_the_at_option_needs_one_of_the_worded_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "set", "--project", "svc1", "--at", "04:00"])
    _project(db)
    schedules.sync_schedules(db)

    with pytest.raises(cli_exit.Usage, match="--at goes with"):
        cli.main()


# --- schedule list ----------------------------------------------------------------------------------------------------

def test_a_narrow_terminal_never_cuts_the_expression_or_the_job(monkeypatch: pytest.MonkeyPatch) -> None:
    """The cron line and the job id are what a person copies: `0 4…` is worth nothing."""
    row = {"schedule_id": "audit:price-alerts-of-my-exchange", "description": "Every Monday at 04:00", "cron": "0 4 * * 1",
           "enabled": 1, "next_run_at": "2026-12-28T01:00:00+00:00", "last_run_at": "2026-12-21T01:00:00+00:00",
           "last_job_id": "JOB-20261221T010000Z-0a2e6b45", "last_job_state": "SUCCEEDED"}
    monkeypatch.setattr(cli_text, "_terminal_width", lambda width=None: 80)
    text = cli_text.format_schedules([row])
    assert "(`0 4 * * 1`)" in text and "JOB-20261221T010000Z-0a2e6b45 (SUCCEEDED)" in text
    assert "\u2026" not in text
    monkeypatch.setattr(cli_text, "_terminal_width", lambda width=None: 200)
    assert cli_text.format_schedules([row]).splitlines()[0].split()[:3] == ["schedule", "when", "cron"]


def test_schedule_list_prints_the_words_first_and_the_cron_second(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A person reads the words; the expression stays next to them, in the machine's own time."""
    db = _cli(tmp_path, monkeypatch, ["schedule", "list"])
    _project(db)
    schedules.sync_schedules(db, now=datetime(2030, 1, 7, 3, 0, tzinfo=timezone.utc))

    cli.main()

    out = capsys.readouterr().out
    text = cli_text.format_schedules(schedules.list_documents(db))
    assert text.splitlines() == out.strip().splitlines()
    row = next(line for line in out.splitlines() if line.startswith("audit:svc1"))
    assert "Every Monday at 04:00" in row
    assert "0 4 * * 1" in row
    assert row.index("Every Monday at 04:00") < row.index("0 4 * * 1")
    local = datetime.fromisoformat(str(schedules.get_schedule(db, "audit:svc1")["next_run_at"])).astimezone()
    assert local.strftime("%Y-%m-%d %H:%M") in row


def test_schedule_list_says_when_a_schedule_is_paused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["schedule", "list"])
    _project(db)
    schedules.sync_schedules(db)
    schedules.set_enabled(db, "audit:svc1", False)

    cli.main()

    row = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("audit:svc1"))
    assert "disabled" in row and "Every Monday at 04:00" in row


def test_the_list_document_of_every_schedule_carries_its_spec(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _project(db)
    schedules.sync_schedules(db)

    documents = {item["schedule_id"]: item for item in schedules.list_documents(db)}

    assert documents["audit:svc1"]["spec"] == {"kind": "weekly", "days": [1], "time": "04:00"}
    assert documents[schedules.MODEL_SYNC_SCHEDULE_ID]["spec"] == {
        "kind": "weekly", "days": [1], "time": "03:30",
    }
    assert documents[schedules.MAINTENANCE_SCHEDULE_ID]["spec"] == {"kind": "daily", "time": "03:15"}


def test_a_jobs_next_run_is_the_engine_local_time(tmp_path: Path) -> None:
    """The next run a set answers is the queue's UTC stamp, and `jobs` reads it as the clock it is."""
    stamp = jobs.stamp(datetime(2030, 1, 7, 3, 0, tzinfo=timezone.utc))

    assert jobs.parse_timestamp(stamp) == datetime(2030, 1, 7, 3, 0, tzinfo=timezone.utc)
