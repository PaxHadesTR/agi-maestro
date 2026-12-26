"""ADR 0025 §6: ``agimaestro upkeep`` and ``agimaestro update``.

The commands read the program's own records and write through the functions the rest of the program uses
(``upkeep.undo``, ``engine.jobs.enqueue``, ``config_edit.set_key``, ``updates.check``), so a test drives them with a
throw-away database and a couple of seams: no test asks a real origin, installs anything or starts a helper.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, cli_exit, config_edit, paths, updates
from agi_maestro.db import connect, initialize
from agi_maestro.engine import jobs
from agi_maestro.upkeep import journal, report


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


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def _action(db: Path, **overrides: Any) -> str:
    """One journal row, the way a repair writes it."""
    fields: dict[str, Any] = {
        "kind": journal.REPAIR,
        "code": "repo_moved",
        "subject": "alpha",
        "reason": "the folder of alpha moved to its new place; the root commit proves which repository it is.",
        "before": {"path": "/old/alpha"},
        "after": {"path": "/new/alpha"},
        "undo": {"operation": "repo_path", "project_key": "alpha", "path": "/old/alpha"},
    }
    fields.update(overrides)
    return journal.record(db, **fields)


# --- `agimaestro upkeep` ---------------------------------------------------------------------------------------------

def test_upkeep_json_prints_the_document_the_two_routes_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "--json"])
    _action(db)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert set(document) == {"enabled", "last_check", "actions", "counts", "learned", "review", "update"}
    assert document["enabled"] is True
    assert [one["code"] for one in document["actions"]] == ["repo_moved"]
    assert document["actions"][0]["can_undo"] is True
    assert document["counts"] == {"last_7_days": 1, "failed_last_7_days": 0}
    assert document["learned"] == []
    assert document["review"] is None
    assert document["update"]["status"] in {"UNKNOWN", "CURRENT", "OFF", "OFFLINE", "ERROR", "AVAILABLE", "BLOCKED"}
    assert document["update"]["command"] == "agimaestro update"


def test_upkeep_without_json_prints_the_short_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep"])
    action_id = _action(db)

    cli.main()

    out = capsys.readouterr().out
    assert "The program looks after itself: on" in out
    assert "repo_moved" in out
    assert "DONE" in out
    assert f"agimaestro upkeep undo {action_id}" in out
    assert "Settings the program tuned itself: none" in out
    assert "Program:" in out


def test_upkeep_limit_bounds_the_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "--json", "--limit", "2"])
    for index in range(3):
        _action(db, subject=f"alpha-{index}")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert len(document["actions"]) == 2


def test_the_limit_is_bounded_like_the_route(tmp_path: Path) -> None:
    assert report.parse_limit("0") == 1
    assert report.parse_limit("5000") == report.MAX_LIMIT
    assert report.parse_limit("banana") == report.DEFAULT_LIMIT


def test_upkeep_undo_puts_the_old_path_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "undo", "PLACEHOLDER"])
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('alpha', 'alpha', '/new/alpha', 'ag-1')"
        )
        conn.commit()
    action_id = _action(db)
    monkeypatch.setattr(sys, "argv", ["cli.py", "upkeep", "undo", action_id])

    cli.main()

    out = capsys.readouterr().out
    assert "Undone" in out
    row = journal.get(db, action_id)
    assert row is not None and row["status"] == journal.UNDONE
    with connect(db) as conn:
        assert conn.execute("SELECT repo_path FROM projects WHERE project_key='alpha'").fetchone()[0] == "/old/alpha"


def test_an_unknown_action_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["upkeep", "undo", "UPK-NOT-THERE"])

    with pytest.raises(cli_exit.Usage) as raised:
        cli.main()
    assert "UPK-NOT-THERE" in str(raised.value)


def test_an_action_that_cannot_be_undone_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "undo", "PLACEHOLDER"])
    action_id = _action(db, undo=None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "upkeep", "undo", action_id])

    with pytest.raises(cli_exit.Refused) as raised:
        cli.main()
    assert "could not be undone" in str(raised.value)


def test_upkeep_run_queues_the_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "run", "--json"])
    started: list[dict[str, Any]] = []
    monkeypatch.setattr(
        "agi_maestro.engine.runner.ensure_engine",
        lambda home, **kwargs: started.append({"home": home, **kwargs}),
    )

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "STARTED"
    rows = jobs.list_jobs(db, kind="upkeep")
    assert [row["job_id"] for row in rows] == [document["job_id"]]
    assert started and started[0]["db_path"] == db


def test_upkeep_run_dedupes_into_the_queued_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "run", "--json"])
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: None)
    first = jobs.enqueue(db, "upkeep", payload={}, dedupe_key="upkeep")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["job_id"] == first["job_id"]
    assert document["deduplicated"] is True


def test_upkeep_off_and_on_write_the_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["upkeep", "off", "--json"])

    cli.main()

    assert json.loads(capsys.readouterr().out) == {"upkeep": "off", "enabled": False}
    written = paths.load_config()
    assert written["upkeep"]["enabled"] is False
    from agi_maestro.upkeep import checker

    assert checker.upkeep_settings(written).enabled is False

    monkeypatch.setattr(sys, "argv", ["cli.py", "upkeep", "on", "--json"])
    cli.main()
    assert json.loads(capsys.readouterr().out) == {"upkeep": "on", "enabled": True}
    assert paths.load_config()["upkeep"]["enabled"] is True


# --- `agimaestro update` ---------------------------------------------------------------------------------------------

def _check_document(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "status": updates.STATUS_AVAILABLE,
        "checked_at": "2026-12-23T09:00:00Z",
        "source": {"kind": "checkout", "url": "https://example.invalid/repo.git", "commit": "aaa1111"},
        "installed": {"version": "0.1.0", "commit": "aaa1111"},
        "available": {"version": "0.2.0", "tag": "v0.2.0", "commit": "bbb2222"},
        "reason": "v0.2.0 is newer than 0.1.0.",
        "failed": [],
        "last_result": None,
        "pending": None,
        "offline": False,
    }
    document.update(overrides)
    return document


def test_update_check_asks_the_origin_and_prints_the_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update", "--check", "--json"])
    asked: list[Path] = []
    monkeypatch.setattr(updates, "check", lambda home, **kwargs: asked.append(Path(home)) or _check_document())

    cli.main()

    assert asked == [tmp_path]
    document = json.loads(capsys.readouterr().out)
    assert document["available"]["version"] == "0.2.0"


def test_update_check_without_json_names_the_version_and_the_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update", "--check"])
    monkeypatch.setattr(updates, "check", lambda home, **kwargs: _check_document())

    cli.main()

    out = capsys.readouterr().out
    assert "Installed: 0.1.0" in out
    assert "Available: 0.2.0" in out
    assert "agimaestro update" in out


def test_update_without_a_terminal_exits_three(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update"])
    monkeypatch.setattr(updates, "check", lambda home, **kwargs: _check_document())
    monkeypatch.setattr(updates, "blockers", lambda *args, **kwargs: [])
    monkeypatch.setattr(updates, "start_update", lambda *args, **kwargs: pytest.fail("nothing may be installed"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3
    # What the owner reads before the prompt: what is installed, what is offered, and that the program stops.
    assert "about a minute" in capsys.readouterr().out


def test_update_refuses_a_blocker_before_it_asks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update"])
    monkeypatch.setattr(updates, "check", lambda home, **kwargs: _check_document())
    monkeypatch.setattr(updates, "blockers", lambda *args, **kwargs: ["2 jobs are running."])
    monkeypatch.setattr(updates, "start_update", lambda *args, **kwargs: pytest.fail("nothing may be installed"))

    with pytest.raises(cli_exit.Refused) as raised:
        cli.main()

    assert raised.value.code == 4
    assert "2 jobs are running." in str(raised.value)


def test_update_refuses_when_nothing_is_offered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update"])
    monkeypatch.setattr(
        updates, "check",
        lambda home, **kwargs: _check_document(status=updates.STATUS_UP_TO_DATE, available=None),
    )

    with pytest.raises(cli_exit.Refused):
        cli.main()


def test_update_install_follows_the_helper_and_prints_its_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update"])
    monkeypatch.setattr(updates, "check", lambda home, **kwargs: _check_document())
    monkeypatch.setattr(updates, "blockers", lambda *args, **kwargs: [])
    monkeypatch.setattr(cli, "_require_typed_confirmation", lambda expected, question: "tester")
    monkeypatch.setattr(
        updates, "start_update",
        lambda *args, **kwargs: {"status": updates.STATUS_STARTED, "id": "20261223T090500-abcdef",
                                 "log_path": str(tmp_path / "update" / "update-x.log"),
                                 "result_path": str(tmp_path / "update" / "result-x.json")},
    )
    monkeypatch.setattr(
        cli, "_follow_update",
        lambda update_id, result_path=None, **kwargs: {
            "status": updates.RESULT_DONE, "id": update_id,
            "text": "The update to 0.2.0 is installed and running.",
        },
    )

    cli.main()

    out = capsys.readouterr().out
    assert "The update to 0.2.0 is installed and running." in out


def test_update_mode_writes_the_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update", "mode", "notify"])

    cli.main()

    assert paths.load_config()["update"]["mode"] == "notify"
    assert "mode = notify" in capsys.readouterr().out


def test_update_mode_auto_needs_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update", "mode", "auto"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)

    with pytest.raises(cli_exit.NeedsHuman):
        cli.main()

    assert "auto" not in str(paths.load_config().get("update", {}))


def test_update_mode_auto_takes_the_typed_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update", "mode", "auto"])
    asked: list[tuple[str, str]] = []
    monkeypatch.setattr(
        cli, "_require_typed_confirmation",
        lambda expected, question: asked.append((expected, question)) or "tester",
    )

    cli.main()

    assert asked and asked[0][0] == "update mode auto"
    assert paths.load_config()["update"]["mode"] == "auto"


def test_update_mode_refuses_a_word_it_does_not_know(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update", "mode", "sometimes"])

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 2  # argparse refuses a choice it does not have; nothing is written


def test_update_refuses_under_the_advisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli(tmp_path, monkeypatch, ["update"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(updates, "check", lambda home, **kwargs: pytest.fail("the advisor must not ask the origin"))

    with pytest.raises(cli_exit.NeedsHuman):
        cli.main()


# --- the documented inventory ----------------------------------------------------------------------------------------

def test_docs_cli_lists_the_upkeep_and_update_commands() -> None:
    """The inventory and the human-only table name both commands, which is what makes them findable (docs/cli.md)."""
    cli_doc = (Path(__file__).resolve().parents[1] / "docs" / "cli.md").read_text(encoding="utf-8")

    assert "`upkeep`" in cli_doc and "`update`" in cli_doc
    human_only = cli_doc.split("## Human-only commands", 1)[1]
    assert "| `update` |" in human_only
    assert "| `update mode auto` |" in human_only
    detailed = cli_doc.split("- **`upkeep [show] [--json] [--limit N]`**", 1)[1].split("- **", 1)[0]
    assert "journal" in detailed


# --- the settings the two switches write ------------------------------------------------------------------------------

def test_config_edit_writes_the_update_mode_through_the_program_loader(tmp_path: Path) -> None:
    config_path = paths.config_path()
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text('[update]\nmode = "notify"\n', encoding="utf-8")

    config_edit.set_key("update", "mode", "off", validate=lambda config: updates.UpdateSettings.from_config(config))

    assert "mode = \"off\"" in config_path.read_text(encoding="utf-8")
    with pytest.raises(config_edit.ConfigEditError):
        config_edit.set_key(
            "update", "mode", "sometimes", validate=lambda config: updates.UpdateSettings.from_config(config)
        )


def test_the_document_counts_a_failed_action(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "--json"])
    _action(db, subject="disk", code="disk_low", status=journal.FAILED, reason="the retention pass failed.")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["counts"] == {"last_7_days": 1, "failed_last_7_days": 1}
    assert document["actions"][0]["status"] == journal.FAILED


def test_the_last_check_is_the_newest_upkeep_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "--json"])
    job = jobs.enqueue(db, "upkeep", payload={}, dedupe_key="upkeep")
    with connect(db) as conn:
        conn.execute(
            "UPDATE engine_jobs SET state='SUCCEEDED', created_at='2026-12-23 08:00:00' WHERE job_id=?",
            (job["job_id"],),
        )
        conn.commit()

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["last_check"] == "2026-12-23 08:00:00"


def test_the_learned_settings_carry_their_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agi_maestro.upkeep import learned

    _cli(tmp_path, monkeypatch, ["upkeep", "--json"])
    learned.set_value(
        tmp_path,
        "limits.audit_pass_seconds",
        1350,
        reason="two of the last five audits ended at the time limit.",
        decided_by="rule",
        action_id="UPK-1",
        now=datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc),
    )

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert [one["key"] for one in document["learned"]] == ["limits.audit_pass_seconds"]
    assert document["learned"][0]["value"] == 1350
    assert document["learned"][0]["default"] == learned.tunable("limits.audit_pass_seconds").default
    assert document["learned"][0]["decided_by"] == "rule"


def test_the_review_block_is_the_newest_review_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["upkeep", "--json"])
    _action(
        db, kind=journal.TUNE, code="review", subject="2026-12-23", decided_by=journal.BY_ADVISOR,
        after={"accepted": [{"key": "limits.verify_seconds", "value": 1200}], "dropped": [], "notes": "one limit moved"},
    )

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["review"]["status"] == journal.DONE
    assert document["review"]["notes"] == "one limit moved"
    assert document["review"]["accepted"] == [{"key": "limits.verify_seconds", "value": 1200}]


def test_a_missing_database_still_answers_a_document(tmp_path: Path) -> None:
    """The screen and the command must open on a fresh installation (ADR 0025 §6)."""
    document = report.document(tmp_path / "nothing.db", tmp_path, now=datetime.now(timezone.utc))

    assert document["actions"] == []
    assert document["counts"] == {"last_7_days": 0, "failed_last_7_days": 0}
    assert document["last_check"] is None


def test_an_old_action_is_outside_the_week(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    journal.record(
        db, kind=journal.REPAIR, code="disk_low", subject="data_disk", reason="the retention pass ran.",
        now=datetime.now(timezone.utc) - timedelta(days=9),
    )

    document = report.document(db, tmp_path, now=datetime.now(timezone.utc))

    assert len(document["actions"]) == 1
    assert document["counts"]["last_7_days"] == 0


def test_the_update_block_says_why_a_check_found_no_answer(tmp_path: Path) -> None:
    """The screen showed "Check failed" and nothing else, and an installation nobody had asked about as unknown."""
    from agi_maestro.upkeep import report

    before = report.update_document(tmp_path, tmp_path / "nothing.db", config={})
    assert before["status"] == "UNKNOWN" and before["reason"] is None
    assert before["current"]["source"] == updates.install_source().kind  # known without asking the origin

    def state(**overrides: Any) -> dict[str, Any]:
        updates.state_path(tmp_path).write_text(json.dumps(_check_document(**overrides)), encoding="utf-8")
        return report.update_document(tmp_path, tmp_path / "nothing.db", config={}, blockers=lambda *a, **k: [])

    failed = state(status=updates.STATUS_ERROR, available=None, reason="the origin no longer has the branch 'x'.")
    assert failed["status"] == "ERROR" and failed["reason"] == "the origin no longer has the branch 'x'."
    assert state()["reason"] is None  # an offered version speaks for itself
