"""A project's audit schedule at registration, an optional key and path, and a schedule in words.

What is pinned:

- ``cli.register_project`` writes the project's audit schedule row at once, so the project page counts one schedule
  right away instead of at the Engine's next sync — and no full sync is needed for it;
- ``schedule_enabled=False`` (``register --no-schedule``, ``project.register`` with ``schedule_enabled: false``) writes
  the row switched off, and every later sync leaves it off;
- ``key`` and ``path`` are optional: the folder's own name (made unique) and the repository of the current directory;
- a key that belongs to ANOTHER repository is refused with one sentence naming that project and a free key, instead of
  silently moving that project to the new folder;
- a repository registered under another key is allowed, and the terminal line and the preview's ``warnings`` name the
  key it already has;
- the words of ``cron.describe`` sit next to the cron line in the document, the terminal text and the preview;
- ``register`` takes the same schedule words as ``schedule set``.

Every test builds a throw-away database under ``tmp_path`` and real Git repositories there. No test starts an Engine, an
agent CLI, a browser or a network call.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, cli_exit, gui_decisions
from agi_maestro.db import connect, initialize
from agi_maestro.engine import schedules

# --- helpers ---------------------------------------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def _repo(path: Path) -> Path:
    """A throw-away Git repository with one commit, so `register` accepts it."""
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True, capture_output=True)
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test")
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-q", "-m", "first")
    return path


def _db(tmp_path: Path) -> Path:
    path = tmp_path / "database" / "agi-maestro.db"
    initialize(path)
    return path


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _rows(db: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _register(db: Path, tmp_path: Path, **kwargs: Any) -> dict[str, Any]:
    return cli.register_project(db_path=db, jsonl_path=tmp_path / "logs" / "events.jsonl", **kwargs)


# --- the schedule at registration -------------------------------------------------------------------------------------

def test_register_writes_the_audit_schedule_at_once(tmp_path: Path) -> None:
    """The project page counts its schedule the moment `register` answers, not at the Engine's next sync."""
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")

    _register(db, tmp_path, key="app", path=str(repo))

    rows = _rows(db, "SELECT schedule_id, kind, project_key, cron, enabled, next_run_at FROM engine_schedules")
    assert [row["schedule_id"] for row in rows] == ["audit:app"]
    assert rows[0]["kind"] == "audit" and rows[0]["project_key"] == "app"
    assert rows[0]["cron"] == cli.DEFAULT_REGISTER_CRON
    assert rows[0]["enabled"] == 1 and rows[0]["next_run_at"]


def test_register_with_a_schedule_writes_the_row_the_command_names(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")

    _register(db, tmp_path, key="app", path=str(repo), cron="0 5 * * 3")

    row = schedules.get_schedule(db, "audit:app")
    assert row is not None and row["cron"] == "0 5 * * 3"
    assert schedules.schedule_document(row)["spec"] == {"kind": "weekly", "days": [3], "time": "05:00"}


def test_no_schedule_registers_the_row_switched_off_and_the_sync_leaves_it_off(tmp_path: Path) -> None:
    """``schedule_enabled=False`` writes the row, so the page counts it, and it stays off across every sync."""
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")

    _register(db, tmp_path, key="app", path=str(repo), schedule_enabled=False)

    row = schedules.get_schedule(db, "audit:app")
    assert row is not None, "the row exists even when the schedule is off"
    assert (row["enabled"], row["user_owned"]) == (0, 1)
    schedules.sync_schedules(db)
    assert schedules.get_schedule(db, "audit:app")["enabled"] == 0
    assert _rows(db, "SELECT enabled FROM projects WHERE project_key='app'") == [{"enabled": 1}]


def test_register_no_schedule_is_the_commands_own_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["register", "--key", "app", "--path", str(tmp_path / "app"), "--no-schedule"])
    _repo(tmp_path / "app")

    cli.main()

    assert schedules.get_schedule(db, "audit:app")["enabled"] == 0
    assert "switched off" in capsys.readouterr().out


def test_registering_the_same_key_again_keeps_one_schedule_row(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")
    first = _register(db, tmp_path, key="app", path=str(repo), cron="0 5 * * 3")
    schedules.set_cron(db, "audit:app", "30 6 * * 4")

    # A registration that names no schedule keeps the one the owner set; an explicit --cron changes it (the next test).
    second = _register(db, tmp_path, key="app", path=str(repo))

    assert second["project_key"] == first["project_key"]
    rows = _rows(db, "SELECT schedule_id, cron FROM engine_schedules")
    assert rows == [{"schedule_id": "audit:app", "cron": "30 6 * * 4"}], "a user's own cron is not overwritten"
    assert _rows(db, "SELECT schedule_cron FROM projects WHERE project_key='app'") == [{"schedule_cron": "30 6 * * 4"}]


def test_a_cron_on_a_re_registration_changes_a_schedule_the_owner_made_its_own(tmp_path: Path) -> None:
    """`schedule enable` marks the row user-owned; an explicit --cron still wins, and no cron keeps what it has.

    The register preview promises the cron it shows, and the Engine's sync leaves a user-owned row alone: without the
    registration writing the new cron through `schedules.set_cron`, the row kept the old one.
    """
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")
    _register(db, tmp_path, key="app", path=str(repo))
    schedules.set_enabled(db, "audit:app", False)
    schedules.set_enabled(db, "audit:app", True)
    assert schedules.get_schedule(db, "audit:app")["user_owned"] == 1

    _register(db, tmp_path, key="app", path=str(repo), cron="30 6 * * 4")

    row = schedules.get_schedule(db, "audit:app")
    assert row["cron"] == "30 6 * * 4"
    assert row["enabled"] == 1
    assert schedules.schedule_document(row)["spec"] == {"kind": "weekly", "days": [4], "time": "06:30"}

    _register(db, tmp_path, key="app", path=str(repo))

    assert schedules.get_schedule(db, "audit:app")["cron"] == "30 6 * * 4", "no cron names the one to keep"
    assert _rows(db, "SELECT schedule_cron FROM projects WHERE project_key='app'") == [
        {"schedule_cron": "30 6 * * 4"}
    ]


# --- the key and the path --------------------------------------------------------------------------------------------

def test_a_registration_without_a_key_uses_the_folder_name(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "My App")

    document = _register(db, tmp_path, path=str(repo))

    assert document["project_key"] == "my-app"
    assert document["display_name"] == "My App"
    assert schedules.get_schedule(db, "audit:my-app") is not None


def test_two_folders_with_the_same_name_get_two_keys(tmp_path: Path) -> None:
    db = _db(tmp_path)
    first = _repo(tmp_path / "one" / "app")
    second = _repo(tmp_path / "two" / "app")

    assert _register(db, tmp_path, path=str(first))["project_key"] == "app"
    assert _register(db, tmp_path, path=str(second))["project_key"] == "app-2"


def test_a_key_that_belongs_to_another_repository_is_refused(tmp_path: Path) -> None:
    """The same key never silently moves a project to a new folder: the sentence names the project and a free key."""
    db = _db(tmp_path)
    other = _repo(tmp_path / "other" / "app")
    _register(db, tmp_path, key="app", path=str(other))
    mine = _repo(tmp_path / "mine" / "app")
    stored = _rows(db, "SELECT repo_path FROM projects WHERE project_key='app'")[0]["repo_path"]

    with pytest.raises(RuntimeError) as raised:
        _register(db, tmp_path, key="app", path=str(mine))

    assert str(raised.value) == (
        f"'app' is already the project at {stored}. Use --key app-2 for this one."
    )
    assert _rows(db, "SELECT repo_path FROM projects WHERE project_key='app'") == [{"repo_path": stored}]


def test_registering_again_keeps_a_schedule_the_owner_switched_off(tmp_path: Path) -> None:
    """A new name, a moved folder, "Enable project": none of them asks for audits that were turned off."""
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")
    _register(db, tmp_path, key="app", path=str(repo))
    schedules.set_enabled(db, "audit:app", False)

    document = _register(db, tmp_path, key="app", path=str(repo), name="App")
    assert schedules.get_schedule(db, "audit:app")["enabled"] == 0
    assert "switched off" in document["weekly_audit"]
    shown = _preview(db, {"key": "app", "path": str(repo)}, tmp_path)["items"]
    assert next(item for item in shown if item["kind"] == "schedule")["after"] == "off"
    _commit(db, {"key": "app", "path": str(repo)}, tmp_path, tmp_path)
    assert schedules.get_schedule(db, "audit:app")["enabled"] == 0

    # Naming a schedule asks for it to run.
    _register(db, tmp_path, key="app", path=str(repo), cron="0 5 * * 3", schedule_enabled=True)
    row = schedules.get_schedule(db, "audit:app")
    assert (row["enabled"], row["cron"]) == (1, "0 5 * * 3")


def test_a_frequency_chosen_for_a_switched_off_schedule_switches_it_on(tmp_path: Path) -> None:
    """"Every week" picked in the GUI for a schedule that is off changed the days and never ran an audit."""
    db = _db(tmp_path)
    _register(db, tmp_path, key="app", path=str(_repo(tmp_path / "app")), schedule_enabled=False)
    payload = {"schedule_id": "audit:app", "cron": "0 4 * * 1", "enable": True}
    canonical = gui_decisions._schedule_set_payload(payload, db)
    _title, items, _warnings, _class = gui_decisions._schedule_set_preview(db, canonical)
    assert [(item["kind"], item["after"]) for item in items] == [("schedule", "0 4 * * 1"), ("schedule_switch", "on")]

    document = gui_decisions._schedule_set_commit(db, canonical, actor="user", jsonl_path=None)

    assert document["enabled"] is True and document["next_run_at"]
    # The terminal's own command changes the days alone, and so does a payload without the switch.
    assert "enable" not in gui_decisions._schedule_set_payload({"schedule_id": "audit:app", "cron": "0 4 * * 1"}, db)


def test_a_project_whose_folder_moved_is_registered_at_the_new_one(tmp_path: Path) -> None:
    """The old folder is gone and the root commit is the same: this is the project, not another one with its key."""
    db = _db(tmp_path)
    old = _repo(tmp_path / "app")
    _register(db, tmp_path, key="app", path=str(old))
    moved = tmp_path / "work" / "app"
    moved.parent.mkdir()
    old.rename(moved)

    _register(db, tmp_path, key="app", path=str(moved))

    rows = _rows(db, "SELECT repo_path FROM projects")
    assert [Path(row["repo_path"]).resolve() for row in rows] == [moved.resolve()]


def test_a_key_whose_folder_is_gone_is_not_taken_by_a_different_repository(tmp_path: Path) -> None:
    db = _db(tmp_path)
    old = _repo(tmp_path / "app")
    _register(db, tmp_path, key="app", path=str(old))
    old.rename(tmp_path / "elsewhere")
    other = _repo(tmp_path / "other" / "app")
    (other / "README.md").write_text("a different project\n", encoding="utf-8")
    _git(other, "add", ".")
    _git(other, "commit", "-q", "--amend", "-m", "a different first commit")

    with pytest.raises(RuntimeError, match="'app' is already the project at"):
        _register(db, tmp_path, key="app", path=str(other))


def test_a_repository_registered_under_another_key_names_the_key_it_has(tmp_path: Path) -> None:
    """One folder is one project (`projects.repo_path` is unique), so the refusal names the key the folder has."""
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")
    _register(db, tmp_path, key="first", path=str(repo))

    with pytest.raises(RuntimeError) as raised:
        _register(db, tmp_path, key="second", path=str(repo))

    assert str(raised.value) == (
        "This repository is already registered as 'first'. One folder is one project: use --key first to update it."
    )
    assert [row["project_key"] for row in _rows(db, "SELECT project_key FROM projects")] == ["first"]


def test_a_registration_without_a_path_takes_the_repository_of_this_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["register", "--json"])
    repo = _repo(tmp_path / "app")
    monkeypatch.chdir(repo)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["project_key"] == "app"
    assert Path(document["repo_path"]) == repo.resolve()
    assert schedules.get_schedule(db, "audit:app") is not None


def test_register_outside_a_repository_asks_for_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["register"])
    plain = tmp_path / "plain"
    plain.mkdir()
    monkeypatch.chdir(plain)

    with pytest.raises(RuntimeError, match="not inside a Git repository"):
        cli.main()


def test_the_document_says_the_schedule_in_words_before_the_cron_line(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")

    document = _register(db, tmp_path, key="app", path=str(repo), cron="0 5 * * 3")

    text = document["weekly_audit"]
    assert "Every Wednesday at 05:00" in text
    assert "`0 5 * * 3`" in text
    assert text.index("Every Wednesday at 05:00") < text.index("`0 5 * * 3`")
    assert "agimaestro schedule list" in text


def test_register_takes_the_same_schedule_words_as_schedule_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["register", "--key", "app", "--path", str(tmp_path / "app"),
                                      "--weekly", "thu", "--at", "02:00"])
    _repo(tmp_path / "app")

    cli.main()

    assert json.loads(json.dumps(_rows(db, "SELECT schedule_cron FROM projects")))[0]["schedule_cron"] == "0 2 * * 4"
    assert schedules.get_schedule(db, "audit:app")["cron"] == "0 2 * * 4"


def test_register_refuses_two_schedules_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["register", "--path", str(tmp_path / "app"), "--daily", "--cron", "0 4 * * 1"])
    _repo(tmp_path / "app")

    with pytest.raises(cli_exit.Usage, match="Give one schedule"):
        cli.main()


# --- project.register, the GUI's family -------------------------------------------------------------------------------

def _preview(db: Path, payload: dict[str, Any], home: Path) -> dict[str, Any]:
    return gui_decisions.preview(db, "project.register", payload, home=home)


def _commit(db: Path, payload: dict[str, Any], home: Path, tmp_path: Path) -> dict[str, Any]:
    return gui_decisions.commit(
        db,
        "project.register",
        payload,
        actor="owner",
        jsonl_path=tmp_path / "logs" / "events.jsonl",
        app_home=home,
    )


def test_the_register_preview_shows_the_words_next_to_the_cron(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "beta")

    preview = _preview(db, {"key": "beta", "path": str(repo), "cron": "0 5 * * 3"}, tmp_path)

    schedule_item = preview["items"][1]
    assert schedule_item["description"] == "Every Wednesday at 05:00"
    assert schedule_item["cron"] == "0 5 * * 3"
    assert "Every Wednesday at 05:00" in schedule_item["detail"]
    assert "`0 5 * * 3`" in schedule_item["detail"]
    assert schedule_item["after"] == "0 5 * * 3"


def test_a_database_from_before_the_schedules_does_not_stop_the_preview(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "beta")
    with connect(db) as conn:
        conn.execute("DROP TABLE engine_schedules")
        conn.commit()

    assert cli.register_preview(key="beta", path=str(repo), db_path=db)["project_key"] == "beta"
    assert _preview(db, {"key": "beta", "path": str(repo)}, tmp_path)["items"]  # the GUI's preview reads it once more


def test_the_register_preview_says_that_the_schedule_is_switched_off(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "beta")

    preview = _preview(
        db, {"key": "beta", "path": str(repo), "schedule_enabled": False}, tmp_path
    )

    schedule_item = preview["items"][1]
    assert schedule_item["after"] == "off"
    assert "switched off" in schedule_item["detail"]
    assert "Every Monday at 04:00" in schedule_item["detail"]

    _commit(db, {"key": "beta", "path": str(repo), "schedule_enabled": False}, tmp_path, tmp_path)
    assert schedules.get_schedule(db, "audit:beta")["enabled"] == 0


def test_the_register_preview_without_a_key_suggests_the_folder_name(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "My App")

    preview = _preview(db, {"path": str(repo)}, tmp_path)

    assert preview["title"] == "Register project my-app"
    assert [item["id"] for item in preview["items"]] == ["my-app", "audit:my-app"]


def test_the_register_preview_refuses_a_key_another_repository_has(tmp_path: Path) -> None:
    db = _db(tmp_path)
    other = _repo(tmp_path / "other" / "app")
    _register(db, tmp_path, key="app", path=str(other))
    mine = _repo(tmp_path / "mine" / "app")

    with pytest.raises(gui_decisions.DecisionError, match="is already the project at"):
        _preview(db, {"key": "app", "path": str(mine)}, tmp_path)


def test_the_register_preview_refuses_a_second_key_for_the_same_repository(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "app")
    _register(db, tmp_path, key="first", path=str(repo))

    with pytest.raises(gui_decisions.DecisionError, match="already registered as 'first'.*--key first"):
        _preview(db, {"key": "second", "path": str(repo)}, tmp_path)

    # Without a key the suggestion is the key the folder already has, so the preview of the plain form still works.
    assert _preview(db, {"path": str(repo)}, tmp_path)["title"] == "Register project first"


def test_the_register_commit_writes_the_same_schedule_row_as_the_terminal(tmp_path: Path) -> None:
    db = _db(tmp_path)
    twin = _db(tmp_path / "twin")
    repo = _repo(tmp_path / "beta")
    payload = {"key": "beta", "path": str(repo), "cron": "0 5 * * 3", "schedule_enabled": True}

    result = _commit(db, payload, tmp_path, tmp_path)

    _register(twin, tmp_path, key="beta", path=str(repo), cron="0 5 * * 3")
    columns = "schedule_id, kind, project_key, cron, enabled, user_owned, catch_up"
    assert _rows(db, f"SELECT {columns} FROM engine_schedules") == _rows(
        twin, f"SELECT {columns} FROM engine_schedules"
    )
    assert result["project_key"] == "beta" and result["decided_by"] == "owner"


def test_the_register_family_refuses_a_schedule_flag_that_is_not_a_boolean(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path / "beta")

    with pytest.raises(gui_decisions.DecisionError, match="schedule_enabled must be true or false"):
        _preview(db, {"key": "beta", "path": str(repo), "schedule_enabled": "yes"}, tmp_path)


def test_a_new_project_gets_the_programs_report_folder_and_an_old_one_keeps_its_own(tmp_path: Path) -> None:
    """The column's default was a Turkish folder name for everyone, and an older database still carries it."""
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute("ALTER TABLE projects RENAME COLUMN report_publish_path TO replaced")
        conn.execute("ALTER TABLE projects ADD COLUMN report_publish_path TEXT NOT NULL DEFAULT 'Raporlar/agi-maestro'")
        conn.commit()
    repo = _repo(tmp_path / "svc")

    _register(db, tmp_path, key="svc", path=str(repo))
    assert _rows(db, "SELECT report_publish_path FROM projects") == [{"report_publish_path": "reports/agi-maestro"}]

    with connect(db) as conn:
        conn.execute("UPDATE projects SET report_publish_path = 'Raporlar/agi-maestro'")
        conn.commit()
    _register(db, tmp_path, key="svc", path=str(repo), name="Another name")
    assert _rows(db, "SELECT report_publish_path FROM projects") == [{"report_publish_path": "Raporlar/agi-maestro"}]
