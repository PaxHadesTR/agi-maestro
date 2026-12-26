"""ADR 0025 §5: the update wired into the program.

The Engine compares the build as well as the version, drains first and restarts; a supervised Engine starts the helper
outside its own unit and is started again by its manager; the daily check asks the origin once and records what the
helper did.

No test here asks a real origin, installs anything, starts the helper or runs ``systemd-run``: the origin, the
helper's answer, the spawn and the platform questions are injected, and the database is a ``tmp_path`` one.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import __version__, notifications, osplatform, paths, updates  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import jobs, runner, update_check  # noqa: E402
from agi_maestro.upkeep import journal  # noqa: E402
from test_engine_runner import FakeClock, FakeMonotonic, FakeProcess  # noqa: E402


# --- helpers ---------------------------------------------------------------------------------------------------------

def _setup(tmp_path: Path) -> tuple[Path, Path]:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    return db, home


def _run(
    db: Path,
    home: Path,
    *,
    stop_after: int = 1,
    build: Callable[[], str | None] | None = None,
    spawn_engine: Callable[..., Any] | None = None,
    sleep: Callable[[float], None] | None = None,
    monotonic: Callable[[], float] | None = None,
    clock: FakeClock | None = None,
) -> dict[str, Any]:
    """One bounded Engine run with the build seam injected and no real child, listener or spawn."""
    clock = clock or FakeClock()
    fake = monotonic if monotonic is not None else FakeMonotonic()
    return runner.run_engine(
        db_path=db,
        home=home,
        stop_after=stop_after,
        spawn_child=lambda command, **kwargs: FakeProcess(pid=1),
        spawn_engine=spawn_engine or (lambda *args, **kwargs: FakeProcess(pid=1)),
        clock=clock,
        monotonic=fake,
        sleep=sleep or (fake.sleep if hasattr(fake, "sleep") else clock.sleep),
        kill_tree=lambda proc: None,
        kill_tree_pid=lambda pid: None,
        config={"engine": {"api": False}},
        build=build,
    )


def _engine_log(home: Path) -> str:
    files = sorted(paths.engine_logs_dir(home).glob("engine-*.log"))
    return "\n".join(path.read_text(encoding="utf-8") for path in files)


def _state(tmp_path: Path) -> dict[str, Any]:
    home = tmp_path / "home"
    return updates.read_state(home)


# --- 1. the build in `engine.json`, and the drain it causes -----------------------------------------------------------

def test_engine_json_records_the_build_identity(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    seen: list[dict[str, Any]] = []
    clock = FakeClock()

    def sleep(seconds: float) -> None:
        target = paths.engine_state_path(home)
        if target.is_file():
            seen.append(json.loads(target.read_text(encoding="utf-8")))
        clock.sleep(seconds)

    _run(db, home, build=lambda: "git:aaa111", stop_after=2, sleep=sleep, clock=clock)

    assert seen, "the Engine never published engine.json while it ran"
    assert seen[0]["build"] == "git:aaa111"
    assert seen[0]["version"] == __version__


def test_a_build_that_is_not_stable_yet_does_not_restart(tmp_path: Path) -> None:
    """A build that changed a moment ago is a Git operation in progress, not a new version yet."""
    db, home = _setup(tmp_path)
    calls = {"n": 0}

    def build() -> str:
        calls["n"] += 1
        return "git:aaa111" if calls["n"] == 1 else "git:bbb222"

    result = _run(db, home, build=build, stop_after=10)  # 18 s of the loop's own clock

    assert result["reason"] == runner.STOP_AFTER
    assert "ENGINE_BUILD_CHANGED" not in _engine_log(home)


def test_a_build_that_stays_the_same_for_thirty_seconds_restarts_the_engine(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    calls = {"n": 0}
    spawned: list[list[str]] = []

    def build() -> str:
        calls["n"] += 1
        return "git:aaa111" if calls["n"] == 1 else "git:bbb222"

    result = _run(
        db, home, build=build, stop_after=25,
        spawn_engine=lambda command, **kwargs: spawned.append(list(command)),
    )

    assert result["reason"] == runner.UPGRADED
    assert result["build"] == "git:aaa111"
    assert "ENGINE_BUILD_CHANGED" in _engine_log(home)
    # The drain comes first, and the new code is started only once the lock is free again.
    assert spawned and spawned[0][-2:] == ["engine", "run"]


def test_a_build_that_changes_twice_inside_a_minute_waits_for_the_new_one(tmp_path: Path) -> None:
    """Two changes inside a minute restart the stability window: the Engine waits until it stops moving."""
    db, home = _setup(tmp_path)
    calls = {"n": 0}

    def build() -> str:
        calls["n"] += 1
        if calls["n"] == 1:
            return "git:aaa111"
        if calls["n"] <= 10:
            return "git:bbb222"
        return "git:ccc333"

    # The second change lands at 18 s and the run ends at 38 s: the new identity has not been still for 30 s yet.
    result = _run(db, home, build=build, stop_after=20)

    assert result["reason"] == runner.STOP_AFTER
    assert "ENGINE_BUILD_CHANGED" not in _engine_log(home)


def test_an_unknown_build_never_restarts(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    calls = {"n": 0}

    def build() -> None:
        calls["n"] += 1
        return None

    result = _run(db, home, build=build, stop_after=40)

    assert result["reason"] == runner.STOP_AFTER
    assert "ENGINE_BUILD_CHANGED" not in _engine_log(home)


def test_the_same_version_with_new_code_is_started_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A pull that keeps the version number is new code: the guard is the build, not the version text."""
    db, home = _setup(tmp_path)
    monkeypatch.setattr(runner, "installed_version", lambda: __version__)
    spawned: list[list[str]] = []

    runner._restart_after_upgrade(  # noqa: SLF001 - the function under test
        home, db, {"version": __version__, "build": "git:aaa111"},
        lambda command, **kwargs: spawned.append(list(command)), FakeClock(), build=lambda: "git:bbb222",
    )

    assert spawned and spawned[0][-2:] == ["engine", "run"]
    assert "ENGINE_RESTARTED" in _engine_log(home)


def test_the_same_build_and_version_does_not_start_a_second_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, home = _setup(tmp_path)
    monkeypatch.setattr(runner, "installed_version", lambda: __version__)
    spawned: list[list[str]] = []

    runner._restart_after_upgrade(  # noqa: SLF001 - the function under test
        home, db, {"version": __version__, "build": "git:aaa111"},
        lambda command, **kwargs: spawned.append(list(command)), FakeClock(), build=lambda: "git:aaa111",
    )

    assert spawned == []
    assert "ENGINE_RESTART_SKIPPED" in _engine_log(home)


# --- 3. the supervised Engine and its helper --------------------------------------------------------------------------

def test_the_plan_starts_a_supervised_engine_through_its_manager(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osplatform, "autostart_start_command",
                        lambda **kwargs: ["systemctl", "--user", "start", osplatform.ENGINE_UNIT])

    step = updates.start_step(supervised=True)

    assert step["command"] == ["systemctl", "--user", "start", "agimaestro-engine.service"]
    assert step["timeout"] > 0


def test_the_plan_starts_an_unsupervised_engine_detached() -> None:
    step = updates.start_step(env_python="python")

    assert step["command"] == ["python", "-P", "-m", "agi_maestro", "engine", "start"]


def test_the_manager_command_of_each_platform() -> None:
    assert osplatform.autostart_start_command(platform="linux") == [
        "systemctl", "--user", "start", osplatform.ENGINE_UNIT,
    ]
    macos = osplatform.autostart_start_command(platform="macos", uid=501)
    assert macos is not None and macos[:3] == ["launchctl", "kickstart", "-k"]
    assert macos[3].startswith("gui/501/")
    assert osplatform.autostart_start_command(platform="windows") is None


def test_supervised_engine_reads_engine_json_before_the_environment(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    paths.engine_state_path(home).write_text(json.dumps({"pid": 1, "supervised": True}), encoding="utf-8")

    assert updates.supervised_engine(home) is True
    assert updates.supervised_engine(tmp_path / "elsewhere") is False


def test_the_helper_is_started_in_its_own_unit_under_systemd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(osplatform.SUPERVISED_ENV, "1")

    command = update_check.helper_command(
        ["python", "-I", "helper.py", "plan.json"],
        which=lambda name: "/usr/bin/systemd-run" if name == "systemd-run" else None,
        platform="linux",
    )

    assert command[:4] == ["/usr/bin/systemd-run", "--user", "--collect", "--quiet"]
    assert command[4].startswith("--unit=agimaestro-update-")
    assert command[-4:] == ["python", "-I", "helper.py", "plan.json"]


def test_a_launchd_engine_needs_no_unit_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(osplatform.SUPERVISED_ENV, "1")

    command = update_check.helper_command(["python", "helper.py"], which=lambda name: None, platform="macos")

    assert command == ["python", "helper.py"]


def test_without_systemd_run_the_pass_names_the_manual_command(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(osplatform.SUPERVISED_ENV, "1")

    blockers = update_check.helper_blockers(which=lambda name: None, platform="linux")

    assert len(blockers) == 1
    assert "agimaestro update" in blockers[0]
    assert update_check.helper_blockers(which=lambda name: "/usr/bin/systemd-run", platform="linux") == []
    assert update_check.helper_blockers(which=lambda name: None, platform="macos") == []


def test_an_unsupervised_engine_starts_the_helper_as_it_always_did(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(osplatform.SUPERVISED_ENV, raising=False)
    started: list[list[str]] = []

    update_check.helper_spawn(
        ["python", "helper.py"], env={}, stdout=None, log_path=None, app_home=None,
        popen=lambda command, **kwargs: started.append(list(command)),
    )

    assert started == [["python", "helper.py"]]


# --- 2. the daily check ----------------------------------------------------------------------------------------------

def _state_available(commit: str = "bbb2222") -> dict[str, Any]:
    return {
        "status": updates.STATUS_AVAILABLE,
        "available": {"version": "0.2.0", "tag": "v0.2.0", "commit": commit},
        "installed": {"version": "0.1.0", "commit": "aaa1111"},
        "checked_at": "2026-12-23T09:00:00Z",
        "source": {"kind": "checkout", "url": "https://example.invalid/repo.git", "commit": "aaa1111"},
    }


def test_the_mode_off_never_asks_the_origin(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)

    document = update_check.check_updates(
        db, home=home, config={"update": {"mode": "off"}},
        detect=lambda *args, **kwargs: pytest.fail("mode off must not ask the origin"),
    )

    assert document["status"] == updates.STATUS_OFF
    assert document["mode"] == "off"


def test_the_mode_notify_asks_the_origin_and_starts_nothing(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    asked: list[dict[str, Any]] = []

    document = update_check.check_updates(
        db, home=home, config={"update": {"mode": "notify"}},
        detect=lambda path, **kwargs: asked.append(kwargs) or _state_available(),
        start=lambda *args, **kwargs: pytest.fail("notify mode must never install"),
    )

    assert asked, "the origin was not asked"
    assert document["status"] == updates.STATUS_AVAILABLE
    assert document["started"] is None


def test_the_mode_auto_installs_inside_the_maintenance_hours(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    started: list[dict[str, Any]] = []

    document = update_check.check_updates(
        db, home=home, config={"update": {"mode": "auto"}},
        now=datetime(2026, 12, 23, 3, 0, tzinfo=timezone.utc),
        detect=lambda path, **kwargs: _state_available(),
        blocker_source=lambda *args, **kwargs: [],
        start=lambda *args, **kwargs: started.append(kwargs) or {
            "status": updates.STATUS_STARTED, "id": "20261223T030000-abcdef",
        },
        to_local=lambda moment: moment,
        which=lambda name: None,
    )

    assert document["blockers"] == []
    assert started, "an available update inside the maintenance hours must start"
    assert document["started"]["status"] == updates.STATUS_STARTED


def test_the_mode_auto_waits_while_a_blocker_stands(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)

    document = update_check.check_updates(
        db, home=home, config={"update": {"mode": "auto"}},
        now=datetime(2026, 12, 23, 3, 0, tzinfo=timezone.utc),
        detect=lambda path, **kwargs: _state_available(),
        blocker_source=lambda *args, **kwargs: ["one job is running."],
        start=lambda *args, **kwargs: pytest.fail("a blocked update must not start"),
        to_local=lambda moment: moment,
    )

    assert document["blockers"] == ["one job is running."]
    assert document["reason"] == "one job is running."


def test_the_mode_auto_waits_outside_the_hours_while_the_queue_is_busy(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    job = jobs.enqueue(db, "audit", payload={})
    with connect(db) as conn:
        conn.execute("UPDATE engine_jobs SET state='RUNNING' WHERE job_id=?", (job["job_id"],))
        conn.commit()

    document = update_check.check_updates(
        db, home=home, config={"update": {"mode": "auto"}},
        now=datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc),
        detect=lambda path, **kwargs: _state_available(),
        blocker_source=lambda *args, **kwargs: [],
        start=lambda *args, **kwargs: pytest.fail("a busy queue must not be interrupted"),
        to_local=lambda moment: moment,
    )

    assert document["started"] is None
    assert "quiet moment" in str(document["reason"])


def test_the_mode_auto_installs_after_thirty_idle_minutes(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    moment = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
    old = (moment - timedelta(minutes=45)).strftime("%Y-%m-%d %H:%M:%S")
    job = jobs.enqueue(db, "audit", payload={})
    with connect(db) as conn:
        conn.execute(
            "UPDATE engine_jobs SET state='SUCCEEDED', finished_at=?, started_at=? WHERE job_id=?",
            (old, old, job["job_id"]),
        )
        conn.commit()

    assert update_check.idle_long_enough(db, moment) is True

    document = update_check.check_updates(
        db, home=home, config={"update": {"mode": "auto"}},
        now=moment,
        detect=lambda path, **kwargs: _state_available(),
        blocker_source=lambda *args, **kwargs: [],
        start=lambda *args, **kwargs: {"status": updates.STATUS_STARTED, "id": "x"},
        to_local=lambda value: value,
    )

    assert document["started"] is not None


def test_a_malformed_update_table_is_the_default_and_is_reported(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)

    document = update_check.check_updates(
        db, home=home, config={"update": {"mode": "sometimes"}},
        detect=lambda path, **kwargs: _state_available(),
    )

    assert document["mode"] == "notify"
    assert any("mode" in note for note in document["errors"])


# --- the helper's answer: the journal and the notification ------------------------------------------------------------

def _outbox(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute(
            "SELECT event, severity, payload FROM notification_outbox ORDER BY rowid"
        ).fetchall()]


def _result(status: str = updates.RESULT_DONE, **overrides: Any) -> dict[str, Any]:
    document = {
        "id": "20261223T030000-abcdef",
        "status": status,
        "reason": "",
        "from": {"version": "0.1.0", "commit": "aaa1111"},
        "to": {"version": "0.2.0", "tag": "v0.2.0", "commit": "bbb2222"},
        "text": "The update to 0.2.0 is installed and running.",
    }
    document.update(overrides)
    return document


def test_the_helper_result_is_one_journal_row_and_one_notification(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)

    document = update_check.record_finished_update(
        db, home=home, finish=lambda path, **kwargs: _result(),
    )

    assert document is not None and document["status"] == updates.RESULT_DONE
    rows = journal.recent(db, code=update_check.PROGRAM_UPDATE)
    assert len(rows) == 1
    assert rows[0]["kind"] == journal.UPDATE and rows[0]["status"] == journal.DONE
    assert rows[0]["subject"] == "20261223T030000-abcdef"
    assert rows[0]["before"]["commit"] == "aaa1111"
    assert rows[0]["after"]["version"] == "0.2.0"
    outbox = _outbox(db)
    assert [row["event"] for row in outbox] == [notifications.PROGRAM_UPDATED]
    assert outbox[0]["severity"] == notifications.INFO
    assert json.loads(outbox[0]["payload"])["version"] == "0.2.0"


def test_a_rolled_back_update_is_a_failed_row_and_an_error_notification(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)

    update_check.record_finished_update(
        db, home=home,
        finish=lambda path, **kwargs: _result(
            updates.RESULT_ROLLED_BACK, reason="the new Engine did not answer within 120 s.",
            text="The update to 0.2.0 failed, so 0.1.0 is installed again.",
        ),
    )

    rows = journal.recent(db, code=update_check.PROGRAM_UPDATE)
    assert rows[0]["status"] == journal.FAILED
    assert "did not answer" in str(rows[0]["error"])
    outbox = _outbox(db)
    assert [row["event"] for row in outbox] == [notifications.PROGRAM_UPDATE_FAILED]
    assert outbox[0]["severity"] == notifications.ERROR


def test_a_helper_that_is_still_working_records_nothing(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)

    document = update_check.record_finished_update(db, home=home, finish=lambda path, **kwargs: None)

    assert document is None
    assert journal.recent(db, code=update_check.PROGRAM_UPDATE) == []
    assert _outbox(db) == []


# --- the checker's cadence -------------------------------------------------------------------------------------------

def test_the_first_pass_is_five_minutes_late_and_then_daily(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    fake = FakeMonotonic()
    passes: list[dict[str, Any]] = []

    def detector(path: Path, **kwargs: Any) -> dict[str, Any]:
        passes.append(kwargs)
        return {"at": None, "mode": "notify", "finished": None, "status": "UP_TO_DATE", "reason": None,
                "blockers": [], "started": None, "errors": []}

    checker = update_check.UpdateChecker(db, home=home, monotonic=fake, checker=detector)

    assert checker.start() is False  # five minutes have not passed yet
    assert checker.first_delay == update_check.UPDATE_CHECK_FIRST_DELAY_SECONDS
    fake.sleep(update_check.UPDATE_CHECK_FIRST_DELAY_SECONDS)
    assert checker.due() is True
    assert checker.start() is True
    assert checker.wait(5.0) is True
    assert len(passes) == 1
    assert checker.last_result()["status"] == "UP_TO_DATE"
    # A second pass is a day away, and never two at once.
    assert checker.start() is False
    fake.sleep(update_check.UPDATE_CHECK_INTERVAL_SECONDS)
    assert checker.start() is True
    assert checker.wait(5.0) is True
    assert len(passes) == 2


def test_a_pass_that_fails_is_logged_and_never_reaches_the_loop(tmp_path: Path) -> None:
    db, home = _setup(tmp_path)
    fake = FakeMonotonic()
    lines: list[tuple[str, dict[str, Any]]] = []

    def detector(path: Path, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("the origin was asked and the network was gone")

    checker = update_check.UpdateChecker(db, home=home, monotonic=fake, checker=detector,
                                         log=lambda event, **fields: lines.append((event, fields)))
    checker.start(force=True)
    assert checker.wait(5.0) is True

    assert [event for event, _ in lines] == ["UPDATE_CHECK_FAILED"]
    assert "network" in checker.last_result()["errors"][0]


def test_the_engine_records_the_helper_result_at_its_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The new Engine is the first reader of what the helper left behind (ADR 0025 §5)."""
    db, home = _setup(tmp_path)
    seen: list[Path] = []

    monkeypatch.setattr(
        update_check, "record_finished_update",
        lambda db_path, **kwargs: seen.append(Path(db_path)) or {"status": "DONE"},
    )

    _run(db, home, stop_after=1, build=lambda: None)

    assert seen == [db]
