"""ADR 0016 §2: the agent CLIs update themselves, and AGI Maestro notices and checks their models.

agy went from 1.5.30 to 1.6.1 between 2026-12-14 and 2026-12-21 and changed its conversation records; every agy model
then failed identity attestation, and nobody was told until the owner's manual test. This file covers the three parts
of the answer:

- the cheap version check (``cli_versions``): a change stores a snapshot, writes ``CLI_UPDATED``, records the update
  and enqueues one ``model_check`` job; no change does nothing; the same version twice is one check; the Engine's
  ``VersionChecker`` runs it at most every six hours;
- the liveness check of the routing table's models (``model_check`` and the ``model_check`` job kind, through
  ``model_liveness``): one call per family, so the efforts of one family cost one call; all passed, a substitution, an
  auth failure, a pool the reserve postponed, and the tokens it spent - the probe suite is never called;
- the model lists the same six-hourly check reads (``model_watch``), and that it runs at most every six hours;
- what the owner sees: the ``cli_updated`` alert in English and Turkish, and the ``agents`` document's "last checked"
  and "updated from".

Every backend, every liveness call and every clock is a fake: no test starts an agent CLI, the Engine, Docker or the
network, and no test sleeps.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import alerts, cli, cli_versions, discovery, model_check, model_liveness, model_probes  # noqa: E402
from agi_maestro import model_watch, quota_reserve  # noqa: E402
from agi_maestro.backends.base import Discovery, ModelInfo  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import jobs, kinds  # noqa: E402
from agi_maestro.engine import model_check as engine_model_check  # noqa: E402
from agi_maestro.model_registry import current_host_app, model_family  # noqa: E402

NOW = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
# The table the check reads: agy models of its several families (Gemini, Claude, GPT) across the tiers, so a check
# calls one model per family - Gemini's and Claude's first-ranked ones, then GPT at the second rank. The remaining
# candidates are more efforts of those families, and one model of another backend that a check of agy never reads.
TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium", "agy:gemini-4-neon-medium"],
    "STANDARD": ["agy:claude-opus-5-5-high", "agy:gpt-6-luna-high"],
    "CRITICAL": ["agy:gemini-4-argon-medium", "agy:claude-sonnet-5-5-xhigh"],
    "CATASTROPHIC": ["agy:gemini-4-argon-high", "vibe:mistral-large-high"],
}


# --- fakes and helpers -----------------------------------------------------------------------------------------------

class FakeBackend:
    """A backend whose version reader and model listing answer what the test says, and records every call."""

    def __init__(self, name: str, version: str | None, error: BaseException | None = None,
                 models: list[str] | None = None, entries: list[ModelInfo] | None = None) -> None:
        self.name = name
        self.version = version
        self.error = error
        self.models = list(models or [])
        self.entries = list(entries) if entries is not None else None
        self.calls = 0

    def read_version(self) -> str | None:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.version

    def list_models(self) -> list[ModelInfo]:
        from agi_maestro.backends.base import canonical_line

        if self.entries is not None:
            return list(self.entries)
        return [ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family="gemini",
                          line=canonical_line(ref)) for ref in self.models]


class FakeMonotonic:
    """A monotonic clock that only moves when the test says so."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def _db(tmp_path: Path) -> Path:
    """A throw-away database with the current schema."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _snapshot(db: Path, *, versions: dict[str, str | None] | None = None,
              taken_at: str = "2026-12-14T00:00:00.000000Z") -> None:
    """A discovery snapshot that names the installed backends and the version each one reported."""
    reported = versions if versions is not None else {"agy": "1.5.30"}
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at=taken_at,
            host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            discoveries=[Discovery(backend=name, installed=True, version=version)
                         for name, version in reported.items()],
        ),
    )


def _table(db: Path, assignments: dict[str, list[str]] | None = None,
           families: dict[str, str] | None = None) -> None:
    """An ACTIVE routing table, stored the way an approval stores one: its assignments and the families it recorded."""
    evidence = {"candidates": {ref: {"family": family} for ref, family in (families or {}).items()}}
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by)
               VALUES('RT-1', ?, 'ACTIVE', ?, ?, 't', 't', 'tester')""",
            (current_host_app(), json.dumps(assignments or TABLE), json.dumps(evidence)),
        )
        conn.commit()


def _rows(db: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _liveness_outcome(status: str, error: str | None = None, *, tokens: int = 140) -> dict[str, Any]:
    """One liveness answer, in the shape ``model_liveness.run_liveness`` returns: a few hundred tokens, never a probe."""
    return {"status": status, "error": error, "attestation_status": "RUNTIME_ATTESTED",
            "backend": "agy", "model": "agy:gemini-4-hydrogen-high", "model_slug": "gemini-4-hydrogen-high",
            "observed_line": "gemini-4-hydrogen", "input_tokens": tokens - 12, "output_tokens": 12,
            "thinking_tokens": 0, "total_tokens": tokens, "latency_seconds": 0.4, "session_id": "S-1"}


def _fake_liveness(monkeypatch: pytest.MonkeyPatch, answers: dict[str, dict[str, Any]]) -> list[str]:
    """Answer every liveness call from ``answers`` (by model ref) and record the refs the check asked for."""
    asked: list[str] = []

    def fake_run_liveness(db_path: Path, model: str, **kwargs: Any) -> dict[str, Any]:
        asked.append(model)
        answer = answers.get(model)
        if isinstance(answer, BaseException):
            raise answer
        return dict(answer or _liveness_outcome("PASSED"))

    monkeypatch.setattr(model_liveness, "run_liveness", fake_run_liveness)
    return asked


def _context(db: Path, home: Path, *, backend: str = "agy", version: str = "1.6.1",
             job_id: str = "JOB-CHECK") -> kinds.JobContext:
    """The job context the Engine's child builds, without a child: the handler runs in this process."""
    return kinds.JobContext(
        job={"job_id": job_id, "kind": "model_check", "wake_count": 0,
             "payload_json": json.dumps({"backend": backend, "version": version})},
        db_path=Path(db),
        app_home=Path(home),
        set_step=lambda step: None,
    )


# --- 1. the version check --------------------------------------------------------------------------------------------

def test_no_change_stores_nothing_logs_nothing_and_queues_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db)
    events: list[tuple[str, dict[str, Any]]] = []
    queued: list[tuple[Any, ...]] = []

    document = cli_versions.check_versions(
        db, config={}, backends=[FakeBackend("agy", "1.5.30")], now=NOW,
        log=lambda event, **fields: events.append((event, fields)),
        enqueue=lambda *args, **kwargs: queued.append((args, kwargs)),
    )

    assert document["versions"] == {"agy": "1.5.30"}
    assert document["changed"] == []
    assert events == []
    assert queued == []
    # The snapshot is the one discovery took: a check that found nothing new never replaces it.
    assert discovery.latest_snapshot(db).taken_at == "2026-12-14T00:00:00.000000Z"
    # The check time is recorded all the same: "last checked" is what the agents document shows.
    assert cli_versions.version_state(db)["agy"]["checked_at"] == NOW.isoformat()
    assert cli_versions.version_state(db)["agy"]["new_version"] is None


def test_a_change_stores_a_snapshot_logs_it_and_queues_one_check(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db)
    events: list[tuple[str, dict[str, Any]]] = []
    queued: list[dict[str, Any]] = []

    def enqueue(db_path: Path, backend: str, version: str | None) -> dict[str, Any]:
        queued.append({"db_path": db_path, "backend": backend, "version": version})
        return {"job_id": "JOB-CHECK-1"}

    document = cli_versions.check_versions(
        db, config={}, backends=[FakeBackend("agy", "1.6.1")], now=NOW,
        log=lambda event, **fields: events.append((event, fields)), enqueue=enqueue,
    )

    assert document["changed"] == [{"backend": "agy", "old": "1.5.30", "new": "1.6.1", "job_id": "JOB-CHECK-1"}]
    # The Engine log carries the event the owner asked for, with both versions.
    assert events == [("CLI_UPDATED", {"backend": "agy", "old": "1.5.30", "new": "1.6.1"})]
    # A new snapshot from the latest one's own facts, with the version the CLI now reports.
    latest = discovery.latest_snapshot(db)
    assert latest.discoveries[0].version == "1.6.1"
    assert latest.taken_at.startswith("2026-12-21T09:00:00")
    # One check, for that backend and that version.
    assert queued == [{"db_path": db, "backend": "agy", "version": "1.6.1"}]
    row = cli_versions.version_state(db)["agy"]
    assert (row["old_version"], row["new_version"], row["check_job_id"]) == ("1.5.30", "1.6.1", "JOB-CHECK-1")


def test_the_same_version_twice_is_one_check(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db)
    queued: list[str] = []

    def enqueue(db_path: Path, backend: str, version: str | None) -> dict[str, Any]:
        queued.append(f"{backend}:{version}")
        return {"job_id": f"JOB-{len(queued)}"}

    first = cli_versions.check_versions(db, config={}, backends=[FakeBackend("agy", "1.6.1")], now=NOW,
                                        enqueue=enqueue)
    second = cli_versions.check_versions(db, config={}, backends=[FakeBackend("agy", "1.6.1")],
                                         now=NOW + timedelta(hours=6), enqueue=enqueue)

    assert len(first["changed"]) == 1
    assert second["changed"] == []
    assert queued == ["agy:1.6.1"]
    # The second check still moved "last checked" forward.
    assert cli_versions.version_state(db)["agy"]["checked_at"] == (NOW + timedelta(hours=6)).isoformat()


def test_a_backend_that_cannot_be_read_is_named_and_is_not_a_change(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db)
    events: list[str] = []

    document = cli_versions.check_versions(
        db, config={}, backends=[FakeBackend("agy", None, error=RuntimeError("the CLI exploded"))], now=NOW,
        log=lambda event, **fields: events.append(event),
        enqueue=lambda *args, **kwargs: pytest.fail("a version that could not be read is not a change"),
    )

    assert document["versions"] == {}
    assert document["changed"] == []
    assert "the CLI exploded" in document["errors"][0]
    assert events == []


def test_a_cli_that_answers_no_version_is_not_an_update(tmp_path: Path) -> None:
    """A version that could not be read proves nothing: the row keeps the version it had."""
    db = _db(tmp_path)
    _snapshot(db)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    document = cli_versions.check_versions(
        db, config={}, backends=[FakeBackend("agy", None)], now=NOW + timedelta(hours=6),
        enqueue=lambda *args, **kwargs: pytest.fail("a version that could not be read is not a change"),
    )

    assert document["versions"] == {}
    assert document["changed"] == []
    row = cli_versions.version_state(db)["agy"]
    assert row["version"] == "1.6.1"
    assert row["checked_at"] == (NOW + timedelta(hours=6)).isoformat()


def test_the_first_check_compares_with_the_snapshot(tmp_path: Path) -> None:
    """With no row yet, the snapshot's version is what the CLI replaced."""
    db = _db(tmp_path)
    _snapshot(db)

    same = cli_versions.record_version(db, "agy", "1.5.30", previous="1.5.30", now=NOW)
    assert same["changed"] is False

    changed = cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)
    assert changed["changed"] is True
    assert (changed["old_version"], changed["new_version"]) == ("1.5.30", "1.6.1")


def test_a_backend_collection_that_fails_stays_an_error_of_the_check(tmp_path: Path) -> None:
    """ADR 0024 §1: the machine's set of CLIs is part of the check, so a collection that fails is one of its errors.

    ``read_versions`` answering no errors must not drop the collection's own: the ``CLI_VERSIONS_CHECKED`` event and
    the caller both carry the whole list, and a machine whose CLIs could not be collected looked healthy without it.
    """
    db = _db(tmp_path)
    _snapshot(db, versions={"agy": "1.5.30"})
    events: list[tuple[str, dict[str, Any]]] = []

    def failing_collect(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the collection exploded")

    document = cli_versions.check_versions(
        db, config={}, backends=[FakeBackend("agy", "1.5.30")], now=NOW,
        # One CLI the snapshot never saw: the set moved, so the collection runs and fails.
        executables={"agy": "C:/bin/agy", "codex": "C:/bin/codex"},
        collect_backends=failing_collect,
        log=lambda event, **fields: events.append((event, fields)),
    )

    collected_errors = list(document["backends"]["errors"])
    assert collected_errors and "discovery" in collected_errors[0]
    assert collected_errors[0] in document["errors"], "the collection's error is the check's error too"
    # And the Engine's log line of the check carries it, because it reads that list.
    checker = cli_versions.VersionChecker(db, log=lambda event, **fields: events.append((event, fields)))
    checker._log_result(document)
    checked = next(fields for event, fields in events if event == "CLI_VERSIONS_CHECKED")
    assert collected_errors[0] in checked["errors"]


def test_no_installed_backend_is_a_skip_with_its_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = cli_versions.check_versions(db, config={}, now=NOW)

    assert document["reason"] == cli_versions.NO_INSTALLED_BACKEND
    assert document["versions"] == {}


def test_the_checker_runs_at_the_start_and_then_respects_the_six_hours(tmp_path: Path) -> None:
    db = _db(tmp_path)
    monotonic = FakeMonotonic()
    calls: list[dict[str, Any]] = []

    def checker(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        calls.append({"db_path": db_path, **kwargs})
        return {"at": NOW.isoformat(), "versions": {"agy": "1.6.1"}, "changed": [], "errors": [], "reason": None}

    checker_obj = cli_versions.VersionChecker(db, monotonic=monotonic, checker=checker)

    assert checker_obj.start() is True
    assert checker_obj.wait(10) is True
    assert len(calls) == 1
    assert calls[0]["db_path"] == db

    # The interval has not passed: the loop's next tick starts nothing.
    monotonic.advance(cli_versions.VERSION_CHECK_SECONDS - 1)
    assert checker_obj.start() is False
    assert len(calls) == 1

    # It has passed: one more check, and only one.
    monotonic.advance(1)
    assert checker_obj.start() is True
    assert checker_obj.wait(10) is True
    assert len(calls) == 2


def test_the_six_hour_interval_is_the_named_constant() -> None:
    assert cli_versions.VERSION_CHECK_SECONDS == 6 * 3600


def test_the_checker_logs_what_it_read_and_why_it_skipped(tmp_path: Path) -> None:
    db = _db(tmp_path)
    events: list[tuple[str, dict[str, Any]]] = []

    read = cli_versions.VersionChecker(
        db, checker=lambda *a, **k: {"at": NOW.isoformat(), "versions": {"agy": "1.6.1"},
                                     "changed": [{"backend": "agy", "old": "1.5.30", "new": "1.6.1",
                                                  "job_id": "JOB-1"}],
                                     "errors": [], "reason": None},
        log=lambda event, **fields: events.append((event, fields)),
    )
    read.start()
    assert read.wait(10) is True

    skipped = cli_versions.VersionChecker(
        db, checker=lambda *a, **k: {"at": NOW.isoformat(), "versions": {}, "changed": [], "errors": [],
                                     "reason": cli_versions.NO_INSTALLED_BACKEND},
        log=lambda event, **fields: events.append((event, fields)),
    )
    skipped.start()
    assert skipped.wait(10) is True

    assert [event for event, _fields in events] == ["CLI_VERSIONS_CHECKED", "CLI_VERSIONS_SKIPPED"]
    assert events[0][1]["versions"] == {"agy": "1.6.1"}
    assert events[0][1]["changed"][0]["new"] == "1.6.1"
    assert events[1][1]["reason"] == cli_versions.NO_INSTALLED_BACKEND


def test_the_six_hourly_check_reads_each_backends_model_list(tmp_path: Path) -> None:
    """The same pass that reads the versions reads the model lists (``model_watch``, part 1 of the note)."""
    db = _db(tmp_path)
    _snapshot(db)  # agy 1.5.30, no models recorded
    events: list[tuple[str, dict[str, Any]]] = []
    queued: list[Any] = []
    backend = FakeBackend("agy", "1.5.30", models=["agy:gemini-4-hydrogen-high"])

    document = cli_versions.check_versions(
        db, config={}, backends=[backend], now=NOW,
        log=lambda event, **fields: events.append((event, fields)),
        enqueue=lambda *args, **kwargs: queued.append((args, kwargs)) or {"job_id": "JOB-1"},
    )

    # The version did not move, so no update and no check job: only the model list changed.
    assert document["changed"] == []
    assert queued == []
    assert document["models"]["changed"][0]["added"] == ["agy:gemini-4-hydrogen-high"]
    assert document["models"]["changed"][0]["removed"] == []
    assert ("MODELS_CHANGED", {"backend": "agy", "added": ["agy:gemini-4-hydrogen-high"], "removed": []}) in events
    # The snapshot now lists the model, and the read time is recorded.
    assert [model.ref for model in discovery.latest_snapshot(db).models] == ["agy:gemini-4-hydrogen-high"]
    assert model_watch.model_state(db)["agy"]["models_checked_at"] == NOW.isoformat()

    # Six hours later the same list is no change at all.
    again = cli_versions.check_versions(db, config={}, backends=[backend], now=NOW + timedelta(hours=6), log=None)
    assert again["models"]["changed"] == []
    assert model_watch.model_state(db)["agy"]["models_checked_at"] == (NOW + timedelta(hours=6)).isoformat()


def test_a_duplicate_alias_is_not_a_model_change_at_the_six_hourly_check(tmp_path: Path) -> None:
    """The issue's own path: vibe 3.2.7's built-in alias of the owner's model must not read as added or removed."""
    db = _db(tmp_path)
    builtin = ModelInfo(ref="vibe:deepseek-v4-1-flash-1017", provider_model_id="deepseek-v4-1-flash-1017",
                        family="deepseek", line="deepseek-v4-1-flash-1017", effort="high")
    alias = ModelInfo(ref="vibe:deepseek-v4-flash", provider_model_id="deepseek-v4-1-flash-1017",
                      family="deepseek", line="deepseek-v4-1-flash-1017", effort="high")
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at="2026-12-14T00:00:00.000000Z",
            host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            discoveries=[Discovery(backend="vibe", installed=True, version="3.2.7")],
            models=[builtin, alias],
        ),
    )
    events: list[tuple[str, dict[str, Any]]] = []
    queued: list[Any] = []

    document = cli_versions.check_versions(
        db, config={}, backends=[FakeBackend("vibe", "3.2.7", entries=[alias])], now=NOW,
        log=lambda event, **fields: events.append((event, fields)),
        enqueue=lambda *args, **kwargs: queued.append((args, kwargs)) or {"job_id": "JOB-1"},
    )

    assert document["models"]["changed"] == []
    assert document["models"]["merged"] == {"vibe": [builtin.ref]}
    assert events == []  # neither CLI_UPDATED nor MODELS_CHANGED for a model that did not go
    assert queued == []
    # The snapshot follows the listing, so the ref that went is not measured again and no withdrawal is raised.
    assert [model.ref for model in discovery.latest_snapshot(db).models] == [alias.ref]


def test_the_checkers_log_line_carries_the_model_changes(tmp_path: Path) -> None:
    db = _db(tmp_path)
    events: list[tuple[str, dict[str, Any]]] = []
    change = {"backend": "ollama", "added": ["ollama:new"], "removed": ["ollama:old"], "action": "NO_TABLE_CHANGE",
              "table_version_id": None, "change_id": "MLC-1"}

    checker = cli_versions.VersionChecker(
        db,
        checker=lambda *args, **kwargs: {"at": NOW.isoformat(), "versions": {"agy": "1.6.1"}, "changed": [],
                                         "models": {"changed": [change], "errors": [], "reason": None},
                                         "errors": [], "reason": None},
        log=lambda event, **fields: events.append((event, fields)),
    )
    checker.start()
    assert checker.wait(10) is True

    assert events[0][0] == "CLI_VERSIONS_CHECKED"
    assert events[0][1]["models_changed"] == [change]


def test_a_checker_that_raises_is_logged_and_never_stops_the_engine(tmp_path: Path) -> None:
    db = _db(tmp_path)
    events: list[tuple[str, dict[str, Any]]] = []

    def checker(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("the check exploded")

    checker_obj = cli_versions.VersionChecker(
        db, checker=checker, log=lambda event, **fields: events.append((event, fields))
    )
    checker_obj.start()
    assert checker_obj.wait(10) is True

    assert [event for event, _fields in events] == ["CLI_VERSIONS_CHECK_FAILED"]
    assert "the check exploded" in events[0][1]["error"]
    assert checker_obj.last_result()["changed"] == []


def test_the_engine_loop_checks_the_versions_once_and_logs_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Engine's own loop calls the checker: at its start, and not again inside the interval."""
    from agi_maestro.engine import runner

    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    calls: list[float] = []

    def fake_check(db_path: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1.0)
        return {"at": NOW.isoformat(), "versions": {"agy": "1.6.1"}, "changed": [], "errors": [], "reason": None}

    monkeypatch.setattr(cli_versions, "check_versions", fake_check)
    monotonic = FakeMonotonic()

    def sleep(seconds: float) -> None:
        monotonic.advance(seconds)

    result = runner.run_engine(
        db_path=db,
        home=home,
        stop_after=3,
        spawn_child=lambda *args, **kwargs: None,
        spawn_engine=lambda *args, **kwargs: None,
        clock=lambda: NOW,
        monotonic=monotonic,
        sleep=sleep,
        kill_tree=lambda proc: None,
        kill_tree_pid=lambda pid: None,
        config={"engine": {"api": False}},
    )

    assert result["iterations"] == 3
    # Three loop ticks of 2 s are six seconds: the six-hour interval has not passed, so one check.
    assert len(calls) == 1
    lines = _log_lines(home)
    assert "CLI_VERSIONS_CHECKED" in [line["event"] for line in lines]


def _log_lines(home: Path) -> list[dict[str, Any]]:
    """Every Engine log line, parsed: the log is one JSON object per line."""
    from agi_maestro import paths

    lines: list[dict[str, Any]] = []
    for path in sorted(paths.engine_logs_dir(home).glob("engine-*.log")):
        for text in path.read_text(encoding="utf-8").splitlines():
            if text.strip():
                lines.append(json.loads(text))
    return lines


# --- 1b. the CLIs this computer has ---------------------------------------------------------------------------------

def _collected(db: Path, *, backends: dict[str, dict[str, Any]], taken_at: str) -> Any:
    """A full collection's answer for ``check_backends``: a stored snapshot of the backends given."""
    from agi_maestro.backends.base import Discovery

    snapshot = discovery.Snapshot(
        taken_at=taken_at,
        host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        discoveries=[Discovery(backend=name, installed=bool(state.get("installed", True)),
                               logged_in=state.get("logged_in"), plan=state.get("plan"), version="1.0.0")
                     for name, state in backends.items()],
        collected_at=taken_at,
    )
    discovery.save_snapshot(db, snapshot)
    return snapshot


def test_a_cli_installed_since_the_snapshot_is_collected_logged_and_recorded(tmp_path: Path) -> None:
    """The six-hourly check looks at the machine, not only at what the snapshot calls installed (ADR 0024 §1).

    A CLI installed after the snapshot was taken was never asked and one uninstalled long ago still looked installed,
    so both stayed unnoticed until the weekly sync — and, once a metadata-only refresh had stamped ``taken_at`` to now,
    until a week had passed. The check finds the executables itself and collects again when the set differs.
    """
    db = _db(tmp_path)
    _snapshot(db)  # agy only
    events: list[tuple[str, dict[str, Any]]] = []
    collected: list[dict[str, Any]] = []

    def collect(path: Path, **kwargs: Any) -> Any:
        collected.append({"db": Path(path), **kwargs})
        return _collected(db, backends={"agy": {"logged_in": True}, "codex": {"logged_in": True}},
                          taken_at=NOW.isoformat())

    document = cli_versions.check_backends(
        db, config={}, now=NOW, executables={"agy": "/bin/agy", "codex": "/bin/codex"}, collect=collect,
        log=lambda event, **fields: events.append((event, fields)),
    )

    assert collected and collected[0]["db"] == db  # a full collection, with its own deadlines
    assert document["status"] == cli_versions.BACKENDS_COLLECTED and document["collected"] is True
    assert document["appeared"] == ["codex"] and document["disappeared"] == []
    assert [event for event, _fields in events] == [cli_versions.BACKENDS_CHANGED_EVENT]
    assert events[0][1]["appeared"] == ["codex"]
    # The record the `backends_changed` alert reads keeps the change for seven days, then stops by itself.
    change = cli_versions.recent_backends_change(db, now=NOW)
    assert change is not None and change["appeared"] == ["codex"]
    assert cli_versions.recent_backends_change(db, now=NOW + timedelta(days=8)) is None


def test_a_cli_that_answers_nothing_once_is_not_a_removal(tmp_path: Path) -> None:
    """Removed means its executable is gone. A discovery that failed is still an installed CLI."""
    db = _db(tmp_path)
    # Taken now, so the age of the facts is not what asks for a collection: the executable set decides.
    _snapshot(db, versions={"agy": "1.5.30", "codex": "0.9.0"}, taken_at=NOW.isoformat())

    def collect(path: Path, **kwargs: Any) -> Any:
        # codex answered nothing this time (its discovery reports it as not installed), but its executable is there.
        return _collected(db, backends={"agy": {"logged_in": True}, "codex": {"installed": False}},
                          taken_at=NOW.isoformat())

    document = cli_versions.check_backends(
        db, config={}, now=NOW, executables={"agy": "/bin/agy", "codex": "/bin/codex"}, collect=collect,
        log=lambda event, **fields: None,
    )

    # The set of executables is what decides a collection, and nothing disappeared.
    assert document["status"] == cli_versions.BACKENDS_UNCHANGED and document["collected"] is False
    assert document["appeared"] == [] and document["disappeared"] == []


def test_facts_older_than_the_max_age_are_collected_again_even_when_the_set_is_the_same(tmp_path: Path) -> None:
    """A metadata-only refresh keeps the collection time, so the age of the facts is what makes this run."""
    db = _db(tmp_path)
    _snapshot(db)  # taken 2026-12-14, so more than 24 hours before NOW
    calls: list[str] = []

    def collect(path: Path, **kwargs: Any) -> Any:
        calls.append("collect")
        return _collected(db, backends={"agy": {"logged_in": True}}, taken_at=NOW.isoformat())

    document = cli_versions.check_backends(
        db, config={}, now=NOW, executables={"agy": "/bin/agy"}, collect=collect,
        log=lambda event, **fields: None,
    )

    assert calls == ["collect"]
    assert document["stale"] is True and document["status"] == cli_versions.BACKENDS_COLLECTED
    # The machine did not change, so there is nothing to report: a new snapshot, no news.
    assert document["appeared"] == document["disappeared"] == []
    assert cli_versions.recent_backends_change(db, now=NOW) is None


# --- 2. the smoke check of the routing table's models ----------------------------------------------------------------

def test_the_check_reads_the_tables_models_first_ranked_first(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _table(db)

    models = model_check.table_models(db, "agy", limit=4)

    # The first candidate of every tier first, then the second of every tier: the models the pipeline dispatches to.
    # The table's candidates are of agy's three families and of several efforts of them; the efforts add no call.
    assert models == ["agy:gemini-4-hydrogen-medium", "agy:claude-opus-5-5-high", "agy:gpt-6-luna-high"]
    assert model_check.table_models(db, "agy", limit=2) == models[:2]
    # The other backend's model is read on its own, and a backend the table does not name has none.
    assert model_check.table_models(db, "vibe") == ["vibe:mistral-large-high"]
    assert model_check.table_models(db, "codex") == []


def test_two_efforts_of_one_family_are_one_call(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two efforts of one line share the CLI and the attestation format: one liveness call answers for both."""
    db = _db(tmp_path)
    _table(db, {
        "ENTRY": ["agy:gemini-4-hydrogen-medium", "agy:gemini-4-hydrogen-high"],
        "STANDARD": ["agy:gemini-4-neon-high"],
        "CRITICAL": ["agy:gemini-4-argon-medium"],
        "CATASTROPHIC": ["agy:gemini-4-argon-high"],
    })
    asked = _fake_liveness(monkeypatch, {})

    document = model_check.check_models(db, backend="agy")

    assert asked == ["agy:gemini-4-hydrogen-medium"]
    assert document["checked"] == 1 and document["passed"] == 1


def test_two_families_on_one_backend_are_two_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Gemini and Claude have different records and different attestation formats: each family gets its own call."""
    db = _db(tmp_path)
    _table(db, {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": ["agy:claude-opus-5-5-high"],
        "CRITICAL": ["agy:gemini-4-argon-medium"],
        "CATASTROPHIC": ["agy:gemini-4-argon-high"],
    })
    asked = _fake_liveness(monkeypatch, {})

    document = model_check.check_models(db, backend="agy")

    assert asked == ["agy:gemini-4-hydrogen-medium", "agy:claude-opus-5-5-high"]
    assert document["checked"] == 2 and document["passed"] == 2


def test_the_order_stays_first_ranked_first_across_families(tmp_path: Path) -> None:
    """Rank before tier: every tier's first candidate, then the second of every tier, whatever the family."""
    db = _db(tmp_path)
    _table(db, {
        "ENTRY": ["agy:claude-opus-5-5-high", "agy:gpt-6-luna-high"],
        "STANDARD": ["agy:gemini-4-hydrogen-high"],
        "CRITICAL": ["agy:claude-sonnet-5-5-high"],
        "CATASTROPHIC": ["agy:claude-sonnet-5-5-max"],
    })

    # ENTRY's first candidate (Claude), then STANDARD's first (Gemini), and only then ENTRY's second (GPT).
    assert model_check.table_models(db, "agy") == [
        "agy:claude-opus-5-5-high", "agy:gemini-4-hydrogen-high", "agy:gpt-6-luna-high"]


def test_an_unknown_family_is_not_merged_with_another(tmp_path: Path) -> None:
    """A family the slug prefix cannot name is keyed by the ref: two such models are two entries, never one."""
    db = _db(tmp_path)
    _table(db, {
        "ENTRY": ["vibe:zai-glm-5-3-flash", "vibe:zai-glm-5-3-high"],
        "STANDARD": ["vibe:glm-5-3-high"],
        "CRITICAL": ["vibe:deepseek-v4-high"],
        "CATASTROPHIC": ["vibe:mistral-large-high"],
    }, families={"vibe:zai-glm-5-3-flash": "glm", "vibe:zai-glm-5-3-high": "glm",
                 "vibe:glm-5-3-high": "glm", "vibe:deepseek-v4-high": "deepseek",
                 "vibe:mistral-large-high": "mistral"})

    models = model_check.table_models(db, "vibe", limit=8)

    # The aliases' slugs name no family, so the ref is the key: each is checked, and neither is merged into the
    # other or into the glm line whose slug does name the family.
    assert [model_family("vibe:zai-glm-5-3-flash"), model_family("vibe:zai-glm-5-3-high")] == ["unknown", "unknown"]
    assert models == ["vibe:zai-glm-5-3-flash", "vibe:glm-5-3-high", "vibe:deepseek-v4-high",
                      "vibe:mistral-large-high", "vibe:zai-glm-5-3-high"]
    assert [ref for ref in models if ref.startswith("vibe:zai-")] == [
        "vibe:zai-glm-5-3-flash", "vibe:zai-glm-5-3-high"]


def test_the_timeout_grows_with_the_models_effort(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A high effort thinks before it answers: the call gets the effort's own timeout, never a shorter one."""
    db = _db(tmp_path)
    _table(db, {
        "ENTRY": ["agy:gemini-4-hydrogen-medium"],
        "STANDARD": ["agy:claude-opus-5-5-xhigh"],
        "CRITICAL": ["agy:gemini-4-argon-medium"],
        "CATASTROPHIC": ["agy:gemini-4-argon-high"],
    })
    timeouts: dict[str, int] = {}

    def fake_run_liveness(db_path: Path, model: str, **kwargs: Any) -> dict[str, Any]:
        timeouts[model] = int(kwargs["timeout_seconds"])
        return _liveness_outcome("PASSED")

    monkeypatch.setattr(model_liveness, "run_liveness", fake_run_liveness)

    model_check.check_models(db, backend="agy", timeout_seconds=10)

    # The given deadline is shorter than the effort's own, so each call gets ``timeout_for`` - and the xhigh effort
    # gets the longer one.
    assert set(timeouts) == {"agy:gemini-4-hydrogen-medium", "agy:claude-opus-5-5-xhigh"}
    assert timeouts == {ref: model_liveness.timeout_for(ref) for ref in timeouts}
    assert timeouts["agy:claude-opus-5-5-xhigh"] > timeouts["agy:gemini-4-hydrogen-medium"] > 10

    # A deadline longer than the effort's own is not shortened.
    timeouts.clear()
    model_check.check_models(db, backend="agy", timeout_seconds=400)
    assert timeouts == {"agy:gemini-4-hydrogen-medium": 400, "agy:claude-opus-5-5-xhigh": 400}


def test_a_check_where_every_model_passes_is_passed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _table(db)
    asked = _fake_liveness(monkeypatch, {})

    document = model_check.check_models(db, backend="agy")

    assert document["status"] == model_check.PASSED
    assert document["checked"] == 3 and document["passed"] == 3
    assert document["failed"] == [] and document["skipped"] == []
    assert document["detail"] == "checked: 3 models still work"
    assert asked == model_check.table_models(db, "agy")


def test_the_check_never_runs_the_probe_suite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The whole point of part 2: a check after an update must not spend 10-30k tokens per model on the fixture suite."""
    db = _db(tmp_path)
    _table(db)
    _fake_liveness(monkeypatch, {})
    monkeypatch.setattr(model_probes, "run_probe",
                        lambda *args, **kwargs: pytest.fail("model_check must not run the probe suite"))

    document = model_check.check_models(db, backend="agy")

    assert document["status"] == model_check.PASSED


def test_the_check_records_the_tokens_each_call_spent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _table(db)
    refs = model_check.table_models(db, "agy")
    _fake_liveness(monkeypatch, {ref: _liveness_outcome("PASSED", tokens=120 + index)
                                 for index, ref in enumerate(refs)})

    document = model_check.check_models(db, backend="agy")

    per_model = [row["total_tokens"] for row in document["models"]]
    assert per_model == [120, 121, 122]
    assert document["tokens"]["total"] == sum(per_model)
    assert document["tokens"]["input"] == sum(108 + index for index in range(3))
    assert document["tokens"]["output"] == 36
    assert document["tokens"]["thinking"] == 0
    # A liveness call is a few hundred tokens: the document can say the check is cheap.
    assert document["tokens"]["total"] < 600


def test_the_check_says_when_a_model_answers_the_wrong_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _table(db)
    _fake_liveness(monkeypatch, {
        "agy:gpt-6-luna-high": _liveness_outcome(
            "SCHEMA_INVALID", "SCHEMA_INVALID: NOT_THE_REQUESTED_JSON: the answer is not the JSON"),
    })

    document = model_check.check_models(db, backend="agy")

    assert document["status"] == model_check.NEEDS_ATTENTION
    assert document["detail"] == (
        "checked: 2 of 3 models still work (agy:gpt-6-luna-high: NOT_THE_REQUESTED_JSON)"
    )


def test_a_substituted_model_is_a_failure_that_names_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _table(db)
    _fake_liveness(monkeypatch, {
        "agy:claude-opus-5-5-high": _liveness_outcome(
            "ATTESTATION_FAILED",
            "ATTESTATION_FAILED: MODEL_SUBSTITUTED: observed model line 'claude-sonnet-5-5' is not the requested "
            "'claude-opus-5-5'",
        ),
    })

    document = model_check.check_models(db, backend="agy")

    assert document["status"] == model_check.FAILED
    assert [row["model"] for row in document["failed"]] == ["agy:claude-opus-5-5-high"]
    assert document["detail"] == (
        "checked: 2 of 3 models still work (agy:claude-opus-5-5-high: MODEL_SUBSTITUTED)"
    )


def test_an_auth_failure_needs_attention_with_the_verdicts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _table(db)
    _fake_liveness(monkeypatch, {
        "agy:gemini-4-hydrogen-medium": _liveness_outcome(
            "ERROR", "ERROR: AUTH_REQUIRED: the CLI is not logged in"),
    })

    document = model_check.check_models(db, backend="agy")

    assert document["status"] == model_check.NEEDS_ATTENTION
    assert document["failed"][0]["model"] == "agy:gemini-4-hydrogen-medium"
    assert "AUTH_REQUIRED" in document["detail"]


def test_a_pool_below_its_reserve_is_skipped_and_named(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _table(db)
    _fake_liveness(monkeypatch, {
        ref: quota_reserve.ReservePostponed(
            "QUOTA_RESERVED (Gemini Models 10.0% <= 20.0% reserved for verification)"
        )
        for ref in model_check.table_models(db, "agy")
    })

    document = model_check.check_models(db, backend="agy")

    assert document["status"] == model_check.SKIPPED
    assert document["checked"] == 0
    assert len(document["skipped"]) == 3
    assert "QUOTA_RESERVED" in document["skipped"][0]["reason"]
    assert "Gemini Models" in document["detail"]


def test_a_check_without_a_routing_table_says_so(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = model_check.check_models(db, backend="agy")

    assert document["status"] == model_check.NO_TABLE
    assert document["checked"] == 0
    assert "models setup" in document["detail"]


def test_the_check_job_succeeds_when_every_model_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    _table(db)
    _fake_liveness(monkeypatch, {})
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    result = engine_model_check.model_check_handler(_context(db, home))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["status"] == model_check.PASSED
    assert result.result["checked"] == 3
    # The job's document says what the check spent: three liveness calls, a few hundred tokens.
    assert result.result["tokens"]["total"] == 3 * 140
    # The alert's record says what the check answered.
    row = cli_versions.version_state(db)["agy"]
    assert (row["check_status"], row["checked_models"]) == ("PASSED", 3)
    assert row["detail"] == "checked: 3 models still work"


def test_the_check_job_needs_attention_when_a_model_is_substituted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    _table(db)
    _fake_liveness(monkeypatch, {
        "agy:claude-opus-5-5-high": _liveness_outcome(
            "ATTESTATION_FAILED", "ATTESTATION_FAILED: MODEL_SUBSTITUTED: another line answered"
        ),
    })
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    result = engine_model_check.model_check_handler(_context(db, home))

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "claude-opus-5-5-high" in result.reason
    assert "1.6.1" in result.reason
    assert result.command == "agimaestro jobs show JOB-CHECK"
    assert cli_versions.version_state(db)["agy"]["check_status"] == "FAILED"


def test_the_check_job_needs_attention_on_an_auth_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    _table(db)
    _fake_liveness(monkeypatch, {
        "agy:gpt-6-luna-high": _liveness_outcome("ERROR", "ERROR: AUTH_REQUIRED: the CLI is not logged in"),
    })

    result = engine_model_check.model_check_handler(_context(db, home))

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "AUTH_REQUIRED" in result.reason


def test_the_check_job_succeeds_when_the_reserve_skipped_every_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    _table(db)
    _fake_liveness(monkeypatch, {
        ref: quota_reserve.ReservePostponed("QUOTA_RESERVED (Gemini Models 10.0% <= 20.0% reserved for verification)")
        for ref in model_check.table_models(db, "agy")
    })

    result = engine_model_check.model_check_handler(_context(db, home))

    # A skip is not a failure: the job says what it skipped and stays SUCCEEDED.
    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["status"] == model_check.SKIPPED
    assert len(result.result["skipped"]) == 3


def test_the_check_job_succeeds_when_there_is_no_routing_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    _fake_liveness(monkeypatch, {})
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    result = engine_model_check.model_check_handler(_context(db, home))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["status"] == model_check.NO_TABLE
    row = cli_versions.version_state(db)["agy"]
    assert row["check_status"] == "NO_TABLE"
    assert row["detail"] == "checked: no model of the routing table to check"


def test_the_check_job_parks_when_a_measurement_holds_the_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import model_lanes

    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir()
    _table(db)
    _fake_liveness(monkeypatch, {})

    with model_lanes.measure_lock(home) as acquired:
        assert acquired is True
        result = engine_model_check.model_check_handler(_context(db, home))

    assert result.outcome == kinds.OUTCOME_WAITING
    assert "BUSY" in result.reason


def test_the_check_kind_is_registered_with_one_at_a_time() -> None:
    assert engine_model_check.MODEL_CHECK_KIND in kinds.kinds()
    assert kinds.max_concurrent(engine_model_check.MODEL_CHECK_KIND) == 1


def test_the_check_job_is_queued_once_per_backend_and_version(tmp_path: Path) -> None:
    db = _db(tmp_path)

    first = engine_model_check.enqueue_model_check(db, backend="agy", version="1.6.1")
    second = engine_model_check.enqueue_model_check(db, backend="agy", version="1.6.1")
    other = engine_model_check.enqueue_model_check(db, backend="agy", version="1.7.0")

    assert first["deduplicated"] is False
    assert second["deduplicated"] is True
    assert second["job_id"] == first["job_id"]
    assert other["job_id"] != first["job_id"]
    job = jobs.get_job(db, first["job_id"])
    assert job["kind"] == "model_check"
    assert json.loads(job["payload_json"]) == {"backend": "agy", "version": "1.6.1"}


# --- 3. the CLI command ----------------------------------------------------------------------------------------------

def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def test_models_check_runs_the_same_check_and_prints_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["models", "check", "--backend", "agy"])
    _table(db)
    _fake_liveness(monkeypatch, {})
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["status"] == model_check.PASSED
    assert document["checked"] == 3
    # The command prints what the check spent, next to what it answered.
    assert document["tokens"]["total"] == 3 * 140
    # The command records what it found, exactly as the job does: the alert follows either way.
    assert cli_versions.version_state(db)["agy"]["check_status"] == "PASSED"


def test_models_check_exits_non_zero_when_a_model_no_longer_works(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from agi_maestro import cli_exit

    db = _cli(tmp_path, monkeypatch, ["models", "check", "--backend", "agy"])
    _table(db)
    _fake_liveness(monkeypatch, {
        "agy:claude-opus-5-5-high": _liveness_outcome(
            "ATTESTATION_FAILED", "ATTESTATION_FAILED: MODEL_SUBSTITUTED: another line answered"
        ),
    })

    with pytest.raises(cli_exit.CliExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.ERROR
    assert json.loads(capsys.readouterr().out)["status"] == model_check.FAILED


def test_models_check_accepts_json_and_the_parser_defaults() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["models", "check", "--json"])
    assert args.models_command == "check"
    assert args.backend is None
    assert args.max == model_check.MODEL_CHECK_MAX_MODELS
    assert args.timeout == model_check.MODEL_CHECK_TIMEOUT_SECONDS


# --- 4. the alert ----------------------------------------------------------------------------------------------------

def _alert_document(db: Path, home: Path, *, now: datetime = NOW) -> dict[str, Any]:
    return alerts.collect(db, home, {}, now=now, autostart={"platform": "linux", "supported": True,
                                                            "installed": True, "enabled": True})


def test_the_alert_says_the_cli_was_updated_and_that_the_check_is_running(tmp_path: Path) -> None:
    db = _db(tmp_path)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    document = _alert_document(db, tmp_path)
    alert = next(one for one in document["alerts"] if one["code"] == "cli_updated")

    assert alert["id"] == "cli_updated:cli-agy"
    assert alert["severity"] == "info"
    assert alert["subject"] == {"kind": "engine", "id": "cli-agy", "label": "agy CLI version"}
    assert alert["title"] == "agy was updated: 1.5.30 → 1.6.1"
    assert alert["detail"] == (
        "AGI Maestro noticed the update at 2026-12-21T09:00:00+00:00 and is checking the models of the routing "
        "table that agy serves."
    )
    assert alert["since"] == "2026-12-21T09:00:00+00:00"
    assert alert["remedy"]["command"] == "agimaestro models check --backend agy"
    assert alert["remedy"]["screen"] == "/ui/models"
    assert alert["params"]["old_version"] == "1.5.30"
    assert alert["params"]["new_version"] == "1.6.1"


def test_the_alert_says_how_many_models_still_work(tmp_path: Path) -> None:
    db = _db(tmp_path)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)
    cli_versions.record_check_result(db, "agy", status="PASSED", checked=3, detail="checked: 3 models still work")

    document = _alert_document(db, tmp_path)
    alert = next(one for one in document["alerts"] if one["code"] == "cli_updated")

    assert alert["detail"] == (
        "AGI Maestro noticed the update at 2026-12-21T09:00:00+00:00; checked: 3 models still work."
    )
    assert alert["params"]["check_status"] == "PASSED"
    assert alert["params"]["checked_models"] == 3


def test_the_alert_names_the_models_that_no_longer_work(tmp_path: Path) -> None:
    db = _db(tmp_path)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)
    cli_versions.record_check_result(
        db, "agy", status="FAILED", checked=2,
        detail="checked: 1 of 2 models still work (agy:gemini-4-hydrogen-high: MODEL_SUBSTITUTED)",
    )

    document = _alert_document(db, tmp_path)
    alert = next(one for one in document["alerts"] if one["code"] == "cli_updated")

    assert "checked: 1 of 2 models still work" in alert["detail"]
    assert "MODEL_SUBSTITUTED" in alert["detail"]


def test_an_update_older_than_seven_days_is_no_longer_news(tmp_path: Path) -> None:
    db = _db(tmp_path)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW - timedelta(days=8))

    document = _alert_document(db, tmp_path)

    assert "cli_updated:cli-agy" not in {alert["id"] for alert in document["alerts"]}


def test_the_alert_texts_are_in_english_and_turkish() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "agi_maestro" / "ui" / "i18n"
    en = json.loads((root / "en.json").read_text(encoding="utf-8"))
    tr = json.loads((root / "tr.json").read_text(encoding="utf-8"))

    keys = ("alerts.code.cliUpdated.title", "alerts.code.cliUpdated.detail", "alerts.code.cliUpdated.remedy")
    for key in keys:
        assert en.get(key, "").strip(), key
        assert tr.get(key, "").strip(), key
    assert "was updated" in en["alerts.code.cliUpdated.title"]
    assert "güncellendi" in tr["alerts.code.cliUpdated.title"]
    # The same placeholders in both catalogs, so the GUI renders either one.
    for key in keys:
        assert _placeholders(en[key]) == _placeholders(tr[key]), key
    # The columns of the discovery table, and the "updated from" value.
    for key in ("models.colLastChecked", "models.colUpdatedFrom", "models.updatedFromValue"):
        assert en.get(key, "").strip(), key
        assert tr.get(key, "").strip(), key


def _placeholders(text: str) -> set[str]:
    import re

    return set(re.findall(r"\{([a-zA-Z0-9_]+)\}", text))


def test_the_gui_knows_the_code_and_its_catalog_keys() -> None:
    root = Path(__file__).resolve().parents[1] / "src" / "agi_maestro" / "ui"
    source = (root / "models" / "alerts.js").read_text(encoding="utf-8")
    assert "cli_updated: Object.freeze({" in source
    for key in ("alerts.code.cliUpdated.title", "alerts.code.cliUpdated.detail", "alerts.code.cliUpdated.remedy"):
        assert key in source


# --- 5. the agents document ------------------------------------------------------------------------------------------

def test_the_agents_document_says_when_a_version_was_last_checked(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db)
    snapshot = discovery.latest_snapshot(db)

    document = discovery.snapshot_to_dict(snapshot, versions=cli_versions.agents_versions(db, snapshot, now=NOW))

    backend = document["backends"][0]
    # No check has run yet: discovery read the version when it took the snapshot.
    assert backend["last_checked_at"] == snapshot.taken_at
    assert backend["updated_from"] is None


def test_the_agents_document_names_the_version_an_update_replaced(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)
    snapshot = discovery.latest_snapshot(db)

    document = discovery.snapshot_to_dict(snapshot, versions=cli_versions.agents_versions(db, snapshot, now=NOW))

    backend = document["backends"][0]
    assert backend["last_checked_at"] == NOW.isoformat()
    assert backend["updated_from"] == "1.5.30"
    # After seven days the update is history, and the document stops naming it.
    later = cli_versions.agents_versions(db, snapshot, now=NOW + timedelta(days=8))
    assert later["agy"]["updated_from"] is None


def test_the_agents_command_prints_the_two_new_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents", "--json"])
    _snapshot(db)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    cli.main()

    document = json.loads(capsys.readouterr().out)
    backend = document["backends"][0]
    assert backend["last_checked_at"] == NOW.isoformat()
    assert backend["updated_from"] == "1.5.30"


def test_the_agents_text_view_has_the_two_columns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents"])
    _snapshot(db)
    cli_versions.record_version(db, "agy", "1.6.1", previous="1.5.30", now=NOW)

    cli.main()

    out = capsys.readouterr().out
    assert "last checked" in out
    assert "updated from" in out
    assert "1.5.30" in out
