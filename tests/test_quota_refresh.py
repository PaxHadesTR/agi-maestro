"""ADR 0016 §2: the quota samples stay fresh, and the dashboard says how old a reading is.

The Usage screen shows the newest ``quota_samples`` row per pool and window, and those rows are written only when
something reads the quota. This file covers the three things that keep them honest:

- the Engine's periodic re-read (``quota_refresh.QuotaRefresher``, wired into ``engine.runner``): the interval, the
  one-read-at-a-time guard, a reader that fails, and the Engine log line it writes;
- the on-demand route ``POST /ui/api/usage/quota-refresh``: the session, the same-origin rule, the rate limit and the
  samples it writes;
- the document: ``stale``, a window whose reset has passed, and the stable ``reason_code``.

No test here starts a backend CLI, an Engine or a real audit: every reader is a fake, the clock is the test's, and
the API test starts the real listener on port 0 with a fake dispatcher, exactly as ``test_engine_api`` does.
"""

from __future__ import annotations

import http.client
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli, discovery, quota_refresh, usage  # noqa: E402
from agi_maestro.backends.base import Discovery, QuotaReading  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api, runner  # noqa: E402
from agi_maestro.mcp_server import TOOL_DEFINITIONS, validate_strict_schema  # noqa: E402
from gui_setup import password_payload  # noqa: E402

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
PASSWORD = "mango-tuesday-42"
CONFIG: dict[str, Any] = {"retention": {"record_days": 180}}


# --- fakes and helpers -----------------------------------------------------------------------------------------------

class FakeBackend:
    """A backend whose reader answers what the test says, and records every call."""

    def __init__(self, name: str, readings: list[QuotaReading] | None = None,
                 error: BaseException | None = None, gate: threading.Event | None = None) -> None:
        self.name = name
        self.readings = list(readings or [])
        self.error = error
        self.gate = gate
        self.calls = 0
        # Set as soon as the reader is entered, so a test can wait for the read to be in flight.
        self.entered = threading.Event()

    def read_quota(self) -> list[QuotaReading]:
        self.calls += 1
        self.entered.set()
        if self.gate is not None:
            self.gate.wait(10)
        if self.error is not None:
            raise self.error
        return list(self.readings)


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


def _snapshot(db: Path, *, installed: tuple[str, ...] = ("agy",), readings: list[tuple[str, QuotaReading]] | None = None,
              models: list[Any] | None = None) -> None:
    """A discovery snapshot that names the installed backends, and optionally its quota readings."""
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at="2026-12-15T00:00:00.000000Z",
            host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            discoveries=[Discovery(backend=name, installed=True) for name in installed],
            models=list(models or []),
            quota=list(readings or []),
        ),
    )


def _sample(db: Path, *, pool: str = "Gemini Models", window: str | None = "5h", percent_left: float | None,
            reset_at: str | None, read_at: datetime, source: str = "agy /usage") -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES(?, ?, ?, ?, ?, ?)""",
            (pool, window, percent_left, reset_at, read_at.astimezone(timezone.utc).isoformat(), source),
        )
        conn.commit()


def _samples(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM quota_samples ORDER BY sample_id")]


def _build(db: Path, **kwargs: Any) -> dict[str, Any]:
    options: dict[str, Any] = {"period": "today", "group_by": "project", "now": NOW, "config": CONFIG}
    options.update(kwargs)
    return usage.build_usage(db, **options)


def _window(document: dict[str, Any], pool: str = "Gemini Models") -> dict[str, Any]:
    return next(window for window in document["quota"]["windows"] if window["pool"] == pool)


def _log_lines(home: Path) -> list[dict[str, Any]]:
    """Every Engine log line, parsed: the log is one JSON object per line."""
    from agi_maestro import paths

    lines: list[dict[str, Any]] = []
    for path in sorted(paths.engine_logs_dir(home).glob("engine-*.log")):
        for text in path.read_text(encoding="utf-8").splitlines():
            if text.strip():
                lines.append(json.loads(text))
    return lines


# --- the periodic re-read --------------------------------------------------------------------------------------------

def test_the_refresher_reads_at_the_start_and_then_respects_the_interval(tmp_path: Path) -> None:
    db = _db(tmp_path)
    monotonic = FakeMonotonic()
    calls: list[dict[str, Any]] = []

    def reader(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        calls.append({"db_path": db_path, **kwargs})
        return {"at": NOW.isoformat(), "samples": {"Gemini Models": 2}, "written": 2, "backends": [], "errors": [],
                "reason": None}

    refresher = quota_refresh.QuotaRefresher(db, monotonic=monotonic, reader=reader, interval=1800)

    assert refresher.start() is True
    assert refresher.wait(10) is True
    assert len(calls) == 1
    assert calls[0]["db_path"] == db

    # The interval has not passed: the loop's next tick starts nothing.
    monotonic.advance(1799)
    assert refresher.start() is False
    assert len(calls) == 1

    # It has passed: one more read, and only one.
    monotonic.advance(1)
    assert refresher.start() is True
    assert refresher.wait(10) is True
    assert len(calls) == 2


def test_no_second_read_starts_while_one_runs(tmp_path: Path) -> None:
    db = _db(tmp_path)
    gate = threading.Event()
    backend = FakeBackend("agy", [QuotaReading(pool="Gemini Models", percent_left=42.0, source="agy /usage")],
                          gate=gate)
    refresher = quota_refresh.QuotaRefresher(db, reader=lambda *a, **k: quota_refresh.refresh_quotas(
        db, backends=[backend], now=NOW))

    assert refresher.start() is True
    # The first read is still inside the reader: a second start is refused, and so is a forced one.
    assert backend.entered.wait(10) is True
    assert refresher.start() is False
    assert refresher.start(force=True) is False
    assert backend.calls == 1

    gate.set()
    assert refresher.wait(10) is True
    assert backend.calls == 1
    assert refresher.last_result()["written"] == 1


def test_a_reader_that_raises_is_logged_and_leaves_the_last_sample(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=42.0, reset_at="2030-01-01T00:00:00+00:00", read_at=NOW - timedelta(hours=1))
    events: list[tuple[str, dict[str, Any]]] = []

    def reader(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("the reader exploded")

    refresher = quota_refresh.QuotaRefresher(db, reader=reader, log=lambda event, **fields: events.append((event, fields)))

    assert refresher.start() is True
    assert refresher.wait(10) is True

    assert [event for event, _fields in events] == ["QUOTA_REFRESH_FAILED"]
    assert "the reader exploded" in events[0][1]["error"]
    # The last sample is untouched: a failed read is not a reading.
    assert [(row["pool"], row["percent_left"]) for row in _samples(db)] == [("Gemini Models", 42.0)]
    assert refresher.last_result()["written"] == 0


def test_the_engine_log_names_the_samples_it_wrote(tmp_path: Path) -> None:
    db = _db(tmp_path)
    events: list[tuple[str, dict[str, Any]]] = []

    def reader(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"at": NOW.isoformat(), "samples": {"Gemini Models": 2, "codex": 1}, "written": 3, "backends": [],
                "errors": [], "reason": None}

    refresher = quota_refresh.QuotaRefresher(db, reader=reader, log=lambda event, **fields: events.append((event, fields)))
    refresher.start()
    assert refresher.wait(10) is True

    assert [event for event, _fields in events] == ["QUOTA_REFRESHED"]
    assert events[0][1]["samples"] == {"Gemini Models": 2, "codex": 1}
    assert events[0][1]["written"] == 3


def test_nothing_to_read_is_a_skip_with_its_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)
    events: list[tuple[str, dict[str, Any]]] = []

    refresher = quota_refresh.QuotaRefresher(
        db, reader=lambda *a, **k: quota_refresh.refresh_quotas(db, backends=[], now=NOW),
        log=lambda event, **fields: events.append((event, fields)),
    )
    refresher.start()
    assert refresher.wait(10) is True

    assert [event for event, _fields in events] == ["QUOTA_REFRESH_SKIPPED"]
    assert events[0][1]["reason"] == quota_refresh.NO_INSTALLED_BACKEND


def test_the_engine_loop_re_reads_the_quota_once_and_logs_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Engine's own loop calls the refresher: at its start, and not again inside the interval."""
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    calls: list[float] = []

    def fake_refresh(db_path: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1.0)
        return {"at": NOW.isoformat(), "samples": {"Gemini Models": 2}, "written": 2, "backends": [], "errors": [],
                "reason": None}

    monkeypatch.setattr(quota_refresh, "refresh_quotas", fake_refresh)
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
    # Three loop ticks of 2 s are six seconds: the 30-minute interval has not passed, so one read.
    assert len(calls) == 1
    events = [line["event"] for line in _log_lines(home)]
    assert "QUOTA_REFRESHED" in events
    refreshed = next(line for line in _log_lines(home) if line["event"] == "QUOTA_REFRESHED")
    assert refreshed["samples"] == {"Gemini Models": 2}
    assert refreshed["written"] == 2


def test_the_engine_loop_re_reads_again_after_the_interval(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    calls: list[float] = []

    def fake_refresh(db_path: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1.0)
        return {"at": NOW.isoformat(), "samples": {}, "written": 0, "backends": [], "errors": [], "reason": None}

    monkeypatch.setattr(quota_refresh, "refresh_quotas", fake_refresh)
    monotonic = FakeMonotonic()

    def sleep(seconds: float) -> None:
        # Each loop tick advances half an hour, so every tick is due.
        monotonic.advance(quota_refresh.QUOTA_REFRESH_SECONDS)

    runner.run_engine(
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

    # The start's read, then one per tick that found the interval passed.
    assert len(calls) >= 2


# --- refresh_quotas --------------------------------------------------------------------------------------------------

def test_refresh_quotas_records_one_sample_per_window_of_every_backend(tmp_path: Path) -> None:
    db = _db(tmp_path)
    agy = FakeBackend("agy", [
        QuotaReading(pool="Gemini Models", window="5h", percent_left=42.0, resets_at="2030-01-01T00:00:00+00:00",
                     source="agy /usage"),
        QuotaReading(pool="Gemini Models", window="daily", percent_left=80.0, resets_at="2030-01-02T00:00:00+00:00",
                     source="agy /usage"),
    ])
    codex = FakeBackend("codex", [
        QuotaReading(pool="codex", window="5h", percent_left=57.5, resets_at="2030-01-01T00:00:00+00:00",
                     source="codex session log (5h window)"),
    ])

    document = quota_refresh.refresh_quotas(db, backends=[agy, codex], now=NOW)

    assert document["samples"] == {"Gemini Models": 2, "codex": 1}
    assert document["written"] == 3
    assert document["errors"] == []
    assert document["reason"] is None
    assert [(row["pool"], row["window"], row["percent_left"]) for row in _samples(db)] == [
        ("Gemini Models", "5h", 42.0),
        ("Gemini Models", "daily", 80.0),
        ("codex", "5h", 57.5),
    ]
    # The samples are dated with the caller's clock, so a test never depends on the day it runs.
    assert {row["read_at"] for row in _samples(db)} == {NOW.isoformat()}


def test_a_backend_with_no_reader_writes_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    claude = FakeBackend("claude", [QuotaReading.no_reader("claude", source="claude")])

    document = quota_refresh.refresh_quotas(db, backends=[claude], now=NOW)

    assert document["written"] == 0
    assert document["samples"] == {}
    assert _samples(db) == []


def test_an_unknown_reading_never_hides_a_sample_still_valid(tmp_path: Path) -> None:
    """A reader that answers no percentage keeps the newest sample of the pool while its window has not reset."""
    db = _db(tmp_path)
    _sample(db, percent_left=42.0, reset_at="2030-01-01T00:00:00+00:00", read_at=NOW - timedelta(minutes=30))
    blind = FakeBackend("agy", [QuotaReading.unknown("Gemini Models", source="agy /usage")])

    document = quota_refresh.refresh_quotas(db, backends=[blind], now=NOW)

    # Nothing is written: an unknown row would hide the number, and the same number again would look just read.
    assert document["written"] == 0
    (kept,) = _samples(db)
    assert (kept["pool"], kept["window"], kept["percent_left"]) == ("Gemini Models", "5h", 42.0)
    assert kept["read_at"] == (NOW - timedelta(minutes=30)).isoformat()


def test_an_unknown_reading_with_no_valid_sample_is_recorded_as_unknown(tmp_path: Path) -> None:
    db = _db(tmp_path)
    blind = FakeBackend("agy", [QuotaReading.unknown("Gemini Models", source="agy /usage")])

    document = quota_refresh.refresh_quotas(db, backends=[blind], now=NOW)

    assert document["written"] == 1
    assert _samples(db)[-1]["percent_left"] is None


def test_an_expired_sample_does_not_stand_in_for_an_unknown_reading(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=42.0, reset_at=(NOW - timedelta(hours=1)).isoformat(), read_at=NOW - timedelta(hours=6))
    blind = FakeBackend("agy", [QuotaReading.unknown("Gemini Models", source="agy /usage")])

    quota_refresh.refresh_quotas(db, backends=[blind], now=NOW)

    assert _samples(db)[-1]["percent_left"] is None


def test_a_reader_that_raises_is_named_and_the_others_still_write(tmp_path: Path) -> None:
    db = _db(tmp_path)
    broken = FakeBackend("codex", error=RuntimeError("no session log"))
    working = FakeBackend("agy", [QuotaReading(pool="Gemini Models", percent_left=42.0, source="agy /usage")])

    document = quota_refresh.refresh_quotas(db, backends=[broken, working], now=NOW)

    assert document["written"] == 1
    assert document["samples"] == {"Gemini Models": 1}
    assert len(document["errors"]) == 1 and "codex" in document["errors"][0]
    assert "no session log" in document["errors"][0]
    assert [row["pool"] for row in _samples(db)] == ["Gemini Models"]


def test_no_installed_backend_is_a_reason_not_a_failure(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = quota_refresh.refresh_quotas(db, now=NOW)

    assert document["reason"] == quota_refresh.NO_INSTALLED_BACKEND
    assert document["written"] == 0
    assert document["errors"] == []


def test_the_installed_backends_come_from_the_latest_snapshot(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _snapshot(db, installed=("agy", "codex"))

    assert quota_refresh.installed_backend_names(db) == ["agy", "codex"]
    assert quota_refresh.installed_backend_names(tmp_path / "missing.db") == []


def test_a_reader_that_hangs_is_abandoned_at_the_deadline(tmp_path: Path) -> None:
    db = _db(tmp_path)
    gate = threading.Event()
    hanging = FakeBackend("agy", [QuotaReading(pool="Gemini Models", percent_left=42.0, source="agy /usage")],
                          gate=gate)
    try:
        document = quota_refresh.refresh_quotas(db, backends=[hanging], timeout_seconds=0.05, now=NOW)
    finally:
        gate.set()

    assert document["written"] == 0
    assert document["errors"] and "timed out" in document["errors"][0]
    assert _samples(db) == []


# --- the document ----------------------------------------------------------------------------------------------------

def test_a_reading_older_than_two_refresh_intervals_is_stale(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=42.0, reset_at="2030-01-01T00:00:00+00:00",
            read_at=NOW - timedelta(seconds=quota_refresh.STALE_AFTER_SECONDS + 60))

    window = _window(_build(db))

    assert window["stale"] is True
    assert window["expired"] is False
    assert window["percent_left"] == 42.0


def test_a_reading_inside_two_refresh_intervals_is_not_stale(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=42.0, reset_at="2030-01-01T00:00:00+00:00",
            read_at=NOW - timedelta(seconds=quota_refresh.STALE_AFTER_SECONDS - 60))

    window = _window(_build(db))

    assert window["stale"] is False
    assert window["read_at"] is not None


def test_a_reading_no_engine_refresh_produced_is_stale(tmp_path: Path) -> None:
    """A snapshot reading with no sample has no age at all: no refresh could have produced it."""
    db = _db(tmp_path)
    _snapshot(db, readings=[("agy", QuotaReading(pool="Gemini Models", window="5h", percent_left=61.0,
                                                 resets_at="2030-01-01T00:00:00+00:00", source="agy /usage"))])
    # The snapshot's readings are samples too, so drop them: this is the upgraded-database case.
    with connect(db) as conn:
        conn.execute("DELETE FROM quota_samples")
        conn.commit()

    window = _window(_build(db))

    assert window["read_at"] is None
    assert window["stale"] is True
    assert window["percent_left"] == 61.0


def test_a_window_whose_reset_passed_reports_no_percentage_and_the_reason_code(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=40.0, reset_at=(NOW - timedelta(hours=1)).isoformat(), read_at=NOW - timedelta(hours=2))

    window = _window(_build(db))

    assert window["expired"] is True
    assert window["percent_left"] is None
    # The old value is kept apart: it belongs to the window that ended.
    assert window["percent_left_before_reset"] == 40.0
    assert window["forecast"]["status"] == "unknown"
    assert window["forecast"]["reason"] == usage.REASON_ALREADY_RESET
    assert window["forecast"]["reason_code"] == "already_reset"
    # The reserve is not enforced on a percentage that no longer means anything.
    assert window["reserve"]["state"] == "off"


def test_a_window_whose_reset_is_ahead_keeps_its_percentage(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=40.0, reset_at=(NOW + timedelta(hours=1)).isoformat(), read_at=NOW - timedelta(hours=2))

    window = _window(_build(db))

    assert window["expired"] is False
    assert window["percent_left"] == 40.0
    assert window["percent_left_before_reset"] is None


@pytest.mark.parametrize("reason, code", sorted(usage.REASON_CODES.items()))
def test_every_reason_carries_its_stable_code(reason: str, code: str) -> None:
    forecast = usage._unknown(reason)

    assert forecast["reason"] == reason
    assert forecast["reason_code"] == code


def test_a_known_forecast_carries_no_reason_code(tmp_path: Path) -> None:
    db = _db(tmp_path)
    reset = (NOW + timedelta(hours=3)).isoformat()
    _sample(db, percent_left=90.0, reset_at=reset, read_at=NOW - timedelta(hours=2))
    _sample(db, percent_left=70.0, reset_at=reset, read_at=NOW - timedelta(hours=1))

    forecast = _window(_build(db))["forecast"]

    assert forecast["status"] == "known"
    assert forecast["reason"] is None
    assert forecast["reason_code"] is None


def test_the_document_matches_the_mcp_output_schema(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _sample(db, percent_left=42.0, reset_at="2030-01-01T00:00:00+00:00", read_at=NOW - timedelta(hours=1))
    _sample(db, pool="codex", percent_left=40.0, reset_at=(NOW - timedelta(hours=1)).isoformat(),
            read_at=NOW - timedelta(hours=2), source="codex session log")
    tool = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_usage")

    validate_strict_schema(_build(db), tool["outputSchema"], "output(agimaestro_usage)")


# --- the route -------------------------------------------------------------------------------------------------------

def _start(home: Path, db: Path) -> api.EngineApi:
    """The real server, in a thread, on port 0, with the token the Engine would have created."""
    api.ensure_token(home)
    return api.start_server(home=home, db_path=db, clock=lambda: NOW)


def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    token: str | None = None,
    cookie: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": f"127.0.0.1:{server.port}"}
        if token is not None:
            sent["Authorization"] = f"Bearer {token}"
        if cookie is not None:
            sent["Cookie"] = cookie
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, raw
    finally:
        connection.close()


def _origin(server: api.EngineApi) -> str:
    return f"http://127.0.0.1:{server.port}"


def _sign_in(server: api.EngineApi) -> str:
    """Set the GUI password on the first call and return the `Cookie` header of the new session."""
    status, headers, raw = _request(
        server,
        "POST",
        "/ui/api/password",
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(password_payload(server.home, PASSWORD)).encode("utf-8"),
    )
    assert status == 200, raw
    return headers["set-cookie"].split(";", 1)[0]


@pytest.fixture()
def server(tmp_path: Path) -> Any:
    """A real listener on a throw-away database whose snapshot names `agy` as installed."""
    db = _db(tmp_path)
    _snapshot(db, installed=("agy",))
    running = _start(tmp_path, db)
    try:
        yield running
    finally:
        running.stop()


def _fake_backend(monkeypatch: pytest.MonkeyPatch, backend: FakeBackend) -> None:
    """Make the registry answer the fake backend, so no real CLI is ever built."""
    from agi_maestro.backends import registry

    monkeypatch.setattr(registry, "backend_by_name", lambda name, config=None: backend)


def test_the_route_needs_a_gui_session(server: api.EngineApi, tmp_path: Path) -> None:
    status, _headers, _raw = _request(server, "POST", "/ui/api/usage/quota-refresh",
                                      headers={"Origin": _origin(server), "X-AGI-Maestro": "1"}, body=b"{}")
    assert status == 401

    # The bearer token never reaches a `/ui/api` route.
    status, _headers, _raw = _request(
        server, "POST", "/ui/api/usage/quota-refresh", token=api.read_token(tmp_path),
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"}, body=b"{}",
    )
    assert status == 401


def test_the_route_needs_the_same_origin_and_the_custom_header(server: api.EngineApi) -> None:
    cookie = _sign_in(server)
    path = "/ui/api/usage/quota-refresh"

    assert _request(server, "POST", path, cookie=cookie, body=b"{}")[0] == 403
    assert _request(server, "POST", path, cookie=cookie, headers={"X-AGI-Maestro": "1"}, body=b"{}")[0] == 403
    assert _request(server, "POST", path, cookie=cookie, headers={"Origin": _origin(server)}, body=b"{}")[0] == 403
    assert _request(
        server, "POST", path, cookie=cookie,
        headers={"Origin": "http://evil.example", "X-AGI-Maestro": "1"}, body=b"{}",
    )[0] == 403


def test_the_route_writes_the_samples_and_answers_the_count_per_pool(
    server: api.EngineApi, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend("agy", [
        QuotaReading(pool="Gemini Models", window="5h", percent_left=42.0, resets_at="2030-01-01T00:00:00+00:00",
                     source="agy /usage"),
        QuotaReading(pool="Gemini Models", window="daily", percent_left=80.0, resets_at="2030-01-02T00:00:00+00:00",
                     source="agy /usage"),
    ])
    _fake_backend(monkeypatch, backend)
    cookie = _sign_in(server)

    status, _headers, raw = _request(
        server, "POST", "/ui/api/usage/quota-refresh", cookie=cookie,
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"}, body=b"{}",
    )

    assert status == 200
    body = json.loads(raw.decode("utf-8"))
    assert body["samples"] == {"Gemini Models": 2}
    assert body["written"] == 2
    assert body["cached"] is False
    assert body["errors"] == []
    assert backend.calls == 1
    assert [(row["pool"], row["window"]) for row in _samples(tmp_path / "database" / "agi-maestro.db")] == [
        ("Gemini Models", "5h"),
        ("Gemini Models", "daily"),
    ]


def test_a_second_call_within_a_minute_answers_the_cached_result(
    server: api.EngineApi, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = FakeBackend("agy", [QuotaReading(pool="Gemini Models", percent_left=42.0, source="agy /usage")])
    _fake_backend(monkeypatch, backend)
    cookie = _sign_in(server)
    headers = {"Origin": _origin(server), "X-AGI-Maestro": "1"}

    first = json.loads(_request(server, "POST", "/ui/api/usage/quota-refresh", cookie=cookie, headers=headers,
                                body=b"{}")[2].decode("utf-8"))
    second = json.loads(_request(server, "POST", "/ui/api/usage/quota-refresh", cookie=cookie, headers=headers,
                                 body=b"{}")[2].decode("utf-8"))

    assert first["cached"] is False and second["cached"] is True
    assert second["samples"] == first["samples"]
    # One read, one sample: a double click never writes two rows of one instant.
    assert backend.calls == 1
    assert len(_samples(tmp_path / "database" / "agi-maestro.db")) == 1


def test_a_quota_refresh_drops_the_cached_alerts_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """engine-a-2: a quota alert is built from the samples the refresh writes, so the bell must not keep its own copy.

    The document is cached for thirty seconds inside the API object; a refresh that wrote samples drops it, and the
    next read is a rebuild. Without that, the bell showed the pool percentages of before the refresh for up to half a
    minute.
    """
    from agi_maestro import alerts

    db = _db(tmp_path)
    _snapshot(db, installed=("agy",))
    api.ensure_token(tmp_path)
    # An injected autostart entry: the alerts document reads one, and no test starts a platform tool.
    running = api.start_server(
        home=tmp_path, db_path=db, clock=lambda: NOW,
        autostart=lambda home: {"platform": "linux", "supported": True, "installed": True, "enabled": True},
    )
    builds: list[int] = []
    real_collect = alerts.collect

    def counting_collect(*args: Any, **kwargs: Any) -> dict[str, Any]:
        builds.append(1)
        return real_collect(*args, **kwargs)

    monkeypatch.setattr(alerts, "collect", counting_collect)
    _fake_backend(monkeypatch, FakeBackend("agy", [
        QuotaReading(pool="Gemini Models", percent_left=42.0, source="agy /usage"),
    ]))
    try:
        cookie = _sign_in(running)
        running.alerts_document()
        running.alerts_document()
        assert len(builds) == 1  # the second read is the cached copy

        status, _headers, _raw = _request(
            running, "POST", "/ui/api/usage/quota-refresh", cookie=cookie,
            headers={"Origin": _origin(running), "X-AGI-Maestro": "1"}, body=b"{}",
        )

        assert status == 200
        running.alerts_document()
        assert len(builds) == 2  # rebuilt from the samples the refresh wrote
    finally:
        running.stop()


def test_the_route_is_not_under_api_v1(server: api.EngineApi, tmp_path: Path) -> None:
    status, _headers, _raw = _request(
        server, "POST", "/api/v1/usage/quota-refresh", token=api.read_token(tmp_path), body=b"{}"
    )

    assert status == 404


# --- the CLI ---------------------------------------------------------------------------------------------------------

def test_the_cli_refresh_flag_re_reads_the_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    calls: list[Any] = []

    def fake_refresh(db_path: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(db_path)
        return {"at": NOW.isoformat(), "samples": {"Gemini Models": 2}, "written": 2, "backends": [], "errors": [],
                "reason": None}

    monkeypatch.setattr(quota_refresh, "refresh_quotas", fake_refresh)
    monkeypatch.setattr(sys, "argv", ["cli.py", "usage", "--refresh"])

    cli.main()

    out = capsys.readouterr().out
    assert calls == [db]
    assert "Quota re-read: 2 sample(s) written." in out
    assert "Quota" in out


def test_the_cli_without_the_flag_never_reads_the_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    calls: list[Any] = []
    monkeypatch.setattr(quota_refresh, "refresh_quotas", lambda *a, **k: calls.append(a) or {})
    monkeypatch.setattr(sys, "argv", ["cli.py", "usage"])

    cli.main()

    assert calls == []
    assert "Quota re-read" not in capsys.readouterr().out


def test_the_usage_parser_has_the_refresh_flag() -> None:
    """`agimaestro usage --refresh` is a real flag, and the MCP tool stays read-only."""
    parser = cli.build_parser()
    args = parser.parse_args(["usage", "--refresh"])
    assert args.refresh is True
    assert parser.parse_args(["usage"]).refresh is False
    tool = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_usage")
    assert "refresh" not in tool["inputSchema"]["properties"]
    assert "never runs a backend CLI" in tool["description"]
