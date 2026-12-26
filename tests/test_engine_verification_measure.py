"""ADR 0015 §3, steps 3b and 3c: the ``verification`` and ``model_measure`` kinds.

The verification tests use a throw-away database and the queue's own rows: the handler runs ``VerificationWorker``
passes, and no model is called (a queue with nothing due never dispatches). The measurement tests use the catalogue
and benchmark fixtures of ``tests/test_model_measurements.py`` and the ``setup`` seams of
``tests/test_model_lanes.py``; nothing probes a model, and ``ensure_engine`` is always faked, so no test starts a
real Engine.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli, model_lanes as ml  # noqa: E402
from agi_maestro import model_benchmarks as mb  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro import paths  # noqa: E402
from agi_maestro.engine import child, jobs  # noqa: E402
from agi_maestro.engine.audit import max_quota_parks  # noqa: E402
from agi_maestro.engine.models import MODEL_MEASURE_KIND  # noqa: E402
from agi_maestro.engine.verification import VERIFICATION_KIND  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from test_model_lanes import _setup_seams  # noqa: E402
from test_model_measurements import MODELS, _measure, db  # noqa: E402,F401  (fixture)

OWNER = "owner-1"
BASE = datetime(2030, 1, 1, 3, 0, tzinfo=timezone.utc)


# --- helpers ---------------------------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    return path


def _insert(conn: Any, table: str, row: dict[str, Any]) -> None:
    """Insert a row, filling every NOT NULL column the caller did not name (the pattern of the other tests)."""
    info = {r[1]: r for r in conn.execute(f"PRAGMA table_info({table})")}
    for name, col in info.items():
        if col[3] and col[4] is None and name not in row and not col[5]:
            row[name] = "x"
    row = {k: v for k, v in row.items() if k in info}
    conn.execute(f"INSERT INTO {table}({','.join(row)}) VALUES({','.join('?' for _ in row)})", tuple(row.values()))


def _queue_row(db_path: Path, *, run_id: str = "R1", **row: Any) -> None:
    """One row of the verification queue, with the project, run and verification run its foreign keys need."""
    with connect(db_path) as conn:
        if conn.execute("SELECT 1 FROM projects WHERE project_key='p'").fetchone() is None:
            conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                         "VALUES('p', 'P', '/repo', 'ag')")
        if conn.execute("SELECT 1 FROM audit_runs WHERE run_id=?", (run_id,)).fetchone() is None:
            conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES(?, 'p', 'VERIFICATION_PENDING')",
                         (run_id,))
        verification_run_id = str(row.get("verification_run_id") or "VR1")
        if conn.execute("SELECT 1 FROM audit_verification_runs WHERE verification_run_id=?",
                        (verification_run_id,)).fetchone() is None:
            conn.execute(
                "INSERT INTO audit_verification_runs(verification_run_id, audit_run_id, project_key, snapshot_id, "
                "base_commit_sha, status, idempotency_key) VALUES(?, ?, 'p', 's', 'abc', 'PENDING', ?)",
                (verification_run_id, run_id, f"idem-{verification_run_id}"),
            )
        _insert(conn, "verification_dispatch_queue", row)
        conn.commit()


def _claim(db_path: Path, job_id: str, *, at: datetime | None = None) -> dict[str, Any]:
    claimed = jobs.claim(db_path, OWNER, now=at or BASE, lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job_id, claimed
    return claimed


def _run(db_path: Path, job_id: str, *, attempt: int) -> dict[str, Any]:
    return child.run_job(db_path, job_id, owner=OWNER, attempt=attempt, sleep=lambda seconds: None)


def _job(db_path: Path, job_id: str) -> dict[str, Any]:
    row = jobs.get_job(db_path, job_id)
    assert row is not None
    return row


# --- the verification kind -------------------------------------------------------------------------------------------

def test_an_empty_queue_succeeds_with_the_counts(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    job = jobs.enqueue(db_path, VERIFICATION_KIND, project_key="p", payload={"project_key": "p"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded" and result["status"] == jobs.SUCCEEDED
    row = _job(db_path, job["job_id"])
    assert row["step"] == "verification"
    document = json.loads(row["result_json"])
    assert document["processed"] == 0 and document["statuses"] == {}
    assert document["project_key"] == "p" and document["run_id"] is None


def test_a_parked_job_parks_the_verification_job_at_next_attempt_at(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    next_at = (datetime.now(timezone.utc) + timedelta(minutes=45)).isoformat()
    _queue_row(db_path, job_id="VQ-1", audit_run_id="R1", verification_run_id="VR1", project_key="p",
               snapshot_id="s", idempotency_key="idem-VQ-1", status="RETRYABLE_FAILURE", attempt_count=1,
               max_attempts=3, next_attempt_at=next_at, last_error_code="PROVIDER_QUOTA_EXHAUSTED")
    job = jobs.enqueue(db_path, VERIFICATION_KIND, project_key="p", payload={"project_key": "p", "run_id": "R1"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "waiting" and result["status"] == jobs.WAITING
    row = _job(db_path, job["job_id"])
    assert row["attempts"] == 1 and row["wake_count"] == 0  # a park is not a crash
    assert jobs.parse_timestamp(row["not_before"]) == jobs.parse_timestamp(next_at)
    assert "parked" in str(row["error"])
    with connect(db_path) as conn:  # the queue is untouched: it stays the authoritative lease store
        stored = conn.execute("SELECT status, attempt_count FROM verification_dispatch_queue").fetchone()
    assert stored["status"] == "RETRYABLE_FAILURE" and stored["attempt_count"] == 1


def test_a_parked_job_of_another_run_does_not_park_this_one(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    next_at = (datetime.now(timezone.utc) + timedelta(minutes=45)).isoformat()
    _queue_row(db_path, run_id="R-OTHER", job_id="VQ-1", audit_run_id="R-OTHER", verification_run_id="VR1",
               project_key="p", snapshot_id="s", idempotency_key="idem-VQ-1", status="RETRYABLE_FAILURE",
               attempt_count=1, max_attempts=3, next_attempt_at=next_at)
    job = jobs.enqueue(db_path, VERIFICATION_KIND, project_key="p", payload={"project_key": "p", "run_id": "R1"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded"


def test_verifier_worker_background_enqueues_the_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                     capsys: pytest.CaptureFixture[str]) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    ensured: list[Any] = []
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda home, **kwargs: ensured.append((home, kwargs)) or {"pid": 1})
    monkeypatch.setattr(sys, "argv", ["cli.py", "verifier-worker", "--background", "--project", "p"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "STARTED" and payload["job_id"].startswith("JOB-")
    assert payload["log_path"].endswith(f"job-{payload['job_id']}.log")
    job = _job(db_path, payload["job_id"])
    assert job["kind"] == VERIFICATION_KIND and job["state"] == jobs.QUEUED
    assert job["dedupe_key"] == "verification:project:p"  # the project is part of the key without a run id
    assert json.loads(job["payload_json"]) == {"project_key": "p", "run_id": None}
    assert ensured and ensured[0][0] == tmp_path


def test_verifier_worker_background_dedupes_on_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1})
    monkeypatch.setattr(sys, "argv", ["cli.py", "verifier-worker", "--background", "--run-id", "R1"])

    cli.main()
    first = json.loads(capsys.readouterr().out)
    cli.main()
    second = json.loads(capsys.readouterr().out)

    assert first["job_id"] == second["job_id"] and second["deduplicated"] is True
    assert _job(db_path, first["job_id"])["dedupe_key"] == "verification:R1"


def test_verifier_worker_in_the_foreground_is_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    seen: list[dict[str, Any]] = []

    class _Worker:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            seen.append(kwargs)

        def run_loop(self, *, once: bool = False, poll_interval_seconds: float = 5.0) -> list[dict[str, Any]]:
            seen.append({"once": once, "poll": poll_interval_seconds})
            return []

    monkeypatch.setattr(cli, "VerificationWorker", _Worker)
    monkeypatch.setattr(sys, "argv", ["cli.py", "verifier-worker", "--once"])

    cli.main()

    assert json.loads(capsys.readouterr().out) == {"processed": []}
    assert seen[0]["audit_run_id"] is None and seen[1] == {"once": True, "poll": 5.0}
    assert jobs.list_jobs(db_path, kind=VERIFICATION_KIND) == []  # nothing was enqueued


# --- the model_measure kind ------------------------------------------------------------------------------------------

def test_setup_enqueues_the_measurement_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_seams(monkeypatch, tmp_path)
    initialize(cli.DB_PATH)
    ensured: list[Any] = []
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda home, **kwargs: ensured.append((home, kwargs)) or {"pid": 1})
    written: list[Any] = []
    monkeypatch.setattr(cli, "write_advisor_table",
                        lambda settings: written.append(settings) or tmp_path / "config" / "config.toml")

    cli.setup_command()

    job = jobs.list_jobs(cli.DB_PATH, kind=MODEL_MEASURE_KIND)[0]
    assert job["state"] == jobs.QUEUED and job["dedupe_key"] == "models:measure"
    assert json.loads(job["payload_json"]) == {"trigger": "setup"}
    assert ensured and ensured[0][0] == tmp_path
    # The advisor is written before the job is queued: the job asks that advisor (ADR 0024 §2).
    assert [settings.backend for settings in written] == ["claude"]


def test_setup_does_not_enqueue_a_second_measurement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_seams(monkeypatch, tmp_path)
    initialize(cli.DB_PATH)
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1})
    monkeypatch.setattr(cli, "write_advisor_table", lambda settings: tmp_path / "config" / "config.toml")

    cli.setup_command()
    cli.setup_command()

    assert len(jobs.list_jobs(cli.DB_PATH, kind=MODEL_MEASURE_KIND)) == 1


def test_the_measurement_plan_keeps_the_suites_that_finished(db: Path) -> None:
    """An interrupted measurement runs only the suite it did not finish (ADR 0015 §3)."""
    _measure(db, "gemini-4-hydrogen-medium", 0.95, 0.90, 18000, skip=("verify:vault",))

    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)

    planned = {item["model"]: item["suites"] for item in plan["todo"]}
    assert planned["gemini-4-hydrogen-medium"] == ["verify:vault"]  # the five finished suites are kept
    assert "gemini-4-hydrogen-high" in planned  # a model that never ran is planned whole
    assert planned["gemini-4-hydrogen-high"] is None


def test_a_fully_measured_model_is_never_planned_again(db: Path) -> None:
    for slug in MODELS:
        _measure(db, slug, 0.95, 0.90, 18000)

    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)

    assert plan["todo"] == []


def test_the_measurement_handler_runs_the_setup_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    # The run leaves a usable model: the handler's own check reads the installation's measurements.
    _measure(db_path, "gemini-4-neon-high", 0.95, 0.90, 18000)
    calls: list[Path] = []

    def fake_setup(*, db_path: Path, progress: Any = None,
                   backends: Any = None) -> dict[str, Any]:
        calls.append(db_path)
        if progress is not None:
            progress("[agy 1/1] gemini-4-neon-high probe ...")
        return {"status": "COMPLETED", "table_health": {"status": "OK"},
                "measurements": {"measured": {"gemini-4-neon-high": {}}, "deferred": [],
                                 "summary": {"gemini-4-neon-high": {"complete": True}}},
                "proposal": {"status": "CREATED"}}

    monkeypatch.setattr(cli, "run_models_setup", fake_setup)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded"
    assert calls == [db_path]
    row = _job(db_path, job["job_id"])
    assert row["step"] == "measure"
    document = json.loads(row["result_json"])
    assert document["status"] == "COMPLETED" and document["measured"] == ["gemini-4-neon-high"]
    assert document["proposal"] == "CREATED"


def test_the_measurement_handler_fails_when_the_sync_fails(tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "run_models_setup",
                        lambda **kwargs: {"status": "ERROR", "error": "the catalogue is unreachable"})
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND)
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "failed"
    row = _job(db_path, job["job_id"])
    assert row["state"] == jobs.QUEUED  # a retry, with the backoff
    assert "catalogue is unreachable" in str(row["error"])


# --- a measurement that measured nothing is not a success (ADR 0015 §3) ----------------------------------------------

def _nothing_measured_document() -> dict[str, Any]:
    """The document of the reported run: every agy line failed its probe with MODEL_SUBSTITUTED, so no model
    reached the gate and no routing table was built."""
    return {
        "status": "COMPLETED",
        "table_health": {"status": "INVALID"},
        "probes": {
            "results": [
                {"backend": "agy", "model_slug": slug, "status": "ATTESTATION_FAILED",
                 "error": f"ATTESTATION_FAILED: MODEL_SUBSTITUTED: observed model line is not the requested "
                          f"'{slug}'"}
                for slug in ("gemini-4-hydrogen-medium", "gemini-4-carbon-medium", "claude-sonnet-5-5-medium",
                             "claude-opus-5-5-medium")
            ],
            "skipped": [{"model": "gemini-4-neon-medium", "reason": "MAX_PROBES_REACHED"}],
        },
        "measurements": {"measured": {}, "deferred": [], "summary": {}},
        "proposal": {"status": "UNRESOLVED"},
    }


def test_the_measurement_handler_parks_when_no_model_passed(tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "run_models_setup", lambda **kwargs: _nothing_measured_document())
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "needs_attention" and result["status"] == jobs.NEEDS_ATTENTION
    row = _job(db_path, job["job_id"])
    assert row["state"] == jobs.NEEDS_ATTENTION
    assert "no model passed the measurement" in str(row["error"])
    assert "every agy line failed with MODEL_SUBSTITUTED" in str(row["error"])
    assert json.loads(row["result_json"])["command"] == f"agimaestro jobs show {job['job_id']}"


def test_the_parked_measurement_reaches_the_alerts_with_its_reason(tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """A ``NEEDS_ATTENTION`` job is a ``job_failed`` alert whose detail is the job's own reason."""
    from agi_maestro import alerts

    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "run_models_setup", lambda **kwargs: _nothing_measured_document())
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])
    _run(db_path, job["job_id"], attempt=claimed["attempts"])

    document = alerts.collect(db_path, tmp_path, {}, now=datetime.now(timezone.utc))

    alert = next(a for a in document["alerts"]
                 if a["code"] == "job_failed" and a["subject"]["id"] == job["job_id"])
    assert alert["severity"] == "error"
    assert "no model passed the measurement" in alert["detail"]
    assert "MODEL_SUBSTITUTED" in alert["params"]["reason"]
    assert alert["remedy"]["command"] == f"agimaestro jobs show {job['job_id']}"


def test_the_measurement_handler_succeeds_when_a_model_passed(tmp_path: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _measure(db_path, "gemini-4-hydrogen-medium", 0.95, 0.90, 18000)
    monkeypatch.setattr(cli, "run_models_setup", lambda **kwargs: {
        "status": "COMPLETED", "table_health": {"status": "OK"},
        "probes": {"results": [{"backend": "agy", "status": "PASSED"}], "skipped": []},
        "measurements": {"measured": {"gemini-4-hydrogen-medium": {"runs": 2, "errors": 0}}, "deferred": [],
                         "summary": {"gemini-4-hydrogen-medium": {"complete": True}}},
        "proposal": {"status": "CREATED"},
    })
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded" and result["status"] == jobs.SUCCEEDED


def test_the_parked_measurement_names_a_gate_failure(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """The reason names the gate when the probes passed but no model completed its gate."""
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "run_models_setup", lambda **kwargs: {
        "status": "COMPLETED", "table_health": {"status": "INVALID"},
        "probes": {"results": [{"backend": "agy", "status": "PASSED"}], "skipped": []},
        "measurements": {"measured": {"gemini-4-hydrogen-medium": {"runs": 2, "errors": 2}}, "deferred": [],
                         "summary": {"gemini-4-hydrogen-medium": {"complete": False}}},
        "proposal": {"status": "UNRESOLVED"},
    })
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "needs_attention"
    row = _job(db_path, job["job_id"])
    assert "the gate did not complete for gemini-4-hydrogen-medium" in str(row["error"])


def test_a_first_setup_without_a_table_names_the_proposals_detail(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    """No ACTIVE model means no probe and no gate: the proposal says why, and "nothing was probed" would hide it."""
    detail = "At least one tier has no candidate: no model is ACTIVE in the latest discovery snapshot."
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "run_models_setup", lambda **kwargs: {
        "status": "COMPLETED", "table_health": {"status": "MISSING"},
        "proposal": {"status": "UNRESOLVED", "detail": detail},
    })
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "needs_attention"
    error = str(_job(db_path, job["job_id"])["error"])
    assert detail in error and "no routing table could be built" in error
    assert "measurement" not in error and "probe" not in error


def test_a_run_with_nothing_to_measure_stays_succeeded(tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """Every model was already measured, so the plan had nothing to do: that is not a run that measured nothing."""
    db_path = _db(tmp_path)
    _measure(db_path, "gemini-4-hydrogen-medium", 0.95, 0.90, 18000)
    monkeypatch.setattr(cli, "run_models_setup", lambda **kwargs: {
        "status": "UNCHANGED", "table_health": {"status": "HEALTHY"},
        "probes": {"results": [], "skipped": [{"model": "gemini-4-hydrogen-medium", "reason": "ALREADY_PROBED"}]},
        "measurements": {"measured": {}, "deferred": [], "summary": {}},
        "proposal": {"status": "NO_CHANGE"},
    })
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded" and result["status"] == jobs.SUCCEEDED


def test_the_reporting_comes_from_the_job(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    log_path = tmp_path / "logs" / "engine" / f"job-{job['job_id']}.log"
    log_path.parent.mkdir(parents=True)
    log_path.write_text("[agy 1/2] gemini-4-neon-high probe ...\n[agy 1/2] gemini-4-neon-high probe PASSED (12s)\n",
                        encoding="utf-8")

    block = ml.setup_progress(db_path, tmp_path)

    assert block["running"] is True and block["job_id"] == job["job_id"]
    assert block["state"] == jobs.QUEUED
    assert block["log_path"] == str(log_path)
    assert block["last_lines"][-1] == "[agy 1/2] gemini-4-neon-high probe PASSED (12s)"
    assert "running" in ml.format_setup_progress(block)
    assert "lock_path" not in block  # the `_models` lock file is gone


def test_a_finished_measurement_is_reported_as_not_running(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND)
    claimed = _claim(db_path, job["job_id"])
    jobs.complete(db_path, job["job_id"], {"status": "COMPLETED"}, expected_attempt=claimed["attempts"])

    block = ml.setup_progress(db_path, tmp_path)

    assert block["running"] is False and block["state"] == jobs.SUCCEEDED
    assert "not running" in ml.format_setup_progress(block)


def test_get_status_reports_the_measurement_from_the_job(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND)

    status = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path).call_tool("agimaestro_get_status", {})

    assert status["models"]["setup"]["running"] is True
    assert status["models"]["setup"]["job_id"] == job["job_id"]


def test_models_overview_reports_the_measurement_from_the_job(tmp_path: Path,
                                                              monkeypatch: pytest.MonkeyPatch,
                                                              capsys: pytest.CaptureFixture[str]) -> None:
    db_path = _db(tmp_path)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "overview", "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["setup"]["running"] is True and payload["setup"]["job_id"] == job["job_id"]


def test_a_manual_measure_answers_busy_while_the_job_runs(tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch,
                                                          capsys: pytest.CaptureFixture[str]) -> None:
    db_path = _db(tmp_path)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(cli, "_models_command", lambda args: pytest.fail("must not measure twice"))
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "measure"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "BUSY" and payload["job_id"] == job["job_id"]


# --- one measurement at a time, again (review finding 2) -------------------------------------------------------------

def test_the_measurement_lock_is_exclusive_and_released(tmp_path: Path) -> None:
    with ml.measure_lock(tmp_path) as first:
        assert first is True
        assert ml.measure_lock_path(tmp_path) == tmp_path / "locks" / "models-measure.lock"
        assert ml.measure_lock_path(tmp_path).exists()
        with ml.measure_lock(tmp_path) as second:
            assert second is False  # another measurement holds it
    with ml.measure_lock(tmp_path) as again:
        assert again is True  # released with the block


def test_a_manual_measure_answers_busy_while_another_measurement_holds_the_lock(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(cli, "_models_command", lambda args: pytest.fail("must not measure twice"))
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "measure"])

    with ml.measure_lock(tmp_path) as held:
        assert held is True
        cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "BUSY" and payload["lock_path"].endswith("models-measure.lock")


def test_the_measurement_job_parks_while_another_measurement_holds_the_lock(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "run_models_setup", lambda **kwargs: pytest.fail("must not measure twice"))
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    with ml.measure_lock(paths.app_home()) as held:
        assert held is True
        result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "waiting" and result["status"] == jobs.WAITING
    row = _job(db_path, job["job_id"])
    assert "BUSY" in str(row["error"]) and row["attempts"] == 1 and row["wake_count"] == 0  # a park is not a crash


def test_the_measurement_job_holds_the_lock_for_its_whole_run(tmp_path: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    _measure(db_path, "gemini-4-hydrogen-medium", 0.95, 0.90, 18000)  # a usable model, so the run succeeds
    seen: list[bool] = []

    def fake_setup(*, db_path: Path, progress: Any = None,
                   backends: Any = None) -> dict[str, Any]:
        with ml.measure_lock(paths.app_home()) as acquired:
            seen.append(acquired)  # the job holds it: a second measurement cannot take it
        return {"status": "COMPLETED", "table_health": {"status": "OK"}, "measurements": {}, "proposal": {}}

    monkeypatch.setattr(cli, "run_models_setup", fake_setup)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND, payload={"trigger": "setup"})
    claimed = _claim(db_path, job["job_id"])

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "succeeded" and seen == [False]
    with ml.measure_lock(paths.app_home()) as free:
        assert free is True  # released when the run ended


# --- a job waiting for the user is not a running measurement (review finding 3) --------------------------------------

def test_a_parked_measurement_does_not_block_a_manual_measure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _db(tmp_path)
    job = jobs.enqueue(db_path, MODEL_MEASURE_KIND)
    claimed = _claim(db_path, job["job_id"])
    jobs.needs_attention(db_path, job["job_id"], "the provider quota is exhausted",
                         f"agimaestro jobs show {job['job_id']}", expected_attempt=claimed["attempts"])
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    ran: list[Any] = []
    monkeypatch.setattr(cli, "_models_command", lambda args: ran.append(args))
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "measure"])

    cli.main()

    assert ran  # the manual command ran: a job waiting for the user is not "running"
    assert _job(db_path, job["job_id"])["state"] == jobs.NEEDS_ATTENTION


# --- the verification parks are bounded (review finding 7) -----------------------------------------------------------

def test_a_verification_job_that_parked_too_often_waits_for_the_user(tmp_path: Path) -> None:
    db_path = _db(tmp_path)
    next_at = (datetime.now(timezone.utc) + timedelta(minutes=45)).isoformat()
    _queue_row(db_path, job_id="VQ-1", audit_run_id="R1", verification_run_id="VR1", project_key="p",
               snapshot_id="s", idempotency_key="idem-VQ-1", status="RETRYABLE_FAILURE", attempt_count=1,
               max_attempts=3, next_attempt_at=next_at, last_error_code="PROVIDER_QUOTA_EXHAUSTED")
    job = jobs.enqueue(db_path, VERIFICATION_KIND, project_key="p", payload={"project_key": "p", "run_id": "R1"})
    claimed = _claim(db_path, job["job_id"])
    with connect(db_path) as conn:  # the job already parked `max_quota_parks` times
        conn.execute("UPDATE engine_jobs SET wake_count=? WHERE job_id=?", (max_quota_parks(), job["job_id"]))
        conn.commit()

    result = _run(db_path, job["job_id"], attempt=claimed["attempts"])

    assert result["outcome"] == "needs_attention" and result["status"] == jobs.NEEDS_ATTENTION
    row = _job(db_path, job["job_id"])
    assert "still parked" in str(row["error"])
    assert json.loads(row["result_json"])["command"] == f"agimaestro jobs show {job['job_id']}"


# --- the background worker's dedupe key names what it drains (review finding 8) --------------------------------------

def test_verifier_worker_background_dedupes_per_project_without_a_run(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch,
                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    db_path = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda home, **kwargs: {"pid": 1})

    monkeypatch.setattr(sys, "argv", ["cli.py", "verifier-worker", "--background", "--project", "proj_a"])
    cli.main()
    first = json.loads(capsys.readouterr().out)
    monkeypatch.setattr(sys, "argv", ["cli.py", "verifier-worker", "--background", "--project", "proj_b"])
    cli.main()
    second = json.loads(capsys.readouterr().out)

    assert first["job_id"] != second["job_id"] and second["deduplicated"] is False
    assert _job(db_path, first["job_id"])["dedupe_key"] == "verification:project:proj_a"
    assert _job(db_path, second["job_id"])["dedupe_key"] == "verification:project:proj_b"
