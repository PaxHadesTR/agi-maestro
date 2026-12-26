"""ADR 0015 §3, step 3a: the audit as an Engine job, with per-pass persistence and resume.

Every test here uses a throw-away database and repository under ``tmp_path`` (the suite's ``AGI_MAESTRO_HOME``
isolation) and the shared dispatch fakes, so no agent CLI runs and no model is called. The Engine itself is never
started: ``ensure_engine`` is faked, and the job child is called in this process.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli, paths  # noqa: E402
from agi_maestro.audit_launcher import (  # noqa: E402
    DAILY_CHAT_AUDIT_LIMIT,
    LAUNCH_EVENT,
    _lock_path,
    lost_process_projects,
    recover_lost_audit_processes,
)
from agi_maestro.backends.base import AttestationLevel, DispatchStatus  # noqa: E402
from agi_maestro.db import (  # noqa: E402
    SCHEMA_VERSION,
    connect,
    initialize,
    recover_stale_runs,
    schema_version,
)
from agi_maestro.engine import audit as engine_audit  # noqa: E402
from agi_maestro.engine import child, jobs, runner  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    PromptBackend,
    install_dispatcher,
    make_result,
    vibe_backend,
)
from test_model_router_phase2 import _seed_db  # noqa: E402
from test_structured_delivery import FINDING  # noqa: E402

PRIMARY_VIBE = "vibe:deepseek-v4-flash-max"     # vibe, family deepseek, line deepseek-v4-flash-max
AGY_STANDARD = "agy:gemini-4-hydrogen-high"     # agy, family gemini, line gemini-4-hydrogen
GLM_VERIFIER = "vibe:glm-5-3"                   # vibe, family glm, line glm-5-3

# A v2 table whose STANDARD tier starts with a Vibe model, and a snapshot that offers every model it names.
V2_TABLE = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": [PRIMARY_VIBE, AGY_STANDARD],
    "CRITICAL": ["agy:gemini-4-argon-medium", GLM_VERIFIER],
    "CATASTROPHIC": ["agy:gemini-4-argon-high", GLM_VERIFIER],
}
SNAPSHOT_MODELS = [
    (PRIMARY_VIBE, "deepseek", "deepseek-v4-flash-max"),
    (AGY_STANDARD, "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-argon-medium", "gemini", "gemini-4-argon"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    (GLM_VERIFIER, "glm", "glm-5-3"),
]

# A second candidate from the other pass: the same file and symbol, a different defect class, so the merge keeps both.
FINDING_B = {
    **FINDING,
    "finding_id": "F-SD-2",
    "fingerprint": "fp-sd-2",
    "title": "Charge swallows the provider error",
    "check_id": "BUG-ERRORS",
    "subcategory": "ERROR_HANDLING",
    "line_start": 2,
    "line_end": 3,
    "evidence": "    if amount < 0:",
}

VIBE_KWARGS: dict[str, Any] = {
    "read_only_search": False,
    "attestation": AttestationLevel.CLI_STREAM,
    "native_schema_output": False,
}


class _Interrupted(BaseException):
    """The process died: not an ``Exception``, so nothing in the pipeline turns it into a pass error."""


# --- fixtures and helpers -------------------------------------------------------------------------------------------

def _cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project with a git repository and a completed run, wired to the CLI's module globals."""
    db_path, _repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    return db_path


def _pass_rows(db_path: Path) -> list[tuple[str, str, str | None]]:
    """``(pass_name, status, model)`` of every saved pass, in the order they were written."""
    with connect(db_path) as conn:
        return [
            (str(row["pass_name"]), str(row["status"]), row["model"])
            for row in conn.execute(
                "SELECT pass_name, status, model FROM audit_primary_passes ORDER BY rowid"
            )
        ]


def _events(db_path: Path, kind: str) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [
            json.loads(row[0] or "{}")
            for row in conn.execute(
                "SELECT details FROM audit_events WHERE event_type=? ORDER BY event_id", (kind,)
            )
        ]


def _one(db_path: Path, sql: str, *args: Any) -> Any:
    with connect(db_path) as conn:
        return conn.execute(sql, args).fetchone()


def _new_run_id(db_path: Path) -> str:
    """The run the dispatch created (the seeded RUN-OLD is not it)."""
    row = _one(db_path, "SELECT run_id FROM audit_runs WHERE run_id != 'RUN-OLD' ORDER BY rowid DESC LIMIT 1")
    assert row is not None
    return str(row["run_id"])


def _second_attempt(db_path: Path, job_id: str) -> dict[str, Any]:
    """Put the job at attempt 2, as a requeue after a crash would."""
    jobs.fail(db_path, job_id, "the child died", retry=True)
    claimed = jobs.claim(db_path, "owner-1", now=jobs.utcnow() + timedelta(minutes=5), lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job_id and claimed["attempts"] == 2
    return claimed


def _claimed_audit_job(db_path: Path, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    job = jobs.enqueue(db_path, engine_audit.AUDIT_KIND, project_key="p2",
                       payload=payload if payload is not None else {"project_key": "p2", "trigger": "mcp"})
    claimed = jobs.claim(db_path, "owner-1", lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job["job_id"]
    return claimed


def _preflight_run(db_path: Path, run_id: str, *, job_id: str) -> None:
    """A run the job left in PREFLIGHT: the process died while the profile's tools ran."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, engine_job_id)
               VALUES(?, 'p2', 'PREFLIGHT', 'abc', 'clean', ?)""",
            (run_id, job_id),
        )
        conn.commit()


class _FakeWorker:
    """A verification worker that submits one verdict and finalizes it, without a model call."""

    def __init__(self, db_path: Path, *, run_id: str | None = None,
                 finalize: dict[str, Any] | None = None) -> None:
        self.db_path = db_path
        self.run_id = run_id
        self.finalize = finalize if finalize is not None else {"status": "FINALIZED"}
        self.last_submitted_job: dict[str, Any] = {}
        self.calls = 0

    def _run_id(self) -> str:
        """The run the pipeline is working on: the newest one, unless the test named it."""
        if self.run_id:
            return self.run_id
        row = _one(self.db_path, "SELECT run_id FROM audit_runs ORDER BY rowid DESC LIMIT 1")
        return str(row["run_id"]) if row else ""

    def process_one_job(self) -> dict[str, Any] | None:
        self.calls += 1
        if self.calls > 1:
            return None
        job = {
            "audit_run_id": self._run_id(),
            "status": "SUBMITTED",
            "structured_submission": "SUBMITTED",
            "finalize": self.finalize,
        }
        self.last_submitted_job = job
        return job


def _install_worker(monkeypatch: pytest.MonkeyPatch, worker: _FakeWorker) -> None:
    monkeypatch.setattr(cli, "VerificationWorker", lambda *args, **kwargs: worker)


# --- migration 26 ----------------------------------------------------------------------------------------------------

def test_migration_26_adds_the_primary_passes_table_and_the_job_column(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    assert SCHEMA_VERSION >= 26
    with connect(db) as conn:
        conn.execute("DROP TABLE audit_primary_passes")
        conn.execute("PRAGMA user_version = 25")
        conn.commit()
    assert schema_version(db) == 25

    out = initialize(db, backup=False)

    assert [migration["version"] for migration in out["applied"]] == list(range(26, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        info = [dict(row) for row in conn.execute("PRAGMA table_info(audit_primary_passes)")]
        run_columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_runs)")}
        job_columns = {row["name"] for row in conn.execute("PRAGMA table_info(engine_jobs)")}
    # Migration 54 added the attestation and the conversation of the pass on top of migration 26's columns.
    assert {row["name"] for row in info} == {
        "run_id", "pass_name", "status", "model", "candidates_json", "error", "finished_at",
        "attestation_status", "conversation_id",
    }
    assert [row["name"] for row in sorted(info, key=lambda row: row["pk"]) if row["pk"]] == ["run_id", "pass_name"]
    assert "engine_job_id" in run_columns
    assert "supersedes_json" in run_columns
    assert "wake_count" in job_columns


def test_migration_26_is_idempotent(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)

    out = initialize(db, backup=False)

    assert out["applied"] == []
    assert schema_version(db) == SCHEMA_VERSION


def test_the_pass_status_check_refuses_an_unknown_status(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p', 'P', '/repo', 'ag')")
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('R', 'p', 'PREFLIGHT')")
        conn.commit()

    with pytest.raises(sqlite3.IntegrityError):
        with connect(db) as conn:
            conn.execute("INSERT INTO audit_primary_passes(run_id, pass_name, status) "
                         "VALUES('R', 'single', 'BOGUS')")


# --- saving each pass ------------------------------------------------------------------------------------------------

def test_each_primary_pass_writes_its_row_as_it_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    vibe = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING_B]}, session_id="conv-pass-2"),
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    out = cli.dispatch("p2", backends={"vibe": vibe})

    assert out is not None and out["candidate_count"] == 2, out
    rows = _pass_rows(db_path)
    # The passes run in parallel: their rows are written in the order they finish.
    assert sorted(row[0] for row in rows) == ["reliability", "security"]
    assert {row[1] for row in rows} == {"FINISHED"}
    assert {row[2] for row in rows} == {PRIMARY_VIBE}
    stored = _one(db_path, "SELECT candidates_json FROM audit_primary_passes WHERE pass_name='security'")
    assert [item["finding_id"] for item in json.loads(stored[0])] == [FINDING["finding_id"]]


def test_a_failed_pass_writes_a_failed_row_with_its_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    vibe = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                status=DispatchStatus.AUTH_REQUIRED, error_message="not signed in"),
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    out = cli.dispatch("p2", backends={"vibe": vibe})

    assert out is not None and out["candidate_count"] == 1, out
    rows = {row[0]: row for row in _pass_rows(db_path)}
    assert rows["security"][1] == "FINISHED"
    assert rows["reliability"][1] == "FAILED"
    error = _one(db_path, "SELECT error FROM audit_primary_passes WHERE pass_name='reliability'")[0]
    assert "not signed in" in str(error)


def test_a_single_pass_run_saves_one_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     payload={"findings": [FINDING]})])
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    cli.dispatch("p2", backends={"vibe": vibe})

    assert _pass_rows(db_path) == [("single", "FINISHED", PRIMARY_VIBE)]


def test_dispatch_skips_when_the_active_run_index_refuses_the_insert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     payload={"findings": [FINDING]})])
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    def race(repo: Path, **kwargs: Any) -> None:
        # A foreground `audit-now` creates its run between this dispatch's active-run check and its insert.
        with connect(db_path) as conn:
            conn.execute("INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
                         "VALUES('R-RACE', 'p2', 'PREFLIGHT', 'abc', 'clean')")
            conn.commit()

    monkeypatch.setattr(cli, "check_disk_space", race)

    out = cli.dispatch("p2", backends={"vibe": vibe})

    assert out["status"] == "SKIPPED" and out["reason"] == "ACTIVE_RUN", out
    assert out["run_id"] == "R-RACE"
    assert vibe.requests == []  # no pass ran
    assert _one(db_path, "SELECT COUNT(*) FROM audit_runs WHERE run_id != 'RUN-OLD'")[0] == 1


# --- resuming --------------------------------------------------------------------------------------------------------

def test_a_dispatch_interrupted_after_one_pass_resumes_only_the_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")

    def die(request: Any) -> Any:
        raise _Interrupted("the process died during the second pass")

    dying = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": die,
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": dying}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    with pytest.raises(_Interrupted):
        cli.dispatch("p2", backends={"vibe": dying})

    run_id = _new_run_id(db_path)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", run_id)[0] == "PRIMARY_AUDIT_RUNNING"
    assert [row[0] for row in _pass_rows(db_path)] == ["security"]

    resumed = PromptBackend("vibe", {
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING_B]}, session_id="conv-pass-2"),
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": resumed}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    out = cli.dispatch("p2", resume_run_id=run_id, backends={"vibe": resumed})

    assert out is not None and out["run_id"] == run_id, out
    assert out["candidate_count"] == 2  # the reused pass and the new one, published together
    assert len(resumed.requests) == 1
    assert "PASS 2/2" in resumed.requests[0].prompt
    assert "PASS 1/2" not in resumed.requests[0].prompt
    assert [row[0] for row in _pass_rows(db_path)] == ["security", "reliability"]
    events = _events(db_path, "AUDIT_RESUMED")
    assert len(events) == 1
    assert events[0]["reused_passes"] == ["security"]
    assert events[0]["dispatched_passes"] == ["reliability"]
    # The preflight is not written again: one AUDIT_PREFLIGHT for the run, from the first attempt.
    assert len(_events(db_path, "AUDIT_PREFLIGHT")) == 1


def test_resuming_a_run_that_is_not_running_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)

    with pytest.raises(RuntimeError, match="nothing to resume"):
        cli.dispatch("p2", resume_run_id="RUN-OLD")


def test_resuming_an_unknown_run_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli_env(tmp_path, monkeypatch)

    with pytest.raises(RuntimeError, match="not found"):
        cli.dispatch("p2", resume_run_id="RUN-NOPE")


def test_a_resume_on_another_code_state_closes_the_run_and_starts_a_fresh_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")

    def die(request: Any) -> Any:
        raise _Interrupted("the process died during the second pass")

    dying = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": die,
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": dying}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    with pytest.raises(_Interrupted):
        cli.dispatch("p2", backends={"vibe": dying})
    run_id = _new_run_id(db_path)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", run_id)[0] == "PRIMARY_AUDIT_RUNNING"

    # The code moves on while the run is interrupted: the saved pass describes another state.
    (tmp_path / "repo" / "src" / "payment.py").write_text(
        "def charge(amount: int):\n    return True\n", encoding="utf-8"
    )
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "1")  # the fresh run is a normal single-pass run
    fresh = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                      payload={"findings": [FINDING]})])
    install_dispatcher(db_path, monkeypatch, backends={"vibe": fresh}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    out = cli.dispatch("p2", resume_run_id=run_id, backends={"vibe": fresh})

    assert out is not None and out["run_id"] != run_id, out
    row = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id=?", run_id)
    assert row["status"] == "FAILED" and row["error"] == "REPO_CHANGED_BEFORE_RESUME"
    events = _events(db_path, "REPO_CHANGED_BEFORE_RESUME")
    assert len(events) == 1 and events[0]["reason"] == "REPO_CHANGED_BEFORE_RESUME"
    assert events[0]["working_tree_hash"] != events[0]["current_working_tree_hash"]
    # The fresh run audits the current code: two runs besides the seeded one, and the new one is the current state.
    assert _one(db_path, "SELECT COUNT(*) FROM audit_runs WHERE run_id != 'RUN-OLD'")[0] == 2
    assert _new_run_id(db_path) == out["run_id"]
    old_hash = _one(db_path, "SELECT working_tree_hash FROM audit_runs WHERE run_id=?", run_id)[0]
    new_hash = _one(db_path, "SELECT working_tree_hash FROM audit_runs WHERE run_id=?", out["run_id"])[0]
    assert new_hash != old_hash


def test_a_resumed_run_that_fails_restores_the_report_it_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    with connect(db_path) as conn:  # the report the manual audit replaces
        conn.execute("UPDATE audit_runs SET status='READY_FOR_REVIEW' WHERE run_id='RUN-OLD'")
        conn.commit()

    def die(request: Any) -> Any:
        raise _Interrupted("the process died during the pass")

    dying = vibe_backend([die])
    install_dispatcher(db_path, monkeypatch, backends={"vibe": dying}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    with pytest.raises(_Interrupted):
        cli.dispatch("p2", supersede_run_id="RUN-OLD", backends={"vibe": dying})
    run_id = _new_run_id(db_path)
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='RUN-OLD'")[0] == "ARCHIVED"
    stored = _one(db_path, "SELECT supersedes_json FROM audit_runs WHERE run_id=?", run_id)[0]
    assert json.loads(str(stored))["run_id"] == "RUN-OLD"

    failing = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                        status=DispatchStatus.AUTH_REQUIRED, error_message="not signed in")])
    install_dispatcher(db_path, monkeypatch, backends={"vibe": failing}, table=V2_TABLE, models=SNAPSHOT_MODELS)

    with pytest.raises(RuntimeError, match="not signed in"):
        cli.dispatch("p2", resume_run_id=run_id, backends={"vibe": failing})

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", run_id)[0] == "FAILED"
    restored = _one(db_path, "SELECT status, error, finished_at FROM audit_runs WHERE run_id='RUN-OLD'")
    assert restored["status"] == "READY_FOR_REVIEW"
    assert restored["error"] is None and restored["finished_at"] is None
    assert len(_events(db_path, "AUDIT_RUN_SUPERSEDE_REVERTED")) == 1


# --- the `audit` job kind --------------------------------------------------------------------------------------------

def test_the_audit_kind_is_registered() -> None:
    from agi_maestro.engine import kinds

    handler = kinds.get(engine_audit.AUDIT_KIND)
    assert handler is not None and handler.run is engine_audit.audit_handler


def test_the_audit_handler_runs_a_fresh_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     payload={"findings": [FINDING]})])
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    job = _claimed_audit_job(db_path)
    _install_worker(monkeypatch, _FakeWorker(db_path))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "SUCCEEDED", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.SUCCEEDED
    assert row["step"] == "replan"
    assert json.loads(str(row["result_json"]))["status"] == "FINALIZED"
    run_id = _new_run_id(db_path)
    assert _one(db_path, "SELECT engine_job_id FROM audit_runs WHERE run_id=?", run_id)[0] == job["job_id"]
    assert [row[0] for row in _pass_rows(db_path)] == ["single"]


def test_a_second_attempt_resumes_the_primary_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    job = _claimed_audit_job(db_path)

    def die(request: Any) -> Any:
        raise _Interrupted("the process died during the second pass")

    dying = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": die,
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": dying}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    with pytest.raises(_Interrupted):
        cli.dispatch("p2", engine_job_id=job["job_id"], backends={"vibe": dying})
    run_id = _new_run_id(db_path)

    _second_attempt(db_path, job["job_id"])
    resumed = PromptBackend("vibe", {
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING_B]}, session_id="conv-pass-2"),
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": resumed}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    _install_worker(monkeypatch, _FakeWorker(db_path, run_id=run_id))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=2)

    assert result["status"] == "SUCCEEDED", result
    assert len(resumed.requests) == 1 and "PASS 2/2" in resumed.requests[0].prompt
    assert _one(db_path, "SELECT COUNT(*) FROM audit_runs WHERE run_id != 'RUN-OLD'")[0] == 1
    assert _new_run_id(db_path) == run_id  # the same run, not a new one
    assert [row[0] for row in _pass_rows(db_path)] == ["security", "reliability"]
    assert len(_events(db_path, "AUDIT_RESUMED")) == 1


def test_a_second_attempt_closes_the_run_it_left_in_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _preflight_run(db_path, "R-PRE", job_id=job["job_id"])
    _second_attempt(db_path, job["job_id"])
    vibe = vibe_backend([make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                     payload={"findings": [FINDING]})])
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    _install_worker(monkeypatch, _FakeWorker(db_path))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=2)

    assert result["status"] == "SUCCEEDED", result
    row = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-PRE'")
    assert row["status"] == "FAILED" and row["error"] == "INTERRUPTED_IN_PREFLIGHT"
    events = _events(db_path, "INTERRUPTED_IN_PREFLIGHT")
    assert len(events) == 1 and events[0]["engine_job_id"] == job["job_id"]
    # The fresh run started: the closed PREFLIGHT run did not block it as the project's active run.
    assert _one(db_path, "SELECT COUNT(*) FROM audit_runs WHERE run_id != 'RUN-OLD'")[0] == 2
    fresh_run_id = _new_run_id(db_path)
    assert _one(db_path, "SELECT engine_job_id FROM audit_runs WHERE run_id=?", fresh_run_id)[0] == job["job_id"]


def test_a_second_attempt_resumes_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _parked_verification(db_path, "R-VER", project_key="p2", next_attempt_at=None, status="QUEUED")
    _second_attempt(db_path, job["job_id"])
    worker = _FakeWorker(db_path, run_id="R-VER")
    _install_worker(monkeypatch, worker)

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=2)

    assert result["status"] == "SUCCEEDED", result
    assert worker.calls == 1
    # No new run: the pipeline resumed the run that was waiting for its verification.
    assert _one(db_path, "SELECT COUNT(*) FROM audit_runs")[0] == 2  # RUN-OLD and R-VER
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["step"] == "replan"
    assert json.loads(str(row["result_json"]))["status"] == "FINALIZED"


def test_a_partial_audit_job_succeeds_and_its_result_names_the_failed_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pass that failed while another finished is published, and the job's result says the audit is partial.

    The finished work is not thrown away and the job is not parked: the coverage is visible in the job's
    ``partial_passes``, so a reader of the result never mistakes a partial audit for a complete one (ADR 0015 §3).
    """
    db_path = _cli_env(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    job = _claimed_audit_job(db_path)
    vibe = PromptBackend("vibe", {
        "PASS 1/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                payload={"findings": [FINDING]}, session_id="conv-pass-1"),
        "PASS 2/2": make_result(PRIMARY_VIBE, family="deepseek", line="deepseek-v4-flash-max",
                                status=DispatchStatus.SCHEMA_INVALID,
                                error_message="the answer was not valid JSON"),
    }, **VIBE_KWARGS)
    install_dispatcher(db_path, monkeypatch, backends={"vibe": vibe}, table=V2_TABLE, models=SNAPSHOT_MODELS)
    _install_worker(monkeypatch, _FakeWorker(db_path))

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "SUCCEEDED", result
    row = jobs.get_job(db_path, job["job_id"])
    stored = json.loads(str(row["result_json"]))
    assert [one["pass"] for one in stored["partial_passes"]] == ["reliability"], stored
    assert stored["partial_passes"][0]["reason"]
    assert stored["status"] == "FINALIZED"
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id=?", _new_run_id(db_path))[0] != "FAILED"


def test_a_quota_park_ends_the_job_waiting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    retry_at = "2030-01-01T00:00:00+00:00"
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "p2", "result": "VERIFICATION_WAITING_PROVIDER_QUOTA", "retry_at": retry_at,
    })

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.WAITING
    assert row["not_before"] == jobs.stamp(retry_at)
    assert "quota" in str(row["error"])


def test_a_primary_quota_park_uses_the_providers_retry_after(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "p2", "result": "PRIMARY_WAITING_PROVIDER_QUOTA",
        "primary": {"status": "FAILED", "error": "PROVIDER_QUOTA_EXHAUSTED: rate limited",
                    "retry_after_seconds": 120},
    })

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.WAITING
    not_before = jobs.parse_timestamp(row["not_before"])
    assert not_before is not None
    assert 100 <= (not_before - jobs.utcnow()).total_seconds() <= 130


def test_max_quota_parks_reads_the_engine_setting() -> None:
    assert engine_audit.DEFAULT_MAX_QUOTA_PARKS == 8
    assert engine_audit.max_quota_parks({}) == 8
    assert engine_audit.max_quota_parks({"engine": {"max_quota_parks": 2}}) == 2
    assert engine_audit.max_quota_parks({"engine": {"max_quota_parks": 0}}) == 1
    assert engine_audit.max_quota_parks({"engine": {"max_quota_parks": 500}}) == 100
    assert engine_audit.max_quota_parks({"engine": {"max_quota_parks": "nonsense"}}) == 8


def test_a_quota_park_after_the_cap_needs_attention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    with connect(db_path) as conn:  # the job already parked `max_quota_parks` times
        conn.execute("UPDATE engine_jobs SET wake_count=? WHERE job_id=?",
                     (engine_audit.DEFAULT_MAX_QUOTA_PARKS, job["job_id"]))
        conn.commit()
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "p2", "result": "PRIMARY_WAITING_PROVIDER_QUOTA",
        "primary": {"status": "FAILED", "error": "PROVIDER_QUOTA_EXHAUSTED: rate limited"},
    })

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "NEEDS_ATTENTION", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.NEEDS_ATTENTION
    assert "quota" in str(row["error"])
    assert json.loads(str(row["result_json"]))["command"] == f"agimaestro jobs show {job['job_id']}"


def test_the_quota_park_cap_comes_from_the_config_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    config = tmp_path / "config.toml"
    config.write_text("[engine]\nmax_quota_parks = 2\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    job = _claimed_audit_job(db_path)
    with connect(db_path) as conn:  # two parks: the configured cap, not the default
        conn.execute("UPDATE engine_jobs SET wake_count=2 WHERE job_id=?", (job["job_id"],))
        conn.commit()
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "p2", "result": "VERIFICATION_WAITING_PROVIDER_QUOTA",
        "retry_at": "2030-01-01T00:00:00+00:00",
    })

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "NEEDS_ATTENTION", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.NEEDS_ATTENTION


def test_a_quota_park_below_the_cap_still_parks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    with connect(db_path) as conn:  # one park short of the default cap
        conn.execute("UPDATE engine_jobs SET wake_count=? WHERE job_id=?",
                     (engine_audit.DEFAULT_MAX_QUOTA_PARKS - 1, job["job_id"]))
        conn.commit()
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "p2", "result": "PRIMARY_WAITING_PROVIDER_QUOTA",
        "primary": {"status": "FAILED", "error": "PROVIDER_QUOTA_EXHAUSTED: rate limited"},
    })

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "WAITING", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.WAITING


def test_a_job_the_schedule_enqueued_runs_the_schedules_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The trigger decides the gate (ADR 0015 §4): a schedule's occurrence is scheduled, `run-now` is the user."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path, payload={"project_key": "p2", "trigger": "schedule"})
    seen: list[dict[str, Any]] = []

    def fake(project_key: str, **kwargs: Any) -> dict[str, Any]:
        seen.append(kwargs)
        return {"project_key": project_key, "result": "SKIPPED_NO_CHANGES", "run_id": "RUN-OLD"}

    monkeypatch.setattr(cli, "scheduled_audit", fake)

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "SUCCEEDED", result
    assert seen and seen[0]["scheduled"] is True
    # `manual` keeps its own meaning inside the pipeline: an Engine audit replaces a report nobody acted on and is not
    # held back by the bounded retry limit, whichever trigger enqueued it.
    assert seen[0]["manual"] is True


def test_an_audit_asked_for_now_is_not_a_scheduled_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`schedule run-now`, the chat, the GUI and the terminal are the user asking now: no scheduled gate."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path, payload={"project_key": "p2", "trigger": "manual"})
    seen: list[dict[str, Any]] = []

    def fake(project_key: str, **kwargs: Any) -> dict[str, Any]:
        seen.append(kwargs)
        return {"project_key": project_key, "result": "SKIPPED_NO_CHANGES", "run_id": "RUN-OLD"}

    monkeypatch.setattr(cli, "scheduled_audit", fake)

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "SUCCEEDED", result
    assert seen and seen[0]["scheduled"] is False


def test_no_changes_ends_the_job_succeeded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "p2", "result": "SKIPPED_NO_CHANGES", "run_id": "RUN-OLD", "hint": "nothing changed",
    })

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "SUCCEEDED", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.SUCCEEDED
    stored = json.loads(str(row["result_json"]))
    assert stored["status"] == "SKIPPED_NO_CHANGES" and stored["run_id"] == "RUN-OLD"


def test_a_pipeline_failure_ends_the_job_failed_without_a_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    monkeypatch.setattr(cli, "scheduled_audit", lambda *args, **kwargs: {
        "project_key": "p2", "result": "PRIMARY_FAILED",
        "primary": {"status": "FAILED", "error": "RuntimeError: the repository moved"},
    })

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "FAILED", result
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None
    assert row["state"] == jobs.FAILED
    assert row["attempts"] == 1  # no retry: the job is finished
    assert "the repository moved" in str(row["error"])


def test_an_audit_job_without_a_project_key_fails_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = jobs.enqueue(db_path, engine_audit.AUDIT_KIND, payload={"trigger": "mcp"})
    jobs.claim(db_path, "owner-1", lease_seconds=600)

    result = child.run_job(db_path, job["job_id"], owner="owner-1", attempt=1)

    assert result["status"] == "FAILED"
    row = jobs.get_job(db_path, job["job_id"])
    assert row is not None and row["state"] == jobs.FAILED
    assert "project_key" in str(row["error"])


# --- exempting Engine-owned runs -------------------------------------------------------------------------------------

def _engine_run(db_path: Path, run_id: str, *, job_id: str | None, age_hours: float = 2) -> None:
    """A run left in PRIMARY_AUDIT_RUNNING, ``age_hours`` old, owned by ``job_id`` when one is given."""
    started = (datetime.now(timezone.utc) - timedelta(hours=age_hours)).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash,
                                      started_at, heartbeat_at, engine_job_id)
               VALUES(?, 'p2', 'PRIMARY_AUDIT_RUNNING', 'abc', 'clean', ?, ?, ?)""",
            (run_id, started, started, job_id),
        )
        conn.commit()


def _dead_lock(app_home: Path, project_key: str = "p2") -> Path:
    lock = _lock_path(app_home, project_key)
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(json.dumps({"pid": 999999999, "process_start": 12345}), encoding="utf-8")
    return lock


def test_recover_stale_runs_leaves_an_engine_owned_run_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])

    out = recover_stale_runs(db_path, project_key="p2")

    assert "R-ENG" not in out["recovered_audit_runs"]
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ENG'")[0] == "PRIMARY_AUDIT_RUNNING"


def test_recover_stale_runs_still_recovers_a_run_without_a_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    _engine_run(db_path, "R-PLAIN", job_id=None)

    out = recover_stale_runs(db_path, project_key="p2")

    assert out["recovered_audit_runs"] == ["R-PLAIN"]
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-PLAIN'")[0] == "STALE"


def test_recover_stale_runs_recovers_a_run_whose_job_has_finished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    jobs.fail(db_path, job["job_id"], "boom", retry=False)
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])

    out = recover_stale_runs(db_path, project_key="p2")

    assert out["recovered_audit_runs"] == ["R-ENG"]


def test_the_engine_recovery_pass_closes_a_run_no_job_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Engine's own pass runs `recover_stale_runs`, so a run abandoned outside its leases is closed there.

    ADR 0015 §2 and ADR 0016 §0: the pass runs on the Engine's existing recovery cadence, without `force`, so a run
    inside its project's idle timeout is left alone and only the abandoned one is closed.
    """
    db_path = _cli_env(tmp_path, monkeypatch)
    _engine_run(db_path, "R-ABANDONED", job_id=None)
    clock = runner._utcnow  # the Engine's own wall clock
    log = runner.EngineLog(tmp_path, clock)

    runner._recover(db_path, "engine-new", clock, log, {}, home=tmp_path)

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ABANDONED'")[0] == "STALE"
    assert "AUDIT_RUN_STALE" in log.path().read_text(encoding="utf-8")


def test_the_engine_recovery_pass_leaves_a_fresh_run_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run inside its project's idle timeout is not stale: the pass runs without `force` (ADR 0016 §0)."""
    db_path = _cli_env(tmp_path, monkeypatch)
    _engine_run(db_path, "R-FRESH", job_id=None, age_hours=0)
    clock = runner._utcnow  # the Engine's own wall clock
    log = runner.EngineLog(tmp_path, clock)
    log.write("ENGINE_STARTED")

    runner._recover(db_path, "engine-new", clock, log, {}, home=tmp_path)

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-FRESH'")[0] == "PRIMARY_AUDIT_RUNNING"
    assert "AUDIT_RUN_STALE" not in log.path().read_text(encoding="utf-8")


def test_the_engine_recovery_pass_leaves_an_engine_owned_run_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Engine-owned exemption stays: a run whose job the Engine still holds is never marked STALE by the pass."""
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])
    clock = runner._utcnow  # the Engine's own wall clock
    log = runner.EngineLog(tmp_path, clock)
    log.write("ENGINE_STARTED")

    runner._recover(db_path, "engine-new", clock, log, {}, home=tmp_path)

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ENG'")[0] == "PRIMARY_AUDIT_RUNNING"
    assert "AUDIT_RUN_STALE" not in log.path().read_text(encoding="utf-8")


def test_recover_lost_audit_processes_leaves_an_engine_owned_run_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])
    lock = _dead_lock(tmp_path)

    assert recover_lost_audit_processes(db_path, tmp_path, project_key="p2") == []

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ENG'")[0] == "PRIMARY_AUDIT_RUNNING"
    assert _one(db_path, "SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_PROCESS_LOST'")[0] == 0
    assert lock.exists()  # the lock is not released for a run the Engine still owns


def test_recover_lost_audit_processes_still_recovers_a_run_without_a_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    _engine_run(db_path, "R-PLAIN", job_id=None)
    _dead_lock(tmp_path)

    assert recover_lost_audit_processes(db_path, tmp_path, project_key="p2") == ["R-PLAIN"]

    row = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-PLAIN'")
    assert row["status"] == "FAILED" and row["error"] == "AUDIT_PROCESS_LOST"
    assert _one(db_path, "SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_PROCESS_LOST'")[0] == 1


@pytest.mark.parametrize("finish", ["FAILED", "CANCELLED", "SUCCEEDED"])
def test_recover_lost_audit_processes_recovers_a_run_whose_job_finished_without_a_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, finish: str
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    if finish == "FAILED":
        jobs.fail(db_path, job["job_id"], "boom", retry=False)
    elif finish == "CANCELLED":
        jobs.request_cancel(db_path, job["job_id"], force=True)
    else:
        jobs.complete(db_path, job["job_id"], {"ok": True})
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])

    # No lock file at all: the finished job is the evidence, and nothing holds the run.
    assert recover_lost_audit_processes(db_path, tmp_path, project_key="p2") == ["R-ENG"]

    row = _one(db_path, "SELECT status, error FROM audit_runs WHERE run_id='R-ENG'")
    assert row["status"] == "FAILED" and row["error"] == "AUDIT_PROCESS_LOST"
    events = _events(db_path, "AUDIT_PROCESS_LOST")
    assert len(events) == 1 and events[0]["job_state"] == finish


def test_recover_lost_audit_processes_recovers_a_run_whose_job_row_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    _engine_run(db_path, "R-GONE", job_id="JOB-DELETED")

    assert recover_lost_audit_processes(db_path, tmp_path, project_key="p2") == ["R-GONE"]

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-GONE'")[0] == "FAILED"
    events = _events(db_path, "AUDIT_PROCESS_LOST")
    assert len(events) == 1 and events[0]["job_state"] is None


def test_recover_lost_audit_processes_leaves_a_run_whose_job_needs_attention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    jobs.needs_attention(db_path, job["job_id"], "the budget is exhausted", "agimaestro jobs show x")
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])

    assert recover_lost_audit_processes(db_path, tmp_path, project_key="p2") == []

    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ENG'")[0] == "PRIMARY_AUDIT_RUNNING"
    assert _one(db_path, "SELECT COUNT(*) FROM audit_events WHERE event_type='AUDIT_PROCESS_LOST'")[0] == 0


def test_engine_owned_runs_holds_a_run_whose_job_needs_attention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro.db import engine_owned_runs

    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])
    jobs.needs_attention(db_path, job["job_id"], "the budget is exhausted", "agimaestro jobs show x")

    # The same held-state set as `lost_process_projects`: a job waiting for the user still holds its run.
    assert engine_owned_runs(db_path, ["R-ENG"]) == {"R-ENG"}
    out = recover_stale_runs(db_path, project_key="p2")
    assert "R-ENG" not in out["recovered_audit_runs"]
    assert _one(db_path, "SELECT status FROM audit_runs WHERE run_id='R-ENG'")[0] == "PRIMARY_AUDIT_RUNNING"


def test_lost_process_projects_reports_an_engine_owned_run_from_its_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    job = _claimed_audit_job(db_path)
    _engine_run(db_path, "R-ENG", job_id=job["job_id"])
    _dead_lock(tmp_path)

    assert lost_process_projects(db_path, tmp_path, project_key="p2") == set()

    jobs.fail(db_path, job["job_id"], "boom", retry=False)

    assert lost_process_projects(db_path, tmp_path, project_key="p2") == {"p2"}


def test_lost_process_projects_still_reads_the_lock_of_a_run_without_a_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    _engine_run(db_path, "R-PLAIN", job_id=None)
    _dead_lock(tmp_path)

    assert lost_process_projects(db_path, tmp_path, project_key="p2") == {"p2"}


# --- MCP agimaestro_audit_now ----------------------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture()
def mcp_env(tmp_path: Path) -> dict[str, Any]:
    """An MCP dispatcher over a throw-away project, with a fake `ensure_engine` that records its calls."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "T")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    db = tmp_path / "database" / "auditor.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p', 'P', ?, 'ag')", (str(repo),))
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)
    ensured: list[dict[str, Any]] = []

    def fake_ensure(home: Path, **kwargs: Any) -> dict[str, Any]:
        ensured.append({"home": home, **kwargs})
        return {"pid": os.getpid(), "started": True}

    dispatcher.engine_ensure = fake_ensure
    return {"d": dispatcher, "db": db, "repo": repo, "home": tmp_path, "ensured": ensured}


def _call(env: dict[str, Any], **args: Any) -> dict[str, Any]:
    return env["d"].call_tool("agimaestro_audit_now", {"project_key": "p", **args})


def _run(env: dict[str, Any], run_id: str, status: str, *, current_code: bool = True) -> None:
    from agi_maestro.verification import compute_clean_working_tree_hash

    head = _git(env["repo"], "rev-parse", "HEAD") if current_code else "0" * 40
    with connect(env["db"]) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
                     "VALUES(?, 'p', ?, ?, ?)", (run_id, status, head, compute_clean_working_tree_hash(env["repo"])))
        conn.commit()


def _parked_verification(
    db_path: Path, run_id: str, *, project_key: str = "p", next_attempt_at: str | None,
    status: str = "RETRYABLE_FAILURE",
) -> None:
    """A run waiting for second-pass verification, with one queued job that can still make progress."""
    with connect(db_path) as conn:
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash) "
                     "VALUES(?, ?, 'VERIFICATION_PENDING', 'abc', 'clean')", (run_id, project_key))
        conn.execute("INSERT INTO audit_verification_runs(verification_run_id, audit_run_id, project_key, "
                     "snapshot_id, base_commit_sha, status, idempotency_key) "
                     "VALUES('V1', ?, ?, 'S1', 'abc', 'PENDING', 'iv1')", (run_id, project_key))
        conn.execute(
            """INSERT INTO verification_dispatch_queue(job_id, audit_run_id, verification_run_id, project_key,
                    snapshot_id, idempotency_key, status, attempt_count, max_attempts, next_attempt_at,
                    last_error_code)
               VALUES('J1', ?, 'V1', ?, 'S1', 'k1', ?, 1, 3, ?, 'PROVIDER_QUOTA_EXHAUSTED')""",
            (run_id, project_key, status, next_attempt_at),
        )
        conn.commit()


def _jobs(db_path: Path) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM engine_jobs ORDER BY rowid")]


def test_audit_now_enqueues_one_job_and_starts_the_engine(mcp_env: dict[str, Any]) -> None:
    res = _call(mcp_env)

    assert res["status"] == "STARTED", res
    assert res["job_id"] and res["chat_audits_left_today"] == 2
    assert len(mcp_env["ensured"]) == 1
    assert mcp_env["ensured"][0]["home"] == mcp_env["home"]
    rows = _jobs(mcp_env["db"])
    assert len(rows) == 1
    assert rows[0]["job_id"] == res["job_id"]
    assert rows[0]["kind"] == "audit" and rows[0]["state"] == jobs.QUEUED
    assert rows[0]["dedupe_key"] == "audit:p"
    payload = json.loads(rows[0]["payload_json"])
    assert payload["project_key"] == "p" and payload["trigger"] == "mcp"
    assert payload["force"] is False and payload["replace_pending_report"] is False
    with connect(mcp_env["db"]) as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type=?",
                            (LAUNCH_EVENT,)).fetchone()[0] == 1


def test_a_second_call_answers_already_running(mcp_env: dict[str, Any]) -> None:
    first = _call(mcp_env)

    second = _call(mcp_env)

    assert second["status"] == "ALREADY_RUNNING", second
    assert second["job_id"] == first["job_id"]
    # The deduplicated branch starts the Engine too: the queued job may be waiting for one that never started.
    assert len(mcp_env["ensured"]) == 2
    assert len(_jobs(mcp_env["db"])) == 1


def test_a_deduplicated_enqueue_starts_the_engine_for_a_queued_or_waiting_job(
    mcp_env: dict[str, Any]
) -> None:
    from agi_maestro.audit_launcher import enqueue_audit_job

    ensured: list[Path] = []

    def ensure(home: Path, **kwargs: Any) -> dict[str, Any]:
        ensured.append(home)
        return {"pid": 1, "started": True}

    first = enqueue_audit_job(mcp_env["db"], mcp_env["home"], project_key="p", trigger="cli", ensure=ensure)
    assert first["status"] == "STARTED" and len(ensured) == 1

    queued = enqueue_audit_job(mcp_env["db"], mcp_env["home"], project_key="p", trigger="cli", ensure=ensure)
    assert queued["status"] == "ALREADY_RUNNING" and queued["job_id"] == first["job_id"]
    assert len(ensured) == 2  # a QUEUED job is started again

    with connect(mcp_env["db"]) as conn:  # a parked job is started again too
        conn.execute("UPDATE engine_jobs SET state='WAITING', not_before='2999-01-01T00:00:00+00:00'")
        conn.commit()
    waiting = enqueue_audit_job(mcp_env["db"], mcp_env["home"], project_key="p", trigger="cli", ensure=ensure)
    assert waiting["status"] == "ALREADY_RUNNING" and len(ensured) == 3

    with connect(mcp_env["db"]) as conn:  # a running job needs no start
        conn.execute("UPDATE engine_jobs SET state='RUNNING'")
        conn.commit()
    running = enqueue_audit_job(mcp_env["db"], mcp_env["home"], project_key="p", trigger="cli", ensure=ensure)
    assert running["status"] == "ALREADY_RUNNING" and len(ensured) == 3


def test_a_cli_enqueue_records_the_enqueue_event_not_the_chat_launch(
    mcp_env: dict[str, Any]
) -> None:
    from agi_maestro.audit_launcher import ENQUEUE_EVENT, enqueue_audit_job

    res = enqueue_audit_job(mcp_env["db"], mcp_env["home"], project_key="p", trigger="cli",
                            ensure=lambda home, **kwargs: {"pid": 1, "started": True})

    assert res["status"] == "STARTED"
    with connect(mcp_env["db"]) as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type=?",
                            (LAUNCH_EVENT,)).fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type=?",
                            (ENQUEUE_EVENT,)).fetchone()[0] == 1


def test_a_cli_enqueue_does_not_spend_the_chat_daily_limit(mcp_env: dict[str, Any]) -> None:
    from agi_maestro.audit_launcher import enqueue_audit_job

    for _ in range(DAILY_CHAT_AUDIT_LIMIT + 1):
        enqueue_audit_job(mcp_env["db"], mcp_env["home"], project_key="p", trigger="cli",
                          ensure=lambda home, **kwargs: {"pid": 1, "started": True})
        with connect(mcp_env["db"]) as conn:  # the previous audit finished
            conn.execute("UPDATE engine_jobs SET state='SUCCEEDED'")
            conn.commit()

    # The terminal audits are unlimited: the chat still has its whole daily budget.
    assert _call(mcp_env)["status"] == "STARTED"


def test_the_profile_and_checks_travel_in_the_job_payload(mcp_env: dict[str, Any]) -> None:
    res = _call(mcp_env, profile="quick-pr", checks="+PERF-HOTPATH")

    assert res["status"] == "STARTED" and res["profile"] == "quick-pr"
    payload = json.loads(_jobs(mcp_env["db"])[0]["payload_json"])
    assert payload["profile"] == "quick-pr" and payload["checks"] == "+PERF-HOTPATH"


def test_an_unknown_profile_over_mcp_is_an_error_and_queues_nothing(mcp_env: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="Unknown audit profile"):
        _call(mcp_env, profile="nope")

    assert _jobs(mcp_env["db"]) == [] and mcp_env["ensured"] == []


def test_a_bad_checks_spec_over_mcp_is_an_error_and_queues_nothing(mcp_env: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="no agent source"):
        _call(mcp_env, checks="+BUG-STATIC")

    assert _jobs(mcp_env["db"]) == [] and mcp_env["ensured"] == []


def test_an_unknown_project_is_refused(mcp_env: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="not registered"):
        mcp_env["d"].call_tool("agimaestro_audit_now", {"project_key": "nope"})


def test_a_running_audit_is_reported(mcp_env: dict[str, Any]) -> None:
    _run(mcp_env, "R1", "VERIFICATION_PENDING")

    res = _call(mcp_env)

    assert res["status"] == "ALREADY_RUNNING" and res["run_id"] == "R1"
    assert _jobs(mcp_env["db"]) == []


def test_a_waiting_report_needs_an_explicit_replace(mcp_env: dict[str, Any]) -> None:
    _run(mcp_env, "R1", "READY_FOR_REVIEW")

    assert _call(mcp_env)["status"] == "REPORT_WAITING_FOR_REVIEW"
    assert _jobs(mcp_env["db"]) == []

    res = _call(mcp_env, replace_pending_report=True)

    assert res["status"] == "STARTED" and res["replaces_run_id"] == "R1"
    assert json.loads(_jobs(mcp_env["db"])[0]["payload_json"])["replace_pending_report"] is True


def test_unchanged_code_needs_force(mcp_env: dict[str, Any]) -> None:
    _run(mcp_env, "R1", "COMPLETED")

    assert _call(mcp_env)["status"] == "NO_CHANGES"
    assert _jobs(mcp_env["db"]) == []

    assert _call(mcp_env, force=True)["status"] == "STARTED"
    assert json.loads(_jobs(mcp_env["db"])[0]["payload_json"])["force"] is True


def test_changed_code_starts_without_force(mcp_env: dict[str, Any]) -> None:
    _run(mcp_env, "R1", "COMPLETED", current_code=False)

    assert _call(mcp_env)["status"] == "STARTED"


def _fix_in_progress(db_path: Path, run_id: str) -> None:
    """A fix running on the project, with the approval it was started from."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(approval_id, project_key, run_id, approval_token,
                    approved_finding_ids, base_commit, working_tree_hash, status, expires_at)
               VALUES('APPR-1', 'p', ?, 'tok-1', '[]', 'abc', 'clean', 'AUTHORIZED',
                      '2999-01-01T00:00:00+00:00')""",
            (run_id,),
        )
        conn.execute(
            """INSERT INTO execution_runs(exec_id, project_key, run_id, approval_id, status,
                    base_commit, working_tree_hash)
               VALUES('E1', 'p', ?, 'APPR-1', 'RUNNING', 'abc', 'clean')""",
            (run_id,),
        )
        conn.commit()


def test_a_fix_in_progress_is_reported(mcp_env: dict[str, Any]) -> None:
    _run(mcp_env, "R1", "COMPLETED")
    _fix_in_progress(mcp_env["db"], "R1")

    res = _call(mcp_env)

    assert res["status"] == "FIX_IN_PROGRESS" and "E1" in res["hint"]
    assert _jobs(mcp_env["db"]) == []


def test_a_parked_verification_is_reported_until_due(mcp_env: dict[str, Any]) -> None:
    _parked_verification(mcp_env["db"], "R1", next_attempt_at="2999-01-01T00:00:00+00:00")

    res = _call(mcp_env)

    assert res["status"] == "VERIFICATION_PARKED" and "PROVIDER_QUOTA_EXHAUSTED" in res["hint"]
    assert _jobs(mcp_env["db"]) == []


def test_a_due_parked_verification_starts_the_audit(mcp_env: dict[str, Any]) -> None:
    _parked_verification(mcp_env["db"], "R1", next_attempt_at="2000-01-01T00:00:00+00:00")

    assert _call(mcp_env)["status"] == "STARTED"


def test_the_daily_limit_still_applies(mcp_env: dict[str, Any]) -> None:
    for _ in range(DAILY_CHAT_AUDIT_LIMIT):
        assert _call(mcp_env)["status"] == "STARTED"
        with connect(mcp_env["db"]) as conn:  # the previous audit finished
            conn.execute("UPDATE engine_jobs SET state='SUCCEEDED'")
            conn.commit()

    res = _call(mcp_env)

    assert res["status"] == "DAILY_LIMIT_REACHED" and "audit-now --project p" in res["hint"]
    assert len(mcp_env["ensured"]) == DAILY_CHAT_AUDIT_LIMIT


def test_a_concurrent_call_is_serialized(mcp_env: dict[str, Any]) -> None:
    from agi_maestro.audit_launcher import _LaunchMutex

    with _LaunchMutex(mcp_env["home"] / "locks" / "audit-now-p.mutex") as held:
        assert held
        res = _call(mcp_env)

    assert res["status"] == "ALREADY_RUNNING" and _jobs(mcp_env["db"]) == []
    assert _call(mcp_env)["status"] == "STARTED"  # released afterwards


def test_a_dead_lock_does_not_block_a_new_audit(mcp_env: dict[str, Any]) -> None:
    _run(mcp_env, "R1", "PRIMARY_AUDIT_RUNNING")
    _dead_lock(mcp_env["home"], "p")

    res = _call(mcp_env)

    assert res["status"] == "STARTED"
    row = _one(mcp_env["db"], "SELECT status, error FROM audit_runs WHERE run_id='R1'")
    assert row["status"] == "FAILED" and row["error"] == "AUDIT_PROCESS_LOST"


def test_the_engine_failure_is_reported_in_the_hint(mcp_env: dict[str, Any]) -> None:
    def boom(home: Path, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("the Engine did not start")

    mcp_env["d"].engine_ensure = boom

    res = _call(mcp_env)

    assert res["status"] == "STARTED" and res["job_id"]
    assert "did not start" in res["hint"] and "engine start" in res["hint"]
    assert len(_jobs(mcp_env["db"])) == 1  # the job is queued and waits for the Engine


def test_the_output_schema_carries_the_job_id_and_no_spawn_mode() -> None:
    from agi_maestro.mcp_server import TOOL_DEFINITIONS

    tool = next(t for t in TOOL_DEFINITIONS if t["name"] == "agimaestro_audit_now")
    properties = tool["outputSchema"]["properties"]
    assert "job_id" in properties
    assert "background" not in properties and "warning" not in properties


def test_the_client_instructions_describe_the_job_path() -> None:
    from agi_maestro.prompts import load_client_instructions

    instructions = load_client_instructions()
    assert "`job_id`" in instructions
    assert "Engine job" in instructions
    assert "`breakaway`" not in instructions and "`in-job`" not in instructions


# --- the CLI `audit-now --background` --------------------------------------------------------------------------------

def _cli_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "T")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('svc', 'Svc', ?, 'ag')", (str(repo),))
        conn.commit()
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    return db


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def test_audit_now_background_enqueues_the_job_and_prints_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli_project(tmp_path, monkeypatch)
    ensured: list[Path] = []
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda home, **kwargs: ensured.append(home) or {"pid": 1, "started": True})
    monkeypatch.setattr(sys, "argv", ["cli.py", "audit-now", "--project", "svc", "--background", "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "audit" and payload["state"] == jobs.QUEUED
    assert payload["payload"]["project_key"] == "svc" and payload["payload"]["trigger"] == "cli"
    assert payload["dedupe_key"] == "audit:svc"
    assert ensured == [tmp_path]
    assert len(_jobs(db)) == 1


def test_audit_now_background_prints_the_job_id_without_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli_project(tmp_path, monkeypatch)
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda home, **kwargs: {"pid": 1, "started": True})
    monkeypatch.setattr(sys, "argv", ["cli.py", "audit-now", "--project", "svc", "--background"])

    cli.main()

    printed = capsys.readouterr().out.strip()
    assert printed == _jobs(db)[0]["job_id"]


def test_audit_now_background_says_that_the_engine_did_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The job then sits queued: printing the job id alone read as a running audit."""
    db = _cli_project(tmp_path, monkeypatch)

    def refuse(home: Path, **kwargs: Any) -> Any:
        raise RuntimeError("no interpreter")

    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", refuse)
    monkeypatch.setattr(sys, "argv", ["cli.py", "audit-now", "--project", "svc", "--background"])

    cli.main()

    printed = capsys.readouterr()
    job_id = _jobs(db)[0]["job_id"]
    assert printed.out.strip() == job_id
    assert "Engine did not start" in printed.err and f"agimaestro jobs show {job_id}" in printed.err


def test_audit_now_background_refuses_an_unknown_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import cli_exit

    db = _cli_project(tmp_path, monkeypatch)
    monkeypatch.setattr(sys, "argv", ["cli.py", "audit-now", "--project", "svc", "--background",
                                      "--profile", "nope"])

    with pytest.raises(cli_exit.Usage):
        cli.main()

    assert _jobs(db) == []
