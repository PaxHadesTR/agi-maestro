"""ADR 0018 §2: the alerts document, its two GUI actions, its route and its MCP tool.

Every test seeds a throw-away database and calls ``alerts.collect`` with a fixed clock and an injected autostart
entry: the real probe runs ``powershell.exe``, ``systemctl`` or ``launchctl``, and no test starts a platform tool.
``conftest.py`` sets ``AGI_MAESTRO_SKIP_TOOLS`` and ``AGI_MAESTRO_SKIP_BACKENDS``, so no tool binary and no agent CLI
runs either; the two tests that need a tool document and a lost process inject those seams. The two slow sources are
cached for five minutes and never block, so the fixture warms the tools probe before a test reads the document; the
cache itself has its own test, which uses its own data directory.

The route tests start the real server in a thread on port 0, against the same database, and call it with
``http.client`` — the pattern of ``tests/test_api_reads_gui.py``. No test starts a real Engine, a real agent CLI, a
browser, Docker or a download.
"""

from __future__ import annotations

import http.client
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import alerts, audit_launcher, paths, tool_runner  # noqa: E402
from agi_maestro.model_registry import current_host_app  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api, runner  # noqa: E402
from agi_maestro.mcp_server import (  # noqa: E402
    PANEL_READ_TOOL_NAMES,
    TOOL_DEFINITIONS,
    AuditorMCPDispatcher,
)
from agi_maestro.upkeep import repairs  # noqa: E402

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
PASSWORD = "mango-tuesday-42"
# The autostart entry a test injects, in the shape `engine status` reports it.
AUTOSTART_PRESENT: dict[str, Any] = {
    "platform": "windows",
    "supported": True,
    "installed": True,
    "enabled": True,
}
AUTOSTART_MISSING: dict[str, Any] = {
    "platform": "windows",
    "supported": True,
    "installed": False,
    "enabled": False,
}
# A token the program's redaction knows (`redaction._SECRET_PREFIX_PATTERNS`): it must never reach a field.
PLANTED_TOKEN = "agm_engine_" + "A" * 43
# The fields every alert carries, and nothing else.
ALERT_FIELDS: frozenset[str] = frozenset(
    {"id", "code", "severity", "subject", "since", "title", "detail", "remedy", "params", "dismissed"}
)
SUBJECT_KINDS: frozenset[str] = frozenset(
    {"job", "run", "project", "pool", "engine", "tool", "advisor", "notification", "provider"}
)


# --- helpers ---------------------------------------------------------------------------------------------------------

def _stamp(value: datetime) -> str:
    """A time in the queue's own format: UTC, ISO 8601, microseconds."""
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _sql(value: datetime) -> str:
    """A time in the format ``CURRENT_TIMESTAMP`` writes: UTC, whole seconds, a space."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _db(tmp_path: Path) -> tuple[Path, Path]:
    """A migrated database with one project, and the repository directory it points at."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True, exist_ok=True)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('alpha', 'Alpha Repo', ?, 'p-1')""",
            (str(repo),),
        )
        conn.commit()
    return db, repo


def _collect(
    db: Path,
    home: Path,
    *,
    config: dict[str, Any] | None = None,
    now: datetime = NOW,
    autostart: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The document, with the clock and the autostart entry injected: no platform tool ever runs."""
    return alerts.collect(
        db,
        home,
        {} if config is None else config,
        now=now,
        autostart=AUTOSTART_PRESENT if autostart is None else autostart,
    )


def _by_code(document: dict[str, Any], code: str) -> list[dict[str, Any]]:
    return [alert for alert in document["alerts"] if alert["code"] == code]


def _one(document: dict[str, Any], code: str) -> dict[str, Any]:
    found = _by_code(document, code)
    assert len(found) == 1, (code, [alert["id"] for alert in document["alerts"]])
    return found[0]


def _codes(document: dict[str, Any]) -> set[str]:
    return {str(alert["code"]) for alert in document["alerts"]}


def _ids(document: dict[str, Any]) -> set[str]:
    return {str(alert["id"]) for alert in document["alerts"]}


def _strings(value: Any) -> list[str]:
    """Every string of a JSON-like document, keys included."""
    out: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            out.append(str(key))
            out.extend(_strings(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_strings(item))
    elif isinstance(value, str):
        out.append(value)
    return out


def _invalid_routing_table(db: Path) -> None:
    """An ACTIVE routing table that no longer validates: it misses the two critical tiers."""
    from agi_maestro.model_registry import current_host_app

    with connect(db) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at,
                                                  decided_at, decided_by)
               VALUES('RT-INVALID', ?, 'ACTIVE', ?, ?, ?, 'tester')""",
            (
                current_host_app(),
                json.dumps(
                    {
                        "ENTRY": ["agy:gemini-4-hydrogen-high"],
                        "STANDARD": ["agy:gemini-4-hydrogen-high"],
                    }
                ),
                _stamp(NOW - timedelta(days=2)),
                _stamp(NOW - timedelta(days=2)),
            ),
        )
        conn.commit()


def _wait_for_slow_sources(home: Path, timeout: float = 5.0) -> None:
    """Wait until the background reads of ``home``'s two slow sources have finished."""
    keys = {("tools", str(home)), ("autostart", str(home))}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with alerts._cache_lock:
            if not keys & alerts._slow_pending:
                return
        time.sleep(0.01)
    raise AssertionError("the slow sources did not finish")


# --- the seeds -------------------------------------------------------------------------------------------------------

def _failed_audit_job(db: Path, repo: Path, *, message: str, job_id: str = "JOB-1") -> None:
    """A FAILED audit job whose verification queue recorded WORKER_EXCEPTION with ``message``."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, engine_job_id)
               VALUES('RUN-1', 'alpha', 'VERIFICATION_FAILED', '1111aaaa', '2222bbbb', ?)""",
            (job_id,),
        )
        conn.execute(
            """INSERT INTO audit_verification_runs(
                   verification_run_id, audit_run_id, project_key, snapshot_id, base_commit_sha, status,
                   idempotency_key)
               VALUES('VR-1', 'RUN-1', 'alpha', 'SNAP-1', '1111aaaa', 'FAILED', 'IK-VR-1')"""
        )
        conn.execute(
            """INSERT INTO verification_dispatch_queue(
                   job_id, verification_run_id, audit_run_id, project_key, snapshot_id, status, idempotency_key,
                   attempt_count, max_attempts, last_error_code, last_error_message, updated_at)
               VALUES('VQ-1', 'VR-1', 'RUN-1', 'alpha', 'SNAP-1', 'FAILED', 'IK-VQ-1', 3, 3,
                      'WORKER_EXCEPTION', ?, ?)""",
            (message, _sql(NOW - timedelta(days=1))),
        )
        conn.execute(
            """INSERT INTO engine_jobs(
                   job_id, kind, project_key, state, error, created_at, updated_at, started_at, finished_at)
               VALUES(?, 'audit', 'alpha', 'FAILED', ?, ?, ?, ?, ?)""",
            (
                job_id,
                message,
                _stamp(NOW - timedelta(days=1, hours=1)),
                _stamp(NOW - timedelta(days=1)),
                _stamp(NOW - timedelta(days=1, hours=1)),
                _stamp(NOW - timedelta(days=1)),
            ),
        )
        conn.commit()


def _waiting_report(db: Path, *, days_ago: float, run_id: str = "RUN-WAIT") -> None:
    """A run that finished ``days_ago`` and still waits for review."""
    finished = NOW - timedelta(days=days_ago)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, started_at, finished_at)
               VALUES(?, 'alpha', 'READY_FOR_REVIEW', ?, ?)""",
            (run_id, _sql(finished - timedelta(hours=1)), _sql(finished)),
        )
        conn.commit()


def _parked_verification(db: Path, *, retry_at: datetime) -> None:
    """A run whose second-pass verification waits for a retry at ``retry_at``.

    It belongs to a second project, ``beta``: one project has at most one active audit run (the
    ``ux_active_audit_per_project`` index), and ``alpha`` already holds the failed one.
    """
    with connect(db) as conn:
        repo = Path(conn.execute("SELECT repo_path FROM projects WHERE project_key='alpha'").fetchone()[0])
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('beta', 'Beta Repo', ?, 'p-2')""",
            (str(repo.parent / "beta-repo"),),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status)
               VALUES('RUN-PARK', 'beta', 'VERIFICATION_PENDING')"""
        )
        conn.execute(
            """INSERT INTO audit_verification_runs(
                   verification_run_id, audit_run_id, project_key, snapshot_id, base_commit_sha, status,
                   idempotency_key)
               VALUES('VR-PARK', 'RUN-PARK', 'beta', 'SNAP-P', '1111aaaa', 'PENDING', 'IK-VR-P')"""
        )
        conn.execute(
            """INSERT INTO verification_dispatch_queue(
                   job_id, verification_run_id, audit_run_id, project_key, snapshot_id, status, idempotency_key,
                   attempt_count, max_attempts, next_attempt_at, last_error_code, last_error_message, updated_at)
               VALUES('VQ-PARK', 'VR-PARK', 'RUN-PARK', 'beta', 'SNAP-P', 'RETRYABLE_FAILURE', 'IK-VQ-P', 1, 3,
                      ?, 'QUOTA_EXHAUSTED', 'the provider quota is exhausted', ?)""",
            (_stamp(retry_at), _sql(NOW - timedelta(hours=1))),
        )
        conn.commit()


def _parked_publication(db: Path) -> None:
    """A run whose report could not be published into the audited repository (ADR 0020 §6).

    The row is the fact the alert reads: the job that owns the publication is named by it, and the job itself is not
    seeded, so the document carries one `job_failed` alert (the failed audit) and one `report_publish_failed`.
    """
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO report_publications(
                   run_id, project_key, status, path, branch, job_id, error, attempts, created_at, updated_at)
               VALUES('RUN-PUB', 'alpha', 'parked', 'Raporlar/agi-maestro', 'agi-maestro-reports',
                      'JOB-PUB-1', 'the push to origin/agi-maestro-reports was rejected 3 times', 1, ?, ?)""",
            (_sql(NOW - timedelta(hours=2)), _sql(NOW - timedelta(hours=2))),
        )
        conn.commit()


def _failed_remote_embedding(db: Path) -> None:
    """A remote embedding provider that failed today (ADR 0021 §5).

    The row is the fact the alert reads: the provider's name, the requests it counted, the failures and the reason it
    gave. The record itself is not configured here, so the alert names the provider and no daily limit.
    """
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO embedding_remote_usage(
                   provider, day, requests, failures, last_error, last_failure_at, updated_at)
               VALUES('work', ?, 3, 1, 'the provider did not embed the texts: HTTP 503', ?, ?)""",
            (
                NOW.strftime("%Y-%m-%d"),
                _sql(NOW - timedelta(hours=1)),
                _sql(NOW - timedelta(hours=1)),
            ),
        )
        conn.commit()


def _quota_samples(db: Path) -> None:
    """One pool whose reader gave no percentage, and one pool under its reserve."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES('claude', NULL, NULL, NULL, ?, 'claude stream')""",
            (_sql(NOW - timedelta(hours=2)),),
        )
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES('Mistral API', 'daily', 5.0, ?, ?, 'vibe /usage')""",
            (_stamp(NOW + timedelta(hours=6)), _sql(NOW - timedelta(hours=2))),
        )
        conn.commit()


def _failed_notification(db: Path) -> None:
    """An outbox row whose desktop channel failed."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, status, severity, event, channels_json, attempts, last_error,
                   created_at)
               VALUES('beta', 'REPORT_READY', ?, 'FAILED', 'info', 'REPORT_READY', ?, 2,
                      'the desktop channel is unavailable', ?)""",
            (
                json.dumps({"title": "The report for alpha is ready for review"}),
                json.dumps(
                    {
                        "desktop": {"state": "failed", "reason": "the desktop channel is unavailable"},
                        "webhook": {"state": "skipped", "reason": "the webhook channel is off"},
                    }
                ),
                _sql(NOW - timedelta(hours=3)),
            ),
        )
        conn.commit()


def _discovery_snapshot(db: Path) -> None:
    """A discovery snapshot that records the agy CLI's version, which the ``attestation_drift`` alert names.

    It carries no ``UNMEASURED`` model row: since ADR 0024 §4 no exam decides a row, so no snapshot the program
    writes holds one, and no alert reports one.
    """
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO discovery_snapshots(taken_at, host_json) VALUES(?, '{}')",
            (_stamp(NOW - timedelta(hours=4)),),
        )
        snapshot_id = int(conn.execute("SELECT MAX(id) FROM discovery_snapshots").fetchone()[0])
        conn.execute(
            """INSERT INTO discovery_backends(snapshot_id, backend, installed, version, logged_in)
               VALUES(?, 'agy', 1, '1.9.0', 1)""",
            (snapshot_id,),
        )
        conn.commit()


def _renamed_quota_pool(db: Path) -> None:
    """A quota reader whose pool names none of the backend's models carries (ADR 0023 §3).

    The models draw from the pool ``agy``'s own family map calls ``claude``, and the CLI reports a group called
    "Claude and GPT models": one name over two families, so no family hint can say which reading it is. Both sides are
    named by the ``quota_pool_unknown`` warning, and the pool the seed already made unreadable stays one pool.
    """
    from agi_maestro import discovery
    from agi_maestro.backends.base import Discovery, ModelInfo, QuotaReading

    discovery.save_snapshot(db, discovery.Snapshot(
        taken_at=_stamp(NOW - timedelta(hours=3)),
        host=discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=1, gpus=[], data_dir="C:/x"),
        discoveries=[Discovery(backend="agy", installed=True, version="1.9.0", logged_in=True)],
        models=[
            ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini",
                      line="gemini-4-neon", effort="high", quota_pool="claude"),
            ModelInfo(ref="agy:claude-opus-5-5", provider_model_id="claude-opus-5-5", family="claude",
                      line="claude-opus-5", effort="high", quota_pool="claude"),
        ],
        quota=[("agy", QuotaReading(pool="Claude and GPT models", percent_left=40.0, source="agy /usage"))],
    ))


def _unreadable_published_index(db: Path) -> None:
    """Two program reads of the published index in a row that found no leaderboard row (ADR 0024 §1).

    The rows are what ``model_evidence.run_program_read`` stores: a layout change at Artificial Analysis, or the site
    being offline, answers ``NO_PUBLISHED_INDEX`` twice.
    """
    with connect(db) as conn:
        for index, hours in enumerate((5, 1)):
            conn.execute(
                "INSERT INTO model_evidence_reports(report_id, backend, researcher_model, catalog_snapshot_id, "
                "target_lines_json, status, scores_json, rejected_json, web_tool_calls, issues_json, "
                "conversation_id, attestation_status, error, created_at) "
                "VALUES(?, 'program', 'program', NULL, ?, 'NO_PUBLISHED_INDEX', '[]', '[]', 0, '[]', NULL, NULL, "
                "NULL, ?)",
                (f"EVIDENCE-UNREADABLE-{index}", json.dumps(["gemini-4-neon", "claude-opus-5"] * 3),
                 _stamp(NOW - timedelta(hours=hours))),
            )
        conn.commit()


def _attestation_drift(db: Path) -> None:
    """A backend that attested a model before and now fails identity attestation on every model.

    The two newest probe rows are the drift: agy answered with another model line for both of its models, which is
    what the CLI's output-format change of 2026-12-20 looked like.
    """
    rows = [
        ("PROBE-OK", "agy", "gemini-4-hydrogen-high", "PASSED", "RUNTIME_ATTESTED", None,
         _stamp(NOW - timedelta(days=2))),
        ("PROBE-SUB-1", "agy", "gemini-4-hydrogen-high", "ERROR", "MODEL_SUBSTITUTED",
         "MODEL_SUBSTITUTED: observed model line 'gemini-4-neon' is not the requested 'gemini-4-hydrogen'",
         _stamp(NOW - timedelta(hours=2))),
        ("PROBE-SUB-2", "agy", "gemini-4-neon-high", "ERROR", "MODEL_SUBSTITUTED",
         "MODEL_SUBSTITUTED: observed model line 'gemini-4-hydrogen' is not the requested 'gemini-4-neon'",
         _stamp(NOW - timedelta(hours=2))),
    ]
    with connect(db) as conn:
        conn.executemany(
            """INSERT INTO model_probe_runs(probe_run_id, backend, model_slug, suite_version, status,
                   attestation_status, error, started_at, finished_at)
               VALUES(?, ?, ?, 'probe_repo_v1', ?, ?, ?, ?, ?)""",
            [(run_id, backend, slug, status, attestation, error, finished, finished)
             for run_id, backend, slug, status, attestation, error, finished in rows],
        )
        conn.commit()


def _cli_update(db: Path) -> None:
    """An agent CLI that updated itself, and the check of its models that answered.

    The row is what the Engine's version check writes (``cli_versions``, ADR 0016 §2): agy went from 1.5.30 to 1.6.1
    and the smoke check of the routing table's models found that they still work.
    """
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO cli_updates(backend, version, checked_at, old_version, new_version, noticed_at,
                   check_status, checked_models, detail)
               VALUES('agy', '1.6.1', ?, '1.5.30', '1.6.1', ?, 'PASSED', 2, 'checked: 2 models still work')""",
            (_stamp(NOW - timedelta(hours=3)), _stamp(NOW - timedelta(hours=3))),
        )
        conn.commit()


def _model_list_change(db: Path) -> None:
    """A backend whose model list moved: the record the model-list check writes (``model_watch``, ADR 0016 §2).

    The removed model was in the ACTIVE routing table and auto-approval is off, so the alert has to say that a
    proposal waits.
    """
    from agi_maestro import model_watch

    model_watch.record_change(
        db,
        "ollama",
        added=["ollama:muse-glimmer-1.5-30b-uncensored-iq2-xxs-rl"],
        removed=["ollama:qwen4-35b-a3b-uncensored-iq3-s"],
        action=model_watch.ACTION_PROPOSAL_WAITING,
        table_version_id="RT-41",
        now=NOW - timedelta(hours=2),
    )


def _backends_change(db: Path) -> None:
    """A CLI installed on a machine whose snapshot predates it: the record the six-hourly check writes.

    The check compares the executables this computer has with the latest snapshot and collects again when they differ
    (``cli_versions.check_backends``, ADR 0024 §1); the record is the row of ``maintenance_markers`` the
    ``backends_changed`` alert reads.
    """
    from agi_maestro import cli_versions

    cli_versions.record_backends_change(
        db,
        {"appeared": ["codex"], "disappeared": [],
         "login_changed": [{"backend": "vibe", "before": True, "after": False}], "plan_changed": []},
        now=NOW - timedelta(hours=4),
    )


def _failed_model_review(db: Path) -> None:
    """The advisor's routing-table review that failed: the row ``model_review.run`` always writes (ADR 0024 §2).
"""
    from agi_maestro import model_review

    model_review._store_review(
        db,
        review_id="MR-ALERT",
        created_at=_stamp(NOW - timedelta(hours=6)),
        status=model_review.FAILED,
        reasons=["model added: vibe:glm-5-3"],
        facts_doc={"models": []},
        state_doc={"refs": []},
        plan_doc=None,
        dropped=[],
        notes="",
        turn_id=None,
        backend_name="claude",
        model_ref="claude:opus",
        error="AUTH_REQUIRED: the claude CLI is not logged in",
    )


def _model_identity_change(db: Path) -> None:
    """A ref whose exact attested model id changed (``model_identity``, ADR 0024 §1)."""
    from agi_maestro import model_identity

    model_identity.record(db, "claude:opus", "claude-opus-5-5", now=NOW - timedelta(hours=3))
    model_identity.record(db, "claude:opus", "claude-opus-5-6", now=NOW - timedelta(hours=1))


def _routing_notice(db: Path) -> None:
    """A model notice that is a problem: a routing proposal waiting for the owner.

    The proposal row is part of the seed: a notice whose version is no longer the one waiting is resolved, so the
    alert is only about a proposal the program can still name.

    ``model_notices.recent_notices`` filters on its own clock (the last 14 days), so the row is dated from the real
    now: the notice is recent whenever the suite runs.
    """
    created = datetime.now(timezone.utc) - timedelta(hours=5)
    with connect(db) as conn:
        # The proposal the notice names still waits for the owner: a notice whose proposal was decided is history
        # (``alerts._routing_notice_resolved``), so the seed stores the PROPOSED row the notice is about.
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at,
                                                  decided_at, decided_by)
               VALUES('RT-9', ?, 'PROPOSED', ?, ?, ?, 'tester')""",
            (
                current_host_app(),
                json.dumps({"ENTRY": ["agy:gemini-4-hydrogen-high"]}),
                _stamp(created),
                _stamp(created),
            ),
        )
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, status, severity, event, channels_json, attempts, created_at)
               VALUES('_models', 'PROPOSAL_WAITING', ?, 'PENDING', 'warning', 'PROPOSAL_WAITING', '{}', 0, ?)""",
            (
                json.dumps({"version_id": "RT-9", "changes": [], "reasons": ["a new model"]}),
                _sql(created),
            ),
        )
        conn.commit()


def _tool_document() -> dict[str, Any]:
    """A `tools status` document with one needed tool missing and one optional tool missing."""
    return {
        "runtime": {"available": False, "command": [], "server_version": "", "translate_paths": False},
        "tools": [
            {
                "name": "semgrep",
                "version": "",
                "pinned_version": "1.90.0",
                "image": "ghcr.io/x/semgrep@sha256:abc",
                "image_present": None,
                "holder": "unknown",
                "holder_name": "agm-tool-semgrep",
                "binary": "semgrep",
                "path_available": False,
                "mode": tool_runner.MODE_NOT_AVAILABLE,
                "reason": "semgrep runs only in its pinned image, which is not present locally",
                "optional": False,
                "container_only": True,
                "approx_size_mb": 120,
                "source_url": "https://example.invalid/semgrep",
                "assets": [],
            },
            {
                "name": "playwright",
                "version": "",
                "pinned_version": "1.50.0",
                "image": "ghcr.io/x/playwright@sha256:def",
                "image_present": None,
                "holder": "unknown",
                "holder_name": "agm-tool-playwright",
                "binary": "playwright",
                "path_available": False,
                "mode": tool_runner.MODE_NOT_AVAILABLE,
                "reason": "the image is not present",
                "optional": True,
                "container_only": True,
                "approx_size_mb": 900,
                "source_url": "https://example.invalid/playwright",
                "assets": [],
            },
        ],
    }


def _waiting_permission_card(db: Path) -> None:
    """A permission card whose turn ended and that the owner has not answered (ADR 0020 §3-§4)."""
    from agi_maestro import advisor_permissions

    request = advisor_permissions.record_request(
        db,
        turn_id="TURN-ALERT",
        session_id="CONV-ALERT",
        tool_name="Bash",
        tool_input={"command": "git push --force"},
        clock=lambda: NOW - timedelta(hours=1),
        locked_reason="rewrites git history that cannot be recovered",
    )
    advisor_permissions.mark_turn_ended(db, "TURN-ALERT", clock=lambda: NOW - timedelta(minutes=30))
    assert request["request_id"]


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A seeded database that produces every code, with the platform seams injected."""
    db, repo = _db(tmp_path)
    message = (
        "PermissionError: [WinError 2] The system cannot find the file specified: "
        f"'{repo / '.git' / 'index.lock'}'"
    )
    _failed_audit_job(db, repo, message=message)
    _waiting_report(db, days_ago=4)
    _parked_verification(db, retry_at=NOW + timedelta(hours=1))
    _waiting_permission_card(db)
    _parked_publication(db)
    _failed_remote_embedding(db)
    _quota_samples(db)
    _failed_notification(db)
    _discovery_snapshot(db)
    _renamed_quota_pool(db)
    _unreadable_published_index(db)
    _attestation_drift(db)
    _cli_update(db)
    _model_list_change(db)
    _backends_change(db)
    _failed_model_review(db)
    _model_identity_change(db)
    _routing_notice(db)
    # The tool layer is switched off by conftest; the seam answers a document with a missing tool instead.
    monkeypatch.setattr(tool_runner, "tools_disabled", lambda: False)
    monkeypatch.setattr(tool_runner, "tools_status", lambda home=None: _tool_document())
    # A lost process is the launcher's own answer; the launcher has its own tests.
    monkeypatch.setattr(audit_launcher, "lost_process_projects", lambda *a, **k: {"alpha"})
    # The autostart probe runs a platform tool: the builder answers the injected entry instead.
    monkeypatch.setattr(runner, "_autostart_status", lambda home: dict(AUTOSTART_PRESENT))
    # The two slow sources are cached for five minutes and never block: warm the tools probe here, so a test reads
    # its answer instead of the empty first document (the cache itself has its own test).
    alerts.collect(db, tmp_path, {}, now=NOW, autostart=AUTOSTART_PRESENT)
    _wait_for_slow_sources(tmp_path)
    # The document's clock is the test's, so nothing depends on the day the suite runs. An explicit `now` still wins.
    original_moment = alerts._moment
    monkeypatch.setattr(
        alerts, "_moment", lambda now=None: original_moment(now) if now is not None else NOW
    )
    return {
        "home": tmp_path,
        "db": db,
        "repo": repo,
        "message": message,
        "config": {"quota": {"reserve": {"Mistral API": {"percent": 20, "for": ["verification"]}}}},
    }


def test_a_quota_pool_the_cli_renamed_names_both_sides(env: dict[str, Any]) -> None:
    """A renamed pool nobody can match is a warning that says the models' name and the reader's (ADR 0023 §3).

    Without it an exhausted window no longer skips the candidates and the small-pool rule measures nothing, both in
    silence. The alert names the two sides, because only the owner (or a program update) can say which is which.
    """
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "quota_pool_unknown")
    assert alert["severity"] == alerts.WARNING
    assert alert["id"] == "quota_pool_unknown:quota-pool-agy"
    assert alert["params"]["declared"] == "claude"
    assert alert["params"]["observed"] == "Claude and GPT models"
    assert "claude" in alert["detail"] and "Claude and GPT models" in alert["detail"]
    assert alert["remedy"]["screen"] == alerts.SCREEN_USAGE
    # A pool the reader spells as the models do is not reported: the seed's Gemini pool is one of those.
    assert "Gemini" not in alert["detail"]


def test_two_unreadable_reads_of_the_published_index_are_a_warning_that_clears_itself(env: dict[str, Any]) -> None:
    """A layout change at the published index is a warning, and the text says the table still works (ADR 0024 §1)."""
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "published_index_unreadable")
    assert alert["severity"] == alerts.WARNING
    assert alert["id"] == "published_index_unreadable:published-index"
    assert alert["params"]["count"] == 2
    assert "real outcomes" in alert["detail"]
    # One read that answers clears it: the newest program read is the one that counts.
    from agi_maestro import model_evidence

    model_evidence._store(env["db"], {
        "report_id": "EVIDENCE-OK", "backend": model_evidence.PROGRAM_BACKEND, "researcher_model": "program",
        "catalog_snapshot_id": None, "target_lines_json": "{}", "status": "COMPLETED", "scores_json": "[]",
        "rejected_json": "[]", "web_tool_calls": 0, "issues_json": "[]", "conversation_id": None,
        "attestation_status": None, "error": None, "created_at": _stamp(NOW),
    })
    after = _collect(env["db"], env["home"], config=env["config"])
    assert "published_index_unreadable" not in _codes(after)


def test_a_failed_review_is_a_warning_that_names_the_reason_and_the_operation_that_runs_it(
    env: dict[str, Any]
) -> None:
    """The review the Engine queued failed, so the owner is told why and offered the operation (ADR 0024 §2).

    The job used to report SUCCEEDED for a review that failed, and nothing in the document read `model_reviews`, so a
    broken advisor configuration retried once a day in total silence. The alert carries the recorded error, its own
    review id (a new review is a new alert) and the `models.review` operation as its remedy.
    """
    document = _collect(env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING)
    found = [alert for alert in document["alerts"] if alert["code"] == "model_review_failed"]
    assert len(found) == 1
    alert = found[0]
    assert alert["severity"] == alerts.WARNING
    assert alert["id"] == "model_review_failed:MR-ALERT"
    assert "failed" in alert["title"].lower()
    assert "AUTH_REQUIRED" in alert["detail"] and "not logged in" in alert["detail"]
    assert alert["params"]["status"] == "FAILED"
    assert alert["params"]["review_id"] == "MR-ALERT"
    assert alert["remedy"]["operation"]["family"] == "models.review"
    # An accepted review clears it: the alert reads the newest row, not a history.
    from agi_maestro import model_review

    model_review._store_review(
        env["db"], review_id="MR-OK", created_at=_stamp(NOW - timedelta(hours=1)),
        status=model_review.ACCEPTED, reasons=["first review"], facts_doc={"models": []},
        state_doc={"refs": []}, plan_doc={"tiers": {}, "leave_out": [], "notes": ""}, dropped=[], notes="",
        turn_id=None, backend_name="claude", model_ref="claude:opus", error=None,
    )
    after = _collect(env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING)
    assert "model_review_failed" not in _codes(after)


# --- the document ----------------------------------------------------------------------------------------------------

def test_every_code_is_produced_by_the_seeded_database(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    # `advisor_missing` and `advisor_panel_unsupported` are exclusive: no advisor is set, or one the panel cannot run.
    without_advisor = _collect(
        env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING
    )
    with_unsupported = _collect(
        env["db"],
        env["home"],
        config={**env["config"], "advisor": {"backend": "vibe", "model": "mistral-large"}},
        autostart=AUTOSTART_MISSING,
    )
    # `routing_missing` and `routing_unhealthy` are exclusive too: a fresh installation has no table, and a table
    # that no longer validates is the error.
    _invalid_routing_table(env["db"])
    with_invalid_table = _collect(
        env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING
    )

    # `pinned_model_unavailable` needs a pin of its own: one that no snapshot can use (ADR 0011 §11). The pin stays
    # in config.toml, so the alert names the reason instead of the pin disappearing.
    with_pins = _collect(
        env["db"],
        env["home"],
        config={**env["config"], "routing": {"pins": {"CRITICAL": ["agy:gemini-4-neon-high"]}}},
        autostart=AUTOSTART_MISSING,
    )
    pinned = [alert for alert in with_pins["alerts"] if alert["code"] == "pinned_model_unavailable"]
    assert [alert["params"]["ref"] for alert in pinned] == ["agy:gemini-4-neon-high"]
    assert pinned[0]["severity"] == alerts.WARNING
    assert pinned[0]["params"]["tier"] == "CRITICAL"
    # A pin is moved on the Models screen, which edits it: the remedy says where, and the command only shows them
    # (mcp-alerts-4).
    assert pinned[0]["remedy"]["screen"] == alerts.SCREEN_MODELS
    assert "Models screen" in pinned[0]["remedy"]["text"]
    assert "move or remove the pin" in pinned[0]["remedy"]["text"]

    # ADR 0025 §1: the three codes the upkeep pass leaves to the owner. A Git repository beside the registered one
    # that nobody registered, a project whose folder is gone, and a data disk under the 2 GB mark. The disk is the
    # repair's own measurement, so the test moves that seam instead of depending on the machine it runs on.
    neighbours = env["home"] / "neighbour"
    (neighbours / ".git").mkdir(parents=True)
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('gamma', 'Gamma Repo', ?, 'p-2')""",
            (str(env["home"] / "gone"),),
        )
        conn.commit()
    monkeypatch.setattr(repairs, "data_disk_free", lambda path: 1024 ** 3)
    with_upkeep = _collect(env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING)
    assert {alert["code"] for alert in with_upkeep["alerts"]} >= {
        "repo_missing", "repositories_unregistered", "disk_low"
    }

    # ADR 0025 §5: an update the origin offers, and one that did not work. The state file is the record both read.
    _update_state(
        env["home"],
        _available_state(
            last_result={
                "status": "ROLLED_BACK",
                "at": _stamp(NOW - timedelta(days=1)),
                "reason": "the new Engine did not answer.",
                "from": {"version": "0.1.0"},
                "to": {"version": "0.2.0", "commit": "bbb2222"},
            },
        ),
    )
    with_update = _collect(env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING)
    assert {"update_available", "update_failed"} <= _codes(with_update)

    codes = (
        _codes(without_advisor)
        | _codes(with_unsupported)
        | _codes(with_invalid_table)
        | _codes(with_pins)
        | _codes(with_upkeep)
        | _codes(with_update)
    )
    assert codes == set(alerts.CODES)
    for document in (without_advisor, with_unsupported, with_invalid_table, with_pins, with_upkeep, with_update):
        assert set(document) == {"alerts", "counts", "generated_at"}
        assert document["generated_at"] == NOW.isoformat()
        assert set(document["counts"]) == {"error", "warning", "info"}
        for alert in document["alerts"]:
            assert set(alert) == ALERT_FIELDS, alert["id"]
            assert alert["subject"]["kind"] in SUBJECT_KINDS, alert["id"]
            assert alert["severity"] in alerts.SEVERITIES, alert["id"]
            assert alert["id"] == f"{alert['code']}:{alert['subject']['id']}", alert["id"]
            assert alert["title"].strip() and "\n" not in alert["title"], alert["id"]
            assert alert["detail"].strip(), alert["id"]
            assert alert["remedy"]["text"].strip(), alert["id"]
            assert alert["dismissed"] is False
            assert isinstance(alert["params"], dict)


def test_the_counts_count_the_alerts_that_are_not_dismissed(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    for severity in alerts.SEVERITIES:
        expected = len(
            [alert for alert in document["alerts"] if alert["severity"] == severity and not alert["dismissed"]]
        )
        assert document["counts"][severity] == expected
    assert document["counts"]["error"] >= 1 and document["counts"]["warning"] >= 1


def test_the_errors_come_first_and_the_newest_of_each_severity_next(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    ranks = [alerts.SEVERITY_ORDER[alert["severity"]] for alert in document["alerts"]]
    assert ranks == sorted(ranks)
    for severity in alerts.SEVERITIES:
        times = [
            alert["since"] for alert in document["alerts"] if alert["severity"] == severity and alert["since"]
        ]
        assert times == sorted(times, reverse=True), severity


def test_a_missing_database_answers_an_empty_document(tmp_path: Path) -> None:
    document = alerts.collect(
        tmp_path / "nothing" / "agi-maestro.db", tmp_path, {}, now=NOW, autostart=AUTOSTART_PRESENT
    )

    # Nothing is read from a database that does not exist, and a read never creates one.
    assert _codes(document) == {"engine_stopped"}
    assert document["counts"] == {"error": 1, "warning": 0, "info": 0}
    assert not (tmp_path / "nothing" / "agi-maestro.db").exists()


# --- 1. job_failed ---------------------------------------------------------------------------------------------------

def test_a_failed_audit_job_carries_its_reason_and_the_verification_error(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "job_failed")
    assert alert["id"] == "job_failed:JOB-1"
    assert alert["severity"] == "error"
    assert alert["subject"] == {"kind": "job", "id": "JOB-1", "label": "audit job JOB-1"}
    assert alert["since"] == (NOW - timedelta(days=1)).isoformat()
    assert "WORKER_EXCEPTION" in alert["detail"]
    assert "FileNotFoundError" in alert["detail"] or "PermissionError" in alert["detail"]
    assert alert["params"]["verification_code"] == "WORKER_EXCEPTION"
    assert alert["params"]["run_id"] == "RUN-1"
    # A crashed verification is requeued, and the command names the run it belongs to.
    assert alert["remedy"]["command"] == (
        "agimaestro recover-verification --project alpha --run-id RUN-1 --action requeue"
    )
    assert alert["remedy"]["screen"] == "/ui/jobs/JOB-1"


def test_a_job_older_than_fourteen_days_is_not_reported(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO engine_jobs(job_id, kind, project_key, state, error, created_at, updated_at, finished_at)
               VALUES('JOB-OLD', 'maintenance', NULL, 'FAILED', 'an old failure', ?, ?, ?)""",
            (
                _stamp(NOW - timedelta(days=30)),
                _stamp(NOW - timedelta(days=30)),
                _stamp(NOW - timedelta(days=30)),
            ),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "job_failed:JOB-OLD" not in _ids(document)


def _finished_job(env: dict[str, Any], job_id: str, kind: str, project: str | None, state: str, hours_ago: float) -> None:
    at = _stamp(NOW - timedelta(hours=hours_ago))
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO engine_jobs(job_id, kind, project_key, state, error, created_at, updated_at, finished_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?)""",
            (job_id, kind, project, state, "it failed" if state == "FAILED" else None, at, at, at),
        )
        conn.commit()


def test_a_failed_job_is_history_once_the_same_work_succeeded_later(env: dict[str, Any]) -> None:
    _finished_job(env, "JOB-BETA", "audit", "beta", "FAILED", 30)
    _finished_job(env, "JOB-EARLIER", "audit", "beta", "SUCCEEDED", 40)
    _finished_job(env, "JOB-OTHER", "audit", "gamma", "SUCCEEDED", 5)
    _finished_job(env, "JOB-SEND", "delivery", "beta", "FAILED", 30)
    _finished_job(env, "JOB-SENT", "delivery", "beta", "SUCCEEDED", 5)

    # An earlier success and another project's success say nothing about this failure.
    assert "job_failed:JOB-BETA" in _ids(_collect(env["db"], env["home"], config=env["config"]))

    _finished_job(env, "JOB-LATER", "audit", "beta", "SUCCEEDED", 2)
    ids = _ids(_collect(env["db"], env["home"], config=env["config"]))
    assert "job_failed:JOB-BETA" not in ids
    # A delivery is one run's own result: another delivery that worked does not clear it.
    assert "job_failed:JOB-SEND" in ids


def test_a_parked_job_names_the_command_it_asks_for(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO engine_jobs(job_id, kind, project_key, state, error, result_json, created_at,
                                       updated_at, finished_at)
               VALUES('JOB-PARK', 'audit', 'beta', 'NEEDS_ATTENTION', 'the budget is exhausted', ?,
                      ?, ?, ?)""",
            (
                json.dumps({"command": "agimaestro jobs resume JOB-PARK"}),
                _stamp(NOW - timedelta(hours=2)),
                _stamp(NOW - timedelta(hours=1)),
                _stamp(NOW - timedelta(hours=1)),
            ),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    alert = next(one for one in _by_code(document, "job_failed") if one["subject"]["id"] == "JOB-PARK")
    assert alert["title"] == "The audit job JOB-PARK stopped and waits for you"
    assert alert["remedy"]["command"] == "agimaestro jobs resume JOB-PARK"


# --- 2. verification_parked ------------------------------------------------------------------------------------------

def test_a_parked_verification_carries_its_retry_time(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "verification_parked")
    assert alert["id"] == "verification_parked:RUN-PARK"
    assert alert["severity"] == "warning"
    assert alert["subject"]["kind"] == "run"
    assert alert["params"]["retry_at"] == _stamp(NOW + timedelta(hours=1))
    assert alert["params"]["reason"] == "QUOTA_EXHAUSTED"
    assert alert["remedy"]["screen"] == "/ui/runs/RUN-PARK"
    assert alert["remedy"]["command"] == "agimaestro audit-now --project beta"


def test_a_queue_row_of_a_finished_run_is_not_reported(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        conn.execute("UPDATE audit_runs SET status='FAILED' WHERE run_id='RUN-PARK'")
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "verification_parked:RUN-PARK" not in _ids(document)


# --- 3. report_waiting -----------------------------------------------------------------------------------------------

def test_a_report_waiting_four_days_is_a_warning(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "report_waiting")
    assert alert["id"] == "report_waiting:RUN-WAIT"
    assert alert["severity"] == "warning"
    assert alert["params"]["days"] == 4.0
    assert alert["params"]["warning_days"] == 3
    assert alert["remedy"]["screen"] == "/ui/runs/RUN-WAIT"
    assert alert["remedy"]["command"] is None
    # The schedule gate replaces a waiting report instead of skipping the project: the detail says so.
    assert "replaces this report" in alert["detail"]


def test_a_report_waiting_one_day_is_information(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        conn.execute("DELETE FROM audit_runs WHERE run_id='RUN-WAIT'")
        conn.commit()
    _waiting_report(env["db"], days_ago=1, run_id="RUN-FRESH")

    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "report_waiting")
    assert alert["id"] == "report_waiting:RUN-FRESH"
    assert alert["severity"] == "info"
    assert alert["params"]["days"] == 1.0


# --- 4. lost_process -------------------------------------------------------------------------------------------------

def test_a_lost_process_names_the_project_and_the_command(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "lost_process")
    assert alert["id"] == "lost_process:alpha"
    assert alert["severity"] == "error"
    assert alert["subject"] == {"kind": "project", "id": "alpha", "label": "Alpha Repo"}
    assert alert["remedy"]["command"] == "agimaestro audit-now --project alpha"
    assert alert["remedy"]["screen"] == "/ui/projects/alpha"


# --- 5. quota_unreadable and quota_low -------------------------------------------------------------------------------

def test_a_pool_that_has_no_reader_is_nothing_to_announce(env: dict[str, Any]) -> None:
    """Every new installation began with "the quota of claude is unknown" and "nothing to fix"."""
    with connect(env["db"]) as conn:
        conn.execute("UPDATE quota_samples SET source='no reader: claude' WHERE pool='claude'")
        conn.commit()
    assert "quota_unreadable:claude" not in _ids(_collect(env["db"], env["home"], config=env["config"]))


def test_an_unreadable_pool_names_its_provider(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "quota_unreadable")
    assert alert["id"] == "quota_unreadable:claude"
    assert alert["severity"] == "info"
    assert alert["subject"] == {"kind": "pool", "id": "claude", "label": "claude"}
    assert alert["params"]["provider"] == "anthropic"
    assert alert["params"]["via"] == "claude"
    assert alert["params"]["reason"] == "the reader reported no percentage"
    assert "anthropic (claude)" in alert["detail"]
    # The detail says what the program does instead of reserving a pool it cannot read.
    assert "per-job budget caps" in alert["detail"]
    assert "parks the job" in alert["detail"]
    assert alert["remedy"]["screen"] == "/ui/usage"


def test_a_pool_under_its_reserve_is_a_warning_with_the_percentage(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "quota_low")
    assert alert["id"] == "quota_low:Mistral API"
    assert alert["severity"] == "warning"
    assert alert["params"]["percent_left"] == 5.0
    assert alert["params"]["reserve_percent"] == 20
    assert alert["params"]["reserve_for"] == ["verification"]
    assert alert["params"]["provider"] == "mistral"
    assert alert["params"]["via"] == "vibe"
    assert alert["params"]["reset_at"] == _stamp(NOW + timedelta(hours=6))
    # The reserve is a [quota.reserve] entry, and that table is edited on the Settings screen (mcp-alerts-5).
    assert alert["remedy"]["screen"] == alerts.SCREEN_SETTINGS
    assert "Settings screen" in alert["remedy"]["text"]


def test_a_pool_that_becomes_readable_loses_its_alert(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES('claude', '5h', 80.0, ?, ?, 'claude /usage')""",
            (_stamp(NOW + timedelta(hours=3)), _sql(NOW - timedelta(minutes=5))),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "quota_unreadable:claude" not in _ids(document)


def test_the_usage_document_names_the_provider_and_the_cli_of_every_pool(env: dict[str, Any]) -> None:
    from agi_maestro import usage

    document = usage.build_usage(env["db"], now=NOW, config=env["config"])

    owners = {(window["pool"], window["provider"], window["via"]) for window in document["quota"]["windows"]}
    assert ("claude", "anthropic", "claude") in owners
    assert ("Mistral API", "mistral", "vibe") in owners
    # The agy pools are the Google account's Antigravity quota whatever model names they carry.
    assert usage.pool_provider("Claude and GPT models") == "google-antigravity"
    assert usage.pool_via("Claude and GPT models") == "agy"
    assert usage.pool_provider("Gemini Models") == "google-antigravity"
    assert usage.pool_provider("agy:gemini-4") == "google-antigravity"
    assert usage.pool_provider("codex") == "openai"
    assert usage.pool_via("codex") == "codex"
    assert usage.pool_provider("local") == "local"
    assert usage.pool_via("local") == "ollama"
    assert usage.pool_provider("something else") is None
    assert usage.pool_via(None) is None


# --- 6. engine_stopped and autostart_missing -------------------------------------------------------------------------

def test_a_stopped_engine_is_an_error(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "engine_stopped")
    assert alert["id"] == "engine_stopped:engine"
    assert alert["severity"] == "error"
    assert alert["remedy"]["command"] == "agimaestro engine start"
    assert alert["remedy"]["screen"] == "/ui/engine"


def test_a_running_engine_is_not_reported(env: dict[str, Any]) -> None:
    import os

    from agi_maestro import osplatform

    state = paths.engine_state_path(env["home"])
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "process_start": osplatform.process_start(os.getpid()),
                "version": "0.0.0",
                "started_at": _stamp(NOW - timedelta(hours=1)),
                "api_port": 1234,
            }
        ),
        encoding="utf-8",
    )

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "engine_stopped:engine" not in _ids(document)


def test_a_missing_autostart_entry_is_a_warning(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING)

    alert = _one(document, "autostart_missing")
    assert alert["id"] == "autostart_missing:autostart"
    assert alert["severity"] == "warning"
    assert alert["remedy"]["command"] == "agimaestro engine install"
    assert alert["params"]["installed"] is False


def test_an_installed_autostart_entry_is_not_reported(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"], autostart=AUTOSTART_PRESENT)

    assert "autostart_missing:autostart" not in _ids(document)


def test_a_platform_without_autostart_is_not_reported(env: dict[str, Any]) -> None:
    document = _collect(
        env["db"],
        env["home"],
        config=env["config"],
        autostart={"platform": "macos", "supported": False, "installed": False, "enabled": False},
    )

    assert "autostart_missing:autostart" not in _ids(document)


# --- 7. advisor_missing and advisor_panel_unsupported -----------------------------------------------------------------

def test_no_advisor_is_a_warning_that_names_the_command(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "advisor_missing")
    assert alert["id"] == "advisor_missing:advisor"
    assert alert["severity"] == "warning"
    assert alert["remedy"]["command"] == "agimaestro advisor set"
    assert alert["remedy"]["screen"] == "/ui/settings"


def test_a_backend_the_panel_cannot_run_is_a_warning(env: dict[str, Any]) -> None:
    config = dict(env["config"])
    config["advisor"] = {"backend": "vibe", "model": "mistral-large"}

    document = _collect(env["db"], env["home"], config=config)

    alert = _one(document, "advisor_panel_unsupported")
    assert alert["id"] == "advisor_panel_unsupported:advisor"
    assert alert["severity"] == "warning"
    assert alert["params"]["backend"] == "vibe"
    assert "agimaestro advisor set" in alert["remedy"]["command"]
    assert "advisor_missing:advisor" not in _ids(document)


def test_an_unreadable_advisor_table_is_reported_as_missing(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config={"advisor": {"backend": "not-a-backend"}})

    alert = _one(document, "advisor_missing")
    assert "cannot be read" in alert["detail"]


# --- 8. routing_unhealthy --------------------------------------------------------------------------------------------


def test_a_fresh_installation_without_a_routing_table_is_a_warning(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "routing_missing")
    assert alert["id"] == "routing_missing:routing"
    assert alert["severity"] == "warning"
    assert alert["subject"] == {"kind": "engine", "id": "routing", "label": "Routing table"}
    assert alert["remedy"]["command"] == "agimaestro models setup"
    assert alert["remedy"]["screen"] == "/ui/models"
    assert "routing_unhealthy:routing" not in _ids(document)

    # The table that is built later replaces the warning with the table's own health.
    _invalid_routing_table(env["db"])
    after = _collect(env["db"], env["home"], config=env["config"])

    assert "routing_missing:routing" not in _ids(after)
    assert "routing_unhealthy:routing" in _ids(after)


def test_an_invalid_routing_table_is_an_error(env: dict[str, Any]) -> None:
    _invalid_routing_table(env["db"])

    document = _collect(env["db"], env["home"], config=env["config"])

    alert = next(one for one in _by_code(document, "routing_unhealthy") if one["subject"]["id"] == "routing")
    assert alert["severity"] == "error"
    assert alert["params"]["status"] == "INVALID"
    assert alert["remedy"]["command"] == "agimaestro models setup"


def test_every_model_failing_attestation_after_a_good_run_is_a_drift_warning(env: dict[str, Any]) -> None:
    """A backend that attested a model before and now fails every model is a format change, not a substitution."""
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "attestation_drift")
    assert alert["id"] == "attestation_drift:attestation-agy"
    assert alert["severity"] == "warning"
    assert alert["subject"] == {"kind": "engine", "id": "attestation-agy", "label": "agy model attestation"}
    assert alert["title"] == "agy: every model failed identity attestation in the last measurement"
    # The CLI version comes from the discovery snapshot, and the detail blames the output format, not the models.
    assert "agy version 1.9.0" in alert["detail"]
    assert "changed its output format" in alert["detail"]
    assert "gemini-4-hydrogen-high" in alert["detail"] and "gemini-4-neon-high" in alert["detail"]
    assert alert["remedy"]["command"] == "agimaestro models probe --reprobe"
    assert alert["remedy"]["screen"] == "/ui/models"
    assert alert["params"] == {"backend": "agy", "models": ["gemini-4-hydrogen-high", "gemini-4-neon-high"],
                               "count": 2, "cli_version": "1.9.0", "attested_before": True}


def test_one_model_still_attesting_is_not_a_drift(env: dict[str, Any]) -> None:
    """Only a backend whose every model fails is a drift: one model still attesting is a substitution."""
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO model_probe_runs(probe_run_id, backend, model_slug, suite_version, status,
                   attestation_status, error, started_at, finished_at)
               VALUES('PROBE-OK-2', 'agy', 'gemini-4-neon-high', 'probe_repo_v1', 'PASSED', 'RUNTIME_ATTESTED',
                      NULL, ?, ?)""",
            (_stamp(NOW - timedelta(hours=1)), _stamp(NOW - timedelta(hours=1))),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "attestation_drift:attestation-agy" not in _ids(document)


def test_a_timeout_is_not_an_attestation_drift(tmp_path: Path) -> None:
    """A run that failed for another reason says nothing about identity, so it never raises the drift alert."""
    db, _repo = _db(tmp_path)
    with connect(db) as conn:
        conn.executemany(
            """INSERT INTO model_probe_runs(probe_run_id, backend, model_slug, suite_version, status,
                   attestation_status, error, started_at, finished_at)
               VALUES(?, 'agy', ?, 'probe_repo_v1', 'ERROR', 'TIMEOUT', 'TIMEOUT: the CLI did not answer', ?, ?)""",
            [(f"PROBE-T-{slug}", slug, _stamp(NOW - timedelta(hours=1)), _stamp(NOW - timedelta(hours=1)))
             for slug in ("gemini-4-hydrogen-high", "gemini-4-neon-high")],
        )
        conn.commit()

    document = _collect(db, tmp_path, config={})

    assert "attestation_drift:attestation-agy" not in _ids(document)


def test_a_first_install_where_every_model_fails_attestation_says_so_plainly(tmp_path: Path) -> None:
    """With no known-good run there is nothing to compare with: the alert says the attestation failed, no more."""
    db, _repo = _db(tmp_path)
    with connect(db) as conn:
        conn.executemany(
            """INSERT INTO model_probe_runs(probe_run_id, backend, model_slug, suite_version, status,
                   attestation_status, error, started_at, finished_at)
               VALUES(?, 'agy', ?, 'probe_repo_v1', 'ATTESTATION_FAILED', 'REQUESTED_ONLY',
                      'ATTESTATION_FAILED: attestation REQUESTED_ONLY does not prove which model answered', ?, ?)""",
            [(f"PROBE-F-{slug}", slug, _stamp(NOW - timedelta(hours=1)), _stamp(NOW - timedelta(hours=1)))
             for slug in ("gemini-4-hydrogen-high", "gemini-4-neon-high")],
        )
        conn.commit()

    document = _collect(db, tmp_path, config={})

    alert = _one(document, "attestation_drift")
    assert alert["severity"] == "warning"
    assert alert["title"] == "agy: every model failed identity attestation"
    assert "the attestation failed for every model" in alert["detail"]
    assert "changed its output format" not in alert["detail"]
    assert alert["params"]["attested_before"] is False
    assert alert["params"]["cli_version"] is None
    assert alert["remedy"]["command"] == "agimaestro models probe --reprobe"


def test_a_gate_run_that_fails_attestation_counts_as_a_drift_too(tmp_path: Path) -> None:
    """The gate records the same identity verdict, so a backend whose gate runs all fail is reported as well."""
    db, _repo = _db(tmp_path)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO model_probe_runs(probe_run_id, backend, model_slug, suite_version, status,
                   attestation_status, error, started_at, finished_at)
               VALUES('PROBE-OK', 'agy', 'gemini-4-hydrogen-high', 'probe_repo_v1', 'PASSED', 'RUNTIME_ATTESTED',
                      NULL, ?, ?)""",
            (_stamp(NOW - timedelta(days=2)), _stamp(NOW - timedelta(days=2))),
        )
        conn.executemany(
            """INSERT INTO model_benchmark_runs(run_id, backend, model_slug, bench_version, bench_sha256, suite,
                   rep, status, metrics_json, error, started_at, finished_at)
               VALUES(?, 'agy', ?, 'bench_v2', 'sha', 'find:ledger', 1, 'ATTESTATION_FAILED', ?, ?, ?, ?)""",
            [(f"BENCH-{slug}", slug,
              json.dumps({"attestation_status": "REQUESTED_ONLY"}),
              "ATTESTATION_FAILED: attestation REQUESTED_ONLY does not prove which model answered",
              _stamp(NOW - timedelta(hours=1)), _stamp(NOW - timedelta(hours=1)))
             for slug in ("gemini-4-hydrogen-high", "gemini-4-neon-high")],
        )
        conn.commit()

    document = _collect(db, tmp_path, config={})

    alert = _one(document, "attestation_drift")
    assert alert["params"]["models"] == ["gemini-4-hydrogen-high", "gemini-4-neon-high"]
    assert alert["params"]["attested_before"] is True


def test_a_problem_notice_is_a_warning_and_is_not_marked_delivered(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = next(
        one for one in _by_code(document, "routing_unhealthy") if one["subject"]["kind"] == "notification"
    )
    assert alert["severity"] == "warning"
    assert alert["params"]["notice"] == "PROPOSAL_WAITING"
    assert alert["params"]["version_id"] == "RT-9"
    assert alert["remedy"]["command"] == "agimaestro models proposal approve RT-9"
    with connect(env["db"]) as conn:
        status = conn.execute(
            "SELECT status FROM notification_outbox WHERE event='PROPOSAL_WAITING'"
        ).fetchone()[0]
    assert status == "PENDING"


def _notice_alerts(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The ''routing_unhealthy'' alerts a model notice of the ``_models`` outbox raised."""
    return [
        alert
        for alert in _by_code(document, "routing_unhealthy")
        if alert["subject"]["kind"] == "notification"
    ]


def test_a_proposal_notice_is_not_an_alert_once_the_proposal_is_answered(env: dict[str, Any]) -> None:
    """ADR 0016 §2: a notice is news about a state that moves, and this state moved.

    The alert named ``agimaestro models proposal approve RT-9`` for fourteen days; once that proposal is decided the
    command would refuse and nothing needs the owner any more, so the alert is over.
    """
    assert [alert["params"]["version_id"] for alert in _notice_alerts(
        _collect(env["db"], env["home"], config=env["config"])
    )] == ["RT-9"]

    with connect(env["db"]) as conn:
        conn.execute("UPDATE routing_table_versions SET status='REJECTED' WHERE version_id='RT-9'")
        conn.commit()

    assert _notice_alerts(_collect(env["db"], env["home"], config=env["config"])) == []


def _withdrawn_notice(db: Path, *, models: list[str], created: datetime) -> None:
    """A ``MODEL_WITHDRAWN`` notice dated from the real now, so ``recent_notices`` keeps it whenever the suite runs."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, status, severity, event, channels_json, attempts, created_at)
               VALUES('_models', 'MODEL_WITHDRAWN', ?, 'PENDING', 'warning', 'MODEL_WITHDRAWN', '{}', 0, ?)""",
            (json.dumps({"models": models}), _sql(created)),
        )
        conn.commit()


def _active_routing_table(db: Path, *, decided: datetime) -> None:
    """The one ACTIVE routing table of the host, decided at ``decided``."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at,
                                                  decided_at, decided_by)
               VALUES('RT-ACTIVE', ?, 'ACTIVE', ?, ?, ?, 'tester')""",
            (
                current_host_app(),
                json.dumps({"ENTRY": ["agy:gemini-4-hydrogen-high"]}),
                _stamp(decided),
                _stamp(decided),
            ),
        )
        conn.commit()


def test_a_withdrawn_model_notice_is_not_an_alert_once_a_newer_table_is_active(env: dict[str, Any]) -> None:
    """ADR 0016 §2: a withdrawn model is only a problem for the table that still names it.

    The notice is older than the table the program activated after it, so the table already leaves the model out and
    the alert's remedy would rebuild a table that is already correct.
    """
    created = datetime.now(timezone.utc) - timedelta(hours=5)
    _withdrawn_notice(env["db"], models=["agy:gemini-4-neon-high"], created=created)
    _active_routing_table(env["db"], decided=created - timedelta(hours=1))

    before = _collect(env["db"], env["home"], config=env["config"])
    assert "MODEL_WITHDRAWN" in [alert["params"]["notice"] for alert in _notice_alerts(before)]

    # A table activated after the notice: the model the notice names is no longer one the table reads.
    with connect(env["db"]) as conn:
        conn.execute(
            "UPDATE routing_table_versions SET decided_at=? WHERE version_id='RT-ACTIVE'",
            (_stamp(created + timedelta(minutes=5)),),
        )
        conn.commit()

    after = _collect(env["db"], env["home"], config=env["config"])
    assert "MODEL_WITHDRAWN" not in [alert["params"]["notice"] for alert in _notice_alerts(after)]


# --- 9. tool_missing -------------------------------------------------------------------------------------------------

def test_a_missing_pinned_tool_is_a_warning(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "tool_missing")
    assert alert["id"] == "tool_missing:semgrep"
    assert alert["severity"] == "warning"
    assert alert["subject"] == {"kind": "tool", "id": "semgrep", "label": "semgrep"}
    assert "pinned image" in alert["detail"]
    assert alert["remedy"]["command"] == "agimaestro tools pull"
    assert alert["remedy"]["screen"] == "/ui/engine"
    # An optional tool is not needed, so it is never reported.
    assert "tool_missing:playwright" not in _ids(document)


def test_the_tool_layer_switched_off_reports_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db, _repo = _db(tmp_path)
    monkeypatch.setattr(tool_runner, "tools_disabled", lambda: True)
    monkeypatch.setattr(
        tool_runner, "tools_status", lambda home=None: pytest.fail("a disabled tool layer is never probed")
    )

    document = _collect(db, tmp_path, config={})

    assert "tool_missing" not in _codes(document)


# --- 10. notification_failed -----------------------------------------------------------------------------------------

def test_a_failed_notification_names_the_channel_and_the_reason(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "notification_failed")
    assert alert["id"].startswith("notification_failed:")
    assert alert["severity"] == "warning"
    assert alert["subject"]["kind"] == "notification"
    assert alert["params"]["channels"] == ["desktop"]
    assert "the desktop channel is unavailable" in alert["detail"]
    assert alert["remedy"]["command"] == "agimaestro notify test --channel desktop"
    # The channel is a [notifications] entry: the remedy points at the screen that edits it (mcp-alerts-5).
    assert alert["remedy"]["screen"] == "/ui/settings"


def test_a_failed_notification_whose_channel_delivered_later_is_not_reported(env: dict[str, Any]) -> None:
    """ADR 0018 §2: a channel that delivered a newer row works again, so its older failure is history.

    The webhook (here the desktop channel) was unreachable for one row; every later row it delivered is proof the
    channel is fixed, and the alert must not stay in the bell until fifty newer notifications push it out.
    """
    assert "notification_failed" in _codes(_collect(env["db"], env["home"], config=env["config"]))

    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, status, severity, event, channels_json, attempts, created_at)
               VALUES('beta', 'REPORT_READY', ?, 'DELIVERED', 'info', 'REPORT_READY', ?, 1, ?)""",
            (
                json.dumps({"title": "The report for beta is ready for review"}),
                json.dumps({"desktop": {"state": "sent", "reason": None}}),
                _sql(NOW - timedelta(hours=1)),
            ),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "notification_failed" not in _codes(document)


def test_a_failure_on_a_channel_that_never_delivered_again_stays(env: dict[str, Any]) -> None:
    """The other half of the rule: a newer row that only the webhook delivered proves nothing about the desktop."""
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, status, severity, event, channels_json, attempts, created_at)
               VALUES('beta', 'REPORT_READY', ?, 'DELIVERED', 'info', 'REPORT_READY', ?, 1, ?)""",
            (
                json.dumps({"title": "The report for beta is ready for review"}),
                json.dumps({"webhook": {"state": "sent", "reason": None}}),
                _sql(NOW - timedelta(hours=1)),
            ),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert _one(document, "notification_failed")["params"]["channels"] == ["desktop"]


# --- 11. repo_unwritable ---------------------------------------------------------------------------------------------

def test_a_recorded_write_failure_under_the_repository_is_an_error(env: dict[str, Any]) -> None:
    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "repo_unwritable")
    assert alert["id"] == "repo_unwritable:alpha"
    assert alert["severity"] == "error"
    assert alert["subject"] == {"kind": "project", "id": "alpha", "label": "Alpha Repo"}
    assert "WinError 2" in alert["detail"]
    assert alert["params"]["source"] == "the audit job JOB-1"
    # The remedy explains Controlled Folder Access and the two fixes, and runs nothing.
    assert "Controlled Folder Access" in alert["remedy"]["text"]
    assert "move the repository out of those folders" in alert["remedy"]["text"]
    assert "Windows Security" in alert["remedy"]["text"]
    assert alert["remedy"]["command"] is None


def test_a_write_failure_a_later_successful_job_resolved_is_not_reported(env: dict[str, Any]) -> None:
    """ADR 0018 §2: the alert is derived from the newest failure, and a success after it is the newer fact.

    The owner allowed Python and git through Controlled Folder Access and the next audit wrote inside the repository.
    That job is proof the path is writable again, so the error must not stay until database retention prunes it.
    """
    assert "repo_unwritable:alpha" in _ids(_collect(env["db"], env["home"], config=env["config"]))

    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO engine_jobs(
                   job_id, kind, project_key, state, created_at, updated_at, started_at, finished_at)
               VALUES('JOB-OK', 'audit', 'alpha', 'SUCCEEDED', ?, ?, ?, ?)""",
            (
                _stamp(NOW - timedelta(minutes=40)),
                _stamp(NOW - timedelta(minutes=20)),
                _stamp(NOW - timedelta(minutes=40)),
                _stamp(NOW - timedelta(minutes=20)),
            ),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "repo_unwritable:alpha" not in _ids(document)


def test_a_write_failure_a_later_completed_audit_run_resolved_is_not_reported(env: dict[str, Any]) -> None:
    """The same rule for an audit run of the project: a report READY_FOR_REVIEW or COMPLETED wrote into the repo."""
    with connect(env["db"]) as conn:
        # Never the run that waits for review: only one run of a project may be in an active state (the unique index).
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, started_at, finished_at)
               VALUES('RUN-LATER', 'alpha', 'COMPLETED', ?, ?)""",
            (_stamp(NOW - timedelta(minutes=40)), _stamp(NOW - timedelta(minutes=20))),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert "repo_unwritable:alpha" not in _ids(document)


def test_a_failure_that_does_not_name_the_repository_is_not_reported(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO audit_events(project_key, event_type, details, created_at)
               VALUES('alpha', 'AUDIT_START_FAILED', ?, ?)""",
            ("PermissionError: [WinError 2] C:\\elsewhere\\other\\file", _sql(NOW - timedelta(hours=1))),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    # The job's own error still names the repository, so the alert is the job's; the event adds nothing.
    alert = _one(document, "repo_unwritable")
    assert alert["params"]["source"] == "the audit job JOB-1"


def test_an_event_whose_json_details_name_the_repository_is_a_write_failure(env: dict[str, Any]) -> None:
    # `db.record_event` stores the details as JSON, so every backslash of a Windows path is stored doubled: the
    # events leg has to match the JSON-escaped form, or it never fires on the platform the remedy targets. The path
    # carries backslashes on every platform, so the test proves the escaped match wherever it runs.
    repo_path = "C:\\repos\\alpha"
    with connect(env["db"]) as conn:
        conn.execute("UPDATE projects SET repo_path=? WHERE project_key='alpha'", (repo_path,))
        conn.execute(
            """INSERT INTO audit_events(project_key, event_type, details, created_at)
               VALUES('alpha', 'AUDIT_START_FAILED', ?, ?)""",
            (
                json.dumps(
                    {
                        "error": "PermissionError: [WinError 5] Access is denied",
                        "path": repo_path + "\\.git\\index.lock",
                    }
                ),
                _sql(NOW - timedelta(hours=1)),
            ),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    # The job's own error names the repository the project had before, so only the event can report this failure.
    alert = _one(document, "repo_unwritable")
    assert alert["params"]["source"] == "the event AUDIT_START_FAILED"
    assert "WinError 5" in alert["detail"]


@pytest.mark.parametrize(
    "message",
    [
        "FileNotFoundError: [Errno 2] No such file or directory: '{path}'",
        "PermissionError: [Errno 13] Permission denied: '{path}'",
        "OSError: [WinError 2] The system cannot find the file specified: '{path}'",
        "OSError: [WinError 5] Access is denied: '{path}'",
        "OSError: [Errno 13] Permission denied: '{path}'",
    ],
)
def test_every_write_failure_marker_under_the_repository_is_reported(
    env: dict[str, Any], message: str
) -> None:
    path = str(env["repo"] / ".git" / "index.lock")
    with connect(env["db"]) as conn:
        conn.execute("UPDATE engine_jobs SET error=? WHERE job_id='JOB-1'", (message.format(path=path),))
        conn.execute(
            "UPDATE verification_dispatch_queue SET last_error_message=? WHERE job_id='VQ-1'",
            (message.format(path=path),),
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "repo_unwritable")
    assert alert["params"]["source"] == "the audit job JOB-1"
    assert path in alert["detail"]


# --- the remedies' operations (ADR 0019 §2.1) ------------------------------------------------------------------------

def _operation_of(document: dict[str, Any], code: str) -> dict[str, Any] | None:
    """The one alert of ``code``, and the operation its remedy carries (or ``None``)."""
    return _one(document, code)["remedy"].get("operation")


def test_the_fixable_alerts_offer_the_gui_operation_beside_their_command(env: dict[str, Any]) -> None:
    """ADR 0019 §2.1: the GUI already runs these families, so an alert whose fix is one of them offers it.

    The command stays for a terminal user, and the operation is what the bell and ``/ui/alerts`` can preview and run
    (``alert-list.js``), password-gated when the family is Critical and with its warning when it spends quota.
    """
    document = _collect(env["db"], env["home"], config=env["config"], autostart=AUTOSTART_MISSING)

    parked = _one(document, "verification_parked")
    assert parked["remedy"]["operation"] == {
        "family": "audit.start",
        "payload": {"project_key": "beta"},
        "label": "Start the audit again",
    }
    assert parked["remedy"]["command"] == "agimaestro audit-now --project beta"

    autostart = _one(document, "autostart_missing")
    assert autostart["remedy"]["operation"] == {
        "family": "engine.install",
        "payload": {},
        "label": "Install the Engine at login",
    }
    assert autostart["remedy"]["command"] == "agimaestro engine install"

    tool = _one(document, "tool_missing")
    assert tool["remedy"]["operation"] == {
        "family": "tools.pull",
        "payload": {"tools": ["semgrep"]},
        "label": "Download the pinned tool images and assets",
    }
    assert tool["remedy"]["command"] == "agimaestro tools pull"

    missing = _one(document, "routing_missing")
    assert missing["remedy"]["operation"] == {
        "family": "models.setup",
        "payload": {},
        "label": "Set up the model routing",
    }
    assert missing["remedy"]["command"] == "agimaestro models setup"

    notice = next(
        alert for alert in _by_code(document, "routing_unhealthy") if alert["subject"]["kind"] == "notification"
    )
    assert notice["remedy"]["operation"] == {
        "family": "routing.proposal.approve",
        "payload": {"version_id": "RT-9"},
        "label": "Approve the routing proposal",
    }


def test_an_invalid_routing_table_and_a_model_list_change_offer_their_operations(env: dict[str, Any]) -> None:
    """The table's own health offers the setup that rebuilds it, and a model-list change the review that places models."""
    _invalid_routing_table(env["db"])

    document = _collect(env["db"], env["home"], config=env["config"])

    unhealthy = next(
        alert for alert in _by_code(document, "routing_unhealthy") if alert["id"] == "routing_unhealthy:routing"
    )
    assert unhealthy["remedy"]["operation"] == {
        "family": "models.setup",
        "payload": {},
        "label": "Set up the model routing",
    }
    assert unhealthy["remedy"]["command"] == "agimaestro models setup"

    changed = _one(document, "models_changed")
    assert changed["remedy"]["operation"] == {
        "family": "routing.proposal.approve",
        "payload": {"version_id": "RT-41"},
        "label": "Approve the routing proposal",
    }
    assert changed["remedy"]["command"] == "agimaestro models proposal approve RT-41"


def test_an_alert_whose_fix_is_a_screen_alone_carries_no_operation(env: dict[str, Any]) -> None:
    """A remedy that only points at a screen is not an operation the GUI could run (ADR 0019 §1)."""
    document = _collect(env["db"], env["home"], config=env["config"])

    waiting = _one(document, "report_waiting")
    assert "operation" not in waiting["remedy"]
    assert waiting["remedy"]["screen"].startswith("/ui/runs/")


# --- the ids ---------------------------------------------------------------------------------------------------------

def test_an_id_is_stable_across_reads_and_changes_with_the_facts(env: dict[str, Any]) -> None:
    first = _collect(env["db"], env["home"], config=env["config"])
    second = _collect(env["db"], env["home"], config=env["config"])

    assert _ids(first) == _ids(second)
    assert "job_failed:JOB-1" in _ids(first)

    # A second failed job is a second alert: the id carries the job.
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO engine_jobs(job_id, kind, project_key, state, error, created_at, updated_at, finished_at)
               VALUES('JOB-2', 'audit', 'alpha', 'FAILED', 'a second failure', ?, ?, ?)""",
            (
                _stamp(NOW - timedelta(hours=3)),
                _stamp(NOW - timedelta(hours=2)),
                _stamp(NOW - timedelta(hours=2)),
            ),
        )
        conn.commit()

    third = _collect(env["db"], env["home"], config=env["config"])

    assert {"job_failed:JOB-1", "job_failed:JOB-2"} <= _ids(third)
    assert _ids(first) < _ids(third)


# --- the dismissals --------------------------------------------------------------------------------------------------

def test_a_dismissed_alert_stays_in_the_list_and_does_not_count(env: dict[str, Any]) -> None:
    before = _collect(env["db"], env["home"], config=env["config"])
    alert = _one(before, "job_failed")

    result = alerts.dismiss(env["db"], alert["id"], now=NOW)
    after = _collect(env["db"], env["home"], config=env["config"])

    assert result["dismissed"] is True
    assert result["dismissed_at"] == _stamp(NOW)
    stored = next(one for one in after["alerts"] if one["id"] == alert["id"])
    assert stored["dismissed"] is True
    assert after["counts"]["error"] == before["counts"]["error"] - 1
    assert len(after["alerts"]) == len(before["alerts"])


def test_a_second_dismissal_keeps_the_first_moment(env: dict[str, Any]) -> None:
    first = alerts.dismiss(env["db"], "job_failed:JOB-1", now=NOW)
    second = alerts.dismiss(env["db"], "job_failed:JOB-1", now=NOW + timedelta(hours=1))

    assert second["dismissed_at"] == first["dismissed_at"]


def test_restore_brings_the_alert_back(env: dict[str, Any]) -> None:
    before = _collect(env["db"], env["home"], config=env["config"])
    alerts.dismiss(env["db"], "job_failed:JOB-1", now=NOW)

    result = alerts.restore(env["db"], "job_failed:JOB-1")
    after = _collect(env["db"], env["home"], config=env["config"])

    assert result == {"alert_id": "job_failed:JOB-1", "dismissed": False}
    assert after["counts"] == before["counts"]
    assert alerts.dismissed_ids(env["db"]) == set()


def test_a_dismissal_of_an_unknown_id_changes_nothing(env: dict[str, Any]) -> None:
    before = _collect(env["db"], env["home"], config=env["config"])

    alerts.dismiss(env["db"], "job_failed:NOT-A-JOB", now=NOW)
    after = _collect(env["db"], env["home"], config=env["config"])

    assert after["counts"] == before["counts"]
    assert alerts.dismissed_ids(env["db"]) == {"job_failed:NOT-A-JOB"}


# --- the caches ------------------------------------------------------------------------------------------------------

def test_the_document_is_cached_for_thirty_seconds_and_a_dismissal_invalidates_it(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import usage

    calls: list[int] = []
    original = usage.build_usage

    def counting(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(usage, "build_usage", counting)

    first = alerts.cached_document(
        env["db"], env["home"], env["config"], now=NOW, autostart=AUTOSTART_PRESENT
    )
    second = alerts.cached_document(
        env["db"],
        env["home"],
        env["config"],
        now=NOW + timedelta(seconds=29),
        autostart=AUTOSTART_PRESENT,
    )

    # A second read within the thirty seconds answers the document it already built.
    assert len(calls) == 1
    assert second == first

    alerts.dismiss(env["db"], "job_failed:JOB-1", now=NOW)
    third = alerts.cached_document(
        env["db"],
        env["home"],
        env["config"],
        now=NOW + timedelta(seconds=29),
        autostart=AUTOSTART_PRESENT,
    )

    # The dismissal dropped the cached document, so the next read builds it again and shows the dismissal.
    assert len(calls) == 2
    stored = next(one for one in third["alerts"] if one["id"] == "job_failed:JOB-1")
    assert stored["dismissed"] is True

    # Past the thirty seconds the document is built again even without a dismissal.
    alerts.cached_document(
        env["db"],
        env["home"],
        env["config"],
        now=NOW + timedelta(seconds=60),
        autostart=AUTOSTART_PRESENT,
    )
    assert len(calls) == 3


def test_the_slow_sources_never_block_and_are_cached_for_five_minutes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, _repo = _db(tmp_path)
    tools_calls: list[Any] = []
    autostart_calls: list[Any] = []
    monkeypatch.setattr(tool_runner, "tools_disabled", lambda: False)
    monkeypatch.setattr(
        tool_runner, "tools_status", lambda home=None: (tools_calls.append(home), _tool_document())[1]
    )
    monkeypatch.setattr(
        runner, "_autostart_status", lambda home: (autostart_calls.append(home), dict(AUTOSTART_MISSING))[1]
    )

    # The first read starts both probes in the background and says nothing about them: no alert rather than a wrong
    # one, and the read never waits for a process.
    first = alerts.collect(db, tmp_path, {}, now=NOW)
    assert "tool_missing" not in _codes(first)
    assert "autostart_missing" not in _codes(first)

    _wait_for_slow_sources(tmp_path)
    second = alerts.collect(db, tmp_path, {}, now=NOW + timedelta(seconds=1))
    assert "tool_missing" in _codes(second)
    assert "autostart_missing" in _codes(second)
    assert len(tools_calls) == 1 and len(autostart_calls) == 1

    # Within the five minutes the answers are reused.
    third = alerts.collect(db, tmp_path, {}, now=NOW + timedelta(minutes=4))
    assert "tool_missing" in _codes(third)
    assert "autostart_missing" in _codes(third)
    assert len(tools_calls) == 1 and len(autostart_calls) == 1

    # Past them the probes run again, in the background, so the read still says nothing about them.
    fourth = alerts.collect(db, tmp_path, {}, now=NOW + timedelta(minutes=6))
    assert "tool_missing" not in _codes(fourth)
    assert "autostart_missing" not in _codes(fourth)
    _wait_for_slow_sources(tmp_path)
    assert len(tools_calls) == 2 and len(autostart_calls) == 2


# --- no secret in any field ------------------------------------------------------------------------------------------

def test_a_token_in_a_job_error_is_scrubbed_from_every_field(env: dict[str, Any]) -> None:
    message = (
        f"the worker could not read the file: Authorization: Bearer {PLANTED_TOKEN} "
        f"and token={PLANTED_TOKEN} under '{env['repo']}'"
    )
    with connect(env["db"]) as conn:
        conn.execute("UPDATE engine_jobs SET error=? WHERE job_id='JOB-1'", (message,))
        conn.execute(
            "UPDATE verification_dispatch_queue SET last_error_message=? WHERE job_id='VQ-1'", (message,)
        )
        conn.commit()

    document = _collect(env["db"], env["home"], config=env["config"])

    assert PLANTED_TOKEN not in json.dumps(document)
    assert "<REDACTED>" in _one(document, "job_failed")["detail"]
    for text in _strings(document):
        assert PLANTED_TOKEN not in text


# --- the route -------------------------------------------------------------------------------------------------------

def _start(home: Path, db: Path) -> api.EngineApi:
    """The real server, in a thread, on port 0, with the token the Engine would have created."""
    api.ensure_token(home)
    return api.start_server(
        home=home,
        db_path=db,
        clock=lambda: NOW,
        autostart=lambda path: dict(AUTOSTART_PRESENT),
    )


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


def _get(
    server: api.EngineApi, path: str, *, token: str | None = None, cookie: str | None = None
) -> tuple[int, dict[str, str], Any]:
    status, headers, raw = _request(server, "GET", path, token=token, cookie=cookie)
    return status, headers, json.loads(raw.decode("utf-8")) if raw else None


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
def server(env: dict[str, Any]) -> Any:
    running = _start(env["home"], env["db"])
    try:
        yield running
    finally:
        running.stop()


def test_the_alerts_read_needs_a_token_or_a_session(server: api.EngineApi, env: dict[str, Any]) -> None:
    status, headers, _ = _request(server, "GET", "/api/v1/alerts")
    assert status == 401
    assert headers["www-authenticate"] == "Bearer"

    assert _get(server, "/api/v1/alerts", token="agm_engine_wrong")[0] == 401
    assert _get(server, "/api/v1/alerts", token=api.read_token(env["home"]))[0] == 200
    assert _get(server, "/api/v1/alerts", cookie=_sign_in(server))[0] == 200


def test_the_route_answers_the_builders_own_document(server: api.EngineApi, env: dict[str, Any]) -> None:
    status, _, body = _get(server, "/api/v1/alerts", token=api.read_token(env["home"]))

    assert status == 200
    expected = alerts.collect(
        env["db"], env["home"], {}, now=NOW, autostart=AUTOSTART_PRESENT
    )
    assert body == expected
    assert body["generated_at"] == NOW.isoformat()


def test_the_route_caches_the_document_and_a_dismissal_invalidates_it(
    server: api.EngineApi, env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import usage

    calls: list[int] = []
    original = usage.build_usage

    def counting(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(usage, "build_usage", counting)
    token = api.read_token(env["home"])

    first = _get(server, "/api/v1/alerts", token=token)[2]
    second = _get(server, "/api/v1/alerts", token=token)[2]

    # The Overview card and the bell read the document together: the second read answers the cached copy.
    assert len(calls) == 1
    assert second == first

    cookie = _sign_in(server)
    status, _, _ = _request(
        server,
        "POST",
        "/ui/api/alerts/job_failed:JOB-1/dismiss",
        cookie=cookie,
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=b"{}",
    )
    assert status == 200

    third = _get(server, "/api/v1/alerts", token=token)[2]

    # The dismissal dropped the cached document, so the next read builds it again and shows the dismissal.
    assert len(calls) == 2
    stored = next(one for one in third["alerts"] if one["id"] == "job_failed:JOB-1")
    assert stored["dismissed"] is True


def test_the_bearer_token_reaches_no_dismissal(server: api.EngineApi, env: dict[str, Any]) -> None:
    status, _, _ = _request(
        server,
        "POST",
        "/ui/api/alerts/job_failed:JOB-1/dismiss",
        token=api.read_token(env["home"]),
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=b"{}",
    )

    assert status == 401
    assert alerts.dismissed_ids(env["db"]) == set()


def test_a_dismissal_needs_the_same_origin_and_the_custom_header(
    server: api.EngineApi, env: dict[str, Any]
) -> None:
    cookie = _sign_in(server)
    path = "/ui/api/alerts/job_failed:JOB-1/dismiss"

    assert _request(server, "POST", path, cookie=cookie, body=b"{}")[0] == 403
    assert _request(
        server, "POST", path, cookie=cookie, headers={"X-AGI-Maestro": "1"}, body=b"{}"
    )[0] == 403
    assert _request(
        server, "POST", path, cookie=cookie, headers={"Origin": _origin(server)}, body=b"{}"
    )[0] == 403
    assert alerts.dismissed_ids(env["db"]) == set()


def test_a_dismissal_and_a_restore_through_the_gui_routes(
    server: api.EngineApi, env: dict[str, Any]
) -> None:
    cookie = _sign_in(server)
    headers = {"Origin": _origin(server), "X-AGI-Maestro": "1"}
    before = _get(server, "/api/v1/alerts", token=api.read_token(env["home"]))[2]

    status, _, raw = _request(
        server,
        "POST",
        "/ui/api/alerts/job_failed:JOB-1/dismiss",
        cookie=cookie,
        headers=headers,
        body=b"{}",
    )
    assert status == 200
    assert json.loads(raw.decode("utf-8"))["dismissed"] is True

    after = _get(server, "/api/v1/alerts", token=api.read_token(env["home"]))[2]
    stored = next(one for one in after["alerts"] if one["id"] == "job_failed:JOB-1")
    assert stored["dismissed"] is True
    assert after["counts"]["error"] == before["counts"]["error"] - 1

    status, _, raw = _request(
        server,
        "POST",
        "/ui/api/alerts/job_failed:JOB-1/restore",
        cookie=cookie,
        headers=headers,
        body=b"{}",
    )
    assert status == 200
    assert json.loads(raw.decode("utf-8"))["dismissed"] is False
    restored = _get(server, "/api/v1/alerts", token=api.read_token(env["home"]))[2]
    assert restored["counts"] == before["counts"]


def test_an_unknown_alert_action_is_404(server: api.EngineApi, env: dict[str, Any]) -> None:
    cookie = _sign_in(server)
    headers = {"Origin": _origin(server), "X-AGI-Maestro": "1"}

    assert _request(
        server, "POST", "/ui/api/alerts/job_failed:JOB-1/archive", cookie=cookie, headers=headers, body=b"{}"
    )[0] == 404
    assert _request(
        server, "POST", "/ui/api/alerts/dismiss", cookie=cookie, headers=headers, body=b"{}"
    )[0] == 404


# --- the MCP tool ----------------------------------------------------------------------------------------------------

def test_the_mcp_tool_is_on_the_panel_allow_list() -> None:
    assert "agimaestro_alerts" in PANEL_READ_TOOL_NAMES
    assert "agimaestro_alerts" in {tool["name"] for tool in TOOL_DEFINITIONS}


def test_a_panel_session_lists_and_calls_the_alerts_tool(env: dict[str, Any]) -> None:
    panel = AuditorMCPDispatcher(
        db_path=env["db"], app_home=env["home"], client={"kind": "advisor-panel"}
    )

    assert "agimaestro_alerts" in {tool["name"] for tool in panel.list_tools()}
    document = panel.call_tool("agimaestro_alerts", {})

    assert set(document) == {"alerts", "counts", "generated_at"}
    assert document["alerts"]
    assert all(alert["dismissed"] is False for alert in document["alerts"])


def test_the_mcp_tool_leaves_a_dismissed_alert_out_unless_asked(env: dict[str, Any]) -> None:
    alerts.dismiss(env["db"], "job_failed:JOB-1", now=NOW)
    dispatcher = AuditorMCPDispatcher(db_path=env["db"], app_home=env["home"])

    without = dispatcher.call_tool("agimaestro_alerts", {})
    with_dismissed = dispatcher.call_tool("agimaestro_alerts", {"include_dismissed": True})

    assert "job_failed:JOB-1" not in _ids(without)
    assert "job_failed:JOB-1" in _ids(with_dismissed)
    stored = next(one for one in with_dismissed["alerts"] if one["id"] == "job_failed:JOB-1")
    assert stored["dismissed"] is True
    # The counts are the same either way: a dismissed alert never counts.
    assert without["counts"] == with_dismissed["counts"]


def test_the_mcp_tool_answers_the_same_document_as_the_route(server: api.EngineApi, env: dict[str, Any]) -> None:
    dispatcher = AuditorMCPDispatcher(db_path=env["db"], app_home=env["home"])

    over_mcp = dispatcher.call_tool("agimaestro_alerts", {"include_dismissed": True})
    over_http = _get(server, "/api/v1/alerts", token=api.read_token(env["home"]))[2]

    assert over_mcp["alerts"] == over_http["alerts"]
    assert over_mcp["counts"] == over_http["counts"]


def test_the_mcp_tool_passes_the_cached_autostart_document(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    probes: list[Any] = []
    monkeypatch.setattr(
        runner, "_autostart_status", lambda home: (probes.append(home), dict(AUTOSTART_MISSING))[1]
    )
    passed: list[Any] = []
    original = alerts.collect

    def recording(
        db_path: Any, home: Any, config: Any = None, *, now: Any = None, autostart: Any = None
    ) -> dict[str, Any]:
        passed.append(autostart)
        return original(db_path, home, config, now=now, autostart=autostart)

    monkeypatch.setattr(alerts, "collect", recording)
    dispatcher = AuditorMCPDispatcher(db_path=env["db"], app_home=env["home"])

    first = dispatcher.call_tool("agimaestro_alerts", {})
    _wait_for_slow_sources(env["home"])
    # A dismissal drops the cached document, so the next read builds it again with the entry that is now known.
    alerts.dismiss(env["db"], "job_failed:JOB-1", now=NOW)
    second = dispatcher.call_tool("agimaestro_alerts", {})

    # Every read passes an autostart entry, and the probe behind it ran once: the second read used the cache.
    assert len(passed) == 2 and all(entry is not None for entry in passed)
    assert probes == [env["home"]]
    assert "autostart_missing:autostart" not in _ids(first)
    assert "autostart_missing:autostart" in _ids(second)


def test_the_mcp_tools_code_enum_is_the_documents_own_list() -> None:
    """ADR 0020 §4: the schema's `code` enum is `alerts.CODES`, so a code the program emits is never missing.

    A hand-written list drifts: `permission_waiting` was emitted by the document and absent from the schema, so a
    strict client refused the tool's own answer.
    """
    from agi_maestro.mcp_server import ALERTS_OUTPUT_SCHEMA

    spec = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_alerts")
    code_schema = spec["outputSchema"]["properties"]["alerts"]["items"]["properties"]["code"]

    assert code_schema["enum"] == list(alerts.CODES)
    assert "permission_waiting" in code_schema["enum"]
    assert ALERTS_OUTPUT_SCHEMA["properties"]["alerts"]["items"]["properties"]["code"]["enum"] == list(alerts.CODES)


# --- 30. the program's own update (ADR 0025 §5) -----------------------------------------------------------------------

def _update_state(home: Path, document: dict[str, Any]) -> None:
    """`update-state.json`, the file `updates.check` writes."""
    from agi_maestro import updates

    home.mkdir(parents=True, exist_ok=True)
    updates.state_path(home).write_text(json.dumps(document), encoding="utf-8")


def _available_state(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "checked_at": _stamp(NOW),
        "status": "AVAILABLE",
        "offline": False,
        "installed": {"version": "0.1.0", "commit": "aaa1111"},
        "available": {"version": "0.2.0", "tag": "v0.2.0", "commit": "bbb2222"},
        "source": {"kind": "checkout", "url": "https://example.invalid/repo.git", "commit": "aaa1111"},
        "failed": [],
        "last_result": None,
    }
    document.update(overrides)
    return document


def test_update_available_is_information_with_the_install_operation(tmp_path: Path) -> None:
    db, _ = _db(tmp_path)
    home = tmp_path / "home"
    _update_state(home, _available_state())

    alert = _one(_collect(db, home), "update_available")

    assert alert["severity"] == "info"
    assert alert["subject"]["kind"] == "engine"
    assert "0.2.0" in alert["title"]
    assert alert["remedy"]["operation"]["family"] == "update.install"
    assert alert["remedy"]["operation"]["payload"] == {}
    assert alert["remedy"]["screen"] == "/ui/upkeep"
    assert alert["params"]["version"] == "0.2.0"
    assert alert["params"]["commit"] == "bbb2222"
    assert alert["params"]["date"] == _stamp(NOW)


def test_a_check_that_failed_raises_no_update_alert(tmp_path: Path) -> None:
    """Being on a train is not news: `ERROR` and an offline question raise nothing (ADR 0025 §5)."""
    db, _ = _db(tmp_path)
    home = tmp_path / "home"
    for state in ("ERROR", "OFF"):
        _update_state(home, _available_state(status=state, available=None))
        assert _by_code(_collect(db, home), "update_available") == []
    _update_state(home, _available_state(status="ERROR", offline=True))
    assert _by_code(_collect(db, home), "update_available") == []


def test_update_failed_is_a_warning_that_lasts_a_fortnight(tmp_path: Path) -> None:
    db, _ = _db(tmp_path)
    home = tmp_path / "home"
    _update_state(
        home,
        _available_state(
            status="UP_TO_DATE",
            available=None,
            last_result={
                "status": "ROLLED_BACK",
                "at": _stamp(NOW - timedelta(days=2)),
                "reason": "the new Engine did not answer within 120 s.",
                "from": {"version": "0.1.0"},
                "to": {"version": "0.2.0", "commit": "bbb2222"},
            },
        ),
    )

    alert = _one(_collect(db, home), "update_failed")

    assert alert["severity"] == "warning"
    assert "0.2.0" in alert["title"]
    assert "did not answer" in alert["detail"]
    assert alert["params"]["installed_version"] == "0.1.0"


def test_update_failed_goes_away_after_a_fortnight(tmp_path: Path) -> None:
    db, _ = _db(tmp_path)
    home = tmp_path / "home"
    _update_state(
        home,
        _available_state(
            status="UP_TO_DATE",
            available=None,
            last_result={
                "status": "FAILED",
                "at": _stamp(NOW - timedelta(days=15)),
                "reason": "the helper ended without a result.",
                "from": {"version": "0.1.0"},
                "to": {"version": "0.2.0", "commit": "bbb2222"},
            },
        ),
    )

    assert _by_code(_collect(db, home), "update_failed") == []


def test_update_failed_goes_away_when_a_newer_version_is_offered(tmp_path: Path) -> None:
    db, _ = _db(tmp_path)
    home = tmp_path / "home"
    _update_state(
        home,
        _available_state(
            available={"version": "0.3.0", "tag": "v0.3.0", "commit": "ccc3333"},
            last_result={
                "status": "ROLLED_BACK",
                "at": _stamp(NOW - timedelta(days=1)),
                "reason": "the new Engine did not answer.",
                "from": {"version": "0.1.0"},
                "to": {"version": "0.2.0", "commit": "bbb2222"},
            },
        ),
    )

    document = _collect(db, home)

    assert "update_failed" not in _codes(document)
    assert _one(document, "update_available")["params"]["version"] == "0.3.0"


def test_a_successful_update_raises_no_failed_alert(tmp_path: Path) -> None:
    db, _ = _db(tmp_path)
    home = tmp_path / "home"
    _update_state(
        home,
        _available_state(
            status="UP_TO_DATE",
            available=None,
            last_result={
                "status": "DONE",
                "at": _stamp(NOW - timedelta(hours=1)),
                "reason": "",
                "from": {"version": "0.1.0"},
                "to": {"version": "0.2.0", "commit": "bbb2222"},
            },
        ),
    )

    assert _by_code(_collect(db, home), "update_failed") == []


# --- the remedies of the last three codes (mcp-alerts-2, mcp-alerts-7) ------------------------------------------------

def _gone_project(db: Path, home: Path, key: str = "gamma") -> None:
    """A registered project whose folder is not there any more."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES(?, 'Gamma Repo', ?, 'p-2')""",
            (key, str(home / "gone")),
        )
        conn.commit()


def test_the_disk_low_alert_offers_the_retention_pass_as_a_routine_operation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """mcp-alerts-2: the retention pass is a Routine operation of the Engine screen, so the bell runs it."""
    monkeypatch.setattr(repairs, "data_disk_free", lambda path: 1024 ** 3)

    document = _collect(env["db"], env["home"], config=env["config"])

    alert = _one(document, "disk_low")
    assert alert["remedy"]["operation"] == {
        "family": "maintenance.prune",
        "payload": {"dry_run": False},
        "label": "Run the retention pass",
    }
    # The command stays: it is the same fix from a terminal.
    assert alert["remedy"]["command"] == "agimaestro maintenance prune"


def test_the_repo_missing_command_quotes_a_folder_whose_path_has_a_space(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """mcp-alerts-7: the command is copied into a shell, where an unquoted folder with a space is two arguments."""
    found = env["home"] / "my repos" / "gamma"
    found.mkdir(parents=True)
    _gone_project(env["db"], env["home"])
    monkeypatch.setattr(repairs, "moved_candidates", lambda *args, **kwargs: [found])

    document = _collect(env["db"], env["home"], config=env["config"])

    alert = next(one for one in document["alerts"]
                 if one["code"] == "repo_missing" and one["subject"]["id"] == "gamma")
    assert alert["remedy"]["command"] == f'agimaestro register --key gamma --path "{found}"'
    # The button is unaffected: the operation carries the path as a value, not as command text.
    assert alert["remedy"]["operation"]["payload"]["path"] == str(found)
