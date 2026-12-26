"""The program's warnings and errors, with their remedies (ADR 0018 §2).

One document, built from the program's own records on every read, that the local HTTP API (``GET /api/v1/alerts``),
the MCP read tool (``agimaestro_alerts``) and the GUI's bell answer: every warning and error the program knows about,
what it means in plain words, and what fixes it.

- **Nothing is stored but the dismissals.** An alert is derived from the record that carries the fact — a job row, a
  run, a project, a quota window, the Engine's own status — so it can never go stale against the record it describes.
  ``alert_dismissals`` (migration 44) keeps one row per alert id the owner dismissed, and nothing else.
- **The id is ``<code>:<subject>``.** ``job_failed:JOB-20261207T190600Z-1a2b3c4d``, ``quota_unreadable:mistral``. The
  subject is the job, the run, the project or the pool the alert is about, so an alert whose facts change gets a new
  id and shows again: a job that fails twice is two ids, and a pool that becomes readable loses its alert.
- **What a repair could not put right is an alert.** ``repo_missing``, ``repositories_unregistered`` and ``disk_low``
  report what the upkeep pass of ADR 0025 §1 saw and left to the owner; a repair that worked raises no alert at all.
- **Every code is one small function.** Each reads the builder that already computes the fact — ``jobs`` for the
  queue, ``usage`` for the quota windows, ``quota_reserve`` for the reserves, ``tool_runner.tools_status`` for the
  pinned tools, ``model_catalog``/``model_notices`` for the routing table, ``audit_launcher`` for a lost process,
  ``notifications`` for the outbox — and never re-derives what that builder already answers.
- **The text is English and the facts are scrubbed.** ``title`` is one line, ``detail`` carries the reason the program
  recorded, scrubbed exactly as ``jobs show`` scrubs a log line (``redaction.redact_text``), and ``params`` carries the
  values the GUI's localized texts need. The GUI localizes by ``code``; the advisor reads ``title`` and ``detail``.
- **A remedy is what fixes it.** ``text`` says it in plain words, ``command`` is a terminal command when the fix is
  human-only (the GUI never runs it), and ``screen`` is the GUI route where the owner acts. When the fix is one of the
  Routine operations of ADR 0019 §2.1, ``remedy.operation`` carries ``{"family", "payload", "label"}`` — the family the
  GUI previews and commits, the payload its preview takes, and the label it shows — so the GUI offers the operation
  instead of a command. An alert whose fix is a screen alone (a waiting report, a parked verification) carries none.
- **Dismissed alerts stay in the list** with ``dismissed: true`` and do not count toward ``counts``.

The document is read-only: nothing here writes, and no backend CLI is started. The two probes it reads are the ones
the Engine screen already reads: the autostart entry, through the builder ``engine status`` uses
(``runner._autostart_status``, which never raises and never fails the document), and the pinned tools, through
``tool_runner.tools_status`` — the same document ``GET /api/v1/tools`` answers, which asks the container runtime and,
for a tool whose image is not present, that tool's own ``--version``. Both are slow, so both are cached for five
minutes and never block: a read that finds no cached answer starts the probe in a background thread and says nothing
about tools or autostart until it is ready (no alert rather than a wrong one). A caller that already holds the
autostart entry passes it in — the API keeps its own minute-cached copy — so a read never starts that platform tool
twice. The document itself is cached for thirty seconds per data directory by the two callers that serve it
(``cached_document`` for the MCP tool, the API object for the route), and a dismissal or a restore drops it.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import paths, redaction
from agi_maestro.db import connect

# The three severities, and the order the document lists them in: the errors first.
ERROR = "error"
WARNING = "warning"
INFO = "info"
SEVERITIES: tuple[str, ...] = (ERROR, WARNING, INFO)
SEVERITY_ORDER: Mapping[str, int] = {ERROR: 0, WARNING: 1, INFO: 2}

# Every code the document can carry, each with the module that owns the fact it reports.
CODES: tuple[str, ...] = (
    "job_failed",
    "verification_parked",
    "report_waiting",
    "lost_process",
    "quota_unreadable",
    "quota_low",
    "engine_stopped",
    "autostart_missing",
    "advisor_missing",
    "advisor_panel_unsupported",
    "permission_waiting",
    "attestation_drift",
    "cli_updated",
    "models_changed",
    "backends_changed",
    "model_review_failed",
    "quota_pool_unknown",
    "published_index_unreadable",
    "model_identity_changed",
    "routing_missing",
    "routing_unhealthy",
    "pinned_model_unavailable",
    "tool_missing",
    "notification_failed",
    "repo_unwritable",
    "report_publish_failed",
    "embedding_remote_failed",
    "repo_missing",
    "repositories_unregistered",
    "disk_low",
    "update_available",
    "update_failed",
)

# An update that did not work is a warning for this long; a newer version offered by the origin ends it sooner
# (ADR 0025 §5).
UPDATE_FAILED_DAYS = 14
# A failed job is reported for this long: an old failure the owner never acted on is history, not a warning.
JOB_FAILED_DAYS = 14
# A report that waits for review is a warning after this many days and information before.
REPORT_WAITING_WARNING_DAYS = 3
# How many outbox rows the notification check reads: the recent ones, newest first.
NOTIFICATION_ROWS = 50
# The model notices that are a problem rather than news: a model that disappeared, one that was withdrawn, and a
# routing proposal that waits for the owner's approval.
ROUTING_NOTICE_KINDS: tuple[str, ...] = ("MODELS_REMOVED", "MODEL_WITHDRAWN", "PROPOSAL_WAITING")
# The recorded results that mean "the backend did not prove which model answered": a substitution (the CLI answered
# with another model line) and every attestation failure. A probe or gate run that ended ERROR for another reason — a
# timeout, a CLI error, a quota refusal — is not an identity verdict and never raises the drift alert.
ATTESTATION_FAILURE_STATUSES: tuple[str, ...] = ("ATTESTATION_FAILED",)
ATTESTATION_FAILURE_MARKERS: tuple[str, ...] = ("MODEL_SUBSTITUTED",)
# The recorded results that prove a backend did attest a model: a PASSED probe, or a run whose attestation reached
# ``RUNTIME_ATTESTED``. One of them before the failing run is what makes a drift a drift.
ATTESTED_STATUSES: tuple[str, ...] = ("PASSED",)
ATTESTED_LEVELS: tuple[str, ...] = ("RUNTIME_ATTESTED",)
# The recorded failures that mean "this process could not write inside the repository": a missing file, a permission
# error, a Windows access error (2: not found, 5: access denied) or a POSIX ``EACCES``. The repository path has to
# appear in the same text.
WRITE_FAILURE_MARKERS: tuple[str, ...] = (
    "FileNotFoundError",
    "PermissionError",
    "WinError 2",
    "WinError 5",
    "Errno 13",
)

# The document is rebuilt from the program's own records, and the GUI's Overview card and its bell read it together:
# a caller that reads it again within this many seconds gets the document it already built.
DOCUMENT_CACHE_SECONDS = 30.0
# The two slow sources (the pinned tools and the autostart entry) each run a process, so their answers are kept for
# five minutes and a read never waits for one: a missing answer is computed in a background thread.
SLOW_SOURCE_CACHE_SECONDS = 300.0

# The document cache of the MCP tool, keyed by the data directory, and the slow sources' answers, keyed by the source
# and the data directory. One lock guards both, and the pending set says which background reads are already running.
_cache_lock = threading.Lock()
_document_cache: dict[str, tuple[datetime, dict[str, Any]]] = {}
_slow_cache: dict[tuple[str, str], tuple[datetime, Any]] = {}
_slow_pending: set[tuple[str, str]] = set()

# The GUI routes a remedy points at (the client-side routes of `ui/router.js`).
SCREEN_JOBS = "/ui/jobs"
SCREEN_RUNS = "/ui/runs"
SCREEN_PROJECTS = "/ui/projects"
SCREEN_USAGE = "/ui/usage"
SCREEN_MODELS = "/ui/models"
SCREEN_ENGINE = "/ui/engine"
SCREEN_SETTINGS = "/ui/settings"
SCREEN_UPKEEP = "/ui/upkeep"
# The advisor panel is a side panel of every screen (ADR 0018 §4), so its remedy points at the overview, where the
# owner lands with the panel open.
SCREEN_ADVISOR = "/ui/"

# The bounds of the document's text fields. The MCP tool's output schema refuses a longer value, so a record that
# carries a very long error is cut here instead of failing the tool: the alert still says what happened.
MAX_SUBJECT_ID_CHARS = 200
MAX_TITLE_CHARS = 512
MAX_LABEL_CHARS = 512
MAX_DETAIL_CHARS = 8000
MAX_REMEDY_CHARS = 4000
MAX_COMMAND_CHARS = 1024
MAX_SCREEN_CHARS = 256
# The bounds of a remedy's operation: the family name and the label the GUI shows.
MAX_OPERATION_FAMILY_CHARS = 64
MAX_OPERATION_LABEL_CHARS = 256
# How many unregistered repositories one information alert names (ADR 0025 §1: "lists up to five").
MAX_UNREGISTERED_LISTED = 5
# What a shell reads in an argument instead of a literal: a space, a quote, an operator or a glob. A path that carries
# one is double-quoted inside a copyable command, so a folder called "my repo" copies as one argument.
_COMMAND_UNSAFE = " \t\n\"'`$&|;<>()*?[]{}!#~"


def _command_path(path: str) -> str:
    """A path inside a copyable command: double-quoted when it carries whitespace or a shell metacharacter."""
    text = str(path)
    if not any(character.isspace() or character in _COMMAND_UNSAFE for character in text):
        return text
    return '"' + text.replace('"', '\\"') + '"'


# --- the document ----------------------------------------------------------------------------------------------------

def collect(
    db_path: Path | str,
    home: Path | str,
    config: Mapping[str, Any] | None = None,
    *,
    now: Any = None,
    autostart: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The alerts document: every warning and error with its remedy, and the counts of the ones not dismissed.

    ``db_path`` is the database the records are read from and ``home`` the data directory the Engine's own status and
    the pinned tools are read from. ``config`` is the parsed ``config.toml``, read here when it is ``None``; a file
    that cannot be read is treated as the built-in defaults, because a broken configuration must not take the list of
    what is wrong down with it. ``now`` is the clock (an aware datetime, or a stored timestamp).

    ``autostart`` is the platform's autostart entry when the caller already holds it — the API keeps it cached for a
    minute, because the probe runs a platform tool — and ``None`` reads the cached entry here
    (:func:`autostart_document`), which never blocks. It never raises.
    """
    moment = _moment(now)
    db_file = Path(db_path)
    home_path = Path(home)
    settings = _config(config)
    alerts: list[dict[str, Any]] = []
    if db_file.is_file():
        with connect(db_file) as conn:
            alerts.extend(_job_failed_alerts(conn, moment))
            alerts.extend(_verification_parked_alerts(conn, moment))
            alerts.extend(_report_waiting_alerts(conn, moment))
            alerts.extend(_lost_process_alerts(conn, db_file, home_path))
            alerts.extend(_repo_unwritable_alerts(conn))
            alerts.extend(_report_publish_alerts(conn))
            alerts.extend(_embedding_remote_alerts(conn, settings, moment))
            alerts.extend(_notification_alerts(conn))
            alerts.extend(_repo_missing_alerts(conn, db_file, settings))
            alerts.extend(_unregistered_repositories_alert(conn))
        alerts.extend(_quota_alerts(db_file, moment, settings))
        alerts.extend(_advisor_alerts(db_file, settings))
        alerts.extend(_permission_waiting_alerts(db_file, moment))
        alerts.extend(_attestation_drift_alerts(db_file))
        alerts.extend(_cli_updated_alerts(db_file, moment))
        alerts.extend(_models_changed_alerts(db_file, moment))
        alerts.extend(_backends_changed_alerts(db_file, moment))
        alerts.extend(_model_review_failed_alerts(db_file))
        alerts.extend(_quota_pool_unknown_alerts(db_file))
        alerts.extend(_published_index_alerts(db_file))
        alerts.extend(_model_identity_changed_alerts(db_file, moment))
        alerts.extend(_routing_alerts(db_file))
        alerts.extend(_pinned_model_alerts(db_file, settings))
    alerts.extend(_engine_alerts(home_path, moment, autostart))
    alerts.extend(_tool_alerts(home_path, moment))
    alerts.extend(_disk_low_alert(home_path, moment))
    alerts.extend(_update_alerts(home_path, moment))
    dismissed = _dismissed_ids(db_file)
    for alert in alerts:
        alert["dismissed"] = alert["id"] in dismissed
    alerts.sort(key=_order)
    counts = {severity: 0 for severity in SEVERITIES}
    for alert in alerts:
        if not alert["dismissed"]:
            counts[str(alert["severity"])] += 1
    return {"alerts": alerts, "counts": counts, "generated_at": moment.isoformat()}


def cached_document(
    db_path: Path | str,
    home: Path | str,
    config: Mapping[str, Any] | None = None,
    *,
    now: Any = None,
    autostart: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The alerts document, cached for thirty seconds per data directory: the MCP tool's read.

    An advisor turn that reads the alerts twice in a row gets the document it already built, and a dismissal or a
    restore drops it (:func:`dismiss`, :func:`restore`). The route keeps its own cache inside the API object, so the
    two surfaces never share a stale copy. The answer is a copy: a caller that filters or edits it cannot change what
    the next read answers.
    """
    moment = _moment(now)
    key = str(Path(home))
    with _cache_lock:
        cached = _document_cache.get(key)
        if cached is not None and (moment - cached[0]).total_seconds() < DOCUMENT_CACHE_SECONDS:
            return copy.deepcopy(cached[1])
    document = collect(db_path, home, config, now=moment, autostart=autostart)
    with _cache_lock:
        _document_cache[key] = (moment, document)
    return copy.deepcopy(document)


def _invalidate_documents() -> None:
    """Drop every cached document: a dismissal changes the one of its data directory, and a rebuild is cheap."""
    with _cache_lock:
        _document_cache.clear()


def autostart_document(home: Path | str, *, now: Any = None) -> dict[str, Any]:
    """The platform's autostart entry, cached for five minutes and never blocking.

    The probe runs a platform tool (a scheduled task query, ``systemctl`` or ``launchctl``), so a read never waits for
    it: until the first answer exists the document is ``{"checking": True}``, which reports no autostart alert (no
    alert rather than a wrong one). The API passes its own minute-cached entry instead, and the MCP tool passes this
    one, so neither read starts the probe twice.
    """
    from agi_maestro.engine import runner

    home_path = Path(home)
    probe = runner._autostart_status
    entry = _slow_source("autostart", home_path, lambda: probe(home_path), _moment(now))
    return dict(entry) if isinstance(entry, dict) else {"checking": True}


def _slow_source(kind: str, home: Path, builder: Callable[[], Any], moment: datetime) -> Any:
    """A slow source's cached answer, or ``None`` while its first read runs in a background thread.

    ``builder`` is captured before the thread starts, so the read runs the function the caller saw, and a probe that
    fails stores ``None``: the next read within five minutes says nothing about that source instead of retrying it on
    every request.
    """
    key = (kind, str(home))
    with _cache_lock:
        cached = _slow_cache.get(key)
        if cached is not None and (moment - cached[0]).total_seconds() < SLOW_SOURCE_CACHE_SECONDS:
            return cached[1]
        if key in _slow_pending:
            return None
        _slow_pending.add(key)
    threading.Thread(
        target=_refresh_slow_source,
        args=(key, builder, moment),
        name=f"agm-alerts-{kind}",
        daemon=True,
    ).start()
    return None


def _refresh_slow_source(key: tuple[str, str], builder: Callable[[], Any], moment: datetime) -> None:
    """Run one slow source once and store its answer; a probe that cannot answer stores ``None``."""
    try:
        value = builder()
    except Exception:  # noqa: BLE001 - a probe that cannot answer makes no claim
        value = None
    with _cache_lock:
        _slow_pending.discard(key)
        _slow_cache[key] = (moment, value)


def _alert(
    *,
    code: str,
    severity: str,
    subject_kind: str,
    subject_id: str,
    subject_label: str,
    since: Any,
    title: str,
    detail: str,
    remedy_text: str,
    command: str | None = None,
    screen: str | None = None,
    operation: Mapping[str, Any] | None = None,
    params: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One alert of the document: its stable id, its subject, the facts and the remedy.

    Every text field goes through :func:`agi_maestro.redaction.redact_text`, so a token that reached a job's error is
    ``<REDACTED>`` here exactly as it is in ``jobs show``, and no field of the document can carry a secret. The
    program's own sentences are unaffected: the scrubber only replaces secret-shaped values. Each field is cut to the
    bound the MCP tool's output schema declares, so a record with a very long error never fails the tool.

    ``operation`` is the GUI operation that fixes the alert, when the fix is one of the Routine families of ADR 0019
    §2.1: ``{"family", "payload", "label"}``, the payload being the one the family's preview takes. An alert whose fix
    is a terminal command carries no operation, and neither does one whose fix is a screen alone.
    """
    key = _bounded(str(subject_id), MAX_SUBJECT_ID_CHARS)
    remedy: dict[str, Any] = {
        "text": _bounded(redaction.redact_text(remedy_text), MAX_REMEDY_CHARS),
        "command": _bounded(command, MAX_COMMAND_CHARS) if command else None,
        "screen": _bounded(screen, MAX_SCREEN_CHARS) if screen else None,
    }
    if operation:
        remedy["operation"] = _operation_document(operation)
    return {
        "id": f"{code}:{key}",
        "code": code,
        "severity": severity,
        "subject": {
            "kind": subject_kind,
            "id": key,
            "label": _bounded(redaction.redact_text(subject_label), MAX_LABEL_CHARS),
        },
        "since": _iso(since),
        "title": _bounded(redaction.redact_text(title), MAX_TITLE_CHARS),
        "detail": _bounded(redaction.redact_text(detail), MAX_DETAIL_CHARS),
        "remedy": remedy,
        "params": _scrub_params(params),
        "dismissed": False,
    }


def _operation_document(operation: Mapping[str, Any]) -> dict[str, Any]:
    """One remedy's operation, bounded like every other field: the family, the payload and the label."""
    payload = operation.get("payload")
    return {
        "family": _bounded(str(operation.get("family") or ""), MAX_OPERATION_FAMILY_CHARS),
        "payload": dict(payload) if isinstance(payload, Mapping) else {},
        "label": _bounded(redaction.redact_text(str(operation.get("label") or "")), MAX_OPERATION_LABEL_CHARS),
    }


def _operation(family: str, payload: Mapping[str, Any], label: str) -> dict[str, Any]:
    """One remedy's operation, built by the registry that owns the families (ADR 0019 §1)."""
    from agi_maestro import gui_decisions

    return gui_decisions.operation(family, payload, label)


def _bounded(value: str, limit: int) -> str:
    """A text field cut to its bound, with an ellipsis when it was longer."""
    text = str(value)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _scrub_params(params: Mapping[str, Any] | None) -> dict[str, Any]:
    """The values the GUI's localized texts need, with every string scrubbed and bounded like ``detail``."""
    out: dict[str, Any] = {}
    for key, value in (params or {}).items():
        if isinstance(value, str):
            out[str(key)] = _bounded(redaction.redact_text(value), MAX_DETAIL_CHARS)
        elif isinstance(value, (list, tuple)):
            out[str(key)] = [
                _bounded(redaction.redact_text(item), MAX_DETAIL_CHARS) if isinstance(item, str) else item
                for item in value
            ]
        else:
            out[str(key)] = value
    return out


def _order(alert: Mapping[str, Any]) -> tuple[int, float, str]:
    """The document's order: the errors first, then the newest of each severity, then the id."""
    moment = _parse_time(alert.get("since"))
    return (
        SEVERITY_ORDER.get(str(alert.get("severity")), len(SEVERITIES)),
        -(moment.timestamp() if moment is not None else 0.0),
        str(alert.get("id") or ""),
    )


# --- 1. a failed job -------------------------------------------------------------------------------------------------

def _job_failed_alerts(conn: sqlite3.Connection, now: datetime) -> list[dict[str, Any]]:
    """``job_failed``: an Engine job that ended ``FAILED`` or ``NEEDS_ATTENTION`` in the last 14 days.

    The reason is the job's own ``error``; for an audit, the verification queue's ``last_error_code`` and
    ``last_error_message`` are added, so a ``WORKER_EXCEPTION`` says what the worker failed on instead of only that
    the audit stopped. The remedy comes from the job's kind and reason: a crashed verification is requeued, a parked
    job names the command it asks for, and an audit that failed is re-run.

    A failed job whose work a later job did is over: once a job of the same kind and project succeeded after it, the
    alert is gone. Only a kind whose every job does the same work is cleared this way (:data:`REPEATED_JOB_KINDS`), and
    a job parked for the owner stays until it is resumed or cancelled.
    """
    since = _stamp(now - timedelta(days=JOB_FAILED_DAYS))
    rows = conn.execute(
        """SELECT job_id, kind, project_key, state, error, result_json, finished_at, updated_at, created_at
             FROM engine_jobs
            WHERE state IN ('FAILED', 'NEEDS_ATTENTION')
              AND datetime(COALESCE(finished_at, updated_at, created_at)) >= datetime(?)
            ORDER BY datetime(COALESCE(finished_at, updated_at, created_at)) DESC""",
        (since,),
    ).fetchall()
    alerts: list[dict[str, Any]] = []
    for row in rows:
        job = dict(row)
        job_id = str(job.get("job_id") or "").strip()
        if not job_id or _work_done_since(conn, job):
            continue
        run_id = _job_run_id(conn, job)
        verification = _verification_failure(conn, run_id) if run_id else None
        reason = str(job.get("error") or "")
        remedy = _job_remedy(job, verification, run_id)
        alerts.append(
            _alert(
                code="job_failed",
                severity=ERROR,
                subject_kind="job",
                subject_id=job_id,
                subject_label=f"{job.get('kind') or 'engine'} job {job_id}",
                since=job.get("finished_at") or job.get("updated_at") or job.get("created_at"),
                title=_job_title(job),
                detail=_job_detail(job, reason, verification),
                remedy_text=remedy["text"],
                command=remedy["command"],
                screen=remedy["screen"],
                operation=remedy.get("operation"),
                params={
                    "job_id": job_id,
                    "kind": str(job.get("kind") or ""),
                    "project_key": str(job.get("project_key") or ""),
                    "state": str(job.get("state") or ""),
                    "reason": reason,
                    "run_id": run_id,
                    "verification_code": (verification or {}).get("last_error_code"),
                    "verification_message": (verification or {}).get("last_error_message"),
                },
            )
        )
    return alerts


# The kinds whose next job does the whole work of the one before it. A delivery, an execution or a publication is about
# one run's own result, so another one that succeeded says nothing about the one that failed.
REPEATED_JOB_KINDS: frozenset[str] = frozenset({
    "audit", "maintenance", "model_sync", "model_check", "model_review", "advisor_report", "upkeep",
})


def _work_done_since(conn: sqlite3.Connection, job: Mapping[str, Any]) -> bool:
    """Whether a later job of the same kind and project succeeded, so the failed one is history."""
    if str(job.get("state") or "") != "FAILED" or str(job.get("kind") or "") not in REPEATED_JOB_KINDS:
        return False
    ended = job.get("finished_at") or job.get("updated_at") or job.get("created_at")
    return conn.execute(
        """SELECT 1 FROM engine_jobs
            WHERE kind=? AND COALESCE(project_key, '')=? AND state='SUCCEEDED'
              AND datetime(COALESCE(finished_at, updated_at, created_at)) > datetime(?) LIMIT 1""",
        (str(job.get("kind")), str(job.get("project_key") or ""), ended),
    ).fetchone() is not None


def _job_title(job: Mapping[str, Any]) -> str:
    """One line naming the job and what happened to it."""
    kind = str(job.get("kind") or "engine")
    job_id = str(job.get("job_id") or "")
    if str(job.get("state") or "") == "NEEDS_ATTENTION":
        return f"The {kind} job {job_id} stopped and waits for you"
    return f"The {kind} job {job_id} failed"


def _job_detail(job: Mapping[str, Any], reason: str, verification: Mapping[str, Any] | None) -> str:
    """The facts: the job's own reason, and the verification queue's error when the job is an audit."""
    state = str(job.get("state") or "")
    if reason.strip():
        parts = [f"The job ended {state} with: {reason.strip()}"]
    else:
        parts = [f"The job ended {state} without a recorded reason."]
    if verification:
        code = str(verification.get("last_error_code") or "").strip()
        message = str(verification.get("last_error_message") or "").strip()
        if code or message:
            parts.append(
                "The second-pass verification recorded "
                + (code or "an error")
                + (f": {message}" if message else "")
                + "."
            )
    return " ".join(parts)


def _job_remedy(
    job: Mapping[str, Any], verification: Mapping[str, Any] | None, run_id: str | None
) -> dict[str, Any]:
    """What fixes the job, from its kind and its reason: the command, the screen, and the GUI operation.

    A parked job is resumed with ``jobs.resume``, an audit whose verification worker crashed is requeued with
    ``verification.recover``, and an audit that failed is started again with ``audit.start`` (ADR 0019 §1). The
    command stays in the answer: it is the same fix, and the terminal is still a way to run it.
    """
    from agi_maestro import gui_decisions

    kind = str(job.get("kind") or "")
    state = str(job.get("state") or "")
    job_id = str(job.get("job_id") or "")
    project_key = str(job.get("project_key") or "")
    screen = f"{SCREEN_JOBS}/{job_id}"
    result = _json(job.get("result_json"))
    asked = str(result.get("command") or "").strip() if isinstance(result, dict) else ""
    code = str((verification or {}).get("last_error_code") or "").strip()
    if state == "NEEDS_ATTENTION":
        return {
            "text": (
                "The job stopped and waits for you: it does not retry by itself. Read the reason above, fix what it "
                "names, then run the command the job asks for, or cancel the job."
            ),
            "command": asked or f"agimaestro jobs show {job_id}",
            "screen": screen,
            "operation": _operation(
                gui_decisions.FAMILY_JOBS_RESUME, {"job_id": job_id}, "Resume the job"
            ),
        }
    if kind == "audit" and code == "WORKER_EXCEPTION":
        command = (
            f"agimaestro recover-verification --project {project_key} --run-id {run_id} --action requeue"
            if project_key and run_id
            else f"agimaestro jobs show {job_id}"
        )
        return {
            "text": (
                "The verification worker crashed before it answered, so the audit stopped with the reason above. "
                "Requeue the verification with the command, or start a new audit with "
                "`agimaestro audit-now --project <key>`."
            ),
            "command": command,
            "screen": screen,
            "operation": (
                _operation(
                    gui_decisions.FAMILY_VERIFICATION_RECOVER,
                    {"project_key": project_key, "run_id": run_id, "action": "requeue"},
                    "Requeue the verification",
                )
                if project_key and run_id
                else None
            ),
        }
    if kind == "audit":
        return {
            "text": (
                "The audit stopped with the reason above. Read the job's log with `agimaestro jobs show`, fix what "
                "the reason names, then start a new audit."
            ),
            "command": (
                f"agimaestro audit-now --project {project_key}"
                if project_key
                else f"agimaestro jobs show {job_id}"
            ),
            "screen": screen,
            "operation": (
                _operation(
                    gui_decisions.FAMILY_AUDIT_START, {"project_key": project_key}, "Start a new audit"
                )
                if project_key
                else None
            ),
        }
    return {
        "text": (
            "The job stopped with the reason above. Read its log with `agimaestro jobs show`, fix what the reason "
            "names, and let the next run of its kind try again."
        ),
        "command": f"agimaestro jobs show {job_id}",
        "screen": screen,
        "operation": None,
    }


def _job_run_id(conn: sqlite3.Connection, job: Mapping[str, Any]) -> str | None:
    """The audit run the job owns: the run that names it, else the ``run_id`` its result carries."""
    job_id = str(job.get("job_id") or "")
    if job_id:
        row = conn.execute(
            "SELECT run_id FROM audit_runs WHERE engine_job_id=? ORDER BY started_at DESC, rowid DESC LIMIT 1",
            (job_id,),
        ).fetchone()
        if row is not None and row["run_id"]:
            return str(row["run_id"])
    result = _json(job.get("result_json"))
    if isinstance(result, dict) and result.get("run_id"):
        return str(result["run_id"])
    return None


def _verification_failure(conn: sqlite3.Connection, run_id: str) -> dict[str, Any] | None:
    """The newest verification queue row of a run that recorded an error, or ``None``."""
    try:
        row = conn.execute(
            """SELECT status, last_error_code, last_error_message, attempt_count, max_attempts, next_attempt_at
                 FROM verification_dispatch_queue
                WHERE audit_run_id=? AND (last_error_code IS NOT NULL OR last_error_message IS NOT NULL)
                ORDER BY rowid DESC LIMIT 1""",
            (str(run_id),),
        ).fetchone()
    except sqlite3.Error:  # a database without the table has no verification failure to report
        return None
    return dict(row) if row is not None else None


# --- 2. a parked verification ----------------------------------------------------------------------------------------

def _verification_parked_alerts(conn: sqlite3.Connection, now: datetime) -> list[dict[str, Any]]:
    """``verification_parked``: a run whose second-pass verification waits for a retry, with its ``retry_at``.

    The queue row is the record: ``QUEUED`` or ``RETRYABLE_FAILURE`` with attempts left and a ``next_attempt_at`` is
    a verification that will try again by itself, which is what a provider quota refusal leaves behind. The run has
    to still be in a verification state, so a queue row a finished run left behind is never reported. The remedy is
    the audit that resumes the parked verification, so the alert offers ``audit.start`` as its operation.
    """
    from agi_maestro import gui_decisions

    rows = conn.execute(
        """SELECT q.job_id, q.audit_run_id, q.project_key, q.status, q.next_attempt_at, q.last_error_code,
                  q.last_error_message, q.attempt_count, q.max_attempts, q.updated_at
             FROM verification_dispatch_queue q
             JOIN audit_runs r ON r.run_id = q.audit_run_id
            WHERE q.status IN ('QUEUED', 'RETRYABLE_FAILURE')
              AND q.next_attempt_at IS NOT NULL
              AND q.attempt_count < q.max_attempts
              AND r.status IN ('VERIFICATION_PENDING', 'VERIFICATION_DISPATCHING')
            ORDER BY datetime(q.next_attempt_at) ASC""",
    ).fetchall()
    alerts: list[dict[str, Any]] = []
    for row in rows:
        queue = dict(row)
        run_id = str(queue.get("audit_run_id") or "").strip()
        if not run_id:
            continue
        project_key = str(queue.get("project_key") or "")
        retry_at = str(queue.get("next_attempt_at") or "")
        code = str(queue.get("last_error_code") or "").strip()
        message = str(queue.get("last_error_message") or "").strip()
        detail = (
            f"The second-pass verification of run {run_id} waits for a retry at {retry_at}"
            + (f" ({code}" + (f": {message}" if message else "") + ")" if code else "")
            + ". A provider quota refusal parks it this way; it resumes by itself when the window resets."
        )
        alerts.append(
            _alert(
                code="verification_parked",
                severity=WARNING,
                subject_kind="run",
                subject_id=run_id,
                subject_label=f"run {run_id}",
                since=queue.get("updated_at"),
                title=f"The verification of run {run_id} waits for a retry",
                detail=detail,
                remedy_text=(
                    "Nothing to do while the window is closed: the verification retries by itself at the time "
                    "above. If it does not, start the audit again with the command, which resumes the parked "
                    "verification instead of starting a second one."
                ),
                command=f"agimaestro audit-now --project {project_key}" if project_key else None,
                screen=f"{SCREEN_RUNS}/{run_id}",
                operation=(
                    _operation(
                        gui_decisions.FAMILY_AUDIT_START, {"project_key": project_key}, "Start the audit again"
                    )
                    if project_key
                    else None
                ),
                params={
                    "run_id": run_id,
                    "project_key": project_key,
                    "retry_at": retry_at,
                    "reason": code,
                    "message": message,
                    "attempts": int(queue.get("attempt_count") or 0),
                    "max_attempts": int(queue.get("max_attempts") or 0),
                },
            )
        )
    return alerts


# --- 3. a report waiting for review ----------------------------------------------------------------------------------

def _report_waiting_alerts(conn: sqlite3.Connection, now: datetime) -> list[dict[str, Any]]:
    """``report_waiting``: a run ``READY_FOR_REVIEW``; a warning after three days, information before.

    The detail says what the schedule gate really does with a waiting report: the Engine's scheduled audit runs the
    gate with ``scheduled=True`` (``engine/audit.py``), so a new audit *replaces* the waiting report instead of skipping
    the project — the report is archived and its open findings are matched again — unless the user is acting on it (a
    running fix, or a fix approval still in force), and then the run ends ``SKIPPED_AWAITING_REVIEW``. The legacy
    ``scheduled-audit`` command is the one that skips, and it is not what the Engine's schedules run.
    """
    rows = conn.execute(
        """SELECT run_id, project_key, status, started_at, finished_at
             FROM audit_runs
            WHERE status = 'READY_FOR_REVIEW'
            ORDER BY datetime(COALESCE(finished_at, started_at)) ASC""",
    ).fetchall()
    alerts: list[dict[str, Any]] = []
    for row in rows:
        run = dict(row)
        run_id = str(run.get("run_id") or "").strip()
        if not run_id:
            continue
        project_key = str(run.get("project_key") or "")
        since = run.get("finished_at") or run.get("started_at")
        days = _days_since(since, now)
        severity = WARNING if days is not None and days >= REPORT_WAITING_WARNING_DAYS else INFO
        waited = f"{days:.1f} days" if days is not None else "an unknown time"
        alerts.append(
            _alert(
                code="report_waiting",
                severity=severity,
                subject_kind="run",
                subject_id=run_id,
                subject_label=f"run {run_id}",
                since=since,
                title=f"The report of run {run_id} waits for your review",
                detail=(
                    f"The run finished {waited} ago and its report still waits for a decision on its findings. "
                    "A new audit of the project replaces this report instead of adding a second one: the waiting "
                    "run is archived and its open findings are matched again, so decide on it before the next "
                    "scheduled audit."
                ),
                remedy_text=(
                    "Open the run, read the report and save a decision on each finding (APPLY, DEFER, DISMISS or "
                    "SKIP). Nothing else moves the run forward."
                ),
                screen=f"{SCREEN_RUNS}/{run_id}",
                params={
                    "run_id": run_id,
                    "project_key": project_key,
                    "days": round(days, 1) if days is not None else None,
                    "warning_days": REPORT_WAITING_WARNING_DAYS,
                },
            )
        )
    return alerts


# --- 4. a lost audit process -----------------------------------------------------------------------------------------

def _lost_process_alerts(
    conn: sqlite3.Connection, db_path: Path, home: Path
) -> list[dict[str, Any]]:
    """``lost_process``: a project whose audit process died before it finished.

    The fact is ``audit_launcher.lost_process_projects``'s own answer — the function ``agimaestro_get_status``
    reports ``lost_process`` from — so the two surfaces can never disagree. Nothing is recovered here: the next
    audit marks the run ``FAILED`` and starts a new one.
    """
    from agi_maestro import gui_decisions
    from agi_maestro.audit_launcher import lost_process_projects

    try:
        lost = lost_process_projects(db_path, home)
    except Exception:  # noqa: BLE001 - a status read never fails on one project's lock
        return []
    alerts: list[dict[str, Any]] = []
    for project_key in sorted(lost):
        project = _project(conn, project_key)
        alerts.append(
            _alert(
                code="lost_process",
                severity=ERROR,
                subject_kind="project",
                subject_id=project_key,
                subject_label=str(project.get("display_name") or project_key),
                since=None,
                title=f"The audit process of {project_key} is gone",
                detail=(
                    f"The audit of project {project_key} recorded a run whose process is no longer running, so the "
                    "run will never finish on its own. The run is not lost: the next audit marks it FAILED and "
                    "starts a new one."
                ),
                remedy_text=(
                    "Start the audit again with the command. It marks the abandoned run FAILED "
                    "(AUDIT_PROCESS_LOST) and starts a new one; nothing else recovers it."
                ),
                command=f"agimaestro audit-now --project {project_key}",
                screen=f"{SCREEN_PROJECTS}/{project_key}",
                operation=_operation(
                    gui_decisions.FAMILY_AUDIT_START, {"project_key": project_key}, "Start the audit again"
                ),
                params={"project_key": project_key},
            )
        )
    return alerts


# --- 5. the quota pools ----------------------------------------------------------------------------------------------

def _quota_alerts(
    db_path: Path, now: datetime, config: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    """``quota_unreadable`` and ``quota_low``: the pools whose quota is unknown, and the ones under their reserve.

    Both come from ``usage.build_usage``'s own ``quota`` block — the document ``GET /api/v1/usage`` answers — so the
    bell and the Usage screen can never disagree. A pool is *unreadable* when none of its windows carries a
    percentage; a pool is *low* when its tightest window is at or below its ``[quota.reserve]`` percentage.
    """
    from agi_maestro import usage

    try:
        document = usage.build_usage(db_path, now=now, config=config)
    except ValueError:
        # A [retention] or [quota.reserve] table that cannot be read (`paths.ConfigError` is a `ValueError`) is
        # reported by the command that needs it; the alerts document still answers everything else.
        return []
    quota = document.get("quota") or {}
    windows = [dict(window) for window in quota.get("windows") or []]
    by_pool: dict[str, list[dict[str, Any]]] = {}
    for window in windows:
        by_pool.setdefault(str(window.get("pool") or ""), []).append(window)
    alerts: list[dict[str, Any]] = []
    alerts.extend(_quota_unreadable_alerts(by_pool))
    alerts.extend(_quota_low_alerts(by_pool))
    return alerts


def _quota_unreadable_alerts(by_pool: Mapping[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """``quota_unreadable``: a pool whose reader answered no percentage, with the reason it gave.

    A pool that has no reader at all is not an alert: nobody can do anything about it, and a new installation began
    with one line of that kind per CLI. The Usage screen says it where the pool is shown.
    """
    from agi_maestro import usage

    alerts: list[dict[str, Any]] = []
    for pool in sorted(by_pool):
        pool_windows = by_pool[pool]
        if not pool or any(window.get("percent_left") is not None for window in pool_windows):
            continue
        if any(window.get("expired") for window in pool_windows):
            # The window's reset time has passed, so its percentage is over rather than unreadable: the dashboard
            # says so with its own reason, and this alert would name the wrong fact (ADR 0016 §2).
            continue
        reason = ""
        for window in pool_windows:
            forecast = window.get("forecast") or {}
            if forecast.get("reason"):
                reason = str(forecast["reason"])
                break
        if reason == usage.REASON_NO_READER:
            continue
        provider = usage.pool_provider(pool)
        via = usage.pool_via(pool)
        owner = f"{provider} ({via})" if provider and via else (provider or via or "an unknown provider")
        alerts.append(
            _alert(
                code="quota_unreadable",
                severity=INFO,
                subject_kind="pool",
                subject_id=pool,
                subject_label=pool,
                since=None,
                title=f"The quota of the pool {pool} is unknown",
                detail=(
                    f"No reader reports how much of the pool {pool} is left ({reason or 'no reading'}). The pool is "
                    f"served by {owner}. The program does not reserve a pool it cannot read: it relies on the "
                    "per-job budget caps and on the provider's own refusal, which parks the job until the window "
                    "resets."
                ),
                remedy_text=(
                    "Nothing to fix: the program never guesses a quota it cannot read. The Usage screen shows the "
                    "same window with the reason, and a job that hits the provider's limit parks itself instead of "
                    "failing."
                ),
                screen=SCREEN_USAGE,
                params={"pool": pool, "reason": reason, "provider": provider, "via": via},
            )
        )
    return alerts


def _quota_low_alerts(by_pool: Mapping[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """``quota_low``: a pool whose tightest window is at or below its ``[quota.reserve]`` percentage."""
    from agi_maestro import usage

    alerts: list[dict[str, Any]] = []
    for pool in sorted(by_pool):
        if not pool:
            continue
        active = [
            window
            for window in by_pool[pool]
            if str((window.get("reserve") or {}).get("state") or "") == "active"
        ]
        if not active:
            continue
        tightest = min(active, key=lambda window: float(window.get("percent_left") or 0.0))
        reserve = tightest.get("reserve") or {}
        percent_left = tightest.get("percent_left")
        percent = reserve.get("percent")
        kinds = ", ".join(str(kind) for kind in reserve.get("for") or [])
        reset_at = tightest.get("reset_at")
        provider = usage.pool_provider(pool)
        via = usage.pool_via(pool)
        owner = f"{provider} ({via})" if provider and via else (provider or via or "an unknown provider")
        alerts.append(
            _alert(
                code="quota_low",
                severity=WARNING,
                subject_kind="pool",
                subject_id=pool,
                subject_label=pool,
                since=tightest.get("read_at"),
                title=f"The pool {pool} is under its reserve",
                detail=(
                    f"The pool {pool} ({owner}) has {percent_left}% left, at or below the {percent}% reserved for "
                    f"{kinds or 'no budget kind'}. Every other budget kind is skipped on this pool until the window "
                    f"resets at {reset_at or 'an unknown time'}."
                ),
                remedy_text=(
                    "Nothing to fix if the reserve is what you meant: the kinds it is kept for still run, and the "
                    "window resets at the time above. If it is not, lower or remove that pool's entry in "
                    "[quota.reserve] on the Settings screen."
                ),
                screen=SCREEN_SETTINGS,
                params={
                    "pool": pool,
                    "percent_left": percent_left,
                    "reserve_percent": percent,
                    "reserve_for": list(reserve.get("for") or []),
                    "reset_at": reset_at,
                    "provider": provider,
                    "via": via,
                },
            )
        )
    return alerts


# --- 6. the Engine ---------------------------------------------------------------------------------------------------

def _engine_alerts(
    home: Path, moment: datetime, autostart: Mapping[str, Any] | None = None
) -> list[dict[str, Any]]:
    """``engine_stopped`` and ``autostart_missing``: the status document's own ``engine`` block.

    ``running`` is ``runner.live_engine_state``'s answer and ``autostart`` is ``runner._autostart_status``'s — the two
    builders ``engine status`` composes — so the bell and the Engine screen read the same facts. A caller that already
    holds the autostart entry (the API caches it for a minute) passes it in; otherwise the cached entry of
    :func:`autostart_document` is read, which never blocks and reports nothing until its first answer exists. The
    probe never raises and never fails the document. The autostart entry's fix is the ``engine.install`` operation,
    which the GUI previews with the same payload ``agimaestro engine install`` builds.
    """
    from agi_maestro import gui_decisions
    from agi_maestro.engine import runner

    try:
        running: bool | None = runner.live_engine_state(home) is not None
    except Exception:  # noqa: BLE001 - a probe that cannot answer makes no claim
        running = None
    entry = dict(autostart) if autostart is not None else autostart_document(home, now=moment)
    alerts: list[dict[str, Any]] = []
    if running is False:
        alerts.append(
            _alert(
                code="engine_stopped",
                severity=ERROR,
                subject_kind="engine",
                subject_id="engine",
                subject_label="Engine",
                since=None,
                title="The Engine is not running",
                detail=(
                    "No Engine process holds this data directory, so no schedule runs, no queued job starts and the "
                    "GUI's screens cannot refresh. The database and the queue are intact: nothing was lost."
                ),
                remedy_text=(
                    "Start it with the command. It picks up the queue where it stopped and runs the schedules that "
                    "are due."
                ),
                command="agimaestro engine start",
                screen=SCREEN_ENGINE,
                params={"running": False},
            )
        )
    if _autostart_missing(entry):
        platform = str(entry.get("platform") or "")
        alerts.append(
            _alert(
                code="autostart_missing",
                severity=WARNING,
                subject_kind="engine",
                subject_id="autostart",
                subject_label="Engine autostart",
                since=None,
                title="The Engine does not start with the machine",
                detail=(
                    f"The platform's autostart entry ({platform or 'unknown platform'}) is "
                    + ("not installed" if not entry.get("installed") else "installed but disabled")
                    + ", so the Engine only runs when you start it by hand. The schedules of the projects run only "
                    "while it runs."
                ),
                remedy_text=(
                    "Install the entry with the command (it asks before it changes anything), or enable the one that "
                    "is already there."
                ),
                command="agimaestro engine install",
                screen=SCREEN_ENGINE,
                operation=_operation(
                    gui_decisions.FAMILY_ENGINE_INSTALL, {}, "Install the Engine at login"
                ),
                params={
                    "platform": platform,
                    "installed": bool(entry.get("installed")),
                    "enabled": bool(entry.get("enabled")),
                },
            )
        )
    return alerts


def _autostart_missing(autostart: Mapping[str, Any]) -> bool:
    """Whether the platform supports an autostart entry and this installation has none that is enabled."""
    if not autostart.get("supported"):
        return False
    return not autostart.get("installed") or not autostart.get("enabled")


# --- 7. the advisor --------------------------------------------------------------------------------------------------

def _advisor_alerts(db_path: Path, config: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """``advisor_missing`` and ``advisor_panel_unsupported``: the advisor the GUI's panel needs.

    The first is "no advisor is set" — what the panel says how to fix (ADR 0018 §4). The second is a configured
    backend the panel cannot run a turn with, because only a backend that attaches the program's MCP server per
    launch carries the panel's short-lived token (``advisor.panel_supported``).
    """
    from agi_maestro import advisor
    from agi_maestro.advisor_settings import AdvisorConfigError, AdvisorSettings

    try:
        settings = AdvisorSettings.from_config(config if config is not None else paths.load_config())
    except (AdvisorConfigError, ValueError) as exc:
        return [
            _alert(
                code="advisor_missing",
                severity=WARNING,
                subject_kind="advisor",
                subject_id="advisor",
                subject_label="Advisor",
                since=None,
                title="No advisor is set",
                detail=(
                    "The [advisor] table of config.toml cannot be read, so no advisor is configured: "
                    f"{redaction.sanitize_exception(exc)}. The GUI's advisor panel cannot answer until one is set."
                ),
                remedy_text="Choose the advisor's backend and model with the command.",
                command="agimaestro advisor set",
                screen=SCREEN_SETTINGS,
                params={"backend": None, "model": None},
            )
        ]
    if settings.backend is None:
        return [
            _alert(
                code="advisor_missing",
                severity=WARNING,
                subject_kind="advisor",
                subject_id="advisor",
                subject_label="Advisor",
                since=None,
                title="No advisor is set",
                detail=(
                    "No advisor backend is configured, so the GUI's advisor panel cannot answer and no weekly "
                    "advisor report is written. The rest of the program works without one."
                ),
                remedy_text=(
                    "Choose the advisor's backend and model with the command. The panel then runs a turn with it."
                ),
                command="agimaestro advisor set",
                screen=SCREEN_SETTINGS,
                params={"backend": None, "model": None},
            )
        ]
    try:
        support = advisor.advisor_support_for(settings.backend)
    except Exception:  # noqa: BLE001 - a backend this machine cannot build supports no panel turn
        support = None
    if advisor.panel_supported(support):
        return []
    supported = advisor.panel_backends()
    names = ", ".join(supported) if supported else "none on this machine"
    return [
        _alert(
            code="advisor_panel_unsupported",
            severity=WARNING,
            subject_kind="advisor",
            subject_id="advisor",
            subject_label="Advisor",
            since=None,
            title=f"The advisor panel cannot run the backend {settings.backend}",
            detail=(
                f"The configured advisor backend '{settings.backend}' does not attach the program's MCP server per "
                "launch, so a panel turn would run with that backend's own long-lived registration instead of the "
                f"panel's short-lived token. The panel supports: {names}. `agimaestro ask` and `agimaestro chat` keep "
                "working with every backend."
            ),
            remedy_text=(
                "Choose one of the backends the panel supports with the command; the panel then runs its turns with "
                "it."
            ),
            command="agimaestro advisor set",
            screen=SCREEN_SETTINGS,
            params={
                "backend": settings.backend,
                "model": settings.model,
                "supported": list(supported),
            },
        )
    ]


def _permission_waiting_alerts(db_path: Path, moment: datetime) -> list[dict[str, Any]]:
    """``permission_waiting``: a permission card whose turn ended and that the owner has not answered (ADR 0020 §4).

    The card is the remedy: the owner opens the advisor panel, reads the exact action and allows it once or denies it.
    Allowing it starts a continuation turn in the same conversation, so the work the owner wanted is not lost. The
    alert's id carries the card, so answering it makes the alert go away and a new card is a new alert.
    """
    from agi_maestro import advisor_permissions

    try:
        cards = advisor_permissions.waiting_cards_of_ended_turns(db_path, clock=lambda: moment)
    except Exception:  # noqa: BLE001 - a card that cannot be read names no alert
        return []
    alerts: list[dict[str, Any]] = []
    for card in cards:
        request_id = str(card.get("request_id") or "")
        if not request_id:
            continue
        summary = str(card.get("summary") or "").strip()
        first_line = summary.splitlines()[0] if summary else ""
        alerts.append(
            _alert(
                code="permission_waiting",
                severity=WARNING,
                subject_kind="advisor",
                subject_id=request_id,
                subject_label=f"Permission card {request_id}",
                since=card.get("created_at"),
                title="The advisor is waiting for your answer to a permission card",
                detail=(
                    "The advisor asked to run an action and its turn ended before you answered, so the action did "
                    f"not run: {first_line or 'the card names no action'}. The card waits for you; allowing it starts "
                    "a new turn in the same conversation that does exactly that action once."
                ),
                remedy_text=(
                    "Open the advisor panel, read the exact action and allow it once or deny it. Allowing it starts "
                    "a continuation turn in the same conversation."
                ),
                screen=SCREEN_ADVISOR,
                params={
                    "request_id": request_id,
                    "turn_id": str(card.get("turn_id") or ""),
                    "session_id": str(card.get("session_id") or ""),
                    "tool_name": str(card.get("tool_name") or ""),
                    "summary": summary,
                    "locked_reason": card.get("locked_reason"),
                },
            )
        )
    return alerts


# --- 8. the models and the routing table -----------------------------------------------------------------------------


def _attestation_drift_alerts(db_path: Path) -> list[dict[str, Any]]:
    """``attestation_drift``: every model of a backend failed identity attestation in its newest run.

    The fact is the probe and gate records (``model_probe_runs``, ``model_benchmark_runs``): the newest row of every
    model of a backend. When every one of them is an identity failure — ``MODEL_SUBSTITUTED`` or an attestation
    failure — the likeliest cause is that the CLI changed its output format, not that every model was substituted:
    agy did exactly that on 2026-12-20, and every model of the account looked substituted at once.

    The alert says so only when the same backend attested a model before (a ``PASSED`` probe or a
    ``RUNTIME_ATTESTED`` run older than the failing ones): that is what makes a drift a drift. A first install has no
    such record, so the alert is raised too — a backend that cannot attest any model is worth a warning either way —
    but it says plainly that the attestation failed for every model instead of blaming a format change. The CLI
    version the discovery snapshot recorded is named when there is one, and the remedy is the re-probe that follows
    an update.
    """
    rows = _identity_rows(db_path)
    if not rows:
        return []
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:  # oldest first, so the newest row of each model wins
        latest[(row["backend"], row["model"])] = row
    by_backend: dict[str, list[dict[str, Any]]] = {}
    for (backend, _model), row in latest.items():
        by_backend.setdefault(backend, []).append(row)
    alerts: list[dict[str, Any]] = []
    for backend, entries in sorted(by_backend.items()):
        if not all(_identity_failure(entry) for entry in entries):
            continue
        first = min(str(entry["finished_at"] or "") for entry in entries)
        attested_before = any(
            row["backend"] == backend and str(row["finished_at"] or "") < first and _identity_attested(row)
            for row in rows
        )
        models = sorted(entry["model"] for entry in entries)
        version = _backend_version(db_path, backend)
        alerts.append(_attestation_drift_alert(backend, models, version, attested_before=attested_before))
    return alerts


def _identity_rows(db_path: Path) -> list[dict[str, Any]]:
    """Every probe and gate row that carries an identity verdict, oldest first.

    ``attestation`` is the level the run recorded: the probe's own column, or the gate run's ``metrics_json`` entry.
    A row whose timestamp cannot be read sorts first, so it can never look like the newest run.
    """
    rows: list[dict[str, Any]] = []
    try:
        with connect(db_path) as conn:
            for row in conn.execute(
                "SELECT backend, model_slug, status, attestation_status, error, finished_at FROM model_probe_runs"
            ):
                rows.append({"backend": str(row["backend"] or "").strip().lower(),
                             "model": str(row["model_slug"] or "").strip().lower(),
                             "status": str(row["status"] or ""), "attestation": str(row["attestation_status"] or ""),
                             "error": str(row["error"] or ""), "finished_at": str(row["finished_at"] or "")})
            for row in conn.execute(
                "SELECT backend, model_slug, status, metrics_json, error, finished_at FROM model_benchmark_runs"
            ):
                metrics = _json(row["metrics_json"])
                rows.append({"backend": str(row["backend"] or "").strip().lower(),
                             "model": str(row["model_slug"] or "").strip().lower(),
                             "status": str(row["status"] or ""),
                             "attestation": str((metrics or {}).get("attestation_status") or ""),
                             "error": str(row["error"] or ""), "finished_at": str(row["finished_at"] or "")})
    except sqlite3.Error:  # a database without the tables names no run, and never fails the document
        return []
    rows.sort(key=lambda row: row["finished_at"])
    return rows


def _identity_failure(row: Mapping[str, Any]) -> bool:
    """True when the run did not prove which model answered: a substitution or an attestation failure."""
    if str(row.get("status") or "") in ATTESTATION_FAILURE_STATUSES:
        return True
    if str(row.get("attestation") or "") in ATTESTATION_FAILURE_MARKERS:
        return True
    text = str(row.get("error") or "").upper()
    return any(marker in text for marker in ATTESTATION_FAILURE_MARKERS)


def _identity_attested(row: Mapping[str, Any]) -> bool:
    """True when the run proved which model answered: a PASSED probe or a ``RUNTIME_ATTESTED`` run."""
    return (str(row.get("status") or "") in ATTESTED_STATUSES
            or str(row.get("attestation") or "") in ATTESTED_LEVELS)


def _backend_version(db_path: Path, backend: str) -> str | None:
    """The CLI version the latest discovery snapshot recorded for ``backend``, or ``None``."""
    from agi_maestro import discovery

    try:
        snapshot = discovery.latest_snapshot(db_path)
    except Exception:  # noqa: BLE001 - a snapshot that cannot be read names no version
        return None
    if snapshot is None:
        return None
    for entry in snapshot.discoveries:
        if str(entry.backend or "").strip().lower() == backend:
            return (entry.version or "").strip() or None
    return None


def _attestation_drift_alert(backend: str, models: list[str], version: str | None, *,
                             attested_before: bool) -> dict[str, Any]:
    """One ``attestation_drift`` warning: the backend, its models, the CLI version and the re-probe."""
    count = len(models)
    named = ", ".join(models)
    cli = f"the {backend} CLI"
    version_text = f" ({backend} version {version})" if version else ""
    if attested_before:
        title = f"{backend}: every model failed identity attestation in the last measurement"
        detail = (
            f"Every model of the {backend} backend failed identity attestation in its newest probe or gate run "
            f"({count} model(s): {named}), although this backend attested a model before. The likeliest cause is "
            f"that {cli} changed its output format{version_text}, not that every model was substituted: update "
            f"AGI Maestro, or report it with the CLI version above."
        )
        remedy = (
            "Update AGI Maestro (or the CLI) and re-run the probes with the command; if every model still fails "
            "identity attestation, report it with the CLI version above."
        )
    else:
        title = f"{backend}: every model failed identity attestation"
        detail = (
            f"Every model of the {backend} backend failed identity attestation in its newest probe or gate run "
            f"({count} model(s): {named}). No earlier run of this backend attested a model, so there is no "
            f"known-good result to compare with{version_text}: the attestation failed for every model."
        )
        remedy = (
            "Check that the CLI is logged in and answers with the model it was asked for, then re-run the probes "
            "with the command; if every model still fails identity attestation, report it with the CLI version."
        )
    return _alert(
        code="attestation_drift",
        severity=WARNING,
        subject_kind="engine",
        subject_id=f"attestation-{backend}",
        subject_label=f"{backend} model attestation",
        since=None,
        title=title,
        detail=detail,
        remedy_text=remedy,
        command="agimaestro models probe --reprobe",
        screen=SCREEN_MODELS,
        params={"backend": backend, "models": models, "count": count, "cli_version": version,
                "attested_before": attested_before},
    )


def _cli_updated_alerts(db_path: Path, now: datetime) -> list[dict[str, Any]]:
    """``cli_updated``: an agent CLI updated itself, and AGI Maestro checked the models it serves.

    The fact is the ``cli_updates`` row of the backend (migration 50), which the Engine's version check writes
    (``cli_versions``, ADR 0016 §2): the version it replaced, the version it brought, the moment it was noticed, and
    what the smoke check of the routing table's models answered. An update is news for seven days
    (``cli_versions.CLI_UPDATED_DAYS``), so the alert says what happened and then stops: a model that no longer works
    is the ``attestation_drift`` warning's job, and a job that needs the owner is ``job_failed``'s.

    The text is the one the owner asked for: "agy was updated: 1.5.30 → 1.6.1; AGI Maestro is checking its models",
    and once the check answered, "checked: N models still work".
    """
    from agi_maestro import cli_versions

    alerts: list[dict[str, Any]] = []
    for row in cli_versions.recent_updates(db_path, now=now):
        backend = str(row.get("backend") or "").strip()
        if not backend:
            continue
        old = str(row.get("old_version") or "").strip() or "an earlier version"
        new = str(row.get("new_version") or "").strip() or "a new version"
        noticed = _iso(row.get("noticed_at"))
        status = str(row.get("check_status") or "").strip()
        checked = int(row.get("checked_models") or 0)
        detail = str(row.get("detail") or "").strip()
        title = f"{backend} was updated: {old} → {new}"
        if not status:
            body = (
                f"AGI Maestro noticed the update at {noticed or 'an unknown time'} and is checking the models of the "
                f"routing table that {backend} serves."
            )
        elif status == cli_versions.CHECK_PASSED:
            body = (
                f"AGI Maestro noticed the update at {noticed or 'an unknown time'}; "
                f"checked: {checked} models still work."
            )
        elif status in (cli_versions.CHECK_NO_TABLE, cli_versions.CHECK_NO_MODELS, cli_versions.CHECK_SKIPPED):
            body = (
                f"AGI Maestro noticed the update at {noticed or 'an unknown time'}; "
                f"checked: no model of the routing table to check."
            )
        else:
            checked_text = detail or f"checked: {checked} models were checked"
            body = (
                f"AGI Maestro noticed the update at {noticed or 'an unknown time'}; {checked_text}."
            )
        alerts.append(
            _alert(
                code="cli_updated",
                severity=INFO,
                subject_kind="engine",
                subject_id=f"cli-{backend}",
                subject_label=f"{backend} CLI version",
                since=row.get("noticed_at"),
                title=title,
                detail=body,
                remedy_text=(
                    "Open the Models screen to see what the check answered; if the models no longer work, review "
                    "the routing table there, or re-run the check with the command."
                ),
                command=f"agimaestro models check --backend {backend}",
                screen=SCREEN_MODELS,
                params={"backend": backend, "old_version": old, "new_version": new, "noticed_at": noticed,
                        "check_status": status or None, "checked_models": checked, "count": checked},
            )
        )
    return alerts


def _models_changed_alerts(db_path: Path, now: datetime) -> list[dict[str, Any]]:
    """``models_changed``: a backend's model list moved, and what the program did about the routing table.

    The fact is the newest ``model_list_changes`` row of each backend (migration 51), which the Engine's model-list
    check writes (``model_watch``, ADR 0016 §2): the models it saw added and removed, the moment it noticed them, and
    what it did — a new table without the removed models (``ACTIVATED``), a proposal that waits for the owner
    (``PROPOSAL_WAITING``), a proposal that could not be made (``PROPOSAL_FAILED``), or nothing because no removed
    model was in the ACTIVE routing table (``NO_TABLE_CHANGE``). A change is news for seven days
    (``model_watch.MODEL_CHANGE_DAYS``).

    The text is the one the owner asked for: "ollama: added muse-glimmer-…, removed qwen4-…", followed by what
    happened to the table and by who places the added models: the advisor's review, which the Engine queues itself
    (at most one a day, ADR 0024 §2), or the owner's `models review`. The remedy is the operation the GUI offers: the
    proposal's approval while one waits, else the review itself (both Routine, ADR 0019 §2.1).
    """
    from agi_maestro import gui_decisions, model_watch

    alerts: list[dict[str, Any]] = []
    for change in model_watch.recent_changes(db_path, now=now):
        backend = str(change.get("backend") or "").strip()
        if not backend:
            continue
        added = [str(model) for model in change.get("added") or []]
        removed = [str(model) for model in change.get("removed") or []]
        action = str(change.get("action") or "")
        version_id = str(change.get("table_version_id") or "").strip() or None
        noticed = _iso(change.get("noticed_at"))
        counted = []
        if added:
            counted.append(f"added {', '.join(added)}")
        if removed:
            counted.append(f"removed {', '.join(removed)}")
        body = f"{backend}: " + (", ".join(counted) or "no model") + "."
        if action == model_watch.ACTION_ACTIVATED:
            body += (
                " A removed model was in the ACTIVE routing table, so a new table without it is active now"
                + (f" ({version_id})" if version_id else "") + ": nothing dispatches to the missing model."
            )
        elif action == model_watch.ACTION_PROPOSAL_WAITING:
            body += (
                " A removed model is in the ACTIVE routing table, and the proposal without it waits for your approval"
                + (f" ({version_id})" if version_id else "") + "."
            )
        elif action == model_watch.ACTION_PROPOSAL_FAILED:
            detail = str(change.get("detail") or "").strip()
            body += (
                " A removed model is in the ACTIVE routing table, and the proposal without it could not be made"
                + (f" ({detail})" if detail else "") + "."
            )
        if added:
            body += (
                " The advisor's next review places the added models in the routing table; the Engine asks for it"
                " by itself, at most once a day."
            )
        if action == model_watch.ACTION_PROPOSAL_WAITING:
            remedy = (
                "Approve the waiting proposal so no dispatch names the missing model."
            )
            command = f"agimaestro models proposal approve {version_id}" if version_id else "agimaestro models proposal show"
            operation = (
                _operation(
                    gui_decisions.FAMILY_ROUTING_PROPOSAL_APPROVE,
                    {"version_id": version_id},
                    "Approve the routing proposal",
                )
                if version_id
                else None
            )
        else:
            remedy = (
                "Nothing is needed. To place the added models now, run the review with the command (one advisor "
                "turn). If the alert names a table change, the routing table already leaves the removed models out."
            )
            command = "agimaestro models review"
            operation = _operation(gui_decisions.FAMILY_MODELS_REVIEW, {}, "Review the routing table")
        alerts.append(
            _alert(
                code="models_changed",
                severity=INFO,
                subject_kind="engine",
                subject_id=f"models-{backend}",
                subject_label=f"{backend} model list",
                since=change.get("noticed_at"),
                title=f"{backend}: the model list changed",
                detail=body,
                remedy_text=remedy,
                command=command,
                screen=SCREEN_MODELS,
                operation=operation,
                params={
                    "backend": backend,
                    "added": ", ".join(added),
                    "removed": ", ".join(removed),
                    "added_models": added,
                    "removed_models": removed,
                    "added_count": len(added),
                    "removed_count": len(removed),
                    "action": action,
                    "version_id": version_id,
                    "noticed_at": noticed,
                },
            )
        )
    return alerts


def _backends_changed_alerts(db_path: Path, now: datetime) -> list[dict[str, Any]]:
    """``backends_changed``: this computer's set of agent CLIs moved (ADR 0024 §1, ADR 0016 §2).

    The fact is the newest record the six-hourly check wrote (``cli_versions.recent_backends_change``, one row of
    ``maintenance_markers``): a CLI installed, one uninstalled, a login that ended or began, or a plan the CLI reports
    differently. The check collects again when that happens, so the snapshot and the eligibility table are already the
    new machine's; what the owner needs to know is what moved and what the program did with it. The record moves with
    every change and is news for seven days (``cli_versions.BACKENDS_CHANGED_DAYS``): the alert then stops by itself,
    and it clears at once when the collection that follows the change found nothing new.
    """
    from agi_maestro import cli_versions

    change = cli_versions.recent_backends_change(db_path, now=now)
    if change is None:
        return []
    appeared = [str(name) for name in change.get("appeared") or ()]
    disappeared = [str(name) for name in change.get("disappeared") or ()]
    login_changed = [entry for entry in change.get("login_changed") or () if isinstance(entry, Mapping)]
    plan_changed = [entry for entry in change.get("plan_changed") or () if isinstance(entry, Mapping)]
    if not (appeared or disappeared or login_changed or plan_changed):
        return []
    sentences: list[str] = []
    if appeared:
        sentences.append(f"installed: {', '.join(appeared)}")
    if disappeared:
        sentences.append(f"uninstalled: {', '.join(disappeared)}")
    for entry in login_changed:
        backend = str(entry.get("backend") or "").strip()
        if not backend:
            continue
        state = "logged in" if entry.get("after") else "logged out"
        sentences.append(f"{backend} is {state}")
    for entry in plan_changed:
        backend = str(entry.get("backend") or "").strip()
        if not backend:
            continue
        plan = str(entry.get("after") or "").strip() or "no plan"
        sentences.append(f"{backend} now reports the plan {plan}")
    joined = "; ".join(sentences)
    noticed = _iso(change.get("noticed_at"))
    remedy = (
        "No action is needed: the check collected a new snapshot and the routing table follows the next review, which "
        "the Engine asks for by itself. Run the command for the whole document now."
    )
    return [
        _alert(
            code="backends_changed",
            severity=INFO,
            subject_kind="engine",
            subject_id="backends",
            subject_label="Installed agent CLIs",
            since=change.get("noticed_at"),
            title=f"The installed agent CLIs changed: {joined}",
            detail=(
                f"The six-hourly check noticed at {noticed or 'an unknown time'} that this computer's agent CLIs "
                f"changed ({joined} for the backends it names). A full discovery ran in its place, so the "
                "eligibility table is this machine's and the routing table follows on the next review. A model a new "
                "CLI brought is offered like any other: its first real work is its trial."
            ),
            remedy_text=remedy,
            command="agimaestro agents --refresh",
            screen=SCREEN_MODELS,
            params={
                "appeared": ", ".join(appeared),
                "disappeared": ", ".join(disappeared),
                "appeared_backends": appeared,
                "disappeared_backends": disappeared,
                "login_changed": [str(entry.get("backend") or "") for entry in login_changed],
                "plan_changed": [str(entry.get("backend") or "") for entry in plan_changed],
                "noticed_at": noticed,
            },
        )
    ]


def _model_review_failed_alerts(db_path: Path) -> list[dict[str, Any]]:
    """``model_review_failed``: the newest advisor review failed or was rejected (ADR 0024 §2).

    The fact is the newest row of ``model_reviews``, which ``model_review.run`` always writes, whatever happened: the
    review the Engine queued ended ``FAILED`` (no advisor, no model, a dispatch that raised, a CLI that is logged out
    or out of quota) or ``REJECTED`` (the answer named no usable model). The job used to report ``SUCCEEDED`` for both,
    so a broken advisor configuration retried in total silence once a day and nobody was told why the table never
    changed. The alert names the recorded error and offers the operation that runs a review; it goes away by itself
    when an ``ACCEPTED`` review is the newest one, and ``model_review.due`` waits 1, 2, 4 and then 7 days between
    attempts while the failure repeats with the same reasons and the same advisor.
    """
    from agi_maestro import gui_decisions, model_review

    try:
        latest = model_review.latest(db_path)
    except Exception:  # noqa: BLE001 - a review that cannot be read raises no alert
        return []
    if latest is None:
        return []
    status = str(latest.get("status") or "")
    if status not in (model_review.FAILED, model_review.REJECTED):
        return []
    review_id = str(latest.get("review_id") or "review")
    reason = str(latest.get("error") or "").strip()
    if not reason:
        reason = ("the advisor answered with no usable model" if status == model_review.REJECTED
                  else "the review did not answer")
    model = str(latest.get("model") or "").strip()
    attempted = f" with {model}" if model else ""
    rejected = status == model_review.REJECTED
    title = ("The advisor's routing-table review was rejected" if rejected
             else "The advisor's routing-table review failed")
    return [
        _alert(
            code="model_review_failed",
            severity=WARNING,
            subject_kind="engine",
            subject_id=review_id,
            subject_label="The advisor's routing-table review",
            since=latest.get("created_at"),
            title=title,
            detail=(
                f"The review the Engine queued{attempted} ended {status} at "
                f"{latest.get('created_at') or 'an unknown time'}: {reason}. No new routing table was proposed from "
                "it, so the active table stays what it was. The reasons the review was asked for are kept with the "
                "row, and the next attempt waits longer while the same failure repeats."
            ),
            remedy_text=(
                "Run one review now (one advisor turn) from the Models screen, or with the command. Fix the advisor "
                "first if the reason names it: `agimaestro advisor set` chooses its backend and model, and "
                "`agimaestro agents` shows whether that CLI is installed and logged in."
            ),
            command="agimaestro models review",
            screen=SCREEN_MODELS,
            operation=_operation(gui_decisions.FAMILY_MODELS_REVIEW, {}, "Run the review again"),
            params={
                "review_id": review_id,
                "status": status,
                "model": model or None,
                "error": reason,
                "created_at": _iso(latest.get("created_at")),
            },
        )
    ]


def _quota_pool_unknown_alerts(db_path: Path) -> list[dict[str, Any]]:
    """``quota_pool_unknown``: a quota reader reports a pool none of a backend's models names (ADR 0023 §3).

    The two sides name the same pools independently — ``ModelInfo.quota_pool`` from the backend's own family mapping,
    ``read_quota`` from whatever the CLI prints — and a CLI update that renames a pool leaves them disagreeing. Nobody
    is told otherwise: the dispatcher finds no reading for a candidate's pool, so an exhausted window no longer skips
    it, and ``quota_capacity`` finds no samples under that name, so the small-pool rule stops excluding. The pairs
    ``quota_capacity.reconcile_pools`` cannot resolve by family hint are named here with both sides, because only the
    owner (or a program update) can say which reading belongs to which of its models.
    """
    from agi_maestro import discovery, quota_capacity

    try:
        snapshot = discovery.latest_snapshot(db_path)
    except Exception:  # noqa: BLE001 - a snapshot that cannot be read names no pool
        return []
    if snapshot is None:
        return []
    readings: dict[str, list[Any]] = {}
    for backend, reading in getattr(snapshot, "quota", ()) or ():
        readings.setdefault(str(backend).strip().lower(), []).append(reading)
    models: dict[str, list[Any]] = {}
    for model in getattr(snapshot, "models", ()) or ():
        models.setdefault(str(model.backend).strip().lower(), []).append(model)
    alerts: list[dict[str, Any]] = []
    for backend in sorted(readings):
        own = readings[backend]
        names = quota_capacity.reconcile_pools(models.get(backend, []), own)
        if names.known:
            continue
        declared = sorted({str(pair.get("declared") or "") for pair in names.unknown} - {""})
        observed = sorted({str(name) for pair in names.unknown for name in pair.get("observed") or ()} - {""})
        if not declared or not observed:
            continue
        alerts.append(
            _alert(
                code="quota_pool_unknown",
                severity=WARNING,
                subject_kind="engine",
                subject_id=f"quota-pool-{backend}",
                subject_label=f"{backend} quota pools",
                since=snapshot.taken_at,
                title=f"{backend}: a quota pool the models do not name is reported",
                detail=(
                    f"The quota reader of {backend} reports the pool(s) {', '.join(observed)}, and no model of "
                    f"{backend} names any of them: the models draw from {', '.join(declared)}. The program cannot say "
                    "which reading belongs to which model, so a nearly empty window no longer skips those candidates "
                    "and their measured capacity is not read. The models and the readings are both kept as they are."
                ),
                remedy_text=(
                    "A CLI update renamed its quota pools. Update AGI Maestro so its pool names match the CLI's, or "
                    "check the Usage screen to see the pools the CLI reports now; until then the per-job budget caps "
                    "and the provider's own refusal are what stop a dispatch."
                ),
                screen=SCREEN_USAGE,
                params={
                    "backend": backend,
                    "declared": ", ".join(declared),
                    "observed": ", ".join(observed),
                    "declared_pools": declared,
                    "observed_pools": observed,
                },
            )
        )
    return alerts


def _published_index_alerts(db_path: Path) -> list[dict[str, Any]]:
    """``published_index_unreadable``: two reads of the published index in a row found nothing (ADR 0024 §1).

    The program reads the leaderboard itself on every sync and stores what it found (``model_evidence``), so a layout
    change or an offline site is a row, not a silence: ``leaderboard_rows`` returns no row and the report says
    ``NO_PUBLISHED_INDEX``. One of those is a page that did not load; two in a row is a table nobody can read any more,
    and then every model the program has never seen ranks behind every older cached number. The numbers already read
    keep working, which is what the text says, and the alert clears by itself when a read completes.
    """
    from agi_maestro import model_evidence

    try:
        streak = model_evidence.unreadable_reads(db_path)
    except Exception:  # noqa: BLE001 - a report that cannot be read names no failure
        return []
    if streak is None:
        return []
    lines = int(streak.get("lines") or 0)
    tried = f"{lines} model line(s)" if lines else "the model lines it knows"
    return [
        _alert(
            code="published_index_unreadable",
            severity=WARNING,
            subject_kind="engine",
            subject_id="published-index",
            subject_label="The published model index",
            since=streak.get("created_at"),
            title="The published model index could not be read twice in a row",
            detail=(
                f"The program's own read of the published index found no leaderboard row in {int(streak.get('count') or 2)}"
                f" reads in a row (the newest at {streak.get('created_at') or 'an unknown time'}, for {tried}). The "
                "site may have changed its layout or be offline. The numbers already read are still used and the "
                "routing table still works on real outcomes: a model with no published number is ranked by what it "
                "did in this program's own dispatches."
            ),
            remedy_text=(
                "Nothing to do: the next sync reads the page again, and the alert clears by itself when one read "
                "answers. Update AGI Maestro if the site changed its layout."
            ),
            screen=SCREEN_MODELS,
            params={
                "report_id": streak.get("report_id"),
                "count": int(streak.get("count") or 0),
                "lines": lines,
                "created_at": _iso(streak.get("created_at")),
                "issues": list(streak.get("issues") or ()),
            },
        )
    ]


def _model_identity_changed_alerts(db_path: Path, now: datetime) -> list[dict[str, Any]]:
    """``model_identity_changed``: a model ref answered as a new exact model id (ADR 0024 §1)."""
    from agi_maestro import model_identity

    alerts: list[dict[str, Any]] = []
    for change in model_identity.recent_changes(db_path, now=now):
        ref = str(change.get("ref") or "").strip()
        old_id = str(change.get("old_model_id") or "").strip()
        new_id = str(change.get("new_model_id") or "").strip()
        if not ref or not old_id or not new_id:
            continue
        changed_at = _iso(change.get("changed_at"))
        summary = f"{ref} now runs {new_id} (was {old_id})"
        alerts.append(
            _alert(
                code="model_identity_changed",
                severity=INFO,
                subject_kind="engine",
                subject_id=f"{ref}:{new_id}",
                subject_label=ref,
                since=change.get("changed_at"),
                title=summary,
                detail=(
                    f"{summary}. Published results and routing now look up {new_id} instead of {old_id}."
                ),
                remedy_text=(
                    "Open the Models screen to review the updated model identity and any routing updates."
                ),
                screen=SCREEN_MODELS,
                params={
                    "ref": ref,
                    "old_model_id": old_id,
                    "new_model_id": new_id,
                    "changed_at": changed_at,
                },
            )
        )
    return alerts


def _routing_alerts(db_path: Path) -> list[dict[str, Any]]:
    """``routing_missing`` and ``routing_unhealthy``: the table's health, and the notices that are problems.

    The health is ``model_catalog.routing_table_health``'s own answer — the document the Models screen shows — and
    the notices are ``model_notices.recent_notices`` read with ``mark_delivered=False``, so a read here never
    consumes what the chat has not shown yet. Only the notices that are a problem are reported: a model that
    disappeared, one that was withdrawn, and a proposal that waits for the owner's approval.

    A fresh installation has no routing table at all, which the health answers as ``INVALID`` with the registry's own
    "no measured table" message: that is the warning ``routing_missing``, not a permanent error, because nothing is
    broken — the table has simply not been built yet.

    A notice's fact can be over — the proposal was decided, a newer table was activated — so a notice whose state
    moved is not reported any more (:func:`_routing_notice_resolved`): the alert says only what still needs the
    owner, and its operation is the family that fixes it (ADR 0019 §2.1).
    """
    from agi_maestro import gui_decisions, model_catalog, model_notices, model_registry

    alerts: list[dict[str, Any]] = []
    try:
        health = model_catalog.routing_table_health(db_path)
    except Exception:  # noqa: BLE001 - a table that cannot be read is reported by the Models screen
        health = {}
    status = str(health.get("status") or "")
    detail = str(health.get("detail") or "").strip()
    if status == "INVALID" and detail == model_registry.NO_MEASURED_TABLE_MESSAGE:
        alerts.append(_routing_missing_alert())
    elif status in ("INVALID", "STALE", "UNKNOWN"):
        missing = [str(model) for model in health.get("missing_models") or []]
        if not detail:
            if missing:
                detail = "The table names models no catalogue offers any more: " + ", ".join(sorted(missing)) + "."
            elif status == "UNKNOWN":
                detail = (
                    "No discovery snapshot confirms the models of the routing table, so its health cannot be "
                    "checked."
                )
            else:
                detail = "The routing table does not validate against the current snapshot and policy."
        alerts.append(
            _alert(
                code="routing_unhealthy",
                severity=ERROR if status == "INVALID" else WARNING,
                subject_kind="engine",
                subject_id="routing",
                subject_label="Routing table",
                since=None,
                title=f"The routing table is {status.lower()}",
                detail=detail,
                remedy_text=(
                    "Rebuild the table from the current snapshot with `agimaestro models setup`, or approve the "
                    "pending proposal with `agimaestro models proposal approve <version_id>`. Until then a pass that "
                    "needs a missing model cannot run."
                ),
                command="agimaestro models setup",
                screen=SCREEN_MODELS,
                operation=_operation(gui_decisions.FAMILY_MODELS_SETUP, {}, "Set up the model routing"),
                params={
                    "status": status,
                    "missing_models": sorted(missing),
                    "table_version": health.get("table_version"),
                },
            )
        )
    try:
        notices = model_notices.recent_notices(db_path, mark_delivered=False)
    except Exception:  # noqa: BLE001 - a notice that cannot be read is not a reason to fail the document
        notices = []
    # A notice is news about a state that can move: the proposal it names can be approved or rejected, and a new
    # table can be activated around a model that was withdrawn or removed. A notice whose fact is over is history,
    # so it is not reported, and its remedy never names a command that would now refuse (ADR 0016 §2).
    pending_version = _pending_proposal_version(db_path)
    activated = _active_table_moment(db_path)
    for notice in notices:
        kind = str(notice.get("kind") or "")
        if kind not in ROUTING_NOTICE_KINDS:
            continue
        if _routing_notice_resolved(
            notice, status=status, pending_version=pending_version, activated=activated
        ):
            continue
        alerts.append(_routing_notice_alert(notice))
    return alerts


def _pending_proposal_version(db_path: Path) -> str | None:
    """The routing proposal that still waits for the owner's decision, or ``None`` (ADR 0016 §2)."""
    from agi_maestro import model_routing_proposals

    try:
        proposal = model_routing_proposals.pending_proposal(db_path)
    except Exception:  # noqa: BLE001 - a proposal that cannot be read names no version
        return None
    if not proposal:
        return None
    return str(proposal.get("version_id") or "").strip() or None


def _active_table_moment(db_path: Path) -> datetime | None:
    """When the ACTIVE routing table was activated, or ``None`` when there is none (ADR 0016 §2).

    The table's own ``decided_at`` is when it became the one in use, and ``created_at`` stands in for a row that never
    recorded a decision. A notice older than that moment describes a table the program has already left behind.
    """
    from agi_maestro.model_registry import current_host_app

    try:
        with connect(db_path) as conn:
            row = conn.execute(
                """SELECT decided_at, created_at FROM routing_table_versions
                    WHERE host=? AND status='ACTIVE' ORDER BY rowid DESC LIMIT 1""",
                (current_host_app(),),
            ).fetchone()
    except sqlite3.Error:  # a database without the table has no table to date
        return None
    if row is None:
        return None
    return _parse_time(row["decided_at"]) or _parse_time(row["created_at"])


def _routing_notice_resolved(
    notice: Mapping[str, Any],
    *,
    status: str,
    pending_version: str | None,
    activated: datetime | None,
) -> bool:
    """Whether the notice's own fact is over, so it must not be reported any more (ADR 0016 §2).

    A ``PROPOSAL_WAITING`` notice is about one proposal: it is resolved once that version is decided (approved,
    rejected or superseded) and no longer the one waiting, and a notice that names no version cannot be checked and
    stays. ``MODEL_WITHDRAWN`` and ``MODELS_REMOVED`` are about the models the ACTIVE table names: they are resolved
    once the table is ``HEALTHY`` — nothing it names is missing — or once a newer table was activated after the
    notice, because that table is the one the program reads now.
    """
    kind = str(notice.get("kind") or "")
    if kind == "PROPOSAL_WAITING":
        version = str(notice.get("version_id") or "").strip()
        return bool(version) and version != (pending_version or "")
    created = _parse_time(notice.get("created_at"))
    if status == "HEALTHY":
        return True
    return created is not None and activated is not None and activated > created


def _routing_missing_alert() -> dict[str, Any]:
    """``routing_missing``: a fresh installation that has no routing table yet.

    Nothing is broken: the table has not been built, so no pass can choose a model. The remedy is the command that
    builds it and the ``models.setup`` operation the GUI previews, and the Models screen shows the same state.
    """
    from agi_maestro import gui_decisions

    return _alert(
        code="routing_missing",
        severity=WARNING,
        subject_kind="engine",
        subject_id="routing",
        subject_label="Routing table",
        since=None,
        title="No routing table is set up yet",
        detail=(
            "This installation has no routing table, so no pass can choose a model: the program never falls back to "
            "a table written by hand. Nothing is broken — the table has simply not been built from a discovery "
            "snapshot yet."
        ),
        remedy_text=(
            "Build the table with the command. It asks your advisor to order the models your CLIs offer (one advisor "
            "turn) and tests no model."
        ),
        command="agimaestro models setup",
        screen=SCREEN_MODELS,
        operation=_operation(gui_decisions.FAMILY_MODELS_SETUP, {}, "Set up the model routing"),
        params={"status": "MISSING", "missing_models": [], "table_version": None},
    )


def _routing_notice_alert(notice: Mapping[str, Any]) -> dict[str, Any]:
    """One model notice that is a problem, as a ``routing_unhealthy`` alert.

    The remedy's operation is the family that fixes the notice: the waiting proposal's approval, or the table setup
    that leaves a withdrawn or removed model out (ADR 0019 §2.1). A notice that names no version carries no approval
    operation, because there is no version to approve.
    """
    from agi_maestro import gui_decisions

    kind = str(notice.get("kind") or "")
    models = [str(model) for model in notice.get("models") or []]
    version_id = str(notice.get("version_id") or "")
    created_at = notice.get("created_at")
    # The id names the notice: its version when it has one, else the models it names. `_alert` bounds it, so a long
    # list of models cannot make an id no client can carry.
    key = version_id or "-".join(sorted(models)[:3]) or "models"
    subject_id = f"notice-{kind.lower()}-{key}"
    operation: dict[str, Any] | None = None
    if kind == "PROPOSAL_WAITING":
        title = "A routing proposal waits for your approval"
        detail = (
            "A routing-table proposal is stored and waits for you: the table does not change until you approve it. "
            + (f"Version {version_id}. " if version_id else "")
            + (f"Models: {', '.join(sorted(models))}." if models else "")
        )
        remedy = (
            "Read the proposal with `agimaestro models proposal show`, then approve or reject it with "
            "`agimaestro models proposal approve <version_id>` or `agimaestro models proposal reject <version_id>`."
        )
        command = (
            f"agimaestro models proposal approve {version_id}"
            if version_id
            else "agimaestro models proposal show"
        )
        operation = (
            _operation(
                gui_decisions.FAMILY_ROUTING_PROPOSAL_APPROVE,
                {"version_id": version_id},
                "Approve the routing proposal",
            )
            if version_id
            else None
        )
    elif kind == "MODEL_WITHDRAWN":
        title = "A model was withdrawn"
        detail = (
            "A model the routing table used was withdrawn by its provider"
            + (f": {', '.join(sorted(models))}" if models else "")
            + ". A pass that needs it cannot run until the table names another one."
        )
        remedy = "Rebuild the table from the current snapshot with `agimaestro models setup`."
        command = "agimaestro models setup"
        operation = _operation(gui_decisions.FAMILY_MODELS_SETUP, {}, "Set up the model routing")
    else:  # MODELS_REMOVED
        title = "Models were removed from the catalogue"
        detail = (
            "The catalogue no longer lists models the routing table may name"
            + (f": {', '.join(sorted(models))}" if models else "")
            + "."
        )
        remedy = "Rebuild the table from the current snapshot with `agimaestro models setup`."
        command = "agimaestro models setup"
        operation = _operation(gui_decisions.FAMILY_MODELS_SETUP, {}, "Set up the model routing")
    return _alert(
        code="routing_unhealthy",
        severity=WARNING,
        subject_kind="notification",
        subject_id=subject_id,
        subject_label=title,
        since=created_at,
        title=title,
        detail=detail,
        remedy_text=remedy,
        command=command,
        screen=SCREEN_MODELS,
        operation=operation,
        params={"notice": kind, "models": sorted(models), "version_id": version_id or None},
    )


def _pinned_model_alerts(db_path: Path, config: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    """``pinned_model_unavailable``: a pin of ``[routing.pins]`` the proposal cannot use now (ADR 0011 §11).

    The fact is ``model_routing_proposals.pinned_unavailable``'s own answer — the same evaluation the proposal
    builder makes, so the alert and the table it explains cannot disagree: a pin that is not in the snapshot, not
    ACTIVE, denied by the policy or excluded for a small pool is reported with the reason and stays in
    ``config.toml``. A pins table that no longer reads is one error alert naming the message, never a
    silently empty table.
    """
    from agi_maestro import model_pins, model_routing_proposals

    try:
        pins = model_pins.load_pins(config)
    except model_pins.PinError as exc:
        return [
            _alert(
                code="pinned_model_unavailable",
                severity=ERROR,
                subject_kind="engine",
                subject_id="pins",
                subject_label="Routing pins",
                since=None,
                title="The routing pins cannot be read",
                detail=str(exc),
                remedy_text=(
                    "Fix [routing.pins] in config.toml — one key per tier, the value an ordered list of model refs — "
                    "or write it again from the command or the Models screen, which validates it before saving."
                ),
                command="agimaestro models pins",
                screen=SCREEN_MODELS,
                params={"tier": None, "ref": None, "reason": "CONFIG_ERROR"},
            )
        ]
    if not any(pins.values()):
        return []
    alerts: list[dict[str, Any]] = []
    for entry in model_routing_proposals.pinned_unavailable(db_path, pins=pins):
        tier, ref, reason, detail = (
            str(entry.get("tier") or ""),
            str(entry.get("ref") or ""),
            str(entry.get("reason") or ""),
            str(entry.get("detail") or ""),
        )
        subject = f"{tier}:{ref}".strip(":")
        alerts.append(
            _alert(
                code="pinned_model_unavailable",
                severity=WARNING,
                subject_kind="engine",
                subject_id=subject or "pins",
                subject_label=f"{subject} is pinned",
                since=None,
                title=f"Pinned model unavailable: {subject}",
                detail=(
                    f"{ref} is pinned to {tier} in [routing.pins] and cannot be used now ({reason}"
                    + (f": {detail}" if detail else "")
                    + "). The pin stays: the automatic ranking fills the place until the model is usable again."
                ),
                remedy_text=(
                    "Open the Models screen to see the candidates and their eligibility, make the model usable again "
                    "(a probe or a measurement, a bigger quota, a policy that allows it), or move or remove the pin "
                    "there — the table's pins are edited on that screen, and `agimaestro models pin` moves one from "
                    "a terminal."
                ),
                command="agimaestro models pins",
                screen=SCREEN_MODELS,
                params={"tier": tier or None, "ref": ref or None, "reason": reason},
            )
        )
    return alerts


# --- 9. the pinned tools ---------------------------------------------------------------------------------------------

def _tool_alerts(home: Path, moment: datetime) -> list[dict[str, Any]]:
    """``tool_missing``: a pinned tool or asset a profile needs is not present.

    The fact is ``tool_runner.tools_status``'s own document — what ``agimaestro tools status`` prints and
    ``GET /api/v1/tools`` answers. An optional tool is never reported: it is not needed. With the tool layer switched
    off (``AGI_MAESTRO_SKIP_TOOLS=1``) nothing is missing either: the owner turned it off, and no binary is probed.
    The document is a slow source: it is cached for five minutes and a read never waits for it, so a first read says
    nothing about the tools instead of guessing. The missing tool's image and assets are the ``tools.pull`` operation,
    named for that one tool so the GUI downloads what is missing instead of everything (ADR 0019 §2.1).
    """
    from agi_maestro import gui_decisions, tool_runner

    if tool_runner.tools_disabled():
        return []
    status = tool_runner.tools_status
    document = _slow_source("tools", home, lambda: status(home), moment)
    if not isinstance(document, dict):
        return []
    alerts: list[dict[str, Any]] = []
    for tool in document.get("tools") or []:
        if tool.get("optional"):
            continue
        name = str(tool.get("name") or "").strip()
        if not name:
            continue
        missing_assets = [asset for asset in tool.get("assets") or [] if not asset.get("present")]
        unavailable = str(tool.get("mode") or "") == tool_runner.MODE_NOT_AVAILABLE
        if not unavailable and not missing_assets:
            continue
        parts: list[str] = []
        if unavailable:
            reason = str(tool.get("reason") or "").strip()
            parts.append(
                f"The pinned tool {name} is not available"
                + (f": {reason}" if reason else ": its image is not present and no PATH binary answers")
                + "."
            )
        for asset in missing_assets:
            reason = str(asset.get("reason") or "").strip()
            parts.append(
                f"The pinned asset {asset.get('name')} {asset.get('version')} is not usable"
                + (f": {reason}" if reason else ".")
            )
        alerts.append(
            _alert(
                code="tool_missing",
                severity=WARNING,
                subject_kind="tool",
                subject_id=name,
                subject_label=name,
                since=None,
                title=f"The pinned tool {name} is not present",
                detail=" ".join(parts),
                remedy_text=(
                    "Download the pinned images and assets with the command. It is the only step that reaches the "
                    "network, and it verifies every digest it stores."
                ),
                command="agimaestro tools pull",
                screen=SCREEN_ENGINE,
                operation=_operation(
                    gui_decisions.FAMILY_TOOLS_PULL, {"tools": [name]}, "Download the pinned tool images and assets"
                ),
                params={
                    "tool": name,
                    "mode": str(tool.get("mode") or ""),
                    "image": str(tool.get("image") or ""),
                    "assets": [str(asset.get("name") or "") for asset in missing_assets],
                },
            )
        )
    return alerts


# --- 10. the notification outbox -------------------------------------------------------------------------------------

def _notification_alerts(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """``notification_failed``: an outbox row one of whose channels failed to deliver.

    The rows are the ones ``GET /api/v1/notifications`` answers (``notifications.row_document``), read here without
    marking anything delivered. The webhook's address is never part of a row, so it can never reach an alert. The
    remedy is ``notify.test``, which sends one test through the same channel and shows the same error at once.

    A channel that delivered a newer row works again, so its older failures are history: only the channels that have
    not delivered anything since the row in hand are reported, and a row none of whose channels is still failing is
    not an alert at all.
    """
    from agi_maestro import gui_decisions, notifications

    try:
        rows = conn.execute(
            """SELECT notification_id, project_key, event_type, payload, channels_json, attempts, last_error,
                      created_at
                 FROM notification_outbox
                ORDER BY notification_id DESC LIMIT ?""",
            (NOTIFICATION_ROWS,),
        ).fetchall()
    except sqlite3.Error:  # a database without the table has no outbox
        return []
    documents = [notifications.row_document(dict(row)) for row in rows]
    # The newest row each channel delivered, newest first: a later delivery on the same channel is the proof that
    # the channel works again.
    delivered: dict[str, int] = {}
    for document in documents:
        for name, state in (document.get("channels") or {}).items():
            if str((state or {}).get("state") or "") != notifications.SENT:
                continue
            channel = str(name)
            delivered[channel] = max(delivered.get(channel, 0), int(document.get("notification_id") or 0))
    alerts: list[dict[str, Any]] = []
    for document in documents:
        channels = document.get("channels") or {}
        identifier = int(document.get("notification_id") or 0)
        failed = {
            str(name): str((state or {}).get("reason") or "")
            for name, state in channels.items()
            if str((state or {}).get("state") or "") == "failed" and delivered.get(str(name), 0) <= identifier
        }
        if not failed:
            continue
        notification_id = document.get("notification_id")
        title = str(document.get("title") or document.get("event") or "A notification")
        reasons = "; ".join(
            f"{name}: {reason}" if reason else name for name, reason in sorted(failed.items())
        )
        last_error = str(document.get("last_error") or "").strip()
        alerts.append(
            _alert(
                code="notification_failed",
                severity=WARNING,
                subject_kind="notification",
                subject_id=str(notification_id),
                subject_label=title,
                since=document.get("created_at"),
                title=f"The notification {notification_id} could not be delivered",
                detail=(
                    f"The notification '{title}' ({document.get('event') or 'unknown event'}) failed on "
                    f"{', '.join(sorted(failed))}: {reasons}."
                    + (f" The last error was: {last_error}." if last_error else "")
                    + f" It was attempted {int(document.get('attempts') or 0)} time(s)."
                ),
                remedy_text=(
                    "Send one test through the same channel with the command: it shows the same error at once. "
                    "Check that channel's setting in [notifications] on the Settings screen; the next event tries "
                    "again."
                ),
                command=f"agimaestro notify test --channel {sorted(failed)[0]}",
                screen=SCREEN_SETTINGS,
                operation=_operation(
                    gui_decisions.FAMILY_NOTIFY_TEST, {}, "Send a test through the channel"
                ),
                params={
                    "notification_id": notification_id,
                    "event": document.get("event"),
                    "channels": sorted(failed),
                    "reasons": reasons,
                    "attempts": int(document.get("attempts") or 0),
                },
            )
        )
    return alerts


# --- 11. a repository this process cannot write ----------------------------------------------------------------------

def _repo_unwritable_alerts(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """``repo_unwritable``: a project whose repository path a recorded failure could not be written.

    The check never writes: it reads the failures the program already recorded — an event's details or a job's error
    that names the repository path and one of the write-failure markers (a missing file, a permission error, a
    Windows access error or a POSIX ``EACCES``). Creating and removing a probe file inside the repository's ``.git``
    directory would be a write to the owner's repository, and a read must not do that.
    """
    alerts: list[dict[str, Any]] = []
    for project in _projects(conn):
        project_key = str(project.get("project_key") or "")
        repo_path = str(project.get("repo_path") or "").strip()
        if not project_key or not repo_path:
            continue
        failure = _repo_failure(conn, project_key, repo_path)
        if failure is None:
            continue
        alerts.append(
            _alert(
                code="repo_unwritable",
                severity=ERROR,
                subject_kind="project",
                subject_id=project_key,
                subject_label=str(project.get("display_name") or project_key),
                since=failure["at"],
                title=f"The repository of {project_key} cannot be written",
                detail=(
                    f"A recorded failure could not write inside the repository of project {project_key} "
                    f"({failure['source']}): {failure['text']}"
                ),
                remedy_text=(
                    "On Windows this is usually Controlled Folder Access (Windows Security > Virus & threat "
                    "protection > Ransomware protection), which blocks a program from writing inside Documents, "
                    "Desktop and Pictures. Either move the repository out of those folders, or allow this program's "
                    "Python and git in Windows Security (Allow an app through Controlled folder access)."
                ),
                params={
                    "project_key": project_key,
                    "source": failure["source"],
                    "reason": failure["text"],
                },
            )
        )
    return alerts


def _report_publish_alerts(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """``report_publish_failed``: a run whose report could not be published into the audited repository.

    The fact is the ``report_publications`` row the job parked (ADR 0020 §6): the run, the folder and branch it was
    queued for, the reason the push failed and the job that owns it. The remedy is that job — resuming it publishes
    every unpublished run of the project — and the next run's job tries again by itself.
    """
    from agi_maestro import gui_decisions

    alerts: list[dict[str, Any]] = []
    rows = conn.execute(
        """SELECT * FROM report_publications WHERE status='parked' ORDER BY updated_at DESC, rowid DESC"""
    ).fetchall()
    for row in rows:
        run_id = str(row["run_id"] or "")
        if not run_id:
            continue
        project_key = str(row["project_key"] or "")
        job_id = str(row["job_id"] or "").strip()
        reason = str(row["error"] or "").strip() or "the push was refused"
        branch = str(row["branch"] or "")
        alerts.append(
            _alert(
                code="report_publish_failed",
                severity=ERROR,
                subject_kind="run",
                subject_id=run_id,
                subject_label=f"the report of {run_id}",
                since=row["updated_at"] or row["created_at"],
                title=f"The report of {run_id} could not be published",
                detail=(
                    f"The report of run {run_id} of project {project_key} was not published to "
                    f"origin/{branch}: {reason}"
                ),
                remedy_text=(
                    "The next run's job publishes every unpublished run of the project. To try now, resume the job "
                    "that owns the publication, or run `agimaestro jobs resume <job_id>`."
                ),
                command=f"agimaestro jobs resume {job_id}" if job_id else None,
                screen=f"{SCREEN_JOBS}/{job_id}" if job_id else SCREEN_RUNS,
                operation=(
                    _operation(gui_decisions.FAMILY_JOBS_RESUME, {"job_id": job_id}, "Resume the job")
                    if job_id
                    else None
                ),
                params={
                    "project_key": project_key,
                    "run_id": run_id,
                    "job_id": job_id,
                    "branch": branch,
                    "path": str(row["path"] or ""),
                    "reason": reason,
                },
            )
        )
    return alerts


def _embedding_remote_alerts(
    conn: sqlite3.Connection, config: Mapping[str, Any] | None, moment: datetime
) -> list[dict[str, Any]]:
    """``embedding_remote_failed``: the remote embedding provider failed or reached its daily limit (ADR 0021 §5).

    The fact is the ``embedding_remote_usage`` row of today: the requests it counted, the failures and the last reason
    the provider gave. The alert names the cause and says what matching did instead — the interchangeable local
    provider, or the deterministic method — because a remote failure never fails an audit. The remedy is the Settings
    screen, where the owner raises the limit, fixes the key or removes the provider.
    """
    from agi_maestro import remote_embeddings

    record = remote_embeddings.read_record(config)
    alerts: list[dict[str, Any]] = []
    try:
        rows = conn.execute(
            """SELECT provider, requests, failures, last_error, last_failure_at, updated_at
                 FROM embedding_remote_usage WHERE day=? ORDER BY provider""",
            (remote_embeddings.day_of(moment),),
        ).fetchall()
    except sqlite3.Error:
        return alerts
    for row in rows:
        name = str(row["provider"] or "")
        requests = int(row["requests"] or 0)
        failures = int(row["failures"] or 0)
        limit = int(record.daily_limit) if record is not None and record.name == name else 0
        at_limit = bool(limit) and requests >= limit
        if not failures and not at_limit:
            continue
        reason = str(row["last_error"] or "").strip()
        if at_limit:
            title = f"The remote embedding provider {name} reached its daily limit"
            detail = (
                f"{name} made {requests} of its {limit} allowed requests today. Matching used the interchangeable "
                "local provider when there is one and the deterministic method otherwise; the run's report says so."
            )
        else:
            title = f"The remote embedding provider {name} failed"
            detail = (
                f"{name} failed {failures} time(s) today: {reason or 'the provider gave no reason'}. Matching used "
                "the interchangeable local provider when there is one and the deterministic method otherwise; the "
                "run's report says so."
            )
        alerts.append(
            _alert(
                code="embedding_remote_failed",
                severity=WARNING,
                subject_kind="provider",
                subject_id=name,
                subject_label=f"the remote embedding provider {name}",
                since=row["last_failure_at"] or row["updated_at"],
                title=title,
                detail=detail,
                remedy_text=(
                    "Open Settings -> Embeddings: raise the daily limit, replace the key, or remove the provider. "
                    "Matching keeps working either way."
                ),
                screen=SCREEN_SETTINGS,
                params={
                    "provider": name,
                    "requests": requests,
                    "failures": failures,
                    "daily_limit": limit,
                    "reason": reason,
                },
            )
        )
    return alerts


def _repo_failure(conn: sqlite3.Connection, project_key: str, repo_path: str) -> dict[str, Any] | None:
    """The newest recorded write failure that names the repository path, or ``None``.

    ``instr`` is used instead of ``LIKE``: a Windows path carries ``_`` and ``%`` is a wildcard, and a path must be
    matched literally. An event's details are stored as JSON (``db.record_event``), so every backslash of a Windows
    path is stored doubled: the JSON-escaped form is searched too, or the events leg would never match on Windows.

    A failure the owner fixed is history: when a job or an audit run of the project finished successfully after it
    (:func:`_succeeded_after`), the repository was written again and there is nothing to report.
    """
    escaped = json.dumps(repo_path, ensure_ascii=False)[1:-1]
    candidates: list[dict[str, Any]] = []
    for marker in WRITE_FAILURE_MARKERS:
        try:
            row = conn.execute(
                """SELECT event_type, details, created_at FROM audit_events
                    WHERE project_key=? AND instr(details, ?) > 0
                      AND (instr(details, ?) > 0 OR instr(details, ?) > 0)
                    ORDER BY event_id DESC LIMIT 1""",
                (project_key, marker, repo_path, escaped),
            ).fetchone()
        except sqlite3.Error:
            row = None
        if row is not None:
            candidates.append(
                {
                    "at": row["created_at"],
                    "source": f"the event {row['event_type']}",
                    "text": str(row["details"] or ""),
                }
            )
        try:
            job = conn.execute(
                """SELECT job_id, kind, error, finished_at, updated_at FROM engine_jobs
                    WHERE project_key=? AND error IS NOT NULL AND instr(error, ?) > 0 AND instr(error, ?) > 0
                    ORDER BY datetime(COALESCE(finished_at, updated_at)) DESC LIMIT 1""",
                (project_key, marker, repo_path),
            ).fetchone()
        except sqlite3.Error:
            job = None
        if job is not None:
            candidates.append(
                {
                    "at": job["finished_at"] or job["updated_at"],
                    "source": f"the {job['kind']} job {job['job_id']}",
                    "text": str(job["error"] or ""),
                }
            )
    if not candidates:
        return None
    failure = max(candidates, key=lambda item: _sort_time(item["at"]))
    if _succeeded_after(conn, project_key, failure["at"]):
        # The repository was written again: a job of the project finished SUCCEEDED, or an audit run reached
        # READY_FOR_REVIEW or COMPLETED, after that failure. Nothing is broken now, so nothing is reported.
        return None
    return failure


def _succeeded_after(conn: sqlite3.Connection, project_key: str, at: Any) -> bool:
    """Whether a job or an audit run of the project finished successfully after ``at`` (ADR 0018 §2).

    A job that ended ``SUCCEEDED``, and an audit run that reached ``READY_FOR_REVIEW`` or ``COMPLETED``, both write
    inside the repository: one of them after the recorded failure is proof that the path is writable again, so the
    ``repo_unwritable`` error this failure raised is over. The comparison is SQLite's own ``datetime``, so a stamp
    written by the queue (ISO 8601, microseconds) and one written by ``CURRENT_TIMESTAMP`` compare as the instants
    they name, never as two strings.
    """
    moment = _parse_time(at)
    if moment is None:
        return False
    limit = _stamp(moment)
    queries = (
        """SELECT job_id AS name FROM engine_jobs
            WHERE project_key=? AND state='SUCCEEDED'
              AND datetime(COALESCE(finished_at, updated_at)) > datetime(?)
            LIMIT 1""",
        """SELECT run_id AS name FROM audit_runs
            WHERE project_key=? AND status IN ('READY_FOR_REVIEW', 'COMPLETED')
              AND datetime(COALESCE(finished_at, started_at)) > datetime(?)
            LIMIT 1""",
    )
    for sql in queries:
        try:
            row = conn.execute(sql, (project_key, limit)).fetchone()
        except sqlite3.Error:  # a database without the table records no success
            continue
        if row is not None:
            return True
    return False


# --- 27. a registered folder that is gone (ADR 0025 §1) ---------------------------------------------------------------

def _gone_projects(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every project whose repository folder is not there any more, with the health the recovery pass recorded."""
    try:
        rows = conn.execute(
            """SELECT project_key, display_name, repo_path, health_status FROM projects ORDER BY project_key"""
        ).fetchall()
    except sqlite3.Error:
        return []
    return [dict(row) for row in rows if not Path(str(row["repo_path"] or "")).is_dir()]


def _repo_missing_alerts(
    conn: sqlite3.Connection, db_path: Path, config: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    """``repo_missing``: a registered repository's folder is gone, and the move could not be taken for certain.

    ``repairs.moved_candidates`` is the repair's own scan, so the alert names the folders the rule looked at: none
    means the folder could not be found, more than one means the choice is the owner's (ADR 0025 §1, §7). A folder the
    repair registered is no longer missing, so its alert goes away by itself.
    """
    from agi_maestro import gui_decisions
    from agi_maestro.upkeep import repairs

    alerts: list[dict[str, Any]] = []
    for project in _gone_projects(conn):
        project_key = str(project.get("project_key") or "")
        repo_path = str(project.get("repo_path") or "")
        if not project_key or not repo_path:
            continue
        try:
            candidates = [str(path) for path in repairs.moved_candidates(db_path, project_key, config=config)]
        except Exception:  # noqa: BLE001 - a scan that fails names no candidate, and never fails the document
            candidates = []
        listed = candidates[: repairs.MAX_CANDIDATES_REPORTED]
        if not candidates:
            detail = (
                f"The folder of project {project_key} is gone ({repo_path}), and no folder beside it, beside the other "
                "registered repositories, among the Antigravity projects or in the advisor's workspace has its root "
                "commit. Register the repository wherever it is now."
            )
        elif len(candidates) == 1:
            detail = (
                f"The folder of project {project_key} is gone ({repo_path}), and {candidates[0]} has its root commit. "
                "Register it there, or move it back."
            )
        else:
            detail = (
                f"The folder of project {project_key} is gone ({repo_path}), and {len(candidates)} folders have its "
                f"root commit ({', '.join(listed)}). Which one is the repository is your choice."
            )
        alerts.append(
            _alert(
                code="repo_missing",
                severity=ERROR,
                subject_kind="project",
                subject_id=project_key,
                subject_label=str(project.get("display_name") or project_key),
                since=None,
                title=f"The repository folder of {project_key} is gone",
                detail=detail,
                remedy_text=(
                    "Open Projects and register the repository again at its folder, or move the folder back where "
                    "the project expects it. The program repairs a move by itself only when exactly one folder has "
                    "the same root commit."
                ),
                command=(
                    f"agimaestro register --key {project_key} --path {_command_path(listed[0])}"
                    if len(listed) == 1
                    else None
                ),
                screen=f"{SCREEN_PROJECTS}/{project_key}",
                operation=(
                    _operation(
                        gui_decisions.FAMILY_PROJECT_REGISTER,
                        {"key": project_key, "path": candidates[0]},
                        f"Register {project_key} at {Path(candidates[0]).name}",
                    )
                    if len(candidates) == 1
                    else None
                ),
                params={
                    "project_key": project_key,
                    "repo_path": repo_path,
                    "candidates": listed,
                    "candidate_count": len(candidates),
                    "health": str(project.get("health_status") or ""),
                },
            )
        )
    return alerts


# --- 28. Git repositories nobody registered (ADR 0025 §1) -------------------------------------------------------------

def _repository_candidates(conn: sqlite3.Connection) -> list[Path]:
    """The Git repositories beside the registered ones and among the Antigravity projects, resolved and unique."""
    from agi_maestro import recovery

    try:
        rows = conn.execute("SELECT repo_path FROM projects").fetchall()
    except sqlite3.Error:
        rows = []
    registered = [Path(str(row["repo_path"] or "")) for row in rows if str(row["repo_path"] or "")]
    known = {_resolved_path(path) for path in registered}
    found: list[Path] = []

    def offer(path: Path) -> None:
        """Keep one candidate: a folder with a ``.git`` directory that is not registered and not inside one."""
        try:
            if not path.is_dir() or not (path / ".git").is_dir():
                return
            key = _resolved_path(path)
        except OSError:
            return
        if key in known:
            return
        if any(_inside(path, repo) for repo in registered):
            return
        if path not in found:
            found.append(path)

    for repo in registered:
        try:
            children = sorted(repo.parent.iterdir())
        except OSError:
            continue
        for child in children:
            offer(child)
    try:
        for discovered in recovery.discover_antigravity_projects():
            for folder in discovered.get("folders") or ():
                offer(Path(str(folder)))
    except Exception:  # noqa: BLE001 - a discovery that fails narrows the list, and never fails the document
        pass
    return found


def _resolved_path(path: Path) -> str:
    try:
        return str(path.expanduser().resolve())
    except (OSError, ValueError):
        return str(path)


def _inside(path: Path, folder: Path) -> bool:
    """Whether ``path`` is inside ``folder`` (and not the folder itself)."""
    try:
        return path.resolve().is_relative_to(folder.resolve()) and path.resolve() != folder.resolve()
    except (OSError, ValueError):
        return False


def _unregistered_repositories_alert(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """``repositories_unregistered``: at most one information alert, dismissed for good per set of folders.

    The subject id is a digest of the set, so dismissing it hides exactly these folders: a new repository beside them
    is a new set, and shows again (ADR 0025 §1). Up to five are named; the rest are counted. The remedy is the
    ``project.register`` operation, with the first folder already filled in.
    """
    import hashlib

    candidates = _repository_candidates(conn)
    if not candidates:
        return []
    names = sorted(_resolved_path(path) for path in candidates)
    digest = hashlib.sha256("|".join(names).encode("utf-8")).hexdigest()[:12]
    listed = [str(path) for path in candidates[:MAX_UNREGISTERED_LISTED]]
    first = candidates[0]
    from agi_maestro import gui_decisions

    try:
        from agi_maestro import cli

        key = cli.slug(first.name)
    except Exception:  # noqa: BLE001 - a name that is not a key still offers the folder
        key = ""
    return [
        _alert(
            code="repositories_unregistered",
            severity=INFO,
            subject_kind="engine",
            subject_id=digest,
            subject_label="AGI Maestro",
            since=None,
            title=(
                "One Git repository is not registered"
                if len(candidates) == 1
                else f"{len(candidates)} Git repositories are not registered"
            ),
            detail=(
                "These folders hold a Git repository that no project registers: "
                + ", ".join(listed)
                + (f", and {len(candidates) - len(listed)} more" if len(candidates) > len(listed) else "")
                + ". Register the ones you want audited."
            ),
            remedy_text=(
                "Open Projects and register the folder, or dismiss this message: the same folders do not come back."
            ),
            screen=SCREEN_PROJECTS,
            operation=(
                _operation(gui_decisions.FAMILY_PROJECT_REGISTER, {"key": key, "path": str(first)},
                           f"Register {first.name}")
                if key
                else None
            ),
            params={"count": len(candidates), "paths": listed},
        )
    ]


# --- 29. a data disk that is nearly full (ADR 0025 §1) ----------------------------------------------------------------

def _disk_low_alert(home: Path, moment: datetime) -> list[dict[str, Any]]:
    """``disk_low``: under 2 GB free on the data directory's disk, a warning that clears by itself.

    The measurement is ``repairs.data_disk_free``, the one the repair reads and the one it measures again after its
    retention pass: a disk that comes back above the mark loses its alert, and one that stays under it keeps it.
    """
    from agi_maestro import gui_decisions
    from agi_maestro.upkeep import repairs

    try:
        free = int(repairs.data_disk_free(home))
    except OSError:
        return []
    if free >= repairs.MIN_FREE_BYTES:
        return []
    free_mb = free // (1024 * 1024)
    minimum_mb = repairs.MIN_FREE_BYTES // (1024 * 1024)
    return [
        _alert(
            code="disk_low",
            severity=WARNING,
            subject_kind="engine",
            subject_id="data_disk",
            subject_label=str(home),
            since=moment,
            title="The disk of the data directory is nearly full",
            detail=(
                f"{free_mb} MB is free on the disk that holds {home}, under the {minimum_mb} MB the program keeps for "
                "its own work."
            ),
            remedy_text=(
                "The program runs the retention pass by itself once a day while the disk stays under this mark. To "
                "give the space back now, run the pass: the [retention] limits in the configuration decide what it "
                "removes."
            ),
            command="agimaestro maintenance prune",
            screen=SCREEN_SETTINGS,
            # The pass is a Routine operation of the Engine screen, so the remedy offers it instead of a command.
            operation=_operation(gui_decisions.FAMILY_MAINTENANCE_PRUNE, {"dry_run": False},
                                 "Run the retention pass"),
            params={"free_mb": free_mb, "min_free_mb": minimum_mb, "path": str(home)},
        )
    ]


# --- 30. a newer version of the program (ADR 0025 §5) ----------------------------------------------------------------

def _update_alerts(home: Path, moment: datetime) -> list[dict[str, Any]]:
    """``update_available`` and ``update_failed``: the two things an owner hears about an update.

    ``update_available`` is information with a button: the origin offers a newer version than the installed one, and the
    remedy is the ``update.install`` operation — installing new code is the owner's decision (``[update] mode =
    notify``). Its id carries the offered version or commit, so a second, different version is a new alert, and the
    alert goes away by itself when the installation catches up.

    ``update_failed`` is a warning and lasts until a newer version is offered or fourteen days pass: an install that
    rolled back is worth reading now, and history after that. Neither alert is raised for a check that failed
    (``ERROR``, offline) or for an installation pinned to a tag or a commit: nothing is wrong there, and an alarm about
    a train tunnel or a deliberate pin teaches the owner to ignore the bell.
    """
    from agi_maestro import gui_decisions, updates

    state = updates.read_state(home)
    status = str(state.get("status") or "")
    if not state or status in (updates.STATUS_ERROR, "", updates.STATUS_OFF):
        return []
    alerts: list[dict[str, Any]] = []
    available = state.get("available") if isinstance(state.get("available"), Mapping) else None
    installed = state.get("installed") if isinstance(state.get("installed"), Mapping) else {}
    offered = ""
    if available:
        offered = str(available.get("version") or available.get("tag") or available.get("commit") or "")
    if status == updates.STATUS_AVAILABLE and available and offered:
        version = str(available.get("version") or available.get("tag") or "")
        commit = str(available.get("commit") or "")
        when = str(state.get("checked_at") or "")
        name = version or commit[:12]
        alerts.append(
            _alert(
                code="update_available",
                severity=INFO,
                subject_kind="engine",
                subject_id=offered,
                subject_label="AGI Maestro",
                since=state.get("checked_at") or moment,
                title=f"AGI Maestro {name} is available",
                detail=(
                    f"The origin this installation came from offers {name}"
                    + (f" ({commit[:12]})" if commit and not version else "")
                    + f", and {installed.get('version') or 'the installed version'} is running."
                    + (f" It was asked on {when}." if when else "")
                ),
                remedy_text=(
                    "Installing a new version is your decision: it stops the Engine and the GUI for about a minute, "
                    "backs the database up first, and puts the previous version back when the new one does not answer. "
                    "To do it without the GUI, run `agimaestro update` in a terminal."
                ),
                command="agimaestro update",
                screen=SCREEN_UPKEEP,
                operation=(
                    _operation(gui_decisions.FAMILY_UPDATE_INSTALL, {}, f"Install AGI Maestro {name}")
                ),
                params={"version": version, "commit": commit[:12] or None, "date": when or None},
            )
        )
    alerts.extend(_update_failed_alert(state, moment, offered=offered, installed=installed))
    return alerts


def _update_failed_alert(
    state: Mapping[str, Any],
    moment: datetime,
    *,
    offered: str,
    installed: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """``update_failed``: the last installation did not work, until a newer one is offered or a fortnight passes.

    A result that says ``DONE`` is not a failure; one that rolled back or did not finish is, and the alert names the
    version that failed, the version still installed and the helper's own sentence. A version the origin no longer
    offers, or one an older result named than the one offered now, is history: the owner's next click is what matters.
    """
    from agi_maestro import updates

    last = state.get("last_result") if isinstance(state.get("last_result"), Mapping) else None
    if not last:
        return []
    status = str(last.get("status") or "").upper()
    if status == updates.RESULT_DONE:
        return []
    to_document = last.get("to") if isinstance(last.get("to"), Mapping) else {}
    from_document = last.get("from") if isinstance(last.get("from"), Mapping) else {}
    target = str(
        to_document.get("version") or to_document.get("tag") or to_document.get("commit") or ""
    )
    if not target:
        return []
    # A newer version than the failed one answers the question the failure raised: the alert goes away by itself.
    if offered and offered != target:
        current = updates.parse_version(str(available_version(state) or installed.get("version") or ""))
        failed = updates.parse_version(str(to_document.get("version") or ""))
        if current is None or failed is None or current.key() > failed.key():
            return []
    when = _parse_time(last.get("at"))
    if when is not None and (moment - when).days > UPDATE_FAILED_DAYS:
        return []
    failed_name = str(to_document.get("version") or target[:12])
    still = str(from_document.get("version") or installed.get("version") or "the previous version")
    return [
        _alert(
            code="update_failed",
            severity=WARNING,
            subject_kind="engine",
            subject_id=target,
            subject_label="AGI Maestro",
            since=last.get("at") or moment,
            title=f"The update of AGI Maestro to {failed_name} did not work",
            detail=(
                f"{still} is installed again. The helper's own sentence: "
                f"{redaction.redact_text(str(last.get('reason') or 'no reason was recorded'))}"
            ),
            remedy_text=(
                "The previous version is running, so nothing is broken. The same version is not tried again "
                "automatically; when the origin offers a newer one you are asked once more."
            ),
            command="agimaestro update --check",
            screen=SCREEN_UPKEEP,
            params={
                "version": failed_name,
                "installed_version": still,
                "reason": str(last.get("reason") or ""),
            },
        )
    ]


def available_version(state: Mapping[str, Any]) -> str | None:
    """The version the state offers, or ``None`` when it offers a commit without a release tag."""
    available = state.get("available") if isinstance(state.get("available"), Mapping) else None
    if not available:
        return None
    version = str(available.get("version") or "")
    return version or None


# --- the dismissals --------------------------------------------------------------------------------------------------

def dismiss(db_path: Path | str, alert_id: str, *, now: Any = None) -> dict[str, Any]:
    """Store one dismissal; a second dismissal of the same id keeps the first moment.

    The row is the only thing a dismissal writes: the alert itself is rebuilt from its record on every read, so a
    dismissal hides the id it names and nothing else. The cached document is dropped, so the next read shows the
    dismissal at once.
    """
    moment = _moment(now)
    db_file = Path(db_path)
    with connect(db_file) as conn:
        conn.execute(
            """INSERT INTO alert_dismissals(alert_id, dismissed_at) VALUES(?, ?)
               ON CONFLICT(alert_id) DO NOTHING""",
            (str(alert_id), _stamp(moment)),
        )
        conn.commit()
        row = conn.execute(
            "SELECT dismissed_at FROM alert_dismissals WHERE alert_id=?", (str(alert_id),)
        ).fetchone()
    _invalidate_documents()
    return {
        "alert_id": str(alert_id),
        "dismissed": True,
        "dismissed_at": str(row["dismissed_at"]) if row is not None else _stamp(moment),
    }


def restore(db_path: Path | str, alert_id: str) -> dict[str, Any]:
    """Remove one dismissal, so the alert shows again; an id that was not dismissed changes nothing.

    The cached document is dropped, so the next read counts the alert again at once.
    """
    db_file = Path(db_path)
    with connect(db_file) as conn:
        conn.execute("DELETE FROM alert_dismissals WHERE alert_id=?", (str(alert_id),))
        conn.commit()
    _invalidate_documents()
    return {"alert_id": str(alert_id), "dismissed": False}


def dismissed_ids(db_path: Path | str) -> set[str]:
    """Every alert id the owner dismissed."""
    return _dismissed_ids(Path(db_path))


def _dismissed_ids(db_file: Path) -> set[str]:
    """The dismissed ids, or an empty set for a database that has no table yet."""
    if not db_file.is_file():
        return set()
    try:
        with connect(db_file) as conn:
            rows = conn.execute("SELECT alert_id FROM alert_dismissals").fetchall()
    except sqlite3.Error:  # a database that was never migrated has no dismissals
        return set()
    return {str(row["alert_id"]) for row in rows}


# --- small helpers ---------------------------------------------------------------------------------------------------

def _config(config: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """The parsed ``config.toml``: the given one, else the file, else ``None`` when it cannot be read.

    A broken configuration is reported by the command that needs it; the list of what is wrong must still answer, so
    a file that cannot be read is treated as the built-in defaults.
    """
    if config is not None:
        return config
    try:
        return paths.load_config()
    except Exception:  # noqa: BLE001 - a broken config.toml must not take the alerts down
        return None


def _moment(now: Any = None) -> datetime:
    """The document's clock: the given instant, or now, always aware UTC."""
    from agi_maestro.engine import jobs

    return (jobs.parse_timestamp(now) or jobs.utcnow()).astimezone(timezone.utc)


def _parse_time(value: Any) -> datetime | None:
    """A stored time as an aware UTC datetime, or ``None`` when it is missing or unreadable."""
    from agi_maestro.engine import jobs

    return jobs.parse_timestamp(value)


def _stamp(value: Any) -> str:
    """A time in the one format the queue compares: UTC, ISO 8601, microseconds (``jobs.stamp``)."""
    from agi_maestro.engine import jobs

    return str(jobs.stamp(value))


def _iso(value: Any) -> str | None:
    """A stored time as ISO 8601, or ``None`` when it is missing or unreadable."""
    moment = _parse_time(value)
    return moment.isoformat() if moment is not None else None


def _sort_time(value: Any) -> float:
    """A stored time as a sortable number; a missing one sorts oldest."""
    moment = _parse_time(value)
    return moment.timestamp() if moment is not None else 0.0


def _days_since(value: Any, now: datetime) -> float | None:
    """How many days ago a stored time was, or ``None`` when it cannot be read."""
    moment = _parse_time(value)
    if moment is None:
        return None
    return max(0.0, (now - moment).total_seconds() / 86400.0)


def _json(raw: Any) -> Any:
    """A JSON column's value, or ``None`` when it is empty or unreadable."""
    if raw is None:
        return None
    try:
        return json.loads(str(raw))
    except (TypeError, ValueError):
        return None


def _projects(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Every project row, ordered by key; a database without the table has none."""
    try:
        rows = conn.execute(
            "SELECT project_key, display_name, repo_path FROM projects ORDER BY project_key"
        ).fetchall()
    except sqlite3.Error:
        return []
    return [dict(row) for row in rows]


def _project(conn: sqlite3.Connection, project_key: str) -> dict[str, Any]:
    """One project row, or ``{}`` when it is gone."""
    try:
        row = conn.execute(
            "SELECT project_key, display_name, repo_path FROM projects WHERE project_key=?",
            (str(project_key),),
        ).fetchone()
    except sqlite3.Error:
        return {}
    return dict(row) if row is not None else {}
