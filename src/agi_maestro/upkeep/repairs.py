"""The repairs the program may make by itself (ADR 0025 §1).

One closed registry, :data:`REPAIRS`. Every entry is a :class:`Repair`: a code, a ``detect`` that only reads and
answers the conditions it found, a ``repair`` that acts on one condition and answers what came of it, and its two
limits — how many actions one subject allows, and the window the journal counts them in. A code this module does not
name is not repaired by a rule, whatever else is wrong: it stays a question to the owner.

- **Detection reads, and nothing else.** ``detect`` opens the database read-only, asks the builders that already know
  a fact (``recovery`` for a moved folder, ``tool_runner.tools_status`` for a holder, the queue's own rows for a failed
  audit) and answers :class:`Condition` items. It never writes and never repairs.
- **A repair acts, and answers its own record.** ``repair`` answers an :class:`Outcome` — ``DONE`` or ``FAILED``, the
  value before and after, and how to undo it — and :func:`run` writes it in the journal
  (:mod:`agi_maestro.upkeep.journal`). A repair that raises is a ``FAILED`` action, never a broken pass.
- **The limits are what keep a wrong repair small.** :func:`pending` asks ``journal.already_done`` before anything
  acts, and an action the owner undid refuses that code and subject for good.
- **Nothing here is a model call, and nothing brings new software to the computer.** The seven rules of the ADR's
  table are here; ``time_limit`` is the eighth and belongs to the settings half of the decision, not to this module.
- **Everything that reads the outside is a seam.** :class:`Runners` holds git, ``gh``, the platform's autostart entry,
  the container runtime, the retention pass and the two re-queue paths, so a test drives every repair with fakes and
  no test starts an agent CLI, the Docker CLI or a real ``gh``.

The reason a repair gives is one plain sentence, and it is what the journal stores: the Upkeep screen shows it, and
the alert that stays when a repair does not act says the same thing in the same words.
"""

from __future__ import annotations

import json
import os
import plistlib
import shlex
import shutil
import sqlite3
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from agi_maestro import redaction
from agi_maestro.upkeep import journal

# --- the codes -------------------------------------------------------------------------------------------------------

AUDIT_RETRY = "audit_retry"
DELIVERY_RETRY = "delivery_retry"
REPO_MOVED = "repo_moved"
AUTOSTART_STALE = "autostart_stale"
HOLDER_MISSING = "holder_missing"
DISK_LOW = "disk_low"
DATABASE_COMPACT = "database_compact"
# The trigger an audit this module queues carries: the audit runs its manual rules, and the trace says who asked.
UPKEEP_TRIGGER = "upkeep"

# --- the bounds of the limits ----------------------------------------------------------------------------------------

# An audit that failed longer ago than this is history, not a reason to start another one.
AUDIT_LOOKBACK = timedelta(hours=24)
# A failure is waited for before it is retried: a model that timed out, or a verifier that answered nothing, may be
# back a minute later.
AUDIT_QUIET_TIME = timedelta(minutes=10)
# The audits one project's journal is asked about when a repair looks for the previous retry.
AUDIT_JOURNAL_LOOKBACK = 50
# A delivery is retried at most this many times (ADR 0025 §1: "three times, a day apart").
DELIVERY_RETRY_TIMES = 3
DELIVERY_RETRY_WITHIN = timedelta(days=14)
# Three tries, a day apart, and only for a delivery that failed in the last days: an approval from months ago is not
# acted on because the program learned to retry.
DELIVERY_RETRY_PAUSE = timedelta(days=1)
DELIVERY_FRESH = timedelta(days=3)
# The folders one candidate scan looks at, so a moved repository never turns into a walk of the disk.
CANDIDATE_FOLDER_LIMIT = 500
# The disk space a repair insists on before it writes: 2 GB under the data directory's disk (ADR 0025 §1), and a
# database is only compacted when its disk has twice the file's size free.
MIN_FREE_BYTES = 2 * 1024 * 1024 * 1024
DATABASE_COMPACT_MIN_BYTES = 50 * 1024 * 1024
DATABASE_COMPACT_FREE_RATIO = 0.25
DATABASE_COMPACT_HEADROOM = 2
# How many candidate folders an alert names when a move is ambiguous.
MAX_CANDIDATES_REPORTED = 5

# The audit pipeline results a second attempt can clear. The code is the first word of the job's error, which the
# pipeline writes as ``<RESULT>: <detail>``.
RETRYABLE_AUDIT_CODES: tuple[str, ...] = (
    "PRIMARY_FAILED",
    "PRIMARY_NOT_READY_FOR_VERIFICATION",
    "VERIFICATION_NOT_SUBMITTED",
    "VERIFICATION_FAILED",
    "FOLLOWUP_VERIFICATION_PENDING",
    "AUDIT_PROCESS_LOST",
)
# The results that are the owner's to clear: a disabled project, a folder that is gone, an exhausted budget, a
# configuration only the owner can fix, and an attestation that would fail the same way again.
USER_AUDIT_CODES: tuple[str, ...] = (
    "PROJECT_DISABLED",
    "REPOSITORY_MISSING",
    "BUDGET_EXHAUSTED",
    "BUDGET_REFUSED",
    "CONFIGURATION_ERROR",
    "ATTESTATION_BLOCKED",
    "SKIPPED_AWAITING_REVIEW",
    "USAGE",
)
# What a ``PRIMARY_FAILED`` error says when a second attempt may pass: a model that did not answer in time, a reply
# that did not fit its schema, a provider that was briefly unavailable.
PASSING_PRIMARY_MARKERS: tuple[str, ...] = (
    "timeout",
    "timed out",
    "timeoutexpired",
    "temporarily",
    "unavailable",
    "connection",
    "schema",
    "validation",
    "jsondecodeerror",
    "valueerror",
    "keyerror",
    "model",
)
# What it says when the owner has something to do first. These win over the markers above.
USER_PRIMARY_MARKERS: tuple[str, ...] = (
    "is not a directory",
    "does not exist",
    "not a git repository",
    "budget",
    "exhausted",
    "configuration",
    "attestation",
    "signed out",
    "not logged in",
    "no such file",
    "permission",
)
# The recorded causes of a failed delivery or publication that may pass by themselves.
PASSING_DELIVERY_MARKERS: tuple[str, ...] = (
    "not logged in",
    "is gh installed and logged in",
    "rate limit",
    "timeout",
    "timed out",
    "could not resolve host",
    "connection",
    "network",
    "unreachable",
    "temporarily",
    "502",
    "503",
    "504",
)
# The causes a retry never clears: a pull request the owner closed, a conflict, failed tests, a policy refusal.
USER_DELIVERY_MARKERS: tuple[str, ...] = (
    "closed without merging",
    "conflict",
    "tests failed",
    "policy",
    "refused",
    "not pushing it",
    "no review branch",
    "cancelled by the user",
    "does not publish",
    "dirty",
    "behind",
)
# The verification queue states `recover-verification --action requeue` accepts.
REQUEUEABLE_QUEUE_STATES: tuple[str, ...] = (
    "BLOCKED_CONFIGURATION",
    "DISPATCH_UNCERTAIN",
    "RETRYABLE_FAILURE",
    "FAILED",
)
# The run states in which a run's primary audit is complete and its verification is what stopped.
VERIFICATION_RUN_STATES: tuple[str, ...] = (
    "VERIFICATION_PENDING",
    "VERIFICATION_DISPATCHING",
    "VERIFICATION_RUNNING",
    "VERIFICATION_FAILED",
    "VERIFICATION_BLOCKED",
    "VERIFICATION_STALE",
    "VERIFICATION_UNCERTAIN",
    "EVIDENCE_VALIDATION",
)
# The file the Windows action names inside the data directory, which is how an entry says which data directory it is.
AUTOSTART_FILE_NAME = "engine-env.json"
# The variable a systemd unit spells out and a launchd agent keeps in its `EnvironmentVariables`.
AUTOSTART_HOME_VARIABLE = "AGI_MAESTRO_HOME"


# --- the shapes ------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Condition:
    """One condition a detection found: what is wrong, what it is about, and the facts the repair reads.

    ``reason`` is one plain English sentence, and it is what the journal stores. ``facts`` is the detection's own
    working data (a job id, a queue state, a candidate folder): the repair reads it, and nothing else does.
    """

    code: str
    subject: str
    project_key: str | None
    reason: str
    facts: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Outcome:
    """What a repair did: the journal's status, the value before and after, how to undo it, or why it failed."""

    status: str
    before: Any = None
    after: Any = None
    undo: Mapping[str, Any] | None = None
    error: str | None = None

    @property
    def done(self) -> bool:
        return self.status == journal.DONE


def done(*, before: Any = None, after: Any = None, undo: Mapping[str, Any] | None = None) -> Outcome:
    """A repair that worked, with what it changed."""
    return Outcome(status=journal.DONE, before=before, after=after, undo=undo)


def failed(error: Any, *, before: Any = None) -> Outcome:
    """A repair that could not work: the reason is kept on the action, and the other repairs go on."""
    message = redaction.sanitize_exception(error) if isinstance(error, BaseException) else _text(error)
    return Outcome(status=journal.FAILED, before=before, error=message)


# --- the seams -------------------------------------------------------------------------------------------------------


def _git_output(repo: Path, *args: str) -> str:
    """One ``git`` read in a repository, or ``""`` when git cannot answer (the recovery module's own reader)."""
    from agi_maestro.recovery import git_output

    return git_output(Path(repo), *args)


def _gh_authenticated() -> tuple[bool, str]:
    """``gh auth status``: whether ``gh`` is present and logged in, and one line saying why not.

    It is the cheap read a delivery retry makes before it pushes anything again (ADR 0025 §1): a retry is only worth
    one when the login the failure named is back.
    """
    try:
        completed = subprocess.run(
            ["gh", "auth", "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, redaction.redact_text(f"`gh` could not be run: {type(exc).__name__}")
    if completed.returncode == 0:
        return True, ""
    output = " / ".join(
        part.strip() for part in (completed.stderr or "", completed.stdout or "") if part.strip()
    )
    return False, redaction.redact_text(output[:300] or "`gh` is not logged in")


def _autostart_status(home: Path) -> Mapping[str, Any]:
    """The platform's autostart entry as ``engine status`` reports it; a probe that fails is a reported state."""
    from agi_maestro import osplatform

    try:
        return osplatform.autostart_status(osplatform.autostart_entry(Path(home)))
    except Exception as exc:  # noqa: BLE001 - a probe that fails is a state, never a broken pass
        return {
            "platform": osplatform.autostart_platform(),
            "supported": False,
            "installed": False,
            "enabled": False,
            "reason": redaction.sanitize_exception(exc),
        }


def _autostart_install(home: Path) -> Mapping[str, Any]:
    """Write the login entry again, with the function `engine install` uses."""
    from agi_maestro import osplatform

    return osplatform.autostart_install(osplatform.autostart_entry(Path(home)))


def _unit_argv(text: str) -> tuple[str, ...]:
    """The argv of an ``ExecStart=`` line, or ``()`` when the unit has none."""
    for line in text.splitlines():
        if line.startswith("ExecStart="):
            try:
                return tuple(shlex.split(line.split("=", 1)[1], posix=True))
            except ValueError:
                return ()
    return ()


def _windows_task_argv() -> tuple[str, ...]:
    """The action of the Engine's scheduled task: the interpreter it starts, and its arguments."""
    from agi_maestro import osplatform

    script = (
        f"$t = Get-ScheduledTask -TaskPath {osplatform._ps_quote(osplatform.WINDOWS_TASK_PATH)}"
        f" -TaskName {osplatform._ps_quote(osplatform.WINDOWS_TASK_NAME)} -ErrorAction SilentlyContinue; "
        "if ($t) { $a = $t.Actions[0]; "
        "[pscustomobject]@{execute=[string]$a.Execute; arguments=[string]$a.Arguments} | ConvertTo-Json -Compress }"
    )
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=osplatform.AUTOSTART_TIMEOUT_SECONDS,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return ()
    if completed.returncode != 0 or not (completed.stdout or "").strip():
        return ()
    try:
        parsed = json.loads(completed.stdout.strip())
    except ValueError:
        return ()
    if not isinstance(parsed, dict):
        return ()
    execute = str(parsed.get("execute") or "").strip()
    return (execute, *_windows_arguments(str(parsed.get("arguments") or ""))) if execute else ()


def _windows_arguments(text: str) -> tuple[str, ...]:
    """A scheduled task's argument text as a list; the backslashes of a Windows path are not escapes."""
    try:
        parts = shlex.split(text, posix=False)
    except ValueError:
        return ()
    return tuple(part[1:-1] if len(part) > 1 and part[0] == part[-1] == '"' else part for part in parts)


def _autostart_argv(home: Path) -> tuple[str, ...]:
    """The command the installed login entry runs, read from the entry the platform keeps.

    Windows reads the scheduled task's action through PowerShell, macOS reads the launchd agent's
    ``ProgramArguments`` and Linux reads the unit's ``ExecStart=``. An entry that cannot be read answers ``()``: a
    detection never guesses at a command it could not see, so a repair is never made on a rumour.
    """
    from agi_maestro import osplatform

    platform = osplatform.autostart_platform()
    if platform == "windows":
        return _windows_task_argv()
    try:
        entry = osplatform.autostart_entry(Path(home))
        location = Path(str(osplatform.autostart_entry_path(entry, platform)))
        raw = location.read_bytes()
    except (OSError, ValueError):
        return ()
    if platform == "macos":
        try:
            document = plistlib.loads(raw)
        except Exception:  # noqa: BLE001 - a plist that cannot be read names no command
            return ()
        arguments = document.get("ProgramArguments") if isinstance(document, dict) else None
        return tuple(str(part) for part in arguments) if isinstance(arguments, list) else ()
    return _unit_argv(raw.decode("utf-8", "replace"))


def _engine_alive(home: Path) -> bool:
    """Whether an Engine other than this process holds the data directory ``home``.

    The Engine's own ``engine.json`` names the process it recorded and its start time, so a pid that now belongs to
    another program is not an Engine. This process is not "another Engine": a repair runs inside the Engine that
    asked for it.
    """
    from agi_maestro.engine import runner

    info = runner.live_engine_state(Path(home))
    if not info:
        return False
    try:
        return int(info.get("pid") or 0) != os.getpid()
    except (TypeError, ValueError):
        return False


def data_disk_free(target: Path | str) -> int:
    """The free bytes on the disk that holds ``target``, following a path that is gone to its parent."""
    probe = Path(target)
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    return int(shutil.disk_usage(probe).free)


def _tools_status(home: Path) -> Mapping[str, Any]:
    """The pinned tools' document, as ``tools pull`` and the Tools screen read it."""
    from agi_maestro import tool_runner

    return tool_runner.tools_status(home)


def _holder_create(home: Path, tool: str) -> Mapping[str, Any]:
    """Create a present image's holder container, with the step `tools pull` uses (it never pulls anything)."""
    from agi_maestro import ci_check, tool_runner

    spec = tool_runner.load_tools().get(str(tool))
    if spec is None:
        return {"tool": tool, "status": "failed", "error": f"the tool {tool} is not pinned any more"}
    runtime = ci_check.docker_runtime()
    if runtime is None:
        return {"tool": tool, "status": "failed", "error": "no container runtime answers"}
    return tool_runner.ensure_holder(runtime, spec)


def _prune(db_path: Path, home: Path, config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """The retention pass, with the owner's ``[retention]`` limits.

    ``config`` is the pass's own mapping, which is ``{}`` when ``config.toml`` could not be read. It is passed on as
    ``None`` in that case, so ``prune`` reads the file itself and refuses with a ``ConfigError``: the defaults are
    shorter than the limits an owner who configured higher ones expects, and a low disk must not delete with them.
    """
    from agi_maestro import maintenance

    return maintenance.prune(db_path, home, config=config or None)


def _recover_verification(
    db_path: Path, *, project_key: str, audit_run_id: str, action: str, now: datetime | None = None
) -> Mapping[str, Any]:
    """Requeue a run's verification, with the function ``agimaestro recover-verification`` runs."""
    from agi_maestro import verification

    return verification.recover_verification_job(
        Path(db_path), project_key=project_key, audit_run_id=audit_run_id, action=action, now=now
    )


def _enqueue_audit(db_path: Path, project_key: str, *, trigger: str) -> Mapping[str, Any]:
    """Queue one audit of a project, with the dedupe key the schedules use, so the two never queue two runs."""
    from agi_maestro.engine import jobs

    return jobs.enqueue(
        Path(db_path),
        "audit",
        project_key=str(project_key),
        payload={"project_key": str(project_key), "trigger": str(trigger)},
        dedupe_key=f"audit:{project_key}",
    )


def _enqueue_verification(db_path: Path, *, project_key: str, run_id: str) -> Mapping[str, Any]:
    """Queue one ``verification`` job for a run, with the dedupe key ``verifier-worker --background`` uses.

    The job is what works the queue: its handler runs ``VerificationWorker`` passes over this run, claims the row the
    requeue put back in ``QUEUED``, dispatches the verifier and finalizes what it submits — which is also what queues
    the report for publication. Nothing else reads ``verification_dispatch_queue``, so a requeue without this job
    leaves the verification stranded until the next weekly audit.
    """
    from agi_maestro.engine import jobs
    from agi_maestro.engine.verification import VERIFICATION_KIND

    return jobs.enqueue(
        Path(db_path),
        VERIFICATION_KIND,
        project_key=str(project_key),
        payload={"project_key": str(project_key), "run_id": str(run_id)},
        dedupe_key=f"verification:{run_id}",
    )


def _register_repository(
    db_path: Path,
    *,
    project_key: str,
    path: Path,
    name: str | None,
    project_id: str | None,
    cron: str | None,
) -> Mapping[str, Any]:
    """Store a project's repository path, through the function `register` uses."""
    from agi_maestro import cli

    return cli.register_project(
        key=project_key,
        path=path,
        name=name,
        project_id=project_id,
        cron=cron or cli.DEFAULT_REGISTER_CRON,
        db_path=Path(db_path),
    )


def _compact_database(db_path: Path) -> Mapping[str, Any]:
    """Checkpoint the write-ahead log, then ``VACUUM`` the database: the one way SQLite gives the space back."""
    from agi_maestro.db import connect

    before = database_footprint(db_path)
    with connect(Path(db_path)) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("VACUUM")
    return {"before_bytes": before["bytes"], "after_bytes": database_footprint(db_path)["bytes"]}


def _requeue_delivery(db_path: Path, exec_id: str, *, reason: str) -> Mapping[str, Any]:
    """Put a failed delivery back in the queue, the write ``recover_interrupted_deliveries`` makes for an interruption.

    The state goes back to ``QUEUED`` — only while it still says ``FAILED``, so a second writer cannot lose a delivery
    that moved in between — and one ``delivery`` job is queued with ``delivery:<exec_id>``, the key the finalize path
    uses. Nothing is pushed here: the job does the work, and its steps are idempotent.
    """
    from agi_maestro import auto_delivery
    from agi_maestro.db import connect, record_event
    from agi_maestro.engine import jobs
    from agi_maestro.engine.delivery import DELIVERY_KIND

    with connect(Path(db_path)) as conn:
        row = conn.execute(
            "SELECT delivery_json FROM execution_runs WHERE exec_id=?", (str(exec_id),)
        ).fetchone()
    if row is None:
        raise RuntimeError(f"no execution {exec_id} to redeliver")
    raw = str(row["delivery_json"] or "")
    state = json.loads(raw or "{}")
    if not isinstance(state, dict) or str(state.get("status") or "") != auto_delivery.FAILED:
        raise RuntimeError(f"the delivery of {exec_id} is not failed any more")
    requeued = {
        key: value
        for key, value in state.items()
        if key not in ("pid", "process_start", "started_at", "steps", "job_id", "step", "error", "reason")
    }
    requeued.update(
        status=auto_delivery.QUEUED,
        queued_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        retried_by=str(reason),
        recovery_attempts=int(state.get("recovery_attempts") or 0) + 1,
    )
    with connect(Path(db_path)) as conn:
        changed = conn.execute(
            "UPDATE execution_runs SET delivery_json=? WHERE exec_id=? AND delivery_json=?",
            (json.dumps(requeued, ensure_ascii=False), str(exec_id), raw),
        ).rowcount
        conn.commit()
    if changed != 1:
        raise RuntimeError(f"the delivery of {exec_id} changed while the retry was prepared")
    job = jobs.enqueue(
        Path(db_path),
        DELIVERY_KIND,
        project_key=str(requeued.get("project_key") or "") or None,
        payload={
            "exec_id": str(exec_id),
            "project_key": requeued.get("project_key"),
            "run_id": requeued.get("run_id"),
        },
        dedupe_key=f"delivery:{exec_id}",
    )
    requeued["job_id"] = str(job["job_id"])
    with connect(Path(db_path)) as conn:
        conn.execute(
            "UPDATE execution_runs SET delivery_json=? WHERE exec_id=?",
            (json.dumps(requeued, ensure_ascii=False), str(exec_id)),
        )
        record_event(
            conn,
            "DELIVERY_RETRIED",
            project_key=requeued.get("project_key"),
            run_id=requeued.get("run_id"),
            details={"exec_id": str(exec_id), "job_id": requeued["job_id"], "reason": str(reason)},
        )
        conn.commit()
    return {"exec_id": str(exec_id), "job_id": requeued["job_id"], "status": auto_delivery.QUEUED}


def _retry_publication(db_path: Path, project_key: str, run_id: str) -> Any:
    """Queue a run's report again, with the path a run's finalize uses (it publishes every unpublished run)."""
    from agi_maestro import report_publish

    return report_publish.enqueue_after_finalize(Path(db_path), str(project_key), str(run_id))


@dataclass(frozen=True)
class Runners:
    """Everything a repair reads the outside with, each one a seam a test replaces.

    The defaults are the program's own functions: ``git`` reads a repository, ``gh_auth`` runs its cheap login check,
    ``autostart_*`` reads and writes the platform's login entry, ``tools_status`` and ``holder_create`` ask the
    container runtime, ``prune`` runs the retention pass, ``recover_verification`` requeues a verification,
    ``enqueue_audit``/``enqueue_verification`` queue the Engine job that does the work, ``register_repository`` stores a
    moved path, ``compact`` vacuums the database, and ``requeue_delivery``/``retry_publication`` put a failed delivery
    or publication back in the queue.
    """

    git: Callable[..., str] = _git_output
    gh_auth: Callable[[], tuple[bool, str]] = _gh_authenticated
    autostart_status: Callable[[Path], Mapping[str, Any]] = _autostart_status
    autostart_install: Callable[[Path], Mapping[str, Any]] = _autostart_install
    autostart_argv: Callable[[Path], Sequence[str]] = _autostart_argv
    engine_alive: Callable[[Path], bool] = _engine_alive
    disk_free: Callable[[Path], int] = data_disk_free
    tools_status: Callable[[Path], Mapping[str, Any]] = _tools_status
    holder_create: Callable[[Path, str], Mapping[str, Any]] = _holder_create
    prune: Callable[..., Mapping[str, Any]] = _prune
    recover_verification: Callable[..., Mapping[str, Any]] = _recover_verification
    enqueue_audit: Callable[..., Mapping[str, Any]] = _enqueue_audit
    enqueue_verification: Callable[..., Mapping[str, Any]] = _enqueue_verification
    register_repository: Callable[..., Mapping[str, Any]] = _register_repository
    compact: Callable[[Path], Mapping[str, Any]] = _compact_database
    requeue_delivery: Callable[..., Mapping[str, Any]] = _requeue_delivery
    retry_publication: Callable[..., Any] = _retry_publication


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class Context:
    """What every detection and repair is given: the database, the data directory, the config and the seams.

    ``clock`` is the only clock a repair reads, so a test moves a limit's window without waiting for it, and
    ``job_id`` is the ``upkeep`` job doing the pass — the one job a database compaction may run beside (ADR 0025 §1).
    """

    db_path: Path
    home: Path
    config: Mapping[str, Any] | None = None
    clock: Callable[[], datetime] = _utcnow
    runners: Runners = field(default_factory=Runners)
    job_id: str | None = None

    def now(self) -> datetime:
        """The clock's answer, as an aware UTC moment."""
        value = self.clock()
        if not isinstance(value, datetime):
            raise TypeError(f"the clock answered {type(value).__name__}, not a datetime")
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)


# --- small readers ---------------------------------------------------------------------------------------------------


def _rows(db_path: Path | str, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    """Rows of one read, or ``[]`` when the database or the table is not there (a fresh or a broken installation)."""
    from agi_maestro.db import connect

    path = Path(db_path)
    if not path.is_file():
        return []
    try:
        with connect(path) as conn:
            return [dict(row) for row in conn.execute(sql, tuple(params)).fetchall()]
    except sqlite3.Error:
        return []


def _moment(value: Any) -> datetime | None:
    """A stored timestamp as an aware moment, or ``None``."""
    from agi_maestro.engine import jobs

    parsed = jobs.parse_timestamp(value)
    if parsed is None:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _text(value: Any) -> str:
    return " ".join(str(value or "").split())


def _marker_in(markers: Iterable[str], text: str) -> str | None:
    """The first marker the text carries, or ``None``: the one place a reason's wording is decided."""
    lowered = text.lower()
    for marker in markers:
        if marker in lowered:
            return marker
    return None


def _project(db_path: Path | str, project_key: str) -> dict[str, Any] | None:
    rows = _rows(db_path, "SELECT * FROM projects WHERE project_key=?", (project_key,))
    return rows[0] if rows else None


def database_footprint(db_path: Path | str) -> dict[str, Any]:
    """The database file's size and the free space inside it: ``PRAGMA freelist_count * page_size``.

    A database that is not there, or cannot be read, answers zero bytes and no free pages: a repair made on a file
    it could not measure is not a repair.
    """
    from agi_maestro.db import connect

    path = Path(db_path)
    document: dict[str, Any] = {"bytes": 0, "free_bytes": 0, "page_size": 0, "freelist_count": 0, "ratio": 0.0}
    try:
        document["bytes"] = int(path.stat().st_size)
    except OSError:
        return document
    try:
        with connect(path) as conn:
            page_size = int(conn.execute("PRAGMA page_size").fetchone()[0] or 0)
            free_pages = int(conn.execute("PRAGMA freelist_count").fetchone()[0] or 0)
    except (sqlite3.Error, TypeError, IndexError):
        return document
    free_bytes = page_size * free_pages
    document.update(
        page_size=page_size,
        freelist_count=free_pages,
        free_bytes=free_bytes,
        ratio=(free_bytes / document["bytes"]) if document["bytes"] else 0.0,
    )
    return document


# --- 1. an audit that failed for a reason that is not the user's -------------------------------------------------------

def _audit_reason(job: Mapping[str, Any], run: Mapping[str, Any] | None) -> tuple[str, str]:
    """The result code of a failed audit job and the detail under it, or ``("", error)`` when it names none."""
    error = _text(job.get("error"))
    head, _, tail = error.partition(":")
    head = head.strip()
    if head in RETRYABLE_AUDIT_CODES or head in USER_AUDIT_CODES:
        return head, tail.strip() or error
    if run is not None and _text(run.get("error")) == "AUDIT_PROCESS_LOST":
        return "AUDIT_PROCESS_LOST", _text(run.get("error"))
    return "", error


def _primary_is_the_users(detail: str) -> bool:
    """Whether a ``PRIMARY_FAILED`` error names something only the owner can clear."""
    return _marker_in(USER_PRIMARY_MARKERS, detail) is not None


def _primary_may_pass(detail: str) -> bool:
    """Whether a ``PRIMARY_FAILED`` error names a transient cause a second attempt may clear."""
    return _marker_in(PASSING_PRIMARY_MARKERS, detail) is not None


def _job_window(db_path: Path | str, job_id: str) -> tuple[datetime, datetime | None] | None:
    """The time an Engine job had: when it was created, and when it ended (``None`` while it is still open)."""
    rows = _rows(db_path, "SELECT created_at, finished_at FROM engine_jobs WHERE job_id=?", (str(job_id),))
    if not rows:
        return None
    created = _moment(rows[0].get("created_at"))
    if created is None:
        return None
    return created, _moment(rows[0].get("finished_at"))


def _run_of_job(db_path: Path | str, project_key: str, job_id: str) -> dict[str, Any] | None:
    """The audit run an Engine job ran, or the project's newest run that started inside the job's own time.

    A row that names the job is the job's run. Without one the fallback is a run that started after the job was
    created and before it ended: a run that started outside that window belongs to another job, or to the owner's
    history, and pairing a failed job with it would retry an audit this job never made.
    """
    rows = _rows(
        db_path,
        """SELECT * FROM audit_runs WHERE project_key=? AND engine_job_id=?
            ORDER BY started_at DESC, rowid DESC LIMIT 1""",
        (project_key, job_id),
    )
    if rows:
        return rows[0]
    window = _job_window(db_path, job_id)
    if window is None:
        return None
    created, ended = window
    for row in _rows(
        db_path,
        "SELECT * FROM audit_runs WHERE project_key=? ORDER BY started_at DESC, rowid DESC",
        (project_key,),
    ):
        started = _moment(row.get("started_at"))
        if started is None or started < created:
            continue
        if ended is not None and started > ended:
            continue
        return row
    return None


def _newer_audit_exists(ctx: Context, project_key: str, since: datetime, job_id: str) -> bool:
    """Whether an audit run or job of the project started after ``since``: then the failure is not the newest."""
    for row in _rows(
        ctx.db_path,
        "SELECT job_id, created_at FROM engine_jobs WHERE kind='audit' AND project_key=?",
        (project_key,),
    ):
        if str(row.get("job_id")) == str(job_id):
            continue
        moment = _moment(row.get("created_at"))
        if moment is not None and moment > since:
            return True
    for row in _rows(ctx.db_path, "SELECT run_id, started_at FROM audit_runs WHERE project_key=?", (project_key,)):
        moment = _moment(row.get("started_at"))
        if moment is not None and moment > since:
            return True
    return False


def _superseded_since(ctx: Context, project_key: str, since: datetime) -> bool:
    """Whether the owner replaced a report of the project after ``since``: the run is then the owner's history."""
    for row in _rows(
        ctx.db_path,
        """SELECT event_type, created_at FROM audit_events
            WHERE project_key=? AND event_type IN ('AUDIT_RUN_SUPERSEDED', 'REPORT_SUPERSEDED')""",
        (project_key,),
    ):
        moment = _moment(row.get("created_at"))
        if moment is not None and moment > since:
            return True
    return False


def _retried_with_same_reason(ctx: Context, project_key: str, reason_code: str) -> bool:
    """Whether this project's previous retry also ended with the same reason: then the alert stays (ADR 0025 §1).

    An audit that succeeded after that retry closes the matter: the next failure is a new one, and gets its own retry.
    """
    for action in journal.recent(ctx.db_path, code=AUDIT_RETRY, limit=AUDIT_JOURNAL_LOOKBACK):
        if str(action.get("project_key") or "") != str(project_key):
            continue
        after = action.get("after") if isinstance(action.get("after"), Mapping) else {}
        if str((after or {}).get("reason_code") or "") != str(reason_code):
            continue
        retried_at = _moment(action.get("created_at"))
        return retried_at is None or not _audit_succeeded_since(ctx, project_key, retried_at)
    return False


def _audit_succeeded_since(ctx: Context, project_key: str, since: datetime) -> bool:
    """Whether an audit job of the project ended well after ``since``."""
    for row in _rows(
        ctx.db_path,
        """SELECT COALESCE(finished_at, updated_at) AS ended_at FROM engine_jobs
            WHERE kind='audit' AND project_key=? AND state='SUCCEEDED'""",
        (project_key,),
    ):
        moment = _moment(row.get("ended_at"))
        if moment is not None and moment > since:
            return True
    return False


def _requeueable_verification(db_path: Path | str, run_id: str) -> str | None:
    """The queue state a requeue would restart, or ``None`` when the verification queue has nothing to restart."""
    rows = _rows(
        db_path,
        """SELECT q.status FROM verification_dispatch_queue q
             JOIN audit_verification_runs v ON v.verification_run_id = q.verification_run_id
            WHERE v.audit_run_id=? ORDER BY q.rowid DESC LIMIT 1""",
        (run_id,),
    )
    if not rows:
        return None
    state = _text(rows[0].get("status")).upper()
    return state if state in REQUEUEABLE_QUEUE_STATES else None


def _audit_retry(ctx: Context) -> list[Condition]:
    """``audit_retry``: the newest audit of a project failed for a reason that is not the user's (ADR 0025 §1).

    One condition per project, never one per old job: the newest failed audit job of an enabled project that ended
    inside the last day, was not cancelled, whose run the owner did not replace, and whose reason a second attempt may
    clear. Ten minutes are waited for, and a project whose earlier retry failed the same way is left to its alert.
    """
    now = ctx.now()
    since = now - AUDIT_LOOKBACK
    rows = _rows(
        ctx.db_path,
        """SELECT j.*, p.enabled AS project_enabled, p.display_name AS project_name
             FROM engine_jobs j JOIN projects p ON p.project_key = j.project_key
            WHERE j.kind='audit' AND j.state='FAILED' AND COALESCE(j.cancel_requested, 0) = 0
            ORDER BY COALESCE(j.finished_at, j.updated_at) DESC, j.rowid DESC""",
    )
    newest: dict[str, tuple[dict[str, Any], datetime]] = {}
    for row in rows:
        project_key = str(row.get("project_key") or "")
        if not project_key or project_key in newest:
            continue
        finished = _moment(row.get("finished_at")) or _moment(row.get("updated_at"))
        if finished is None or finished < since or finished > now:
            continue
        newest[project_key] = (row, finished)
    conditions: list[Condition] = []
    for project_key, (job, finished) in newest.items():
        if not int(job.get("project_enabled") or 0):
            continue
        if now - finished < AUDIT_QUIET_TIME:
            continue
        run = _run_of_job(ctx.db_path, project_key, str(job["job_id"]))
        code, detail = _audit_reason(job, run)
        if not code:
            continue
        if code in USER_AUDIT_CODES:
            continue
        if code == "PRIMARY_FAILED" and _primary_is_the_users(detail):
            continue
        if code == "PRIMARY_FAILED" and not _primary_may_pass(detail):
            continue
        if _newer_audit_exists(ctx, project_key, finished, str(job["job_id"])):
            continue
        if _superseded_since(ctx, project_key, finished):
            continue
        if _retried_with_same_reason(ctx, project_key, code):
            continue
        run_id = str((run or {}).get("run_id") or "")
        run_status = _text((run or {}).get("status")).upper()
        requeue = (
            _requeueable_verification(ctx.db_path, run_id)
            if run_id and run_status in VERIFICATION_RUN_STATES
            else None
        )
        conditions.append(
            Condition(
                code=AUDIT_RETRY,
                subject=str(job["job_id"]),
                project_key=project_key,
                reason=f"the audit of {project_key} failed with {code}, and the reason is not the owner's",
                facts={
                    "job_id": str(job["job_id"]),
                    "run_id": run_id or None,
                    "run_status": run_status or None,
                    "reason_code": code,
                    "detail": detail[:400],
                    "verification_queue_state": requeue,
                },
            )
        )
    return conditions


def _repair_audit(ctx: Context, condition: Condition) -> Outcome:
    """Continue at the verification when the run's primary audit is complete, else audit the project again.

    A requeued verification is not finished by the requeue alone: the queue is only a lease store, and nothing polls
    it. The one ``verification`` job of that run is queued with ``verification:<run_id>``, the key
    ``verifier-worker --background`` uses, so its worker claims the row, dispatches the verifier and finalizes what it
    submits — the same path the GUI's ``verification.recover`` and ``agimaestro recover-verification`` leave the
    finishing of the run to, publication included.
    """
    facts = condition.facts
    before = {
        "job_id": facts.get("job_id"),
        "run_id": facts.get("run_id"),
        "reason_code": facts.get("reason_code"),
    }
    project_key = str(condition.project_key or "")
    queue_state = str(facts.get("verification_queue_state") or "")
    run_id = str(facts.get("run_id") or "")
    if run_id and queue_state:
        recovered = dict(
            ctx.runners.recover_verification(
                ctx.db_path, project_key=project_key, audit_run_id=run_id, action="requeue", now=ctx.now()
            )
            or {}
        )
        job = dict(
            ctx.runners.enqueue_verification(ctx.db_path, project_key=project_key, run_id=run_id) or {}
        )
        return done(
            before=before,
            after={
                "run_id": run_id,
                "verification": "requeued",
                "verification_run_id": str(recovered.get("verification_run_id") or "") or None,
                "queue_job_id": str(recovered.get("job_id") or "") or None,
                "job_id": str(job.get("job_id") or ""),
                "reason_code": facts.get("reason_code"),
            },
        )
    job = ctx.runners.enqueue_audit(ctx.db_path, project_key, trigger=UPKEEP_TRIGGER)
    return done(
        before=before,
        after={
            "job_id": str(job.get("job_id") or ""),
            "trigger": UPKEEP_TRIGGER,
            "reason_code": facts.get("reason_code"),
        },
    )


# --- 2. a delivery or a report publication that failed with a passing cause ------------------------------------------

def _delivery_cause(text: str) -> str | None:
    """The cause of a failed delivery, or ``None`` when it is the owner's or none at all.

    The owner's causes win: a pull request they closed, a conflict, failed tests and a policy refusal are never
    retried, whatever else the text says.
    """
    if _marker_in(USER_DELIVERY_MARKERS, text) is not None:
        return None
    return _marker_in(PASSING_DELIVERY_MARKERS, text)


def _failed_deliveries(ctx: Context) -> list[dict[str, Any]]:
    """The executions whose approved delivery ended ``FAILED``."""
    out: list[dict[str, Any]] = []
    for row in _rows(
        ctx.db_path,
        """SELECT exec_id, project_key, run_id, delivery_json FROM execution_runs
            WHERE delivery_json IS NOT NULL AND delivery_json LIKE '%"FAILED"%'""",
    ):
        try:
            state = json.loads(str(row.get("delivery_json") or "{}"))
        except ValueError:
            continue
        if not isinstance(state, dict) or str(state.get("status") or "") != "FAILED":
            continue
        out.append({**row, "state": state})
    return out


def _failed_publications(ctx: Context) -> list[dict[str, Any]]:
    """The runs whose report publication a job parked."""
    return _rows(ctx.db_path, "SELECT * FROM report_publications WHERE status='parked'")


def _is_fresh(ctx: Context, failed_at: Any) -> bool:
    """Whether a delivery failed inside the last days; one that says no date is too old to act on."""
    moment = _moment(failed_at)
    return moment is not None and ctx.now() - moment <= DELIVERY_FRESH


def _retried_today(ctx: Context, subject: str) -> bool:
    """Whether the last retry of a delivery is less than a day old: the tries are a day apart (ADR 0025 §1)."""
    return journal.already_done(
        ctx.db_path, DELIVERY_RETRY, subject, times=1, within=DELIVERY_RETRY_PAUSE, now=ctx.now()
    )


def _delivery_retry(ctx: Context) -> list[Condition]:
    """``delivery_retry``: an approved delivery or a report publication failed, and the cause can pass.

    ``gh auth status`` is read first, because a retry is only worth one when the login the failure named is back. A
    retry is never made for a closed pull request, a conflict, failed tests or a policy refusal.
    """
    candidates: list[dict[str, Any]] = []
    for row in _failed_deliveries(ctx):
        state = row["state"]
        reason = _text(state.get("reason") or state.get("error"))
        cause = _delivery_cause(reason)
        if cause is None or not _is_fresh(ctx, state.get("finished_at")):
            continue
        candidates.append(
            {
                "kind": "delivery",
                "subject": str(row.get("exec_id") or ""),
                "project_key": str(row.get("project_key") or "") or None,
                "run_id": str(row.get("run_id") or "") or None,
                "cause": cause,
                "reason": reason,
            }
        )
    for row in _failed_publications(ctx):
        reason = _text(row.get("error"))
        cause = _delivery_cause(reason)
        if cause is None or not _is_fresh(ctx, row.get("updated_at")):
            continue
        candidates.append(
            {
                "kind": "publication",
                "subject": str(row.get("run_id") or ""),
                "project_key": str(row.get("project_key") or "") or None,
                "run_id": str(row.get("run_id") or "") or None,
                "cause": cause,
                "reason": reason,
            }
        )
    candidates = [item for item in candidates if not _retried_today(ctx, str(item["subject"]))]
    if not candidates:
        return []
    authenticated, _why = ctx.runners.gh_auth()
    if not authenticated:
        return []  # the cause cannot pass yet: the alert stays, and the next pass reads the login again
    conditions: list[Condition] = []
    for candidate in candidates:
        if not candidate["subject"]:
            continue
        conditions.append(
            Condition(
                code=DELIVERY_RETRY,
                subject=str(candidate["subject"]),
                project_key=candidate["project_key"],
                reason=(
                    f"the {candidate['kind']} of {candidate['subject']} failed with {candidate['cause']}, "
                    "and the cause can pass"
                ),
                facts={**candidate, "detail": candidate["reason"][:400]},
            )
        )
    return conditions


def _repair_delivery(ctx: Context, condition: Condition) -> Outcome:
    """Put the failed delivery or publication back in the queue, through the path that already owns it."""
    facts = condition.facts
    before = {"status": "FAILED", "cause": facts.get("cause"), "reason": facts.get("detail")}
    if str(facts.get("kind")) == "publication":
        project_key = str(condition.project_key or "")
        job = ctx.runners.retry_publication(ctx.db_path, project_key, str(facts.get("run_id") or ""))
        job_id = str(job.get("job_id") or "") if isinstance(job, Mapping) else ""
        if not job_id:
            # The project no longer publishes its reports: `enqueue_after_finalize` answers nothing, and there is no
            # job to queue one for. That is a repair that could not work, not one that worked.
            return failed("the project does not publish its reports any more", before=before)
        return done(before=before, after={"queued": True, "job_id": job_id, "kind": "publication"})
    requeued = ctx.runners.requeue_delivery(ctx.db_path, str(condition.subject), reason=DELIVERY_RETRY)
    return done(
        before=before,
        after={"queued": True, "job_id": str((requeued or {}).get("job_id") or ""), "kind": "delivery"},
    )


# --- 3. a registered folder that moved ------------------------------------------------------------------------------

def _resolved(value: str | Path) -> str:
    """A path as the comparison uses it: absolute and normalised, without asking the disk."""
    try:
        return str(Path(value).expanduser().resolve())
    except (OSError, ValueError):
        return str(value)


def _registered_paths(db_path: Path | str, *, except_project: str | None = None) -> set[str]:
    """Every registered repository path, resolved, but the project's own."""
    out: set[str] = set()
    for row in _rows(db_path, "SELECT project_key, repo_path FROM projects"):
        if except_project is not None and str(row.get("project_key")) == str(except_project):
            continue
        out.add(_resolved(str(row.get("repo_path") or "")))
    return out


def _candidate_folders(ctx: Context, old_path: Path) -> list[Path]:
    """The folders one level deep that may hold the repository now (ADR 0025 §1).

    The Antigravity projects' folders, the old folder's siblings, the parent folders of the other registered
    repositories and the advisor's workspace folders, each one level deep. Only a folder that holds a ``.git``
    directory is a candidate: a linked worktree holds a ``.git`` file, so it is never taken for the repository itself.
    The scan stops after :data:`CANDIDATE_FOLDER_LIMIT` folders.
    """
    from agi_maestro import recovery

    parents: list[Path] = []
    if old_path.parent.is_dir():
        parents.append(old_path.parent)
    for row in _rows(ctx.db_path, "SELECT repo_path FROM projects"):
        parent = Path(str(row.get("repo_path") or "")).parent
        if parent.is_dir():
            parents.append(parent)
    try:
        for discovered in recovery.discover_antigravity_projects():
            for folder in discovered.get("folders") or ():
                parent = Path(str(folder)).parent
                if parent.is_dir():
                    parents.append(parent)
    except Exception:  # noqa: BLE001 - a discovery that fails narrows the search, and never fails the pass
        pass
    try:
        from agi_maestro.advisor_settings import AdvisorSettings

        for folder in AdvisorSettings.from_config(ctx.config).workspace_folders():
            if Path(folder).is_dir():
                parents.append(Path(folder))
    except Exception:  # noqa: BLE001 - a workspace that cannot be read narrows the search
        pass
    seen: set[str] = set()
    found: list[Path] = []
    for parent in parents:
        try:
            children = sorted(parent.iterdir())
        except OSError:
            continue
        for child in children:
            if len(found) >= CANDIDATE_FOLDER_LIMIT:
                return found
            try:
                if not child.is_dir() or not (child / ".git").is_dir():
                    continue
                key = _resolved(child)
            except OSError:
                continue
            if key in seen:
                continue
            seen.add(key)
            found.append(child)
    return found


def _moved_matches(ctx: Context, row: Mapping[str, Any], old_path: Path) -> list[Path]:
    """The folders that could be the project's repository now: the same root commit, and no other project's.

    It is one rule, shared by the repair and by the alert that names the folders, so the two can never disagree. A
    project whose identity was never recorded cannot prove which repository is its own, and a folder another project
    registers is that project's whatever its root commit: neither is a match.
    """
    from agi_maestro import recovery

    stored = str(row.get("repo_fingerprint") or "").strip()
    if not stored or stored == recovery.LEGACY_EMPTY_FINGERPRINT:
        return []
    registered = _registered_paths(ctx.db_path, except_project=str(row.get("project_key") or ""))
    matches: list[Path] = []
    for candidate in _candidate_folders(ctx, old_path):
        if _resolved(candidate) in registered:
            continue
        try:
            if recovery.compute_repo_fingerprint(candidate) != stored:
                continue
        except Exception:  # noqa: BLE001 - a candidate git cannot read is not a match
            continue
        matches.append(candidate)
    return matches


def moved_candidates(
    db_path: Path | str,
    project_key: str,
    *,
    home: Path | str | None = None,
    config: Mapping[str, Any] | None = None,
) -> list[Path]:
    """The folders that could be a project's moved repository, for the alert that names them.

    It is the same scan and the same rule the repair makes: a folder beside the old one, beside the other registered
    repositories, among the Antigravity projects and in the advisor's workspace, one level deep, whose root commit is
    the one recorded for the project and that no other project registers. A folder that fails either half is not the
    repository, so an alert built from this list never points a project at somebody else's repository.
    """
    row = _project(db_path, project_key)
    if row is None:
        return []
    context = Context(
        db_path=Path(db_path),
        home=Path(home) if home is not None else Path(db_path).parent.parent,
        config=config,
    )
    return _moved_matches(context, row, Path(str(row.get("repo_path") or "")))


def _folder_is_gone(reason: str) -> bool:
    """Whether a ``MOVED_OR_MISSING`` reason says the folder is gone, and not that another repository is there."""
    return reason.startswith("Repository directory does not exist")


def _repo_moved(ctx: Context) -> list[Condition]:
    """``repo_moved``: a registered folder is gone, and exactly one known folder has the same root commit.

    ``recovery.detect_moved_repositories(persist=False)`` answers the fact, and this only looks for the one candidate
    a rule may take. More than one match, a match registered under another project, or a linked worktree is not a
    move: the alert offers the choice instead (ADR 0025 §1, §7).
    """
    from agi_maestro import recovery

    rows = _rows(
        ctx.db_path,
        "SELECT project_key, display_name, repo_path, repo_fingerprint, antigravity_project_id, schedule_cron"
        " FROM projects WHERE enabled=1",
    )
    if not rows:
        return []
    try:
        health = recovery.detect_moved_repositories(Path(ctx.db_path), persist=False)
    except Exception:  # noqa: BLE001 - a health read that fails is no claim about a move
        return []
    gone = {str(item["project_key"]): item for item in health if item.get("health_status") == "MOVED_OR_MISSING"}
    conditions: list[Condition] = []
    for row in rows:
        project_key = str(row.get("project_key") or "")
        item = gone.get(project_key)
        if item is None or not _folder_is_gone(str(item.get("reason") or "")):
            continue
        old_path = Path(str(row.get("repo_path") or ""))
        matches = _moved_matches(ctx, row, old_path)
        if len(matches) != 1:
            continue
        conditions.append(
            Condition(
                code=REPO_MOVED,
                subject=f"{project_key}:{_resolved(old_path)}",
                project_key=project_key,
                reason=f"the folder of {project_key} is gone and {matches[0].name} has its root commit",
                facts={
                    "project_key": project_key,
                    "old_path": str(old_path),
                    "new_path": str(matches[0]),
                    "display_name": str(row.get("display_name") or project_key),
                    "candidates": [str(path) for path in matches],
                },
            )
        )
    return conditions


def _repair_repo(ctx: Context, condition: Condition) -> Outcome:
    """Store the new path, through the function `register` uses, keeping the project's key and settings."""
    facts = condition.facts
    project_key = str(condition.project_key or "")
    row = _project(ctx.db_path, project_key) or {}
    new_path = Path(str(facts.get("new_path") or ""))
    if not new_path.is_dir():
        return failed("the folder the move was found in is gone again", before={"repo_path": facts.get("old_path")})
    document = ctx.runners.register_repository(
        ctx.db_path,
        project_key=project_key,
        path=new_path,
        name=str(row.get("display_name") or "") or None,
        project_id=str(row.get("antigravity_project_id") or "") or None,
        cron=str(row.get("schedule_cron") or "") or None,
    )
    return done(
        before={"repo_path": facts.get("old_path"), "repo_fingerprint": row.get("repo_fingerprint")},
        after={"repo_path": str((document or {}).get("repo_path") or new_path)},
        undo={"operation": "repo_path", "project_key": project_key, "path": str(facts.get("old_path") or "")},
    )


# --- 4. a login entry that no longer starts this program -------------------------------------------------------------

def _plist_environment(raw: bytes) -> Mapping[str, str]:
    """The ``EnvironmentVariables`` of a launchd agent, read as the plist it is.

    A plist writes a name and its value as two elements, so the ``AGI_MAESTRO_HOME=`` a systemd unit spells out is not
    in its text at all. A document that cannot be read, or one without the table, names no variable.
    """
    try:
        document = plistlib.loads(raw)
    except Exception:  # noqa: BLE001 - a plist that cannot be read names no variable
        return {}
    if not isinstance(document, Mapping):
        return {}
    environment = document.get("EnvironmentVariables")
    if not isinstance(environment, Mapping):
        return {}
    return {str(name): str(value) for name, value in environment.items()}


def _entry_home(argv: Sequence[str], platform: str, raw: bytes = b"") -> Path | None:
    """The data directory an installed entry names, or ``None`` when it names none.

    A Windows task and a systemd unit name it as the ``--env-file`` argument, and a unit also as an
    ``AGI_MAESTRO_HOME=`` line. A launchd agent names it in the plist's ``EnvironmentVariables``, which is read as the
    plist it is: its XML writes the key and the value apart, so a search of the text finds neither.
    """
    for index, part in enumerate(argv):
        if part == "--env-file" and index + 1 < len(argv):
            candidate = Path(str(argv[index + 1]))
            if candidate.name == AUTOSTART_FILE_NAME:
                return candidate.parent
        if part.startswith("--env-file="):
            candidate = Path(part.split("=", 1)[1])
            if candidate.name == AUTOSTART_FILE_NAME:
                return candidate.parent
    if platform == "macos":
        named = _plist_environment(raw).get(AUTOSTART_HOME_VARIABLE, "").strip()
        return Path(named) if named else None
    listed = f"{AUTOSTART_HOME_VARIABLE}="
    for line in raw.decode("utf-8", "replace").splitlines():
        if listed in line:
            value = line.split(listed, 1)[1].strip().strip('"')
            return Path(value) if value else None
    return None


def _holds_an_installation(home: Path) -> bool:
    """Whether a data directory still has a database; one that cannot be looked at counts as one that has."""
    from agi_maestro import paths

    try:
        return paths.database_path(Path(home), env={}).is_file()
    except OSError:
        return True


def _default_home() -> Path:
    """The data directory a program that names none uses, whatever this process was started with."""
    from agi_maestro import paths

    return paths.app_home({name: value for name, value in os.environ.items() if name != paths.ENV_HOME})


def _entry_bytes(home: Path) -> bytes:
    """The installed entry's own bytes (the unit file or the plist), or ``b""`` where the platform keeps none."""
    from agi_maestro import osplatform

    platform = osplatform.autostart_platform()
    if platform == "windows":
        return b""
    try:
        entry = osplatform.autostart_entry(Path(home))
        location = Path(str(osplatform.autostart_entry_path(entry, platform)))
        return location.read_bytes()
    except (OSError, ValueError):
        return b""


def _interpreter_is_ours(interpreter: str) -> bool:
    """Whether an entry's interpreter is this installation's program, by its own directory."""
    from agi_maestro import osplatform

    ours = Path(osplatform.windowless_python())
    theirs = Path(interpreter)
    if _resolved(ours.parent) == _resolved(theirs.parent):
        return True
    # A virtual environment's ``python`` and ``pythonw``: the install root is the directory above ``Scripts``/``bin``.
    return _resolved(ours.parent.parent) == _resolved(theirs.parent.parent) and theirs.name.lower() in (
        "python",
        "python3",
        "python.exe",
        "pythonw.exe",
    )


def _autostart_stale_conditions(ctx: Context) -> list[Condition]:
    """``autostart_stale``: the installed login entry names a program that is gone, or another copy (ADR 0025 §1).

    Ownership is decided first: the data directory the entry starts is worked out before its interpreter is looked at,
    because the entry of another installation of the owner is never rewritten, whatever is wrong with it. A directory
    that holds a database — or an Engine that is alive — belongs to that installation, so on a machine that really has
    two, the entry stays with the one its owner gave it to, also while the Engine of that one is stopped. A directory
    that cannot be worked out is left alone too, and an entry whose directory is this Engine's own is never held sound
    by a liveness check: the Engine that holds this data directory is this process, and a repair runs inside it.
    """
    status = dict(ctx.runners.autostart_status(ctx.home) or {})
    if not status.get("installed"):
        return []
    argv = tuple(str(part) for part in (ctx.runners.autostart_argv(ctx.home) or ()))
    if not argv:
        return []
    interpreter = argv[0]
    display = status.get("entry") or "the login entry"
    platform = str(status.get("platform") or "")
    try:
        # An entry that names no data directory starts the default one, which need not be this Engine's.
        entry_home = _entry_home(argv, platform, _entry_bytes(ctx.home)) or _default_home()
    except (OSError, ValueError):
        return []  # a data directory that cannot be worked out is not ours to guess at
    ours = _resolved(entry_home) == _resolved(ctx.home)
    if not ours and (ctx.runners.engine_alive(entry_home) or _holds_an_installation(entry_home)):
        return []  # the entry of another installation of the owner is not ours to rewrite
    if not Path(interpreter).is_file():
        return [
            Condition(
                code=AUTOSTART_STALE,
                subject=str(ctx.home),
                project_key=None,
                reason=f"the login entry starts {Path(interpreter).name}, which does not exist any more",
                facts={
                    "platform": status.get("platform"),
                    "entry": str(display),
                    "interpreter": interpreter,
                    "entry_home": str(entry_home),
                    "why": "interpreter_missing",
                },
            )
        ]
    if not ours:
        return [
            Condition(
                code=AUTOSTART_STALE,
                subject=str(ctx.home),
                project_key=None,
                reason=f"the login entry starts a data directory that holds no installation any more ({entry_home})",
                facts={
                    "platform": status.get("platform"),
                    "entry": str(display),
                    "interpreter": interpreter,
                    "entry_home": str(entry_home),
                    "why": "other_data_directory",
                },
            )
        ]
    if not _interpreter_is_ours(interpreter):
        return [
            Condition(
                code=AUTOSTART_STALE,
                subject=str(ctx.home),
                project_key=None,
                reason="the login entry starts another copy of the program",
                facts={
                    "platform": status.get("platform"),
                    "entry": str(display),
                    "interpreter": interpreter,
                    "entry_home": str(entry_home),
                    "why": "another_copy",
                },
            )
        ]
    return []


def _repair_autostart(ctx: Context, condition: Condition) -> Outcome:
    """Write the entry again with the function `engine install` uses; it is only rewritten, never created.

    The entry's data directory is read once more before anything is written: an entry that turned out to belong to
    another installation of the owner — its directory has a database, or an Engine that is alive — is a failed action,
    never an entry to overwrite.
    """
    facts = condition.facts
    before = {"interpreter": facts.get("interpreter"), "entry_home": facts.get("entry_home")}
    entry_home = str(facts.get("entry_home") or "").strip()
    if entry_home and _resolved(entry_home) != _resolved(ctx.home):
        if ctx.runners.engine_alive(Path(entry_home)) or _holds_an_installation(Path(entry_home)):
            return failed(
                "the login entry belongs to another installation of the owner, so it is not written again",
                before=before,
            )
    document = dict(ctx.runners.autostart_install(ctx.home) or {})
    status = _text(document.get("status")).upper()
    if status and status != "INSTALLED":
        raise RuntimeError(f"the platform refused the entry: {status}")
    return done(
        before=before,
        after={
            "command": " ".join(str(part) for part in (document.get("command") or ()))[:300] or None,
            "status": status or "INSTALLED",
        },
    )


# --- 5. a pinned image that nothing protects -------------------------------------------------------------------------

def _holder_missing(ctx: Context) -> list[Condition]:
    """``holder_missing``: a pinned image is present, and nothing protects it from ``docker prune`` (ADR 0025 §1)."""
    from agi_maestro import tool_runner

    document = dict(ctx.runners.tools_status(ctx.home) or {})
    runtime = document.get("runtime") or {}
    if not isinstance(runtime, Mapping) or not runtime.get("available"):
        return []
    conditions: list[Condition] = []
    for tool in document.get("tools") or ():
        if not isinstance(tool, Mapping):
            continue
        if tool.get("image_present") is not True or tool.get("holder") != tool_runner.HOLDER_MISSING:
            continue
        name = _text(tool.get("name"))
        if not name:
            continue
        conditions.append(
            Condition(
                code=HOLDER_MISSING,
                subject=name,
                project_key=None,
                reason=f"the image of {name} is present and no holder container protects it",
                facts={"tool": name, "image": tool.get("image"), "holder": tool.get("holder_name")},
            )
        )
    return conditions


def _repair_holder(ctx: Context, condition: Condition) -> Outcome:
    """Create the holder with the step `tools pull` uses; it pulls nothing."""
    facts = condition.facts
    tool = str(facts.get("tool") or condition.subject)
    outcome = dict(ctx.runners.holder_create(ctx.home, tool) or {})
    status = _text(outcome.get("status"))
    if status == "failed" or outcome.get("error"):
        return failed(
            str(outcome.get("error") or "the container runtime refused the holder"),
            before={"holder": facts.get("holder")},
        )
    return done(
        before={"holder": facts.get("holder"), "image": facts.get("image")},
        after={"holder": outcome.get("holder"), "status": status or "created"},
    )


# --- 6. a data disk that is nearly full ------------------------------------------------------------------------------

def _disk_low(ctx: Context) -> list[Condition]:
    """``disk_low``: less than 2 GB is free on the data directory's disk (ADR 0025 §1)."""
    free = int(ctx.runners.disk_free(ctx.home))
    if free >= MIN_FREE_BYTES:
        return []
    return [
        Condition(
            code=DISK_LOW,
            subject="data_disk",
            project_key=None,
            reason=f"the data disk has {free // (1024 * 1024)} MB free, under the 2 GB the program keeps",
            facts={"free_bytes": free, "min_free_bytes": MIN_FREE_BYTES, "path": str(ctx.home)},
        )
    ]


def _repair_disk(ctx: Context, condition: Condition) -> Outcome:
    """Run the retention pass now, with the owner's limits, and record what it gave back.

    The pass is only a repair when the disk comes back over :data:`MIN_FREE_BYTES`: a pass that freed nothing (or too
    little) leaves the condition in place, and saying "repaired" would tell the owner the disk is fine while it is
    not — and repeat the claim every day.
    """
    before = {"free_bytes": int(condition.facts.get("free_bytes") or 0)}
    document = dict(ctx.runners.prune(ctx.db_path, ctx.home, ctx.config) or {})
    freed = int(document.get("bytes") or 0)
    free = int(ctx.runners.disk_free(ctx.home))
    after = {"free_bytes": free, "freed_bytes": freed, "deleted": int(document.get("count") or 0)}
    if free < MIN_FREE_BYTES:
        return failed(
            f"the retention pass freed {freed // (1024 * 1024)} MB and {free // (1024 * 1024)} MB is free, "
            f"still under the 2 GB the program keeps",
            before=before,
        )
    return done(before=before, after=after)


# --- 7. a database with more free space than data --------------------------------------------------------------------

def _database_compact(ctx: Context) -> list[Condition]:
    """``database_compact``: more than a quarter of a database over 50 MB is free (ADR 0025 §1).

    Nothing else may be running: the compaction holds the database while it rewrites it, and a job's own write would
    wait for the whole pass. The disk must have twice the file's size free, because ``VACUUM`` writes a second copy
    before it replaces the first.
    """
    path = Path(ctx.db_path)
    footprint = database_footprint(path)
    if footprint["bytes"] < DATABASE_COMPACT_MIN_BYTES:
        return []
    if footprint["ratio"] <= DATABASE_COMPACT_FREE_RATIO:
        return []
    running = _rows(ctx.db_path, "SELECT job_id FROM engine_jobs WHERE state='RUNNING'") if path.is_file() else []
    others = [row for row in running if str(row.get("job_id")) != str(ctx.job_id)]
    if others:
        return []
    free = max(int(ctx.runners.disk_free(path.parent)), int(ctx.runners.disk_free(ctx.home)))
    if free < footprint["bytes"] * DATABASE_COMPACT_HEADROOM:
        return []
    return [
        Condition(
            code=DATABASE_COMPACT,
            subject="database",
            project_key=None,
            reason=(
                f"{footprint['free_bytes'] // (1024 * 1024)} MB of the database's "
                f"{footprint['bytes'] // (1024 * 1024)} MB is free space"
            ),
            facts={
                "bytes": footprint["bytes"],
                "free_bytes": footprint["free_bytes"],
                "ratio": footprint["ratio"],
                "disk_free_bytes": free,
            },
        )
    ]


def _repair_compact(ctx: Context, condition: Condition) -> Outcome:
    """Checkpoint the write-ahead log and vacuum the file; a database that is locked ends the repair quietly."""
    before = {"bytes": condition.facts.get("bytes"), "free_bytes": condition.facts.get("free_bytes")}
    try:
        document = dict(ctx.runners.compact(ctx.db_path) or {})
    except sqlite3.OperationalError as exc:
        # Locked, or busy with a reader: nothing is wrong with the file, so this ends without a word to the owner.
        return Outcome(
            status=journal.FAILED,
            before=before,
            error=f"the database is busy: {redaction.sanitize_exception(exc)}",
        )
    after = database_footprint(ctx.db_path)
    return done(
        before=before,
        after={
            "bytes": after["bytes"],
            "free_bytes": after["free_bytes"],
            "saved_bytes": int(document.get("before_bytes") or 0) - int(document.get("after_bytes") or 0),
        },
    )


# --- the registry ----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Repair:
    """One rule: its code, its detection, its action, its two limits and the sentence the journal keeps.

    ``times`` and ``within`` are what ``journal.already_done`` counts: ``times`` actions of the code and subject are
    allowed inside ``within`` when a window is given, and all together when none is. So "once a day" is
    ``times=1, within=1 day`` and "once a week" is ``times=1, within=7 days``.
    """

    code: str
    detect: Callable[[Context], list[Condition]]
    repair: Callable[[Context, Condition], Outcome]
    times: int
    within: timedelta | None
    why: str


REPAIRS: tuple[Repair, ...] = (
    Repair(
        code=AUDIT_RETRY,
        detect=_audit_retry,
        repair=_repair_audit,
        times=1,
        within=None,
        why="an audit that failed for a reason that is not the owner's is tried again",
    ),
    Repair(
        code=DELIVERY_RETRY,
        detect=_delivery_retry,
        repair=_repair_delivery,
        times=DELIVERY_RETRY_TIMES,
        within=DELIVERY_RETRY_WITHIN,
        why="a delivery or a report publication that failed for a passing cause is tried again",
    ),
    Repair(
        code=REPO_MOVED,
        detect=_repo_moved,
        repair=_repair_repo,
        times=1,
        within=None,
        why="a repository that moved is registered at its new folder",
    ),
    Repair(
        code=AUTOSTART_STALE,
        detect=_autostart_stale_conditions,
        repair=_repair_autostart,
        times=1,
        within=timedelta(days=1),
        why="a login entry that no longer starts this program is written again",
    ),
    Repair(
        code=HOLDER_MISSING,
        detect=_holder_missing,
        repair=_repair_holder,
        times=1,
        within=timedelta(days=1),
        why="a pinned image that nothing protects gets its holder container",
    ),
    Repair(
        code=DISK_LOW,
        detect=_disk_low,
        repair=_repair_disk,
        times=1,
        within=timedelta(days=1),
        why="a data disk under 2 GB gets the retention pass now",
    ),
    Repair(
        code=DATABASE_COMPACT,
        detect=_database_compact,
        repair=_repair_compact,
        times=1,
        within=timedelta(days=7),
        why="a database that is mostly free space is compacted",
    ),
)

CODES: tuple[str, ...] = tuple(repair.code for repair in REPAIRS)


def repair_for(code: str) -> Repair | None:
    """The repair of one code, or ``None`` when the code is not in the registry."""
    for repair in REPAIRS:
        if repair.code == str(code):
            return repair
    return None


# --- the pass --------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Pending:
    """One condition its repair may act on now: the rule and the condition, together."""

    repair: Repair
    condition: Condition

    @property
    def code(self) -> str:
        return self.repair.code

    @property
    def subject(self) -> str:
        return self.condition.subject


def _exhausted(ctx: Context, repair: Repair, subject: str) -> bool:
    """Whether a repair has used up its limit for one subject, or the owner undid it once."""
    return journal.already_done(
        ctx.db_path, repair.code, subject, times=repair.times, within=repair.within, now=ctx.now()
    )


def pending(ctx: Context, *, errors: list[str] | None = None) -> list[Pending]:
    """The conditions a repair may act on now, in the registry's order.

    ``journal.already_done`` is what keeps a repair inside its limits: a condition whose code and subject already
    used up ``times`` inside ``within``, or that the owner undid once, is not in the answer. A detection that fails is
    recorded in ``errors`` and the others go on.
    """
    found: list[Pending] = []
    for repair in REPAIRS:
        try:
            conditions = list(repair.detect(ctx) or [])
        except Exception as exc:  # noqa: BLE001 - a detection that fails never stops the pass
            if errors is not None:
                errors.append(f"{repair.code}: {redaction.sanitize_exception(exc)}")
            continue
        for condition in conditions:
            try:
                if _exhausted(ctx, repair, condition.subject):
                    continue
            except Exception as exc:  # noqa: BLE001 - a journal that cannot be read refuses the repair
                if errors is not None:
                    errors.append(f"{repair.code}: the journal could not be read "
                                  f"({redaction.sanitize_exception(exc)})")
                continue
            found.append(Pending(repair=repair, condition=condition))
    return found


def run(
    ctx: Context,
    *,
    errors: list[str] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Repair every condition inside its limits, in the registry's order, and record each one in the journal.

    Nothing raises: a repair that fails is recorded ``FAILED`` (and counts toward its limit, so a repair that cannot
    work is not tried every hour), a detection that fails is recorded in ``errors``, and the others go on. The document
    is what the ``upkeep`` job stores on its row: what was repaired, what failed, and why. ``should_stop`` is the
    job's cancellation check: when it answers true the pass stops before the next repair, and what it already did
    stays in the journal, which is the record of it.
    """
    moment = ctx.now()
    document: dict[str, Any] = {
        "at": moment.isoformat(),
        "repaired": [],
        "failed": [],
        "errors": errors if errors is not None else [],
        "count": 0,
        "stopped": False,
    }
    for item in pending(ctx, errors=document["errors"]):
        if should_stop is not None and should_stop():
            document["stopped"] = True
            break
        repair, condition = item.repair, item.condition
        try:
            outcome = repair.repair(ctx, condition)
        except Exception as exc:  # noqa: BLE001 - a repair that raises is a failed action, never a broken pass
            outcome = failed(exc)
        if not isinstance(outcome, Outcome):
            outcome = failed("the repair answered no outcome")
        status = outcome.status if outcome.status in (journal.DONE, journal.FAILED) else journal.FAILED
        entry: dict[str, Any] = {
            "code": repair.code,
            "subject": condition.subject,
            "project_key": condition.project_key,
            "status": status,
            "reason": condition.reason,
            "before": outcome.before,
            "after": outcome.after,
            "error": outcome.error,
            "action_id": None,
        }
        try:
            entry["action_id"] = journal.record(
                ctx.db_path,
                kind=journal.REPAIR,
                code=repair.code,
                subject=condition.subject,
                project_key=condition.project_key,
                reason=condition.reason,
                decided_by=journal.BY_RULE,
                status=status,
                before=outcome.before,
                after=outcome.after,
                undo=outcome.undo,
                error=outcome.error,
                now=moment,
            )
        except Exception as exc:  # noqa: BLE001 - an unrecorded repair is still reported on the job's row
            document["errors"].append(
                f"{repair.code}: the journal could not be written ({redaction.sanitize_exception(exc)})"
            )
        (document["repaired"] if status == journal.DONE else document["failed"]).append(entry)
    document["count"] = len(document["repaired"])
    return document
