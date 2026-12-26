"""Retention and the daily maintenance job (ADR 0015 §7, §2, §4).

``prune`` applies the ``[retention]`` limits of ``config.toml`` and reports what it deleted, or what it would delete
with ``dry_run``. Each category is independent, and each one is bounded by the same three rules:

- **A limit is a floor, never a target.** Anything younger than its limit is left alone, and a category with nothing
  over its limit deletes nothing.
- **Some things are never pruned.** A report whose run still has undecided findings, an active execution, a delivery
  that is ``QUEUED``, ``RUNNING`` or ``PR_OPEN``, or a run in a non-final audit status; the newest database backup;
  ``audit_quality_metrics`` and ``model_benchmark_runs``, which routing reads; the discovery snapshots, whose own
  limit of 20 stays where it is (``discovery._prune``); and a pinned tool image, which the program never removes.
- **A path outside its own directory is never touched.** Every candidate is resolved and checked to stay inside the
  directory it belongs to, and a link is never followed out of it: a symlink or a Windows junction under ``logs/`` is
  skipped, so its target survives whatever it points at. A link anywhere between the candidate and its root refuses
  the candidate too, and a stored ``audit_runs.report_path`` with a ``..`` component is never a candidate.
- **A report candidate is one directory of one run.** It must resolve to a direct child of ``reports/``, and it is
  refused when it is, or holds, the report of a run the pass keeps or protects: a stored path that names a parent
  directory would otherwise take every report under it.
- **A configuration that cannot be read is never a default.** ``config.toml`` that does not parse fails the
  ``maintenance`` job and the ``prune`` command: a shorter built-in limit would delete data the user configured to
  keep.

The categories, in the order ``prune`` reports them:

| Category | What it keeps |
|---|---|
| ``reports`` | the newest ``reports_per_project`` report directories per project |
| ``logs`` | ``logs/**`` files and the rotated JSONL event logs younger than ``log_days`` (the live log is renamed to ``audit-events-<stamp>.jsonl`` by UTC month or by size before the category runs) |
| ``records`` | ``audit_events``, ``model_dispatches``, ``advisor_turns``, ``advisor_sessions``, ``program_check_runs`` and settled ``notification_outbox`` rows younger than ``record_days`` |
| ``history`` | finished ``engine_jobs`` nothing still points to, the advisor turns' revoked or expired ``mcp_clients``, settled ``advisor_permission_requests``, leaked ``advisor_turn_context``, ``embedding_remote_usage``, ``model_list_changes`` and ``model_reviews`` (the newest 20 kept) younger than ``record_days`` |
| ``quota_samples`` | the quota readings the dashboard's forecast is measured from, younger than ``record_days`` |
| ``runtime_signatures`` | scrubbed runtime log signatures seen within ``runtime_signature_days`` |
| ``runtime_watches`` | the after-deploy watches of those signatures, updated within ``runtime_signature_days`` |
| ``backups`` | the newest ``backups`` database backups, and always the newest one |
| ``quarantine`` | quarantine bundles younger than ``quarantine_days`` |
| ``checkpoints`` | the file snapshots of a finished execution younger than ``quarantine_days`` (an active execution's are never touched; a finalized one removes its own) |
| ``advisor_turns`` | the working directories of acting advisor turns younger than one day (a crashed turn's directory is swept, and nothing is swept while a turn runs) |
| ``test_images`` | ``agimaestro-test/*`` images younger than ``test_image_days``, or used by an execution in that window |
| ``runtime_contexts`` | every project's declared runtime context, kept while the project exists (no limit prunes it); the labelled resources of a context whose owner is gone are swept |
| ``sandbox_log_signatures`` | the sandbox's own log signatures seen within ``runtime_signature_days`` |
| ``benchmark_measurements`` | the ``PERF-BENCH`` measurements younger than ``record_days`` (dated by ``created_at``) |

**A runtime context is never pruned.** ``runtime_contexts`` holds one row per project: the declaration the owner
approved, its compose file's SHA-256 and its pinned image IDs (ADR 0017 §1). It is kept while the project exists, and
``ON DELETE CASCADE`` takes it with its project; the program never deletes a project row itself, so in practice the
row lives as long as the project does. No ``[retention]`` key shortens that: dropping the row would silently withdraw
the owner's consent. What the ``runtime_contexts`` category does remove is the *orphan*: the containers, networks,
volumes and snapshot directories a crashed start left behind, once its owner is gone (``runtime_context.reaper``). A
context whose Engine job is still ``RUNNING``, or whose foreground process is still alive, is never touched, and
neither is a holder container (``agimaestro.keep=true``).

**The database deletions run in batches inside ``BEGIN IMMEDIATE``**, one short transaction per batch, so the Engine,
its children, the CLI and MCP keep ADR 0005's guarantees while a large table is pruned. Every non-dry pass then runs
``PRAGMA wal_checkpoint(TRUNCATE)``, which folds the write-ahead log back into the database and empties it
(ADR 0015 §2), whether or not a row was deleted: the Engine keeps writing to ``engine_jobs``, ``audit_runs`` and
``findings``, and the log has to be folded back on a fresh installation too.

**A deleted report directory leaves its run row alone.** ``audit_runs.report_path`` keeps naming the directory that
was deleted, so the run stays in the database and the API answers 404 for its report: the report is gone, the record
of the audit is not.

**Test images** are the cached dependency images of ``ci_check`` (``agimaestro-test/<project>:<digest>``). An image is
a candidate when its repository is ``agimaestro-test/...``, it is older than ``test_image_days``, and no execution in
that window used it. Where an execution records the image is ``execution_runs.tests_json`` and
``execution_runs.baseline_tests_json``: the container runner's result document carries ``image``, and a repair
execution records the baseline run before ``tests_json`` exists, so the pass reads both and never guesses. One image
id can carry several tags, and the image is kept when any of them was used. The image is removed with
``docker image rm <id>`` through the runtime ``ci_check.docker_runtime`` reports, never with ``docker prune -a``, and
without a runtime the whole category is skipped.

**A crashed turn's working directory is swept.** Every acting advisor turn gets its own folder,
``<home>/advisor/turns/<turn_id>``, and removes it when it ends (ADR 0019 §3.2). A turn whose process was killed leaves
the folder behind, and nothing else ever reads it: the ``advisor_turns`` category removes one that is older than a day,
and it removes nothing at all while an advisor turn's own token is still live.

**A holder container is never removed.** A pinned tool image's holder (``agimaestro-keep-<tool>``, ADR 0016 §0) is a
container, and no category here removes containers: ``test_images`` removes only ``agimaestro-test/*`` images, and a
pinned image is never one of them. Retention therefore never takes a pinned image's protection away.

**A finished execution's snapshots are its own to remove.** ``checkpoints/<exec_id>/`` holds a full copy of the
worktree's files per finding (``executor.create_finding_checkpoint``), which is the largest thing the program writes.
The execution removes it when it reaches a final state, and the ``checkpoints`` category sweeps what a crash, an older
version or a ``STALE`` execution left behind once it is older than ``quarantine_days``. An execution that is still
active is never touched, so a resume finds its rollback point.

``tools_check`` fires ``TOOL_IMAGE_MISSING`` once per missing pinned image and never pulls: pulling is the user's
decision (``agimaestro tools pull``). The outbox is the record: an image that already has a ``TOOL_IMAGE_MISSING`` row
with no later "seen present" marker is not reported again, so a daily job does not repeat itself every day. A probe
that fails is a structured error in the result, never an exception that would skip the OSV refresh.

``osv_refresh`` refreshes the OSV databases that are older than a day, for the ecosystems the enabled projects'
lockfiles need, through the existing download path (``tool_runner.ensure_osv_database``). A failure is reported in the
result and never raised: an audit that runs offline against an older database is better than no audit. A refresh that
failed while a valid older zip exists is a failure too, with the zip it fell back to named.

The ``maintenance`` kind runs the three steps in order, records each as a step, and records one ``MAINTENANCE_DONE``
event with the counts.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence

from agi_maestro import ci_check, notifications, osplatform, paths, redaction, tool_runner
from agi_maestro.db import connect, record_event
from agi_maestro.engine import jobs, kinds

MAINTENANCE_KIND = "maintenance"
# The one event the job records when its three steps are done (ADR 0015 §7).
MAINTENANCE_DONE = "MAINTENANCE_DONE"
# The project key a global event carries: the maintenance job belongs to no project.
ENGINE_PROJECT_KEY = "_engine"
# The JSONL event log is renamed to ``audit-events-<stamp>.jsonl`` when the UTC month changes or when it grows past
# this size, so the `log_days` limit can prune an old file (ADR 0015 §7). Every writer opens the log per write
# (``telemetry.StructuredAuditLogger.emit``), so the rename never loses a line; a writer that holds the file open on
# Windows makes the rename fail, and the next pass tries again.
EVENTS_LOG_MAX_BYTES = 32 * 1024 * 1024

# `[retention]` defaults (ADR 0015 §7). Every value is a positive integer.
DEFAULT_REPORTS_PER_PROJECT = 20
DEFAULT_LOG_DAYS = 30
DEFAULT_RECORD_DAYS = 180
DEFAULT_BACKUPS = 10
DEFAULT_QUARANTINE_DAYS = 30
DEFAULT_TEST_IMAGE_DAYS = 30
DEFAULT_RUNTIME_SIGNATURE_DAYS = 30
# The opt-in UI screenshots (ADR 0017 §2): pruned even when their report is kept, and a pruned report takes them with
# it. They are never sent to a model and never exported, so their own limit is the only thing that bounds them.
DEFAULT_SCREENSHOT_DAYS = 30

RETENTION_DEFAULTS: dict[str, int] = {
    "reports_per_project": DEFAULT_REPORTS_PER_PROJECT,
    "log_days": DEFAULT_LOG_DAYS,
    "record_days": DEFAULT_RECORD_DAYS,
    "backups": DEFAULT_BACKUPS,
    "quarantine_days": DEFAULT_QUARANTINE_DAYS,
    "test_image_days": DEFAULT_TEST_IMAGE_DAYS,
    "runtime_signature_days": DEFAULT_RUNTIME_SIGNATURE_DAYS,
    "screenshot_days": DEFAULT_SCREENSHOT_DAYS,
}

# `[maintenance]` defaults: the two steps that reach outside the data directory.
DEFAULT_OSV_REFRESH = True
DEFAULT_TOOLS_CHECK = True

# The tables whose old rows the record limit prunes, and the column that dates them. `advisor_sessions` is the GUI
# panel's conversations (ADR 0018 §4): a conversation is dated by its last turn, and its turns are pruned by their own
# `created_at` in the same pass, so a pruned conversation never leaves a turn behind. `decision_proposals` is the
# advisor's cards (ADR 0018 §4): a card is dated by `created_at`, and one that expired long ago is gone with the
# records of the period it was made in.
RECORD_TABLES: tuple[str, ...] = (
    "audit_events", "model_dispatches", "advisor_turns", "advisor_sessions", "program_check_runs",
    "decision_proposals",
)
NOTIFICATION_TABLE = "notification_outbox"
# The quota samples the dashboard follows a window with (ADR 0016 §2): their own category, the same record limit.
QUOTA_SAMPLE_TABLE = "quota_samples"
# Scrubbed runtime log signatures (ADR 0016 §3): pruned by ``runtime_signature_days`` on ``last_seen_at``.
RUNTIME_SIGNATURE_TABLE = "runtime_signatures"
# The after-deploy watches of those signatures (ADR 0016 §3): pruned by the same limit on ``updated_at``, and
# cascaded away with their signature.
RUNTIME_WATCH_TABLE = "runtime_watches"
# The sandbox's own log signatures (ADR 0017 §1): pruned by ``runtime_signature_days`` on ``last_seen_at``, and
# cascaded away with their run. They never enter ``runtime_signatures``.
SANDBOX_SIGNATURE_TABLE = "sandbox_log_signatures"
# The vectors of the embedding cache (ADR 0016 §4): pruned by ``record_days`` on ``created_at``. The cache stores
# vectors, never the text, so a pruned row costs only a recomputation.
EMBEDDING_CACHE_TABLE = "embedding_cache"
# The learning rules (ADR 0016 §5): pruned by ``record_days`` on ``last_dismissed_at``, the moment the rule's own
# expiry is measured from, so a rule that has not matched a dismissal inside the record window is gone.
LEARNING_RULE_TABLE = "learning_rules"
# The tombstones an undo leaves (ADR 0016 §5): pruned by ``record_days`` on ``created_at``. A tombstone is what stops
# the same dismissals learning a pattern again, so the record limit is how long an undo is remembered.
LEARNING_TOMBSTONE_TABLE = "learning_tombstones"
# The benchmark measurements (ADR 0017 §3): pruned by ``record_days`` on ``created_at``. A measurement is the evidence
# of a PERF-BENCH finding, so it lives as long as the records of the run it belongs to; ``ON DELETE CASCADE`` takes it
# with its run.
BENCHMARK_MEASUREMENT_TABLE = "benchmark_measurements"
# The tools only a project with a declared runtime context needs (ADR 0017 §1, §2): the readiness probe and the
# browser. Without a context they are not reported as missing, so a plain installation is never told to download an
# unused image. The rule is "an enabled project has a runtime context", not "its profile can run UI-RUNTIME": a
# profile is a one-off choice, and a context is the owner's standing consent to start the application.
RUNTIME_CONTEXT_TOOLS: frozenset[str] = frozenset({"http-probe", "playwright"})
# The column that dates each pruned table's rows: every record table writes ``created_at``, a sample its read time.
RECORD_DATE_COLUMNS: dict[str, str] = {
    QUOTA_SAMPLE_TABLE: "read_at",
    RUNTIME_SIGNATURE_TABLE: "last_seen_at",
    RUNTIME_WATCH_TABLE: "updated_at",
    SANDBOX_SIGNATURE_TABLE: "last_seen_at",
    EMBEDDING_CACHE_TABLE: "created_at",
    LEARNING_RULE_TABLE: "last_dismissed_at",
    LEARNING_TOMBSTONE_TABLE: "created_at",
    # A conversation is dated by its last turn (ADR 0018 §4); a chat session keeps its start as its update time.
    "advisor_sessions": "updated_at",
}
# How many rows one DELETE removes inside its own `BEGIN IMMEDIATE`.
BATCH_SIZE = 500

# The repository prefix of the cached dependency images (`ci_check.image_tag`).
TEST_IMAGE_PREFIX = f"{ci_check.CONTAINER_IMAGE_PREFIX}/"
DOCKER_LIST_TIMEOUT_SECONDS = 30
DOCKER_REMOVE_TIMEOUT_SECONDS = 60

# The delivery statuses that keep a report: the pull request is queued, being opened, or open and waiting for the
# user to merge it (``auto_delivery``'s own states).
PR_OPEN = "PR_OPEN"
ACTIVE_DELIVERY_STATUSES: tuple[str, ...] = ("QUEUED", "RUNNING", PR_OPEN)
# The execution statuses that keep a report: the worktree is still being worked on.
ACTIVE_EXECUTION_STATUSES: tuple[str, ...] = ("PREFLIGHT", "RUNNING", "VERIFYING")
# The audit statuses that keep a report: the run is still being written, verified or finalised, and its report
# directory is where the next step writes (``publish_report`` names it before any finding row exists).
ACTIVE_AUDIT_STATUSES: tuple[str, ...] = (
    "PREFLIGHT",
    "PRIMARY_AUDIT_RUNNING",
    "DISPATCHED",
    "ANALYZING",
    "VERIFICATION_PENDING",
    "VERIFICATION_DISPATCHING",
    "VERIFICATION_RUNNING",
    "EVIDENCE_VALIDATION",
    "READY_FOR_REVIEW",
    "PENDING_APPROVAL",
    "EXECUTING",
)

# The shared container of the patches a stale execution left behind, inside ``quarantine/`` (``db`` writes it).
STALE_EXECUTIONS_DIR = "stale-executions"

# The MCP client kinds an advisor turn's own token carries (``advisor`` and ``mcp_auth``): a live one means a turn is
# in flight, which is what keeps their working directories from being swept under them.
ADVISOR_CLIENT_KINDS: tuple[str, ...] = ("advisor-session", "advisor-panel", "advisor-panel-cards")
# How old the working directory of a turn must be before the sweep may remove it: one day, far longer than any turn.
ADVISOR_TURN_ORPHAN_SECONDS = 24 * 3600
# The daily job takes a verified database backup when the newest one is older than this (ADR 0005, ADR 0015 §7): 20
# hours, so a job that runs a little earlier every day still takes one every day.
BACKUP_STEP_MAX_AGE_SECONDS = 20 * 3600
# The `engine_jobs` states a job never leaves: only such a row is history (ADR 0015 §2).
ENGINE_JOB_FINAL_STATES: tuple[str, ...] = ("SUCCEEDED", "FAILED", "CANCELLED")
# The advisor's routing-table reviews are kept to this many, whatever their age (ADR 0024).
MODEL_REVIEW_KEEP = 20

# The small table that remembers an image was seen present again, so a daily check does not repeat itself.
MARKER_TABLE = "maintenance_markers"
TOOL_IMAGE_PRESENT_MARKER = "tool-image-present"
# How many outbox rows the missing-image check reads back: a daily job writes one row per missing image.
OUTBOX_SCAN_LIMIT = 500


# --- connections -----------------------------------------------------------------------------------------------------

@contextmanager
def _read(db: Path | str) -> Iterator[sqlite3.Connection]:
    conn = connect(Path(db))
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def _write(db: Path | str) -> Iterator[sqlite3.Connection]:
    """One short write transaction: ``BEGIN IMMEDIATE``, then ``COMMIT`` or ``ROLLBACK``, then close."""
    conn = connect(Path(db))
    try:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
    finally:
        conn.close()


# --- settings --------------------------------------------------------------------------------------------------------

def _config(config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """The configuration the pass reads: the one it was given, else ``config.toml``.

    A file that cannot be read raises :class:`paths.ConfigError`; it never falls back to ``{}``. The built-in limits
    are shorter than what a user who configured higher ones expects, so a silent fallback would delete data the user
    meant to keep.
    """
    if config is not None:
        return config
    return paths.load_config()


def _section(config: Mapping[str, Any] | None, name: str) -> Mapping[str, Any]:
    """One ``[section]`` of the configuration, or ``{}`` when it is missing.

    A section that is present but is not a table is a ``ValueError`` naming it: ``retention = 20`` would otherwise
    read as "no settings", and the defaults would delete what the user meant to keep.
    """
    loaded = _config(config)
    node = loaded.get(name) if isinstance(loaded, Mapping) else None
    if node is None:
        return {}
    if not isinstance(node, Mapping):
        raise ValueError(f"[{name}] must be a table of settings, not {type(node).__name__}.")
    return node


def _refuse_unknown_keys(section: str, node: Mapping[str, Any], known: Sequence[str]) -> None:
    """Refuse a key the section does not have: a typo would otherwise be ignored and the default would delete data."""
    unknown = sorted(str(key) for key in node if str(key) not in known)
    if unknown:
        raise ValueError(
            f"[{section}] has an unknown key: {', '.join(unknown)}; "
            f"known keys: {', '.join(sorted(known))}."
        )


def retention_settings(config: Mapping[str, Any] | None = None) -> dict[str, int]:
    """``[retention]``: every limit, each a positive integer, validated (ADR 0015 §7).

    A value that is not a positive integer is a ``ValueError`` naming the key: a limit of zero would delete
    everything, and a limit that is not a number would silently fall back to the default. A key the section does not
    have is refused for the same reason.
    """
    node = _section(config, "retention")
    _refuse_unknown_keys("retention", node, tuple(RETENTION_DEFAULTS))
    settings: dict[str, int] = {}
    for key, default in RETENTION_DEFAULTS.items():
        raw = node.get(key, default)
        if isinstance(raw, bool) or not isinstance(raw, int):
            raise ValueError(f"[retention] {key} must be a positive integer, not {raw!r}.")
        if raw < 1:
            raise ValueError(f"[retention] {key} must be a positive integer, not {raw!r}.")
        settings[key] = int(raw)
    return settings


def maintenance_settings(config: Mapping[str, Any] | None = None) -> dict[str, bool]:
    """``[maintenance] osv_refresh`` and ``tools_check``: both on by default, both validated."""
    node = _section(config, "maintenance")
    _refuse_unknown_keys("maintenance", node, ("osv_refresh", "tools_check"))
    settings: dict[str, bool] = {}
    for key, default in (("osv_refresh", DEFAULT_OSV_REFRESH), ("tools_check", DEFAULT_TOOLS_CHECK)):
        raw = node.get(key, default)
        if not isinstance(raw, bool):
            raise ValueError(f"[maintenance] {key} must be true or false, not {raw!r}.")
        settings[key] = bool(raw)
    return settings


# --- time ------------------------------------------------------------------------------------------------------------

def _moment(now: Any = None) -> datetime:
    """The pass's clock: the given instant, or now, always aware UTC."""
    return jobs.parse_timestamp(now) or jobs.utcnow()


def _sql_stamp(moment: datetime) -> str:
    """A cutoff in the format ``CURRENT_TIMESTAMP`` writes, so ``datetime(created_at)`` compares like with like.

    The tables do not agree on a format: ``audit_events`` and ``model_dispatches`` are written by SQLite
    (``YYYY-MM-DD HH:MM:SS``), ``advisor_turns`` by ``advisor._iso`` (ISO 8601 with ``+00:00``). Comparing the two as
    strings would order them by their separator, so every comparison goes through SQLite's ``datetime()``.
    """
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _cutoff(moment: datetime, days: int) -> datetime:
    return moment - timedelta(days=int(days))


# --- paths -----------------------------------------------------------------------------------------------------------

def _is_link(path: Path) -> bool:
    """Whether a path is a symbolic link or a Windows junction.

    ``Path.is_symlink()`` is ``False`` for an NTFS directory junction, and ``shutil.rmtree`` on the resolved path would
    delete the junction's target. A path that cannot be inspected counts as a link: the pass deletes only what it can
    prove is a plain directory.
    """
    try:
        return path.is_symlink() or osplatform.is_junction(path)
    except OSError:
        return True


def _has_link_between(path: Path, root: Path) -> bool:
    """Whether ``path`` or any directory between it and ``root`` is a link.

    A junction under ``reports/`` that points at another directory inside ``reports/`` passes a containment check on
    its resolved path, so the link itself has to be refused: deleting the resolved path would delete the target.
    """
    try:
        relative = path.relative_to(root)
    except ValueError:
        return True
    current = root
    for part in relative.parts:
        current = current / part
        if _is_link(current):
            return True
    return False


def _contained(path: Path, root: Path) -> Path | None:
    """The resolved path when it is inside ``root``, else ``None``.

    A link is never followed out of its directory: the resolved path must stay inside the root, no component between
    the path and the root may be a link, and a stored path with a ``..`` component is refused outright. ``root``
    itself is not a candidate.
    """
    if any(part == ".." for part in path.parts):
        return None
    try:
        resolved = path.resolve()
        resolved_root = root.resolve()
    except OSError:
        return None
    if resolved == resolved_root or not resolved.is_relative_to(resolved_root):
        return None
    if _has_link_between(path, root):
        return None
    return resolved


def _size_of(path: Path) -> int:
    """The bytes a file or a directory tree holds; a link is never followed."""
    try:
        if _is_link(path):
            return 0
        if path.is_file():
            return int(path.stat().st_size)
        total = 0
        for entry in path.rglob("*"):
            if _is_link(entry) or not entry.is_file():
                continue
            try:
                total += int(entry.stat().st_size)
            except OSError:
                continue
        return total
    except OSError:
        return 0


def _remove(path: Path, root: Path) -> bool:
    """Delete one path inside ``root``; a link is never followed and a path outside is refused."""
    if _is_link(path):
        return False
    resolved = _contained(path, root)
    if resolved is None:
        return False
    try:
        if resolved.is_dir():
            shutil.rmtree(resolved)
        else:
            resolved.unlink()
    except OSError:
        return False
    return True


def _prune_paths(
    candidates: Sequence[Mapping[str, Any]],
    root: Path,
    *,
    dry_run: bool,
    guard: Callable[[Mapping[str, Any]], bool] | None = None,
) -> dict[str, Any]:
    """Delete the candidate paths, or list them under ``dry_run``, with their count and their bytes.

    ``guard`` is asked again right before each deletion: a run that became protected while the pass was reading the
    database keeps its report.
    """
    items: list[dict[str, Any]] = []
    total = 0
    for candidate in candidates:
        path = Path(str(candidate.get("path") or ""))
        size = int(candidate.get("bytes") or 0)
        if dry_run:
            items.append({**candidate, "deleted": False})
            total += size
            continue
        if guard is not None and not guard(candidate):
            continue
        if not _remove(path, root):
            continue
        items.append({**candidate, "deleted": True})
        total += size
    return {"count": len(items), "bytes": total, "items": items}


# --- reports ---------------------------------------------------------------------------------------------------------

def _protected_runs(conn: sqlite3.Connection, *, run_id: str | None = None) -> set[str]:
    """The runs whose report is never pruned (ADR 0015 §7).

    A run is protected by an undecided finding (``lifecycle = 'OPEN'``, the same rule the executor uses to keep a
    report reviewable), by an active execution, by a delivery that is ``QUEUED``, ``RUNNING`` or ``PR_OPEN`` (the
    execution row is already ``COMPLETED`` while the pull request waits for CI), or by a non-final audit status: a
    run that is still being written or verified has its report directory named before any finding row exists.

    ``run_id`` narrows every query to one run, which is how the pass re-checks a run right before deleting its report.
    The caller owns the connection, so the candidates and the protection are read in one transaction.
    """
    protected: set[str] = set()
    only = "" if run_id is None else " AND run_id=?"
    params: tuple[Any, ...] = () if run_id is None else (str(run_id),)
    for row in conn.execute(
        f"SELECT DISTINCT run_id FROM findings WHERE lifecycle='OPEN' AND run_id IS NOT NULL{only}", params
    ).fetchall():
        protected.add(str(row["run_id"]))
    only_seen = "" if run_id is None else " AND last_seen_run_id=?"
    for row in conn.execute(
        f"SELECT DISTINCT last_seen_run_id AS run_id FROM findings "
        f"WHERE lifecycle='OPEN' AND last_seen_run_id IS NOT NULL{only_seen}",
        params,
    ).fetchall():
        protected.add(str(row["run_id"]))
    marks = ",".join("?" for _ in ACTIVE_EXECUTION_STATUSES)
    for row in conn.execute(
        f"SELECT DISTINCT run_id FROM execution_runs WHERE status IN ({marks}){only}",
        (*ACTIVE_EXECUTION_STATUSES, *params),
    ).fetchall():
        protected.add(str(row["run_id"]))
    for row in conn.execute(
        f"SELECT run_id, delivery_json FROM execution_runs WHERE delivery_json IS NOT NULL{only}", params
    ).fetchall():
        try:
            state = json.loads(str(row["delivery_json"]))
        except (TypeError, ValueError):
            continue
        if isinstance(state, Mapping) and str(state.get("status") or "") in ACTIVE_DELIVERY_STATUSES:
            protected.add(str(row["run_id"]))
    marks = ",".join("?" for _ in ACTIVE_AUDIT_STATUSES)
    for row in conn.execute(
        f"SELECT run_id FROM audit_runs WHERE status IN ({marks}){only}",
        (*ACTIVE_AUDIT_STATUSES, *params),
    ).fetchall():
        protected.add(str(row["run_id"]))
    return protected


def _run_is_protected(db: Path | str, run_id: str) -> bool:
    """Whether one run is protected right now: the check the pass repeats just before it deletes a report.

    A run whose protection cannot be read counts as protected: the pass deletes only what it can prove is prunable.
    """
    if not run_id:
        return True
    try:
        with _read(db) as conn:
            return run_id in _protected_runs(conn, run_id=run_id)
    except (sqlite3.Error, OSError):
        return True


def _report_directory(stored: Path, root: Path) -> Path | None:
    """The report directory one run row names: its stored path, or the same-named folder under ``reports/``.

    A data directory moved by hand leaves every row holding the old home's absolute path, and those reports would
    never be pruned again (the failure is closed: only disk use). The stored path wins while it exists and is a
    contained directory; only when it does not exist is the ``reports/`` root's own child of the same name tried, and
    only when it too is a real, contained directory: a file name alone must never point outside the reports root.
    """
    resolved = _contained(stored, root)
    if resolved is not None and resolved.is_dir():
        return resolved
    if stored.exists():
        return None
    fallback = _contained(root / stored.name, root)
    if fallback is None or not fallback.is_dir():
        return None
    return fallback


def _report_candidates(db: Path | str, home: Path, *, keep: int) -> list[dict[str, Any]]:
    """The report directories over the per-project limit, newest first, minus the protected ones.

    A report directory belongs to a project through ``audit_runs.report_path``: the run row is what names it, so a
    directory no run names (``reports/scheduled/``, a hand-made folder) is never a candidate. The newest ``keep``
    directories of each project are kept, ordered by the run's ``started_at`` (the report of the most recent run is
    the newest one), and a directory beyond that is still kept when its run is protected.

    A candidate must resolve to a direct child of ``reports/``, and it is refused when it is, or holds, the report of
    a run the pass keeps or protects: a stored path that names a parent directory would otherwise take every report
    under it. The candidates and the protection are read in one transaction, and a link is never a candidate. A row
    whose stored path no longer exists falls back to the ``reports/`` root's own folder of that name
    (:func:`_report_directory`), so a data directory moved by hand is still pruned.
    """
    root = paths.reports_dir(Path(home))
    if not root.is_dir():
        return []
    try:
        resolved_root = root.resolve()
    except OSError:
        return []
    with _read(db) as conn:
        rows = [
            dict(row)
            for row in conn.execute(
                """SELECT run_id, project_key, report_path, started_at FROM audit_runs
                    WHERE report_path IS NOT NULL AND TRIM(report_path) <> ''
                    ORDER BY project_key ASC, started_at DESC, rowid DESC"""
            ).fetchall()
        ]
        protected = _protected_runs(conn)
    by_project: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_project.setdefault(str(row["project_key"]), []).append(row)
    kept: list[Path] = []
    candidates: list[tuple[dict[str, Any], Path]] = []
    for project_key in sorted(by_project):
        position = 0
        for row in by_project[project_key]:
            resolved = _report_directory(Path(str(row["report_path"])), root)
            if resolved is None:
                continue
            position += 1
            if position <= int(keep) or str(row["run_id"]) in protected or resolved.parent != resolved_root:
                # Kept, protected, or not one directory of one run: a nested path is never a candidate, and it is
                # still a report a candidate must not take with it.
                kept.append(resolved)
                continue
            candidates.append(
                (
                    {
                        "path": str(resolved),
                        "bytes": _size_of(resolved),
                        "project_key": project_key,
                        "run_id": str(row["run_id"]),
                    },
                    resolved,
                )
            )
    return [
        candidate
        for candidate, resolved in candidates
        if not any(resolved == other or other.is_relative_to(resolved) for other in kept)
    ]


# --- logs ------------------------------------------------------------------------------------------------------------

def _rotate_events_log(
    home: Path, *, moment: datetime, max_bytes: int | None = None
) -> dict[str, Any]:
    """Rename the live JSONL event log aside, so the `log_days` limit can prune an old one (ADR 0015 §7).

    The log is append-only and every event of an active installation touches it, so its ``mtime`` is always today and
    the ``logs`` category can never age it out: the file would grow for the life of the installation. It is therefore
    rotated first — renamed to ``logs/audit-events-<stamp>.jsonl`` — when the last line was written in another UTC
    month, or when it grew past ``max_bytes``. The rotated file keeps its own ``mtime``, so the ordinary ``log_days``
    rule prunes it once it is old enough.

    The writers open the log per line (``telemetry.StructuredAuditLogger.emit``), so no line is lost by the rename: a
    process that appends between the two opens simply creates the file again. On Windows a writer that still holds the
    handle makes ``os.replace`` fail with ``PermissionError``; nothing is lost then either, the file stays as it was,
    and the next pass tries again. A link is never rotated, and the answer is the record of what happened.
    """
    root = paths.logs_dir(Path(home))
    current = paths.events_log(Path(home))
    if _is_link(current) or not current.is_file():
        return {"rotated": False, "reason": "there is no event log"}
    try:
        stat = current.stat()
    except OSError as exc:
        return {"rotated": False, "reason": redaction.sanitize_exception(exc)[:200]}
    if stat.st_size <= 0:
        return {"rotated": False, "reason": "the event log is empty"}
    written = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
    now_utc = moment.astimezone(timezone.utc)
    month_changed = (written.year, written.month) != (now_utc.year, now_utc.month)
    limit = EVENTS_LOG_MAX_BYTES if max_bytes is None else int(max_bytes)
    oversized = int(stat.st_size) >= limit
    if not month_changed and not oversized:
        return {"rotated": False, "reason": "same UTC month and under the size limit"}
    stamp = now_utc.strftime("%Y%m%dT%H%M%SZ")
    target = root / f"audit-events-{stamp}.jsonl"
    attempt = 1
    while target.exists():
        # Two rotations in one second (a pass and a hand-run prune): the second one gets its own name.
        target = root / f"audit-events-{stamp}-{attempt}.jsonl"
        attempt += 1
    try:
        os.replace(current, target)
    except OSError as exc:
        # A writer that holds the file open on Windows, or a logs/ the pass may not write: reported, never raised.
        return {"rotated": False, "reason": redaction.sanitize_exception(exc)[:300]}
    return {
        "rotated": True,
        "by": "size" if oversized and not month_changed else "month",
        "rotated_to": str(target),
    }


def _log_candidates(home: Path, *, cutoff: datetime) -> list[dict[str, Any]]:
    """The files under ``logs/`` older than the cutoff, and the JSONL event log with them.

    A rotated event log (``audit-events-<stamp>.jsonl``, written by :func:`_rotate_events_log`) is an ordinary file
    here: it is dated by its own ``mtime`` and pruned with the rest of ``logs/``. A symlink is skipped, never
    followed: a link under ``logs/`` that points outside the directory is left alone and its target survives. A file
    whose resolved path leaves ``logs/`` is skipped for the same reason.
    """
    root = paths.logs_dir(Path(home))
    if not root.is_dir():
        return []
    seen: set[str] = set()
    candidates: list[dict[str, Any]] = []
    entries = sorted(root.rglob("*"))
    events_log = paths.events_log(Path(home))
    if events_log.is_file() and not _is_link(events_log):
        entries.append(events_log)
    for entry in entries:
        if _is_link(entry) or not entry.is_file():
            continue
        resolved = _contained(entry, root)
        if resolved is None or str(resolved) in seen:
            continue
        try:
            modified = entry.stat().st_mtime
        except OSError:
            continue
        if modified >= cutoff.timestamp():
            continue
        seen.add(str(resolved))
        candidates.append({"path": str(entry), "bytes": _size_of(entry)})
    return candidates


# --- records ---------------------------------------------------------------------------------------------------------

def _old_rows_where(table: str) -> str:
    """The predicate that dates one table's rows, and the extra condition a settled notification needs.

    A notification row is pruned only when it is delivered or failed: a row that still has a ``pending`` channel is
    waiting for its retry, and the outbox is the record of what happened (ADR 0015 §6). A quota sample is dated by
    the time it was read, not by a ``created_at`` it does not have (ADR 0016 §2).
    """
    if table == NOTIFICATION_TABLE:
        return "datetime(created_at) < datetime(?) AND channels_json NOT LIKE '%\"pending\"%'"
    if table == LEARNING_RULE_TABLE:
        # A rule is dated by its last matching dismissal, and by its creation when it has none (ADR 0016 §5).
        return "datetime(COALESCE(last_dismissed_at, created_at)) < datetime(?)"
    return f"datetime({RECORD_DATE_COLUMNS.get(table, 'created_at')}) < datetime(?)"


def _count_old_rows(db: Path | str, table: str, cutoff: str) -> int:
    return _count_rows_where(db, table, _old_rows_where(table), (cutoff,))


def _count_rows_where(db: Path | str, table: str, where: str, params: Sequence[Any]) -> int:
    """How many of one table's rows a predicate selects."""
    with _read(db) as conn:
        row = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", tuple(params)).fetchone()
    return int(row[0] or 0) if row is not None else 0


def _delete_old_rows(db: Path | str, table: str, cutoff: str, batch_size: int = BATCH_SIZE) -> int:
    return _delete_rows_where(db, table, _old_rows_where(table), (cutoff,), batch_size)


def _delete_rows_where(
    db: Path | str, table: str, where: str, params: Sequence[Any], batch_size: int = BATCH_SIZE
) -> int:
    """Delete the rows a predicate selects, in batches, each batch in its own ``BEGIN IMMEDIATE`` transaction.

    The matching row ids are read first, in one read-only query. A predicate that wraps the date in ``datetime()``
    cannot use an index, and one that names other tables (``NOT IN (SELECT ...)``) or sorts the whole table is
    expensive: evaluated once, outside any write transaction, that cost never holds the global write lock the Engine's
    own writers wait on. Each batch then deletes its ids by rowid, with the predicate checked again for those ids
    only, so a row that stopped matching in the meantime (a job something claimed again, a notification that became
    pending) is kept.
    """
    with _read(db) as conn:
        ids = [int(row[0]) for row in conn.execute(f"SELECT rowid FROM {table} WHERE {where}", tuple(params))]
    removed = 0
    size = max(1, int(batch_size))
    for start in range(0, len(ids), size):
        chunk = ids[start:start + size]
        marks = ", ".join("?" for _ in chunk)
        with _write(db) as conn:
            cursor = conn.execute(
                f"DELETE FROM {table} WHERE rowid IN ({marks}) AND ({where})",
                (*chunk, *params),
            )
            removed += int(cursor.rowcount or 0)
    return removed


def _screenshot_candidates(home: Path, *, cutoff: datetime) -> list[dict[str, Any]]:
    """The UI screenshots older than the cutoff, one candidate per file under ``reports/<run_id>/screenshots/``.

    A screenshot is a file, not a directory: the report it belongs to is pruned by its own category, and a pruned
    report takes its screenshots with it. A link is never followed, and a file that cannot be inspected is skipped.
    """
    root = paths.reports_dir(Path(home))
    candidates: list[dict[str, Any]] = []
    try:
        reports = sorted(entry for entry in root.iterdir() if entry.is_dir())
    except OSError:
        return candidates
    for report in reports:
        folder = report / "screenshots"
        if not folder.is_dir() or _is_link(folder):
            continue
        try:
            files = sorted(entry for entry in folder.iterdir() if entry.is_file())
        except OSError:
            continue
        for path in files:
            if _is_link(path):
                continue
            try:
                moment = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
            except OSError:
                continue
            if moment >= cutoff:
                continue
            candidates.append(
                {
                    "path": str(path),
                    "bytes": _size_of(path),
                    "run_id": report.name,
                    "name": path.name,
                }
            )
    return candidates


def _prune_records(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the event tables, one table at a time, and report the rows per table."""
    items: list[dict[str, Any]] = []
    total = 0
    for table in (*RECORD_TABLES, NOTIFICATION_TABLE):
        if dry_run:
            removed = _count_old_rows(db, table, cutoff)
        else:
            removed = _delete_old_rows(db, table, cutoff, batch_size)
        if removed:
            # Every category's items carry `deleted`, so a dry run reads the same everywhere.
            items.append({"table": table, "count": removed, "deleted": not dry_run})
        total += removed
    return {"count": total, "bytes": 0, "items": items}


# The history tables the record limit prunes, beyond `RECORD_TABLES`: the Engine's finished jobs, the advisor's own
# tokens and cards, and the records of the model checks. Each one is written without limit by a daily or per-turn
# path, and none of them is what a route, a report or a decision is read from (ADR 0015 §7).
def _history_predicates(cutoff: str, moment: str) -> tuple[tuple[str, str, tuple[Any, ...]], ...]:
    """``(table, WHERE, params)`` for every history table, dated by the same ``record_days`` cutoff.

    ``moment`` is the pass's own instant: a token is expired when its expiry is behind *now*, whatever the record
    limit is, and its row is then only pruned once it is older than the cutoff as well.

    - ``engine_jobs``: a finished job (``SUCCEEDED``, ``FAILED``, ``CANCELLED``) that no schedule, run or execution row
      still points to as its latest job. A job that is queued, running, waiting or waiting for the user is never old
      enough to be a candidate anyway, and a row something still names is how that something finds its log and result.
    - ``mcp_clients``: a revoked or expired token of an *advisor turn*. The kinds are the turn's own; a client the user
      registered (``mcp register``) is never touched, whatever its state, because it is the record of a permission the
      owner granted and may revoke by hand.
    - ``advisor_permission_requests``: a card that was answered, denied or expired. A card still ``waiting`` is the
      question the owner has not answered yet, and it stays until it is answered or expires.
    - ``advisor_turn_context``: the mode a turn ran with, removed by the turn itself; a leaked row is one whose turn
      died before its end.
    - ``embedding_remote_usage``, ``model_list_changes``: the daily accounting of a remote provider's requests and of
      the model lists the periodic check noticed changing.
    - ``model_reviews``: the advisor's routing-table reviews, and the newest ``MODEL_REVIEW_KEEP`` are always kept
      whatever their age: they are what the routing table's own history is read from.
    """
    marks = ", ".join("?" for _ in ADVISOR_CLIENT_KINDS)
    return (
        (
            "engine_jobs",
            f"""datetime(COALESCE(finished_at, updated_at)) < datetime(?)
                AND state IN ({", ".join("?" for _ in ENGINE_JOB_FINAL_STATES)})
                AND job_id NOT IN (SELECT engine_job_id FROM audit_runs WHERE engine_job_id IS NOT NULL)
                AND job_id NOT IN (SELECT engine_job_id FROM execution_runs WHERE engine_job_id IS NOT NULL)
                AND job_id NOT IN (SELECT last_job_id FROM engine_schedules WHERE last_job_id IS NOT NULL)""",
            (cutoff, *ENGINE_JOB_FINAL_STATES),
        ),
        (
            "mcp_clients",
            f"""datetime(created_at) < datetime(?) AND kind IN ({marks})
                AND (revoked_at IS NOT NULL
                     OR (expires_at IS NOT NULL AND datetime(expires_at) < datetime(?)))""",
            (cutoff, *ADVISOR_CLIENT_KINDS, moment),
        ),
        (
            "advisor_permission_requests",
            "datetime(created_at) < datetime(?) AND status IN ('allowed', 'denied', 'expired')",
            (cutoff,),
        ),
        ("advisor_turn_context", "datetime(created_at) < datetime(?)", (cutoff,)),
        ("embedding_remote_usage", "datetime(updated_at) < datetime(?)", (cutoff,)),
        ("model_list_changes", "datetime(noticed_at) < datetime(?)", (cutoff,)),
        (
            "model_reviews",
            """datetime(COALESCE(created_at, '')) < datetime(?)
               AND review_id NOT IN (SELECT review_id FROM model_reviews
                                       ORDER BY datetime(COALESCE(created_at, '')) DESC, rowid DESC LIMIT ?)""",
            (cutoff, MODEL_REVIEW_KEEP),
        ),
    )


def _prune_history(
    db: Path | str, *, cutoff: str, moment: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the history tables older than the record limit, one table at a time, and report the rows per table."""
    items: list[dict[str, Any]] = []
    total = 0
    for table, where, params in _history_predicates(cutoff, moment):
        if dry_run:
            removed = _count_rows_where(db, table, where, params)
        else:
            removed = _delete_rows_where(db, table, where, params, batch_size)
        if removed:
            items.append({"table": table, "count": removed, "deleted": not dry_run})
        total += removed
    return {"count": total, "bytes": 0, "items": items}


def _prune_quota_samples(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the quota samples older than the record limit (ADR 0016 §2), in the same batches as the records.

    A sample is what the dashboard's forecast is measured from, so the limit is the same ``[retention] record_days``
    as the dispatches it is shown beside: a window's samples never outlive the dispatches of the same period.
    """
    if dry_run:
        removed = _count_old_rows(db, QUOTA_SAMPLE_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, QUOTA_SAMPLE_TABLE, cutoff, batch_size)
    items = (
        [{"table": QUOTA_SAMPLE_TABLE, "count": removed, "deleted": not dry_run}] if removed else []
    )
    return {"count": removed, "bytes": 0, "items": items}


def _prune_runtime_signatures(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune runtime signatures not seen since ``cutoff`` (ADR 0016 §3), in the same batches as records."""
    if dry_run:
        removed = _count_old_rows(db, RUNTIME_SIGNATURE_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, RUNTIME_SIGNATURE_TABLE, cutoff, batch_size)
    items = (
        [{"table": RUNTIME_SIGNATURE_TABLE, "count": removed, "deleted": not dry_run}] if removed else []
    )
    return {"count": removed, "bytes": 0, "items": items}


def _prune_runtime_watches(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the after-deploy watches not updated since ``cutoff`` (ADR 0016 §3).

    A watch is dated by ``updated_at``, which every pull writes, so a watch of a signature that is still being pulled
    survives; a signature pruned by :func:`_prune_runtime_signatures` takes its watches with it through the foreign
    key's ``ON DELETE CASCADE``.
    """
    if dry_run:
        removed = _count_old_rows(db, RUNTIME_WATCH_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, RUNTIME_WATCH_TABLE, cutoff, batch_size)
    items = [{"table": RUNTIME_WATCH_TABLE, "count": removed, "deleted": not dry_run}] if removed else []
    return {"count": removed, "bytes": 0, "items": items}


def _prune_sandbox_signatures(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the sandbox's own log signatures not seen since ``cutoff`` (ADR 0017 §1).

    They are dated by ``last_seen_at`` and pruned by ``runtime_signature_days``, the same limit the production
    signatures keep. They never enter ``runtime_signatures``, so this category is the only thing that removes them
    besides their run's ``ON DELETE CASCADE``.
    """
    if dry_run:
        removed = _count_old_rows(db, SANDBOX_SIGNATURE_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, SANDBOX_SIGNATURE_TABLE, cutoff, batch_size)
    items = (
        [{"table": SANDBOX_SIGNATURE_TABLE, "count": removed, "deleted": not dry_run}] if removed else []
    )
    return {"count": removed, "bytes": 0, "items": items}


def _docker_runner_from(runner: Callable[..., Any], runtime: Any) -> Any:
    """Adapt a ``ci_check.RUN``-style seam to the reaper's ``(args, timeout)`` shape.

    The command is the detected runtime's own (``wsl.exe -e docker`` on Windows, an injected one in a test), never a
    hardcoded ``docker``: the sweep must reach the same daemon every other Docker call of the pass reaches.
    """
    command = [str(part) for part in runtime.command]

    def run(args: list[str], timeout: float) -> Any:
        return runner([*command, *args], timeout=timeout)

    return run


def _prune_runtime_contexts(
    db: Path | str,
    home: Path,
    *,
    dry_run: bool,
    runtime: Any = None,
    runner: Callable[..., Any] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Sweep the labelled resources of a runtime context whose owner is gone (ADR 0017 §1).

    No ``[retention]`` limit prunes a declared context: the row is the owner's consent and lives while the project
    does. What this category removes is the *orphan*: the containers, networks, volumes and snapshot directories a
    crashed start left behind, once its owner is gone. A dry run removes nothing and reports nothing, because the
    sweep is the only way to know what is there and it is not run.

    ``runtime`` is the runtime the pass detected (``ci_check.docker_runtime()`` when it is ``None``), and its command
    is what the sweep runs. ``runner`` is the ``ci_check.RUN``-style seam the pass was given, adapted to the reaper's
    own shape, so a caller that injects a fake never reaches a real Docker CLI. ``now`` is the pass's own instant, so
    the directory age is measured from the pass's clock and never from this process's.
    """
    if dry_run:
        return {"count": 0, "bytes": 0, "items": [], "skipped": "dry run"}
    from agi_maestro.runtime_context import reaper

    resolved = runtime if runtime is not None else ci_check.docker_runtime()
    if resolved is None:
        return {"count": 0, "bytes": 0, "items": [], "skipped": "no container runtime is reachable"}
    docker_runner = _docker_runner_from(runner, resolved) if runner is not None else None
    try:
        result = reaper.reap_orphans(
            db, runner=docker_runner, runtime=resolved, home=home, now=now
        )
    except Exception as exc:  # noqa: BLE001 - a sweep that fails never fails the pass
        return {
            "count": 0,
            "bytes": 0,
            "items": [],
            "skipped": redaction.sanitize_exception(exc)[:300],
        }
    if result.get("skipped"):
        return {"count": 0, "bytes": 0, "items": [], "skipped": str(result["skipped"])}
    removed = result.get("removed") or {}
    items = [
        {"kind": kind, "name": name, "deleted": True}
        for kind, names in removed.items()
        for name in names
    ]
    return {"count": len(items), "bytes": 0, "items": items}


def _prune_embedding_cache(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the cached embedding vectors older than the record limit (ADR 0016 §4).

    The cache stores vectors, never the text, so a pruned row costs only a recomputation the next time the same text
    is embedded. The limit is ``[retention] record_days``, the same one the dispatches of the same period keep.
    """
    if dry_run:
        removed = _count_old_rows(db, EMBEDDING_CACHE_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, EMBEDDING_CACHE_TABLE, cutoff, batch_size)
    items = [{"table": EMBEDDING_CACHE_TABLE, "count": removed, "deleted": not dry_run}] if removed else []
    return {"count": removed, "bytes": 0, "items": items}


def _prune_learning_rules(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the learning rules older than the record limit (ADR 0016 §5).

    A rule is dated by ``last_dismissed_at``, the moment its own 90-day expiry is measured from, so a rule that has
    not matched a dismissal inside the record window is gone. A rule with no dismissal at all (a pattern whose
    decisions were all superseded) is dated by ``created_at``.
    """
    if dry_run:
        removed = _count_old_rows(db, LEARNING_RULE_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, LEARNING_RULE_TABLE, cutoff, batch_size)
    items = [{"table": LEARNING_RULE_TABLE, "count": removed, "deleted": not dry_run}] if removed else []
    return {"count": removed, "bytes": 0, "items": items}


def _prune_learning_tombstones(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the learning tombstones older than the record limit (ADR 0016 §5).

    A tombstone is what stops the same dismissals learning a pattern again, so the record limit is how long an undo
    is remembered: raise ``[retention] record_days`` to keep one longer.
    """
    if dry_run:
        removed = _count_old_rows(db, LEARNING_TOMBSTONE_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, LEARNING_TOMBSTONE_TABLE, cutoff, batch_size)
    items = [{"table": LEARNING_TOMBSTONE_TABLE, "count": removed, "deleted": not dry_run}] if removed else []
    return {"count": removed, "bytes": 0, "items": items}


def _prune_benchmark_measurements(
    db: Path | str, *, cutoff: str, dry_run: bool, batch_size: int = BATCH_SIZE
) -> dict[str, Any]:
    """Prune the benchmark measurements older than the record limit (ADR 0017 §3).

    A measurement is the evidence of a PERF-BENCH finding, so it is dated by ``created_at`` and kept as long as the
    records of the run it belongs to. A row whose run is pruned goes with it through ``ON DELETE CASCADE``.
    """
    if dry_run:
        removed = _count_old_rows(db, BENCHMARK_MEASUREMENT_TABLE, cutoff)
    else:
        removed = _delete_old_rows(db, BENCHMARK_MEASUREMENT_TABLE, cutoff, batch_size)
    items = (
        [{"table": BENCHMARK_MEASUREMENT_TABLE, "count": removed, "deleted": not dry_run}]
        if removed
        else []
    )
    return {"count": removed, "bytes": 0, "items": items}


def wal_checkpoint(db: Path | str) -> dict[str, Any]:
    """``PRAGMA wal_checkpoint(TRUNCATE)``: fold the WAL back into the database and empty it (ADR 0015 §2).

    It runs on every non-dry pass, whether or not a row was deleted: the Engine keeps writing to ``engine_jobs``,
    ``audit_runs`` and ``findings``, so the log has to be folded back on a fresh installation too. A checkpoint that
    cannot run (another writer holds the database) is reported, never raised: the rows are already deleted.
    """
    try:
        with _read(db) as conn:
            row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    except sqlite3.Error as exc:
        return {"ok": False, "error": redaction.sanitize_exception(exc)}
    values = list(row) if row is not None else []
    return {
        "ok": True,
        "busy": int(values[0]) if len(values) > 0 else 0,
        "log_frames": int(values[1]) if len(values) > 1 else 0,
        "checkpointed_frames": int(values[2]) if len(values) > 2 else 0,
    }


# --- backups ---------------------------------------------------------------------------------------------------------

def _database_backups(home: Path) -> list[Path]:
    """The database backups the program wrote, newest first: ``backups/database/agimaestro-*.db``.

    Only that name and that folder, so a user's own file under ``backups/`` is never read, verified or dated. A link
    is never a backup, and neither is a file that resolves outside the folder.
    """
    folder = paths.backups_dir(Path(home)) / "database"
    if not folder.is_dir():
        return []
    found: list[tuple[float, str, Path]] = []
    for entry in folder.iterdir():
        if _is_link(entry) or not entry.is_file():
            continue
        if not (entry.name.startswith("agimaestro-") and entry.name.endswith(".db")):
            continue
        if _contained(entry, folder) is None:
            continue
        try:
            found.append((entry.stat().st_mtime, entry.name, entry))
        except OSError:
            continue
    found.sort(reverse=True)
    return [entry for _modified, _name, entry in found]


def ensure_database_backup(
    db: Path | str,
    home: Path | str,
    *,
    moment: datetime,
    max_age_seconds: int = BACKUP_STEP_MAX_AGE_SECONDS,
) -> dict[str, Any]:
    """Keep one verified database backup newer than ``max_age_seconds`` (ADR 0005, ADR 0015 §7).

    The daily job's first step: a backup is what a restore needs, and a backup nobody refreshed for a month is worth
    little. Nothing is written when the newest backup is young enough *and* still passes an integrity check; a backup
    that fails it is not a backup, so a new one is made next to it.

    The copy is ``db.backup_database`` + the verification `agimaestro backup` runs (``db.backup_and_verify``): a
    consistent online copy, integrity-checked, and test-restored into a temporary file. A failure is the answer, never
    an exception: the job reports it and skips the ``backups`` retention category for that run, so a disk that cannot
    hold a new backup never loses an old one.
    """
    from agi_maestro import db as database

    newest = next(iter(_database_backups(Path(home))), None)
    if newest is not None:
        try:
            age = moment.timestamp() - newest.stat().st_mtime
        except OSError:
            age = None
        if age is not None and age < int(max_age_seconds):
            integrity = database.check_database_integrity(newest)
            if integrity.get("ok"):
                return {
                    "status": "SKIPPED",
                    "reason": f"the newest backup is younger than {int(max_age_seconds) // 3600} hours",
                    "path": str(newest),
                    "age_seconds": int(age),
                }
    target_dir = paths.backups_dir(Path(home)) / "database"
    try:
        document = database.backup_and_verify(
            Path(db), backup_dir=target_dir, jsonl_path=paths.events_log(Path(home))
        )
    except Exception as exc:  # noqa: BLE001 - a backup that fails is reported, never raised
        return {"status": "FAILED", "error": redaction.sanitize_exception(exc)[:300]}
    return {
        "status": "CREATED",
        "path": str(document.get("backup_path") or ""),
        "verified": bool(document.get("verified")),
        "restored_to": document.get("restored_to"),
    }


def _backup_candidates(home: Path, *, keep: int) -> list[dict[str, Any]]:
    """The database backups over the limit, oldest first, and never the newest one of each kind.

    Two kinds of backup are kept apart, each to the same limit:

    - ``db.backup_database`` writes ``backups/database/agimaestro-<stamp>-<hex>.db``;
    - a migration writes ``backups/pre-migration-<version>-<stamp>-<hex>.db`` before it changes the schema.

    A pre-migration backup is the copy a failed upgrade is rolled back to, and a database backup the one a restore
    uses, so neither kind can push the other out, and the newest of each is kept even when the limit says otherwise.
    Only those names are candidates: any other file under ``backups/`` is the user's and is left alone.
    """
    root = paths.backups_dir(Path(home))
    groups = (
        (root / "database", lambda name: name.endswith(".db")),
        (root, lambda name: name.startswith("pre-migration-") and name.endswith(".db")),
    )
    keep = max(1, int(keep))  # the newest backup of each kind is never pruned
    candidates: list[dict[str, Any]] = []
    for folder, wanted in groups:
        if not folder.is_dir():
            continue
        files: list[tuple[float, str, Path]] = []
        for entry in folder.iterdir():
            if _is_link(entry) or not entry.is_file() or not wanted(entry.name.lower()):
                continue
            if _contained(entry, folder) is None:
                continue
            try:
                modified = entry.stat().st_mtime
            except OSError:
                continue
            files.append((modified, entry.name, entry))
        files.sort(reverse=True)
        candidates.extend({"path": str(entry), "bytes": _size_of(entry)} for _modified, _name, entry in files[keep:])
    return candidates


# --- quarantine ------------------------------------------------------------------------------------------------------

def _stale_execution_candidates(directory: Path, root: Path, *, cutoff: datetime) -> list[dict[str, Any]]:
    """The patches of ``quarantine/stale-executions/`` older than the cutoff, one file at a time.

    ``stale-executions/`` is a shared container: ``db`` writes one ``<exec_id>.patch`` per stale execution, at
    different times. Its own ``mtime`` says when the last patch arrived, not when each one did, so every file is
    dated on its own and the directory is never a candidate.
    """
    candidates: list[dict[str, Any]] = []
    for entry in sorted(directory.iterdir()):
        if _is_link(entry) or not entry.is_file():
            continue
        if _contained(entry, root) is None:
            continue
        try:
            modified = entry.stat().st_mtime
        except OSError:
            continue
        if modified >= cutoff.timestamp():
            continue
        candidates.append({"path": str(entry), "bytes": _size_of(entry)})
    return candidates


def _quarantine_candidates(home: Path, *, cutoff: datetime) -> list[dict[str, Any]]:
    """The quarantine bundles older than the cutoff: one directory per bundle, plus the stale patches one by one."""
    root = paths.quarantine_dir(Path(home))
    if not root.is_dir():
        return []
    candidates: list[dict[str, Any]] = []
    for entry in sorted(root.iterdir()):
        if _is_link(entry):
            continue
        if _contained(entry, root) is None:
            continue
        if entry.is_dir() and entry.name == STALE_EXECUTIONS_DIR:
            candidates.extend(_stale_execution_candidates(entry, root, cutoff=cutoff))
            continue
        try:
            modified = entry.stat().st_mtime
        except OSError:
            continue
        if modified >= cutoff.timestamp():
            continue
        candidates.append({"path": str(entry), "bytes": _size_of(entry)})
    return candidates


def _remove_empty_stale_executions(home: Path) -> bool:
    """Remove ``quarantine/stale-executions/`` when the pass left it empty; a link is never followed."""
    directory = paths.quarantine_dir(Path(home)) / STALE_EXECUTIONS_DIR
    if _is_link(directory) or not directory.is_dir():
        return False
    try:
        if any(directory.iterdir()):
            return False
        directory.rmdir()
    except OSError:
        return False
    return True


# --- the advisor's turn directories ----------------------------------------------------------------------------------

def _advisor_turn_running(db: Path | str, moment: datetime) -> bool:
    """Whether an advisor turn may be running right now: one of its session tokens is neither revoked nor expired.

    Every acting panel turn (and every ``ask`` that attaches the MCP server) issues an ``advisor-*`` client token when
    it starts and revokes it when it ends (``advisor._Launch``), so a live one is a turn in flight. The sweep never
    guesses from a directory's age alone: a turn that has run for more than a day would otherwise lose its working
    directory under itself. A database that cannot be read answers ``True``, the quiet answer.

    A client with no expiry at all counts as live: the program always writes one, so a missing one is a record in
    doubt, and the sweep waits rather than deletes a folder a turn may still be writing to.
    """
    stamp = _sql_stamp(moment)
    marks = ", ".join("?" for _ in ADVISOR_CLIENT_KINDS)
    try:
        with _read(db) as conn:
            row = conn.execute(
                f"""SELECT 1 FROM mcp_clients
                     WHERE kind IN ({marks}) AND revoked_at IS NULL
                       AND (expires_at IS NULL OR datetime(expires_at) > datetime(?))
                     LIMIT 1""",
                (*ADVISOR_CLIENT_KINDS, stamp),
            ).fetchone()
    except (sqlite3.Error, OSError):
        return True
    return row is not None


def _advisor_turn_candidates(home: Path, *, cutoff: datetime) -> list[dict[str, Any]]:
    """The working directories of acting turns that outlived their turn (ADR 0019 §3.2).

    One directory per turn, ``<home>/advisor/turns/<turn_id>``: created when an acting turn starts and removed in its
    ``finally``. A turn whose process was killed leaves its directory behind, and nothing else ever looks into it. A
    directory older than the cutoff is a candidate; a link is never followed, and neither is a directory whose
    resolved path leaves ``advisor/turns``.
    """
    root = paths.advisor_turns_dir(Path(home))
    if not root.is_dir():
        return []
    candidates: list[dict[str, Any]] = []
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if _is_link(entry) or not entry.is_dir():
            continue
        if _contained(entry, root) is None:
            continue
        try:
            modified = entry.stat().st_mtime
        except OSError:
            continue
        if modified >= cutoff.timestamp():
            continue
        candidates.append({"path": str(entry), "bytes": _size_of(entry)})
    return candidates


def _sweep_advisor_turns(db: Path | str, home: Path, *, moment: datetime, dry_run: bool) -> dict[str, Any]:
    """Remove the working directories a crashed advisor turn left behind, and say what was removed.

    The one-day age is measured from the pass's own clock, and the sweep is skipped entirely while an advisor turn is
    live (:func:`_advisor_turn_running`): a turn that has been running for longer than a day keeps its directory.
    """
    cutoff = moment - timedelta(seconds=ADVISOR_TURN_ORPHAN_SECONDS)
    if not dry_run and _advisor_turn_running(db, moment):
        return {"count": 0, "bytes": 0, "items": [], "skipped": "an advisor turn is running"}
    return _prune_paths(
        _advisor_turn_candidates(home, cutoff=cutoff),
        paths.advisor_turns_dir(Path(home)),
        dry_run=dry_run,
    )


# --- the executions' checkpoints --------------------------------------------------------------------------------------

def _checkpoint_candidates(db: Path | str, home: Path, *, cutoff: datetime) -> list[dict[str, Any]]:
    """The per-execution file snapshots older than the cutoff whose execution is not active (ADR 0015 §3).

    One directory per execution. ``executor.create_finding_checkpoint`` writes a full copy of the worktree's files
    into it, so it is the largest thing the program puts on disk, and an execution that reached a final state removes
    its own. What a crash or an older version left behind is swept here, once it is older than ``quarantine_days``:
    a ``QUARANTINED`` execution is a bundle the owner may still open, and an execution that is still running,
    verifying or waiting to start is never touched.
    """
    root = paths.checkpoints_dir(Path(home))
    if not root.is_dir():
        return []
    marks = ", ".join("?" for _ in ACTIVE_EXECUTION_STATUSES)
    with _read(db) as conn:
        active = {
            str(row["exec_id"])
            for row in conn.execute(
                f"SELECT exec_id FROM execution_runs WHERE status IN ({marks})", ACTIVE_EXECUTION_STATUSES
            ).fetchall()
        }
    candidates: list[dict[str, Any]] = []
    for entry in sorted(root.iterdir()):
        if _is_link(entry) or not entry.is_dir():
            continue
        if _contained(entry, root) is None or entry.name in active:
            continue
        try:
            modified = entry.stat().st_mtime
        except OSError:
            continue
        if modified >= cutoff.timestamp():
            continue
        candidates.append({"path": str(entry), "bytes": _size_of(entry), "exec_id": entry.name})
    return candidates


# --- test images -----------------------------------------------------------------------------------------------------

def _image_created(text: str) -> datetime | None:
    """The creation time ``docker image ls`` prints (``2024-01-02 15:04:05 -0800 PST``), as aware UTC.

    Docker prints the host's local time with a numeric offset, so the offset is parsed with the time and the result is
    converted to UTC: dropping it would make an image look older than it is west of UTC, and the pass would delete it
    before ``test_image_days`` elapsed. A value that cannot be read is ``None``, and an image whose age is unknown is
    never a candidate: the pass deletes only what it can date.
    """
    head = str(text or "").strip()[:25]
    try:
        return datetime.strptime(head, "%Y-%m-%d %H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        return None


def _list_test_images(runtime: Any, runner: Callable[..., Any] | None = None) -> list[dict[str, Any]]:
    """Every local image whose repository is ``agimaestro-test/...``, one entry per image id.

    One image id can carry several tags, and each tag is a reference an execution may have recorded, so every
    ``agimaestro-test/*`` reference of an id is kept: dropping all but the first would let a used tag look unused.
    """
    run = runner or ci_check.RUN
    try:
        completed = run(
            [
                *runtime.command,
                "image",
                "ls",
                "--format",
                "{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.CreatedAt}}",
            ],
            timeout=DOCKER_LIST_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if int(getattr(completed, "returncode", 1) or 0) != 0:
        return []
    images: dict[str, dict[str, Any]] = {}
    for line in str(getattr(completed, "stdout", "") or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        image_id, repository, tag, created = (part.strip() for part in parts[:4])
        if not image_id or not repository.startswith(TEST_IMAGE_PREFIX):
            continue
        reference = f"{repository}:{tag}"
        entry = images.get(image_id)
        if entry is None:
            images[image_id] = {
                "id": image_id,
                "repository": repository,
                "tag": tag,
                "reference": reference,
                "references": [reference],
                "created": created,
            }
            continue
        if reference not in entry["references"]:
            entry["references"].append(reference)
    return list(images.values())


def _images_used_since(db: Path | str, *, cutoff: datetime) -> set[str]:
    """The images the executions of the window recorded in ``tests_json`` or ``baseline_tests_json``.

    The container runner's result document carries ``image``, so this is where an execution records the test image it
    ran in. A repair execution records the baseline run in ``baseline_tests_json`` before ``tests_json`` exists, so
    both columns are read: reading one would make a recently used image look unused. A row whose JSON cannot be read
    is skipped: an unreadable record never makes an image look unused.
    """
    used: set[str] = set()
    stamp = _sql_stamp(cutoff)
    with _read(db) as conn:
        rows = conn.execute(
            """SELECT tests_json, baseline_tests_json FROM execution_runs
                WHERE (tests_json IS NOT NULL OR baseline_tests_json IS NOT NULL)
                  AND (datetime(started_at) >= datetime(?)
                       OR (finished_at IS NOT NULL AND datetime(finished_at) >= datetime(?)))""",
            (stamp, stamp),
        ).fetchall()
    for row in rows:
        for column in ("tests_json", "baseline_tests_json"):
            raw = row[column]
            if raw is None:
                continue
            try:
                document = json.loads(str(raw))
            except (TypeError, ValueError):
                continue
            if isinstance(document, Mapping) and document.get("image"):
                used.add(str(document["image"]))
    return used


def _remove_image(runtime: Any, image_id: str, runner: Callable[..., Any] | None = None) -> str | None:
    """Remove one image by id; ``None`` on success, else a short redacted reason. Never ``prune -a``."""
    run = runner or ci_check.RUN
    try:
        completed = run([*runtime.command, "image", "rm", image_id], timeout=DOCKER_REMOVE_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError) as exc:
        return redaction.sanitize_exception(exc)[:300]
    if int(getattr(completed, "returncode", 1) or 0) == 0:
        return None
    tail = " / ".join(
        (str(getattr(completed, "stderr", "") or "") + str(getattr(completed, "stdout", "") or ""))
        .strip()
        .splitlines()[-2:]
    )
    reason = f"docker image rm exited {completed.returncode}" + (f": {tail}" if tail else "")
    return redaction.redact_text(reason)[:300]


def _prune_test_images(
    db: Path | str,
    *,
    cutoff: datetime,
    dry_run: bool,
    runtime: Any = None,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Remove the ``agimaestro-test/*`` images older than the cutoff that no execution of the window used."""
    resolved = runtime if runtime is not None else ci_check.docker_runtime()
    if resolved is None:
        return {
            "count": 0,
            "bytes": 0,
            "items": [],
            "skipped": "no container runtime is reachable",
            "failed": [],
        }
    used = _images_used_since(db, cutoff=cutoff)
    items: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for image in _list_test_images(resolved, runner):
        created = _image_created(str(image.get("created") or ""))
        if created is None or created >= cutoff:
            continue
        references = [str(reference) for reference in image.get("references") or [image.get("reference") or ""]]
        if any(reference in used for reference in references):
            continue
        if dry_run:
            items.append({**image, "deleted": False})
            continue
        reason = _remove_image(resolved, str(image["id"]), runner)
        if reason is not None:
            failed.append({"image": image.get("reference"), "id": image.get("id"), "error": reason})
            continue
        items.append({**image, "deleted": True})
    return {"count": len(items), "bytes": 0, "items": items, "skipped": None, "failed": failed}


# --- the pass --------------------------------------------------------------------------------------------------------

def prune(
    db: Path | str,
    home: Path | str,
    *,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
    dry_run: bool = False,
    runtime: Any = None,
    runner: Callable[..., Any] | None = None,
    batch_size: int = BATCH_SIZE,
    skip_backups: bool = False,
) -> dict[str, Any]:
    """Apply the ``[retention]`` limits, or list what they would delete with ``dry_run`` (ADR 0015 §7).

    Returns one document with a block per category, each carrying its ``count``, its ``bytes`` and the ``items`` it
    deleted (or would delete), plus the totals and the WAL checkpoint's outcome. A category that cannot run (no
    container runtime for the test images) says so in its ``skipped`` field instead of failing the pass.

    ``config`` is the parsed ``config.toml``; when it is ``None`` the file is read here, and a file that cannot be read
    raises :class:`paths.ConfigError` before anything is deleted.

    ``skip_backups`` is the job's answer to a failed backup step: the ``backups`` category is then not applied at all,
    because a disk that could not hold a new backup must not lose an old one to the limit in the same run.
    """
    moment = _moment(now)
    settings = retention_settings(config)
    home_path = Path(home)
    db_path = Path(db)
    document: dict[str, Any] = {
        "dry_run": bool(dry_run),
        "at": jobs.stamp(moment),
        "settings": dict(settings),
        "categories": {},
    }
    document["categories"]["reports"] = _prune_paths(
        _report_candidates(db_path, home_path, keep=settings["reports_per_project"]),
        paths.reports_dir(home_path),
        dry_run=dry_run,
        # A run that started or was resumed while the pass was reading the database keeps its report.
        guard=lambda candidate: not _run_is_protected(db_path, str(candidate.get("run_id") or "")),
    )
    # The live event log is renamed aside first: otherwise every event of the installation keeps its `mtime` at today
    # and the `logs` category below can never age it out. A dry run renames nothing.
    document["events_log"] = (
        {"rotated": False, "reason": "dry run"}
        if dry_run
        else _rotate_events_log(home_path, moment=moment)
    )
    document["categories"]["logs"] = _prune_paths(
        _log_candidates(home_path, cutoff=_cutoff(moment, settings["log_days"])),
        paths.logs_dir(home_path),
        dry_run=dry_run,
    )
    document["categories"]["records"] = _prune_records(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["record_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["history"] = _prune_history(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["record_days"])),
        moment=_sql_stamp(moment),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["quota_samples"] = _prune_quota_samples(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["record_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["runtime_signatures"] = _prune_runtime_signatures(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["runtime_signature_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["runtime_watches"] = _prune_runtime_watches(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["runtime_signature_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["runtime_contexts"] = _prune_runtime_contexts(
        db_path,
        home_path,
        dry_run=dry_run,
        runtime=runtime,
        runner=runner,
        now=moment.timestamp(),
    )
    document["categories"]["sandbox_log_signatures"] = _prune_sandbox_signatures(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["runtime_signature_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["embedding_cache"] = _prune_embedding_cache(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["record_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["learning_rules"] = _prune_learning_rules(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["record_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["learning_tombstones"] = _prune_learning_tombstones(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["record_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["benchmark_measurements"] = _prune_benchmark_measurements(
        db_path,
        cutoff=_sql_stamp(_cutoff(moment, settings["record_days"])),
        dry_run=dry_run,
        batch_size=batch_size,
    )
    document["categories"]["screenshots"] = _prune_paths(
        _screenshot_candidates(home_path, cutoff=_cutoff(moment, settings["screenshot_days"])),
        paths.reports_dir(home_path),
        dry_run=dry_run,
    )
    if skip_backups:
        document["categories"]["backups"] = {
            "count": 0,
            "bytes": 0,
            "items": [],
            "skipped": "the backup step failed, so no backup was pruned in this run",
        }
    else:
        document["categories"]["backups"] = _prune_paths(
            _backup_candidates(home_path, keep=settings["backups"]),
            # Both kinds live under backups/: the candidates themselves name only the files the pass owns.
            paths.backups_dir(home_path),
            dry_run=dry_run,
        )
    document["categories"]["quarantine"] = _prune_paths(
        _quarantine_candidates(home_path, cutoff=_cutoff(moment, settings["quarantine_days"])),
        paths.quarantine_dir(home_path),
        dry_run=dry_run,
    )
    document["categories"]["checkpoints"] = _prune_paths(
        _checkpoint_candidates(db_path, home_path, cutoff=_cutoff(moment, settings["quarantine_days"])),
        paths.checkpoints_dir(home_path),
        dry_run=dry_run,
    )
    if not dry_run:
        # The shared container of the stale patches goes only once the pass left it empty.
        _remove_empty_stale_executions(home_path)
    document["categories"]["advisor_turns"] = _sweep_advisor_turns(
        db_path, home_path, moment=moment, dry_run=dry_run
    )
    document["categories"]["test_images"] = _prune_test_images(
        db_path,
        cutoff=_cutoff(moment, settings["test_image_days"]),
        dry_run=dry_run,
        runtime=runtime,
        runner=runner,
    )
    document["count"] = sum(int(block["count"]) for block in document["categories"].values())
    document["bytes"] = sum(int(block["bytes"]) for block in document["categories"].values())
    # The checkpoint is what gives the space back, and the Engine keeps writing whether or not a row was deleted.
    document["checkpoint"] = None if dry_run else wal_checkpoint(db_path)
    return document


# --- the tools check -------------------------------------------------------------------------------------------------

def _ensure_marker_table(conn: sqlite3.Connection) -> None:
    """The small table that remembers an image was seen present again (created on first use, like a policy table)."""
    conn.execute(
        f"""CREATE TABLE IF NOT EXISTS {MARKER_TABLE} (
                marker_key TEXT PRIMARY KEY,
                marker_value TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"""
    )


def _mark_image_present(db: Path | str, image: str, moment: datetime) -> None:
    """Remember that a pinned image was seen present, so the next missing report is a new one; never raises."""
    try:
        with _write(db) as conn:
            _ensure_marker_table(conn)
            conn.execute(
                f"""INSERT INTO {MARKER_TABLE}(marker_key, marker_value, updated_at) VALUES(?, 'present', ?)
                    ON CONFLICT(marker_key) DO UPDATE SET marker_value='present', updated_at=excluded.updated_at""",
                (f"{TOOL_IMAGE_PRESENT_MARKER}:{image}", _sql_stamp(moment)),
            )
    except (sqlite3.Error, OSError):
        return


def _image_missing_is_open(db: Path | str, image: str) -> bool:
    """Whether an earlier ``TOOL_IMAGE_MISSING`` row for this image has no later "seen present" record.

    The outbox is the record of what the user was told, and the marker table is the record of the image coming back.
    A missing row newer than the last "present" marker means the user already knows: the daily job stays quiet until
    the image is seen present again. A database that cannot be read answers ``False``, so the check reports rather
    than staying silent.
    """
    try:
        with _read(db) as conn:
            rows = conn.execute(
                "SELECT payload, created_at FROM notification_outbox "
                "WHERE event=? AND project_key=? ORDER BY notification_id DESC LIMIT ?",
                (notifications.TOOL_IMAGE_MISSING, ENGINE_PROJECT_KEY, OUTBOX_SCAN_LIMIT),
            ).fetchall()
            try:
                marker = conn.execute(
                    f"SELECT updated_at FROM {MARKER_TABLE} WHERE marker_key=?",
                    (f"{TOOL_IMAGE_PRESENT_MARKER}:{image}",),
                ).fetchone()
            except sqlite3.OperationalError:
                # The table is created the first time an image is seen present: no table means no such record.
                marker = None
    except (sqlite3.Error, OSError):
        return False
    reported: str | None = None
    for row in rows:
        try:
            payload = json.loads(str(row["payload"]))
        except (TypeError, ValueError):
            continue
        if not isinstance(payload, Mapping):
            continue
        ids = payload.get("ids")
        if not isinstance(ids, Mapping) or str(ids.get("image") or "") != image:
            continue
        reported = str(row["created_at"])
        break
    if reported is None:
        return False
    if marker is None:
        return True
    return str(marker["updated_at"]) < reported


def _runtime_context_declared(db: Path | str) -> bool:
    """Whether an enabled project declared a runtime context (a row in ``runtime_contexts``, ADR 0017 §1).

    A database that cannot be read answers ``False``: the readiness probe is then not reported as missing, which is
    the quiet answer, never a notification about an image nothing uses.
    """
    try:
        with _read(db) as conn:
            row = conn.execute(
                """SELECT 1 FROM runtime_contexts c
                       JOIN projects p ON p.project_key = c.project_key
                   WHERE p.enabled = 1 LIMIT 1"""
            ).fetchone()
    except (sqlite3.Error, OSError):
        return False
    return row is not None


def tools_check(
    db: Path | str,
    *,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
    status: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Fire ``TOOL_IMAGE_MISSING`` once per missing pinned image, and never pull (ADR 0015 §6, §7).

    ``status`` is ``tool_runner.tools_status()`` when the caller already has it; the default runs it, which probes the
    container runtime and every pinned image and downloads nothing. Without a runtime, or with the tools disabled,
    nothing can be said about an image, so the check is skipped rather than reporting every image as missing.

    A probe that fails is a structured ``ERROR`` result, never an exception: the ``maintenance`` job still runs the
    OSV refresh and records ``MAINTENANCE_DONE``. An image that already has a ``TOOL_IMAGE_MISSING`` row with no later
    "seen present" record is not reported again, so a daily job does not repeat itself every day. The readiness probe
    (``http-probe``) is reported only when an enabled project declared a runtime context (ADR 0017 §1).
    """
    moment = _moment(now)
    settings = maintenance_settings(config)
    if not settings["tools_check"]:
        return {"status": "SKIPPED", "reason": "[maintenance] tools_check is off", "missing": [], "notified": 0}
    if status is None:
        # The default probe: a disabled tool set says nothing about an image, and the probe costs a CLI start.
        if tool_runner.tools_disabled():
            return {"status": "SKIPPED", "reason": "the tools are disabled", "missing": [], "notified": 0}
        try:
            report: Mapping[str, Any] = tool_runner.tools_status()
        except Exception as exc:  # noqa: BLE001 - a probe that fails is a note, never a failed job
            return {
                "status": "ERROR",
                "reason": redaction.sanitize_exception(exc)[:300],
                "missing": [],
                "notified": 0,
            }
    else:
        report = status
    runtime = report.get("runtime") if isinstance(report, Mapping) else None
    if not isinstance(runtime, Mapping) or not runtime.get("available"):
        return {"status": "SKIPPED", "reason": "no container runtime is reachable", "missing": [], "notified": 0}
    # The readiness probe is needed only by a project that declared a runtime context (ADR 0017 §1): without one it is
    # not listed as missing, so a plain installation is never told to download an image nothing uses.
    context_declared = _runtime_context_declared(db)
    missing: dict[str, list[str]] = {}
    for tool in report.get("tools") or []:
        if not isinstance(tool, Mapping):
            continue
        name = str(tool.get("name") or "").strip()
        if name in RUNTIME_CONTEXT_TOOLS and not context_declared:
            continue
        image = str(tool.get("image") or "").strip()
        if not image:
            continue
        if tool.get("image_present") is True:
            # The image is back: the next time it goes missing is a new notification.
            _mark_image_present(db, image, moment)
            continue
        if tool.get("image_present") is not False:
            continue
        missing.setdefault(image, []).append(name or "tool")
    images = sorted(missing)
    notified = 0
    for image in images:
        if _image_missing_is_open(db, image):
            continue
        names = sorted(missing[image])
        document = notifications.notify(
            db,
            event=notifications.TOOL_IMAGE_MISSING,
            project_key=ENGINE_PROJECT_KEY,
            severity=notifications.WARNING,
            title=f"The pinned image for {', '.join(names)} is missing",
            ids={"image": image},
            link=None,
            config=config,
            now=moment,
        )
        if document is not None and not document.get("deduplicated"):
            notified += 1
    # A pinned asset is reported the same way, under its own key: an image that is present but whose axe-core file or
    # wheel is missing or changed makes UI-RUNTIME unavailable just as surely (ADR 0017 §2).
    assets: list[str] = []
    for tool in report.get("tools") or []:
        if not isinstance(tool, Mapping):
            continue
        name = str(tool.get("name") or "").strip()
        if name in RUNTIME_CONTEXT_TOOLS and not context_declared:
            continue
        if tool.get("image_present") is not True:
            continue
        for asset in tool.get("assets") or []:
            if not isinstance(asset, Mapping):
                continue
            key = f"asset:{asset.get('name')}-{asset.get('version')}"
            if asset.get("present") is True:
                # The file is back, exactly as an image that came back: the next time it goes missing is a new
                # notification. Without this marker the outbox row of the earlier loss would suppress it for
                # `record_days` (ADR 0017 §2).
                _mark_image_present(db, key, moment)
                continue
            assets.append(key)
            if _image_missing_is_open(db, key):
                continue
            document = notifications.notify(
                db,
                event=notifications.TOOL_IMAGE_MISSING,
                project_key=ENGINE_PROJECT_KEY,
                severity=notifications.WARNING,
                title=(
                    f"The pinned asset {asset.get('name')} {asset.get('version')} for {name} is missing"
                ),
                ids={"image": key},
                link=None,
                config=config,
                now=moment,
            )
            if document is not None and not document.get("deduplicated"):
                notified += 1
    return {
        "status": "CHECKED",
        "missing": images,
        "missing_assets": sorted(assets),
        "notified": notified,
    }


# --- the OSV refresh -------------------------------------------------------------------------------------------------

def ecosystems_in_use(db: Path | str) -> list[str]:
    """The OSV ecosystems the enabled projects' lockfiles need, sorted.

    Only the ecosystems a lockfile names are refreshed: osv-scanner's database is downloaded per ecosystem, and a
    repository with no lockfile has nothing to scan (``tool_runner.lockfile_ecosystems``). A disabled project is not
    audited, so its databases are not downloaded; a project with no repository path has nothing to scan, and
    ``Path("")`` would otherwise name the process's working directory.
    """
    found: set[str] = set()
    with _read(db) as conn:
        rows = conn.execute(
            "SELECT repo_path FROM projects WHERE enabled = 1 ORDER BY project_key ASC"
        ).fetchall()
    for row in rows:
        raw = str(row["repo_path"] or "").strip()
        if not raw:
            continue
        repo = Path(raw)
        if not repo.is_dir():
            continue
        try:
            found.update(tool_runner.lockfile_ecosystems(repo))
        except OSError:
            continue
    return sorted(found)


def _database_is_fresh(path: Path, moment: datetime) -> bool:
    """Whether a cached OSV database can be used as it is: a valid zip younger than a day."""
    try:
        age = moment.timestamp() - path.stat().st_mtime
    except OSError:
        return False
    return age < tool_runner.OSV_DB_MAX_AGE_SECONDS and tool_runner.is_valid_database(path)


def osv_refresh(
    db: Path | str,
    *,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
    ensure: Callable[[str], tuple[Path | None, str | None]] | None = None,
) -> dict[str, Any]:
    """Refresh the stale OSV databases of the ecosystems in use; a failure is reported, never raised.

    ``ensure`` is ``tool_runner.ensure_osv_database`` by default: the existing download path, which checks the age and
    the validity again under the ecosystem's lock and keeps a valid older zip when a refresh fails. The cache is
    ``<data directory>/cache/osv``, which is the ``AGI_MAESTRO_HOME`` the Engine gives the job's child.
    """
    moment = _moment(now)
    settings = maintenance_settings(config)
    if not settings["osv_refresh"]:
        return {
            "status": "SKIPPED",
            "reason": "[maintenance] osv_refresh is off",
            "ecosystems": [],
            "refreshed": [],
            "failed": [],
            "fresh": [],
        }
    ecosystems = ecosystems_in_use(db)
    refresh = ensure or tool_runner.ensure_osv_database
    refreshed: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    fresh: list[str] = []
    for ecosystem in ecosystems:
        if _database_is_fresh(tool_runner.osv_database_path(ecosystem), moment):
            fresh.append(ecosystem)
            continue
        try:
            target, failure = refresh(ecosystem)
        except Exception as exc:  # noqa: BLE001 - a refresh that fails is a note, never a failed job
            failed.append({"ecosystem": ecosystem, "error": redaction.sanitize_exception(exc)[:300]})
            continue
        if target is None:
            failed.append(
                {"ecosystem": ecosystem, "error": str(failure or "the database could not be downloaded")[:300]}
            )
            continue
        if failure:
            # The download failed and a valid older zip was kept: the refresh did not happen, so it is a failure,
            # and the zip the scan will use is named.
            failed.append(
                {
                    "ecosystem": ecosystem,
                    "error": str(failure)[:300],
                    "fallback_path": str(target),
                }
            )
            continue
        refreshed.append({"ecosystem": ecosystem, "path": str(target)})
    if failed and not refreshed:
        status = "FAILED"
    elif refreshed:
        status = "REFRESHED"
    else:
        status = "CURRENT"
    return {
        "status": status,
        "ecosystems": ecosystems,
        "refreshed": refreshed,
        "failed": failed,
        "fresh": fresh,
    }


# --- the kind --------------------------------------------------------------------------------------------------------

def _record_done(ctx: kinds.JobContext, details: Mapping[str, Any]) -> None:
    """Record the one ``MAINTENANCE_DONE`` event of the pass; a database that cannot be written never fails it."""
    try:
        with connect(Path(ctx.db_path)) as conn:
            record_event(
                conn,
                MAINTENANCE_DONE,
                details=dict(details),
                jsonl_path=paths.events_log(Path(ctx.app_home)),
                app_home=Path(ctx.app_home),
            )
            conn.commit()
    except (sqlite3.Error, OSError):
        return


def maintenance_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Run ``backup``, ``prune``, ``tools_check`` and ``osv_refresh`` in order, one step each (ADR 0015 §7, §4).

    The backup comes first because the pass is what deletes data: with a verified backup younger than 20 hours it is
    skipped, and a failed one is reported in the result and keeps the ``backups`` limit out of this run.

    The configuration is read here, not defaulted: a ``config.toml`` that cannot be read fails the job with the reason
    and no retry, because the built-in limits are shorter than the ones the user may have configured, and applying
    them would delete data the user meant to keep.
    """
    try:
        config = paths.load_config()
    except paths.ConfigError as exc:
        return kinds.failed(str(exc), retry=False)
    moment = jobs.utcnow()
    try:
        retention_settings(config)
        maintenance_settings(config)
    except ValueError as exc:
        # A limit that is not a positive integer is the user's to fix: the job ends, and the next run tries again.
        return kinds.failed(str(exc), retry=False)
    ctx.set_step("backup")
    backup = ensure_database_backup(ctx.db_path, ctx.app_home, moment=moment)
    ctx.set_step("prune")
    pruned = prune(
        ctx.db_path,
        ctx.app_home,
        now=moment,
        config=config,
        dry_run=False,
        # A backup step that failed keeps every backup the limit would have removed: the restore point stays.
        skip_backups=backup["status"] == "FAILED",
    )
    ctx.set_step("tools")
    tools = tools_check(ctx.db_path, now=moment, config=config)
    ctx.set_step("osv")
    osv = osv_refresh(ctx.db_path, now=moment, config=config)
    counts = {
        "deleted": int(pruned["count"]),
        "bytes": int(pruned["bytes"]),
        "categories": {name: int(block["count"]) for name, block in pruned["categories"].items()},
        "backup": str(backup["status"]),
        "missing_images": len(tools.get("missing") or []),
        "osv_refreshed": len(osv.get("refreshed") or []),
        "osv_failed": len(osv.get("failed") or []),
    }
    _record_done(ctx, counts)
    return kinds.succeeded({"counts": counts, "backup": backup, "prune": pruned, "tools": tools, "osv": osv})


def register_maintenance_kind() -> kinds.Handler:
    """Register the ``maintenance`` kind; a second call replaces the same handler."""
    return kinds.register(MAINTENANCE_KIND, maintenance_handler)


register_maintenance_kind()
