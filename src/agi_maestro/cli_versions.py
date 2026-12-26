"""Noticing that an agent CLI updated itself (ADR 0016 §2).

The agent CLIs (agy, vibe, codex, claude, ollama) update themselves outside AGI Maestro. agy went from 1.5.30 to
1.6.1 between 2026-12-14 and 2026-12-21 and changed its conversation records; every agy model then failed identity
attestation, and nobody was told until the owner's manual test. The discovery snapshot already records each backend's
version (``discovery_backends.version``), but discovery runs only on the weekly ``model_sync``, on ``agents
--refresh`` and on ``setup``, and nothing compared versions.

- **Cheap.** :func:`read_versions` asks each installed backend for its version only (``Backend.read_version``:
  ``--version``, no login check, no model call, no quota), each in a worker thread with a deadline, so a CLI that
  hangs is abandoned instead of blocking the caller.
- **Compared with what was last seen.** :func:`check_versions` compares what it read with the ``cli_updates`` row of
  each backend (migration 50), and with the latest discovery snapshot's version the first time. A change stores a new
  snapshot from the latest one's own facts (``discovery.refresh_versions``, no quota), writes the Engine log event
  ``CLI_UPDATED`` (backend, old, new), records the update — which is what the ``cli_updated`` alert reads — and
  enqueues the ``model_check`` job that re-probes the routing table's models of that backend. The job's dedupe key
  carries the backend and the new version, so one update gives one check.
- **One at a time, at most every six hours.** :class:`VersionChecker` is the Engine's own, like
  ``quota_refresh.QuotaRefresher``: it starts a check only when the interval has passed and none is running, so the
  2 s loop never waits for a CLI and two checks never overlap.

The same six-hourly pass reads each installed backend's model list (``model_watch``: ``Backend.list_models``, no model
call, no quota) and notices a model that was added or removed since the latest discovery snapshot: the owner removed
``qwen4-35b-a3b-uncensored-iq3_s`` from ollama and added ``muse-glimmer-1.5-30b-uncensored:iq2-xxs-rl`` on 2026-12-21,
and ``agimaestro agents`` still listed the old model as ACTIVE. A difference stores a fresh snapshot from the latest
one's own facts, logs ``MODELS_CHANGED``, records the change (which is what the ``models_changed`` alert reads) and,
when a removed model is in the ACTIVE routing table, activates a new table without it (or leaves the proposal waiting
for the owner when auto-approval is off). Nothing here decides anything about a model's quality: a version and a model
list are facts, and the check of part 2 is what says whether the models still work.
"""

from __future__ import annotations

import copy
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import paths, redaction
from agi_maestro.db import connect

# How often the Engine checks the installed backends' versions. A CLI updates itself at most a few times a month, and
# the check is one `--version` per backend, so six hours is often enough to notice an update the same day without a
# CLI running on every loop tick.
VERSION_CHECK_SECONDS = 6 * 3600
# The deadline of one backend's version read: `--version` answers in well under a second, and a CLI that hangs is
# abandoned instead of holding the check.
VERSION_CHECK_TIMEOUT_SECONDS = 30.0
# How long the Engine waits for a running check when it stops. The thread is a daemon, so a CLI that outlives this
# never keeps the process alive.
JOIN_TIMEOUT_SECONDS = 5.0
# How long an update is news: the `cli_updated` alert and the "updated from" of the agents document both read it.
CLI_UPDATED_DAYS = 7

# The reason a check read nothing: the latest discovery snapshot names no installed backend, so there is no CLI to
# ask. It is a fact, not a failure.
NO_INSTALLED_BACKEND = "no installed backend in the latest discovery snapshot"

# The check statuses the `model_check` job records on the row, so the alert can say what the models did.
CHECK_PASSED = "PASSED"
CHECK_FAILED = "FAILED"
CHECK_NEEDS_ATTENTION = "NEEDS_ATTENTION"
CHECK_SKIPPED = "SKIPPED"
CHECK_NO_TABLE = "NO_TABLE"
CHECK_NO_MODELS = "NO_MODELS"

# The Engine event and the record of a machine whose set of agent CLIs moved (ADR 0016 §2, ADR 0024 §1): a CLI
# installed, uninstalled, logged in or out, or moved to another plan. The record lives in ``maintenance_markers``
# (its own small key/value table, so no migration) and the `backends_changed` alert shows it for this many days.
BACKENDS_CHANGED_EVENT = "BACKENDS_CHANGED"
BACKENDS_CHANGED_MARKER = "backends-changed"
BACKENDS_CHANGED_DAYS = 7

# What the backend set check answered.
BACKENDS_UNCHANGED = "UNCHANGED"      # the snapshot still describes this machine
BACKENDS_COLLECTED = "COLLECTED"      # a full discovery ran and its facts are in the latest snapshot
BACKENDS_NO_SNAPSHOT = "NO_SNAPSHOT"  # nothing to compare with: `agimaestro agents` has never run
BACKENDS_UNKNOWN = "UNKNOWN"          # this pass cannot look at the machine (no backend could be built)


# --- reading the versions --------------------------------------------------------------------------------------------

def read_versions(
    db_path: Path | str | None,
    *,
    config: Mapping[str, Any] | None = None,
    backends: Sequence[Any] | None = None,
    timeout_seconds: float = VERSION_CHECK_TIMEOUT_SECONDS,
    now: Any = None,
) -> dict[str, Any]:
    """Read the version of every installed backend, each in a worker thread with a deadline.

    ``backends`` is the list to read; when it is ``None`` the installed backends of the latest discovery snapshot are
    built from ``config`` (``backends.registry.backend_by_name``). ``now`` is the clock the answer is dated with, so a
    test never depends on the day it runs. The answer is::

        {"at": iso, "versions": {backend: version}, "backends": [{"backend", "version", "error"}],
         "errors": [text], "reason": None | NO_INSTALLED_BACKEND}

    A backend whose reader raises or times out is named in ``errors`` and contributes no version, and so does one
    that answered no version at all: a version that could not be read is not a change. Nothing here raises.
    """
    moment = _moment(now)
    document: dict[str, Any] = {
        "at": moment.isoformat(),
        "versions": {},
        "backends": [],
        "errors": [],
        "reason": None,
    }
    chosen = list(backends) if backends is not None else _installed_backends(db_path, config)
    if not chosen:
        document["reason"] = NO_INSTALLED_BACKEND
        return document
    deadline = time.monotonic() + max(0.0, float(timeout_seconds)) * max(1, len(chosen))
    executor = ThreadPoolExecutor(max_workers=max(1, len(chosen)), thread_name_prefix="agi-maestro-version")
    try:
        futures = [(executor.submit(_read, backend), backend) for backend in chosen]
        for future, backend in futures:
            name = str(getattr(backend, "name", "") or "unknown")
            # Each backend gets its own deadline: the reads start together, so a CLI that hangs costs its own timeout
            # and never the whole check.
            remaining = min(max(0.0, float(timeout_seconds)), max(0.0, deadline - time.monotonic()))
            try:
                version = future.result(timeout=remaining)
            except FutureTimeout:
                note = f"timed out after {float(timeout_seconds):g} s"
                document["errors"].append(f"{name}: {note}")
                document["backends"].append({"backend": name, "version": None, "error": note})
                continue
            except Exception as exc:  # noqa: BLE001 - a reader that fails names no version
                note = redaction.sanitize_exception(exc)
                document["errors"].append(f"{name}: {note}")
                document["backends"].append({"backend": name, "version": None, "error": note})
                continue
            if version:
                document["versions"][name] = version
            document["backends"].append({"backend": name, "version": version, "error": None})
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return document


def _installed_backends(db_path: Path | str | None, config: Mapping[str, Any] | None) -> list[Any]:
    """The backend objects of the installed backends the latest snapshot names, skipping the ones that fail to build."""
    from agi_maestro.backends.registry import backend_by_name
    from agi_maestro.quota_refresh import installed_backend_names

    built: list[Any] = []
    for name in installed_backend_names(db_path):
        try:
            backend = backend_by_name(name, config)
        except Exception:  # noqa: BLE001 - a backend that cannot be built is one this pass cannot read
            backend = None
        if backend is not None:
            built.append(backend)
    return built


def _read(backend: Any) -> str | None:
    """One backend's version, read the way discovery reads it. Runs in a worker thread; an exception is the caller's."""
    reader = getattr(backend, "read_version", None)
    version = reader() if callable(reader) else backend.discover().version
    text = str(version or "").strip()
    return text or None


# --- the machine's backends ------------------------------------------------------------------------------------------

def machine_executables(config: Mapping[str, Any] | None = None) -> dict[str, str] | None:
    """The executable every known agent CLI has on this computer, keyed by backend (absent when it is not installed).

    A filesystem lookup per backend and nothing else: no CLI runs, no quota is read and no model is asked
    (``Backend.advisor_executable`` is each backend's own locator, ``agy`` advertised in ``LOCALAPPDATA`` included).
    ``None`` when this pass cannot look at the machine at all — while the tests run the registry builds no backend —
    because "no backend on this computer" and "this pass cannot see it" are different answers and only the first one
    may empty a snapshot.
    """
    from agi_maestro.backends.registry import default_backends

    try:
        built = default_backends(config)
    except Exception:  # noqa: BLE001 - a machine this pass cannot describe answers nothing
        return None
    if not built:
        return None
    found: dict[str, str] = {}
    for backend in built:
        name = str(getattr(backend, "name", "") or "").strip().lower()
        if not name:
            continue
        try:
            executable = backend.advisor_executable()
        except Exception:  # noqa: BLE001 - a locator that fails is a CLI this pass cannot see
            executable = None
        if executable is not None:
            found[name] = str(executable)
    return found


def check_backends(
    db_path: Path | str | None,
    *,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
    log: Callable[..., None] | None = None,
    snapshot: Any = None,
    executables: Mapping[str, str] | None = None,
    collect: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Notice that this computer's set of agent CLIs moved, and collect again when it did (ADR 0016 §2, ADR 0024 §1).

    The six-hourly pass reads the installed backends of the latest snapshot, so a CLI installed after that snapshot
    was taken was never asked and one uninstalled long ago still looked installed: both stayed unnoticed until the
    weekly sync, and — once a metadata-only refresh had stamped ``taken_at`` to now — until a week passed
    (``discovery.is_stale`` reads ``collected_at`` now).

    So the pass looks at the machine itself (:func:`machine_executables`: a filesystem lookup per backend) and runs the
    normal full collection (:func:`agi_maestro.discovery.take_snapshot`, free and with its own deadline) when the set
    of executables differs from the snapshot's, or when the facts in the snapshot are older than
    ``[discovery] max_age_hours``. What the collection found is compared with the snapshot it replaced: which backend
    appeared, which executable is gone, and — for the backends that answered — a changed login state or plan. That is
    the Engine event ``BACKENDS_CHANGED``, the record the ``backends_changed`` alert reads
    (:func:`recent_backends_change`) and the state the review trigger reads: the collected snapshot is where a new
    model appears, so ``model_review.due`` asks for the review the way it does for any other new model.

    A CLI that fails to answer once is not a removal: removed means its executable is gone, which is why the
    executable lookup and not a version read decides. ``executables`` and ``collect`` are the seams a test uses, and
    nothing here raises: a check that cannot be made is named in the answer's ``errors``.
    """
    moment = _moment(now)
    document: dict[str, Any] = {
        "at": moment.isoformat(),
        "status": BACKENDS_UNCHANGED,
        "reason": None,
        "appeared": [],
        "disappeared": [],
        "login_changed": [],
        "plan_changed": [],
        "stale": False,
        "collected": False,
        "snapshot_taken_at": None,
        "errors": [],
    }
    if db_path is None:
        document["status"] = BACKENDS_NO_SNAPSHOT
        document["reason"] = "no database to read the discovery snapshot from"
        return document
    db = Path(db_path)
    try:
        from agi_maestro import discovery

        latest = snapshot if snapshot is not None else discovery.latest_snapshot(db)
    except Exception as exc:  # noqa: BLE001 - a snapshot that cannot be read is no comparison
        document["errors"].append(f"discovery snapshot: {redaction.sanitize_exception(exc)}")
        return document
    if latest is None:
        document["status"] = BACKENDS_NO_SNAPSHOT
        document["reason"] = "no discovery snapshot to compare the installed CLIs with"
        return document
    document["snapshot_taken_at"] = str(getattr(latest, "taken_at", "") or "") or None
    try:
        found = dict(executables) if executables is not None else machine_executables(config)
    except Exception as exc:  # noqa: BLE001 - a machine this pass cannot look at changes nothing
        document["errors"].append(f"installed CLIs: {redaction.sanitize_exception(exc)}")
        found = None
    if found is None:
        document["status"] = BACKENDS_UNKNOWN
        document["reason"] = "this pass cannot look at the installed CLIs"
        return document
    recorded = {str(entry.backend).strip().lower(): entry for entry in getattr(latest, "discoveries", ()) or ()}
    appeared = sorted(name for name in found if not bool(getattr(recorded.get(name), "installed", False)))
    # Removed means the executable is gone. A backend whose discovery failed is still installed here, so a CLI that
    # did not answer once is never read as a removal.
    disappeared = sorted(name for name, entry in recorded.items() if bool(getattr(entry, "installed", False))
                         and name not in found)
    stale = discovery.is_stale(latest, _max_age(config), now=moment)
    document["stale"] = stale
    if not (appeared or disappeared or stale):
        return document
    collect_one = collect or discovery.take_snapshot
    try:
        fresh = collect_one(db, config=config)
    except Exception as exc:  # noqa: BLE001 - a collection that fails leaves the snapshot it had
        document["errors"].append(f"discovery: {redaction.sanitize_exception(exc)}")
        return document
    if fresh is None:
        document["errors"].append("discovery: the collection reported no snapshot")
        return document
    document["collected"] = True
    document["status"] = BACKENDS_COLLECTED
    document["snapshot_taken_at"] = str(getattr(fresh, "taken_at", "") or "") or None
    after = {str(entry.backend).strip().lower(): entry for entry in getattr(fresh, "discoveries", ()) or ()}
    document["appeared"] = sorted(name for name, entry in after.items()
                                  if bool(getattr(entry, "installed", False))
                                  and not bool(getattr(recorded.get(name), "installed", False)))
    document["disappeared"] = sorted(name for name, entry in recorded.items()
                                     if bool(getattr(entry, "installed", False))
                                     and not bool(getattr(after.get(name), "installed", False)))
    for name, entry in sorted(after.items()):
        before = recorded.get(name)
        if before is None or not bool(getattr(entry, "installed", False)):
            continue
        # A backend that cannot report a login state or a plan answers ``None``: unknown is not a change, and a
        # backend that started answering one is not a logout either.
        known_login = before.logged_in is not None and entry.logged_in is not None
        if known_login and before.logged_in != entry.logged_in:
            document["login_changed"].append({"backend": name, "before": before.logged_in,
                                              "after": entry.logged_in})
        before_plan = str(before.plan or "").strip() or None
        after_plan = str(entry.plan or "").strip() or None
        if before_plan is not None and after_plan is not None and before_plan != after_plan:
            document["plan_changed"].append({"backend": name, "before": before_plan, "after": after_plan})
    if not (document["appeared"] or document["disappeared"] or document["login_changed"]
            or document["plan_changed"]):
        # The facts were stale, and the collection found the same machine: a new snapshot, no news.
        return document
    _write(log, BACKENDS_CHANGED_EVENT, appeared=list(document["appeared"]),
           disappeared=list(document["disappeared"]), login_changed=list(document["login_changed"]),
           plan_changed=list(document["plan_changed"]))
    try:
        record_backends_change(db, document, now=moment)
    except Exception as exc:  # noqa: BLE001 - the record is the alert's source; the check never fails on it
        document["errors"].append(f"backends change record: {redaction.sanitize_exception(exc)}")
    return document


def _max_age(config: Mapping[str, Any] | None) -> timedelta:
    """``[discovery] max_age_hours`` as a timedelta; the built-in default when the table cannot be read here."""
    from agi_maestro import discovery

    try:
        return timedelta(hours=discovery.DiscoverySettings.from_config(
            config if config is not None else paths.load_config()).max_age_hours)
    except Exception:  # noqa: BLE001 - a malformed [discovery] table is the preflight's warning, not this check's
        return discovery.MAX_SNAPSHOT_AGE


def record_backends_change(db_path: Path | str, change: Mapping[str, Any], *, now: Any = None) -> None:
    """Remember the newest change of this machine's CLIs, so the ``backends_changed`` alert can report it.

    One row in ``maintenance_markers`` — the program's own small key/value table, so no migration — whose value is the
    change as JSON and whose ``updated_at`` is the moment it was noticed. The alert shows the newest one for
    :data:`BACKENDS_CHANGED_DAYS` days and then stops on its own, exactly as ``cli_updated`` and ``models_changed`` do
    with their own records.
    """
    moment = _moment(now)
    payload = {
        "at": moment.isoformat(),
        "appeared": [str(name) for name in change.get("appeared") or ()],
        "disappeared": [str(name) for name in change.get("disappeared") or ()],
        "login_changed": [dict(item) for item in change.get("login_changed") or ()],
        "plan_changed": [dict(item) for item in change.get("plan_changed") or ()],
    }
    with connect(Path(db_path)) as conn:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS maintenance_markers (
                   marker_key TEXT PRIMARY KEY,
                   marker_value TEXT NOT NULL,
                   updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"""
        )
        conn.execute(
            """INSERT INTO maintenance_markers(marker_key, marker_value, updated_at) VALUES(?, ?, ?)
               ON CONFLICT(marker_key) DO UPDATE SET marker_value=excluded.marker_value,
                   updated_at=excluded.updated_at""",
            (BACKENDS_CHANGED_MARKER, json.dumps(payload, ensure_ascii=False),
             moment.astimezone(timezone.utc).isoformat()),
        )
        conn.commit()


def recent_backends_change(
    db_path: Path | str | None, *, now: Any = None, days: int = BACKENDS_CHANGED_DAYS
) -> dict[str, Any] | None:
    """The newest change of this machine's CLIs noticed in the last ``days``, or ``None``: what the alert reports."""
    if db_path is None or not Path(db_path).is_file():
        return None
    moment = _moment(now)
    try:
        with connect(Path(db_path)) as conn:
            row = conn.execute(
                "SELECT marker_value, updated_at FROM maintenance_markers WHERE marker_key=?",
                (BACKENDS_CHANGED_MARKER,),
            ).fetchone()
    except Exception:  # noqa: BLE001 - a database without the table has no news
        return None
    if row is None:
        return None
    noticed = _parse(row["updated_at"])
    if noticed is None or (moment - noticed) > timedelta(days=max(0, int(days))):
        return None
    try:
        payload = json.loads(str(row["marker_value"] or "{}"))
    except ValueError:
        return None
    if not isinstance(payload, Mapping):
        return None
    change = dict(payload)
    change["noticed_at"] = row["updated_at"]
    return change


# --- comparing and acting --------------------------------------------------------------------------------------------

def check_versions(
    db_path: Path | str | None,
    *,
    config: Mapping[str, Any] | None = None,
    backends: Sequence[Any] | None = None,
    timeout_seconds: float = VERSION_CHECK_TIMEOUT_SECONDS,
    now: Any = None,
    log: Callable[..., None] | None = None,
    enqueue: Callable[..., Mapping[str, Any]] | None = None,
    enqueue_review: Callable[..., Mapping[str, Any]] | None = None,
    executables: Mapping[str, str] | None = None,
    collect_backends: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Read the versions, compare them with what was last seen, and act on a change.

    A change stores a new discovery snapshot with the updated version (``discovery.refresh_versions``: the latest
    snapshot's own facts, so no CLI runs and no quota is spent), writes the Engine log event ``CLI_UPDATED`` with the
    backend and both versions, records the update on the backend's ``cli_updates`` row (what the ``cli_updated`` alert
    reads) and enqueues the ``model_check`` job for that backend and version. The same pass reads each installed
    backend's model list with the existing ``Backend.list_models`` and hands it to ``model_watch``, which notices a
    model that was added or removed since the latest snapshot (a fresh snapshot from the latest one's facts, the
    ``MODELS_CHANGED`` event, the ``models_changed`` alert's record and, for a removed model the ACTIVE table names, a
    new table). The answer is::

        {"at": iso, "versions": {backend: version}, "changed": [{"backend", "old", "new", "job_id"}],
         "models": {"backends": {backend: {"added", "removed", "action", "table_version_id"}}, "changed": [...]}
         | None, "backends": check_backends' answer | None, "errors": [text],
         "reason": None | NO_INSTALLED_BACKEND}

    The machine's own set of agent CLIs comes first (``check_backends``): a CLI installed, uninstalled, logged
    in or out, or moved to another plan since the snapshot was taken is a full collection and the
    ``BACKENDS_CHANGED`` event, and the snapshot it stores is where the review trigger sees the model a CLI
    brought. A CLI that answers nothing once is not a removal: only a missing executable is.

    ``log`` is the Engine log's ``write`` method and ``enqueue`` the job enqueue (both injectable, so a test drives the
    whole thing with fakes). Nothing here raises: a check that cannot be made never stops the Engine.
    """
    moment = _moment(now)
    document: dict[str, Any] = {
        "at": moment.isoformat(),
        "versions": {},
        "changed": [],
        "models": None,
        "backends": None,
        "errors": [],
        "reason": None,
    }
    # The machine's own set of CLIs first (ADR 0024 §1): a CLI installed or uninstalled since the snapshot was
    # taken is a full collection, free and with its own deadline, so the version reads below ask the CLIs this
    # computer has now. A collection that fails is named in ``errors`` and never stops the check.
    backend_set = check_backends(db_path, config=config, now=moment, log=log, executables=executables,
                                 collect=collect_backends)
    document["backends"] = dict(backend_set)
    document["errors"].extend(str(note) for note in backend_set.get("errors") or ())
    read = read_versions(db_path, config=config, backends=backends, timeout_seconds=timeout_seconds, now=moment)
    document["versions"] = dict(read.get("versions") or {})
    # Added to, never replaced: a collection that failed is an error the caller has to see as well (and the
    # `CLI_VERSIONS_CHECKED` event reads this list).
    document["errors"].extend(str(note) for note in read.get("errors") or ())
    if read.get("reason"):
        document["reason"] = str(read["reason"])
        return document
    if db_path is None:
        return document
    db = Path(db_path)
    known = _snapshot_versions(db)
    state = version_state(db)
    read_versions_by_name = {str(name).strip().lower(): version
                             for name, version in document["versions"].items()}
    for entry in read.get("backends") or []:
        backend = str(entry.get("backend") or "").strip().lower()
        if not backend or entry.get("error"):
            continue  # a read that failed is not a check of the version
        version = read_versions_by_name.get(backend)
        row = state.get(backend)
        previous = row.get("version") if row is not None else known.get(backend)
        try:
            recorded = record_version(db, backend, version, previous=previous, now=moment)
        except Exception as exc:  # noqa: BLE001 - a record that cannot be written never stops the check
            document["errors"].append(f"{backend}: {redaction.sanitize_exception(exc)}")
            continue
        if not recorded.get("changed"):
            continue
        old, new = recorded.get("old_version"), recorded.get("new_version")
        try:
            from agi_maestro import discovery

            discovery.refresh_versions(db, {backend: new}, config=config, now=moment)
        except Exception as exc:  # noqa: BLE001 - the update is still recorded and reported
            document["errors"].append(f"{backend}: the snapshot could not be stored: "
                                      f"{redaction.sanitize_exception(exc)}")
        _write(log, "CLI_UPDATED", backend=backend, old=old, new=new)
        job_id: str | None = None
        try:
            job = (enqueue or _enqueue_check)(db, backend, new)
            job_id = str((job or {}).get("job_id") or "") or None
        except Exception as exc:  # noqa: BLE001 - a queue that cannot take the job never stops the check
            document["errors"].append(f"{backend}: the check could not be queued: "
                                      f"{redaction.sanitize_exception(exc)}")
        if job_id:
            try:
                record_check_job(db, backend, job_id, now=moment)
            except Exception as exc:  # noqa: BLE001 - the row is a convenience, the job is the record
                document["errors"].append(f"{backend}: {redaction.sanitize_exception(exc)}")
        document["changed"].append({"backend": backend, "old": old, "new": new, "job_id": job_id})
    _watch_model_lists(document, db, config=config, backends=backends, now=moment, log=log)
    _watch_identities(document, db, backends=backends, now=moment, log=log)
    _watch_pools(document, db, config=config, backends=backends, now=moment, log=log)
    _maybe_enqueue_review(document, db, config=config, now=moment, log=log, enqueue_review=enqueue_review)
    return document


def _table_work_active(db_path: Path) -> bool:
    """Whether a job that checks the table's models or asks for a review itself is queued, waiting or running.

    ``setup`` queues the first build (``model_measure``), whose last step is the advisor's review, and the Engine it
    starts runs this check seconds later: "first review" was due, so every new installation paid for two reviews.
    """
    from agi_maestro.engine import jobs
    from agi_maestro.engine.model_check import MODEL_CHECK_KIND
    from agi_maestro.engine.model_review import MODEL_REVIEW_KIND
    from agi_maestro.engine.model_sync import MODEL_SYNC_KIND
    from agi_maestro.engine.models import MODEL_MEASURE_KIND

    try:
        for kind in (MODEL_CHECK_KIND, MODEL_MEASURE_KIND, MODEL_SYNC_KIND, MODEL_REVIEW_KIND):
            for job in jobs.list_jobs(db_path, kind=kind, limit=20):
                if str(job.get("state") or "") in (jobs.QUEUED, jobs.WAITING, jobs.RUNNING):
                    return True
    except Exception:  # noqa: BLE001 - an unreadable queue never stops the check
        return False
    return False


def _watch_identities(
    document: dict[str, Any], db_path: Path, *, backends: Sequence[Any] | None, now: datetime,
    log: Callable[..., None] | None,
) -> None:
    """Ask which model every alias is now (ADR 0026 §3): free, and a changed one is a reason for a review."""
    from agi_maestro import model_identity

    changes = model_identity.resolve_aliases(db_path, backends=backends, now=now)
    document["identities"] = changes
    for change in changes:
        _write(log, "MODEL_IDENTITY_CHANGED", ref=change["ref"], old=change["old_model_id"],
               new=change["new_model_id"])


def _watch_pools(
    document: dict[str, Any], db_path: Path, *, config: Mapping[str, Any] | None, backends: Sequence[Any] | None,
    now: datetime, log: Callable[..., None] | None,
) -> None:
    """Measure the quota pools again, and rebuild the table when one turned out too small, or big enough after all.

    A new user's first run in a side pool is often the first moment its size can be known (ADR 0026 §3). Without this
    the pool stayed in the table until the weekly sync. The table is rebuilt from the facts and the advisor's last
    plan, so nothing is spent.
    """
    from agi_maestro import discovery, eligibility, model_ops, pool_history
    from agi_maestro.backends import registry

    try:
        latest = discovery.latest_snapshot(db_path)
        if latest is None:
            return
        readings = discovery.stored_quota(db_path, latest)
        pool_history.measure(db_path, backends if backends is not None else registry.default_backends(), readings,
                             now=now)
        policy = eligibility.UserPolicy.from_config(config if config is not None else paths.load_config())
        small, enough = eligibility.pool_size_changes(latest, policy, discovery.pool_capacity(db_path))
        if not small and not enough:
            return
        discovery.refresh_eligibility(db_path, config=config, now=now)
        proposal = model_ops.propose_document(db_path)
        document["pools"] = {"too_small": sorted(small), "big_enough": sorted(enough),
                             "proposal": proposal.get("status"), "version_id": proposal.get("version_id")}
        _write(log, "POOL_SIZES_CHANGED", **document["pools"])
    except Exception as exc:  # noqa: BLE001 - a measurement that fails never stops the check
        document["errors"].append(f"quota pools: {redaction.sanitize_exception(exc)}")


def _enqueue_review(db_path: Path, *, reasons: Sequence[str], date: Any = None) -> Mapping[str, Any]:
    from agi_maestro.engine.model_review import enqueue_model_review

    return enqueue_model_review(db_path, reasons=reasons, date=date)


def _maybe_enqueue_review(
    document: dict[str, Any],
    db_path: Path,
    *,
    config: Mapping[str, Any] | None,
    now: datetime,
    log: Callable[..., None] | None,
    enqueue_review: Callable[..., Mapping[str, Any]] | None,
) -> None:
    """Enqueue ``model_review`` when ``model_review.due`` returns reasons and no other table work is under way."""
    try:
        if any(item.get("job_id") for item in document.get("changed") or ()):
            return
        if _table_work_active(db_path):
            return
        from agi_maestro import model_review

        reasons = model_review.due(db_path, now=now, config=config)
        if not reasons:
            return
        _write(log, "MODEL_REVIEW_DUE", reasons=list(reasons))
        job = (enqueue_review or _enqueue_review)(db_path, reasons=reasons, date=now)
        job_id = str((job or {}).get("job_id") or "") or None
        document["review"] = {"reasons": list(reasons), "job_id": job_id}
    except Exception as exc:  # noqa: BLE001 - a review trigger that fails never stops the check
        document["errors"].append(f"model review: {redaction.sanitize_exception(exc)}")


def _watch_model_lists(
    document: dict[str, Any],
    db_path: Path,
    *,
    config: Mapping[str, Any] | None,
    backends: Sequence[Any] | None,
    now: datetime,
    log: Callable[..., None] | None,
) -> None:
    """Read every installed backend's model list too, and add what changed to the check's document.

    This is part 1 of ADR 0016 §2's note: a version is not the only thing that moves outside AGI Maestro, and a model
    the owner removed must not stay ACTIVE in the routing table until the weekly sync. The work is ``model_watch``'s
    (one ``Backend.list_models`` per backend, a snapshot from the latest one's facts, the ``MODELS_CHANGED`` event and
    the ``models_changed`` alert's record); this only runs it on the version check's clock and keeps its answer under
    ``models``. A model-list check that fails is named in ``errors`` and never loses the version answer.
    """
    from agi_maestro import model_watch

    try:
        watched = model_watch.check_model_lists(
            db_path, config=config, backends=backends, timeout_seconds=VERSION_CHECK_TIMEOUT_SECONDS, now=now,
            log=log,
        )
    except Exception as exc:  # noqa: BLE001 - a model-list check that fails never stops the version check
        document["errors"].append(f"model lists: {redaction.sanitize_exception(exc)}")
        watched = {"at": now.isoformat(), "backends": {}, "changed": [], "errors": [], "reason": None, "merged": {}}
    document["models"] = dict(watched)
    document["errors"].extend(str(note) for note in watched.get("errors") or [])


def _enqueue_check(db_path: Path, backend: str, version: str | None) -> Mapping[str, Any]:
    """The ``model_check`` job of one backend and version (the dedupe key carries both, so one update is one check)."""
    from agi_maestro.engine.model_check import enqueue_model_check

    return enqueue_model_check(db_path, backend=backend, version=version)


def _snapshot_versions(db_path: Path) -> dict[str, str | None]:
    """The version the latest discovery snapshot recorded per backend, lower-cased names."""
    from agi_maestro import discovery

    try:
        snapshot = discovery.latest_snapshot(db_path)
    except Exception:  # noqa: BLE001 - a snapshot that cannot be read names no version
        return {}
    if snapshot is None:
        return {}
    return {str(entry.backend).strip().lower(): (str(entry.version).strip() or None) if entry.version else None
            for entry in snapshot.discoveries}


def _write(log: Callable[..., None] | None, event: str, **fields: Any) -> None:
    """One Engine log line, when there is a log: a log that cannot be written never stops the check."""
    if log is None:
        return
    try:
        log(event, **fields)
    except Exception:  # noqa: BLE001 - a log that cannot be written never stops the Engine
        pass


# --- the record ------------------------------------------------------------------------------------------------------

def version_state(db_path: Path | str | None) -> dict[str, dict[str, Any]]:
    """Every ``cli_updates`` row, keyed by the lower-cased backend name; ``{}`` when there is none (or no database)."""
    if db_path is None or not Path(db_path).is_file():
        return {}
    try:
        with connect(Path(db_path)) as conn:
            rows = conn.execute("SELECT * FROM cli_updates ORDER BY backend").fetchall()
    except Exception:  # noqa: BLE001 - a database without the table names no version
        return {}
    return {str(row["backend"]).strip().lower(): dict(row) for row in rows}


def record_version(
    db_path: Path | str,
    backend: str,
    version: str | None,
    *,
    previous: str | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """Store the version ``backend`` answered and say whether it changed.

    The row is the record of the last version read, so a second read of the same version changes nothing: one update
    gives one check. ``previous`` is the version to compare with when the backend has no row yet (the latest discovery
    snapshot's), so the first check after an update is a change too. A change keeps the version it replaced
    (``old_version``), the version it brought (``new_version``) and the moment it was noticed (``noticed_at``), and
    clears what the previous check answered. A CLI that answered no version at all is not an update: the row keeps the
    version it had and only moves ``checked_at``, because a version that could not be read proves nothing.
    """
    moment = _moment(now)
    at = moment.isoformat()
    name = str(backend or "").strip().lower()
    if not name:
        raise ValueError("A version record needs a backend.")
    read = str(version or "").strip() or None
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM cli_updates WHERE backend=?", (name,)).fetchone()
        if row is None:
            before = str(previous).strip() if previous is not None else None
            changed = read is not None and before is not None and before != read
            conn.execute(
                """INSERT INTO cli_updates(backend, version, checked_at, old_version, new_version, noticed_at)
                   VALUES(?, ?, ?, ?, ?, ?)""",
                (name, read, at, before if changed else None, read if changed else None,
                 at if changed else None),
            )
            conn.commit()
            return {"backend": name, "version": read, "checked_at": at,
                    "old_version": before if changed else None, "new_version": read if changed else None,
                    "noticed_at": at if changed else None, "changed": changed}
        before = row["version"]
        if read is None or (str(before or "").strip()) == read:
            conn.execute("UPDATE cli_updates SET checked_at=? WHERE backend=?", (at, name))
            conn.commit()
            return {"backend": name, "version": before, "checked_at": at, "old_version": row["old_version"],
                    "new_version": row["new_version"], "noticed_at": row["noticed_at"], "changed": False}
        conn.execute(
            """UPDATE cli_updates
                  SET version=?, checked_at=?, old_version=?, new_version=?, noticed_at=?,
                      check_job_id=NULL, check_status=NULL, checked_models=0, detail=NULL
                WHERE backend=?""",
            (read, at, before, read, at, name),
        )
        conn.commit()
        return {"backend": name, "version": read, "checked_at": at, "old_version": before,
                "new_version": read, "noticed_at": at, "changed": True}


def record_check_job(db_path: Path | str, backend: str, job_id: str, *, now: Any = None) -> None:
    """Name the ``model_check`` job that checks this backend's models on its row."""
    name = str(backend or "").strip().lower()
    with connect(Path(db_path)) as conn:
        conn.execute("UPDATE cli_updates SET check_job_id=? WHERE backend=?", (str(job_id), name))
        conn.commit()


def record_check_result(
    db_path: Path | str,
    backend: str,
    *,
    status: str,
    checked: int = 0,
    detail: str | None = None,
    job_id: str | None = None,
    now: Any = None,
) -> None:
    """Store what the smoke check of the routing table's models answered for one backend.

    The ``cli_updated`` alert reads it: ``PASSED`` says the models still work, and any other status names what the
    check found. A backend with no row is left alone: a check of a backend nobody saw update has nothing to report.
    """
    name = str(backend or "").strip().lower()
    if not name:
        return
    with connect(Path(db_path)) as conn:
        conn.execute(
            """UPDATE cli_updates
                  SET check_status=?, checked_models=?, detail=?, check_job_id=COALESCE(?, check_job_id)
                WHERE backend=?""",
            (str(status or ""), max(0, int(checked or 0)), detail, str(job_id) if job_id else None, name),
        )
        conn.commit()


def agents_versions(
    db_path: Path | str | None, snapshot: Any, *, now: Any = None
) -> dict[str, dict[str, Any]]:
    """Per backend: when its version was last checked, and the version it was updated from in the last seven days.

    ``snapshot`` is the discovery snapshot the document shows; its ``taken_at`` is the last check of a backend the
    version check has not read yet, because discovery read the version then. The answer is what
    ``discovery.snapshot_to_dict`` takes as ``versions``.
    """
    moment = _moment(now)
    state = version_state(db_path)
    taken_at = str(getattr(snapshot, "taken_at", "") or "")
    out: dict[str, dict[str, Any]] = {}
    for entry in getattr(snapshot, "discoveries", ()) or ():
        name = str(entry.backend)
        row = state.get(name.strip().lower())
        checked = str(row.get("checked_at") or "") if row is not None else ""
        updated_from: str | None = None
        if row is not None and row.get("old_version") and row.get("noticed_at"):
            noticed = _parse(row.get("noticed_at"))
            if noticed is not None and (moment - noticed) <= timedelta(days=CLI_UPDATED_DAYS):
                updated_from = str(row["old_version"])
        out[name] = {"last_checked_at": checked or taken_at, "updated_from": updated_from}
    return out


def recent_updates(db_path: Path | str | None, *, now: Any = None) -> list[dict[str, Any]]:
    """The updates noticed in the last ``CLI_UPDATED_DAYS``, newest first: what the ``cli_updated`` alert reports."""
    moment = _moment(now)
    rows = []
    for row in version_state(db_path).values():
        if not row.get("new_version") or not row.get("noticed_at"):
            continue
        noticed = _parse(row.get("noticed_at"))
        if noticed is None or (moment - noticed) > timedelta(days=CLI_UPDATED_DAYS):
            continue
        rows.append(dict(row))
    rows.sort(key=lambda row: str(row.get("noticed_at") or ""), reverse=True)
    return rows


# --- the clock -------------------------------------------------------------------------------------------------------

def _moment(now: Any = None) -> datetime:
    """The clock: the given instant (a datetime or a stored timestamp), or now, always aware UTC."""
    from agi_maestro.engine import jobs

    return (jobs.parse_timestamp(now) or jobs.utcnow()).astimezone(timezone.utc)


def _parse(value: Any) -> datetime | None:
    """A stored timestamp as an aware UTC datetime, or ``None`` when it cannot be read."""
    from agi_maestro.engine import jobs

    moment = jobs.parse_timestamp(value)
    return moment.astimezone(timezone.utc) if moment is not None else None


# --- the Engine's periodic check -------------------------------------------------------------------------------------

class VersionChecker:
    """The Engine's periodic version check: at most one check at a time, at most every ``interval`` seconds.

    ``start`` is what the loop calls on every tick: it answers ``False`` at once when a check is still running or the
    interval has not passed, and otherwise starts one daemon thread that runs ``checker`` and logs its answer. The loop
    therefore never waits for a CLI, and two checks never overlap. ``checker`` is injectable, so a test drives the
    whole thing with fake backends and a fake clock; ``log`` is the Engine log's ``write`` method.
    """

    def __init__(
        self,
        db_path: Path | str,
        *,
        config: Mapping[str, Any] | None = None,
        clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        log: Callable[..., None] | None = None,
        interval: float = VERSION_CHECK_SECONDS,
        checker: Callable[..., dict[str, Any]] | None = None,
        timeout_seconds: float = VERSION_CHECK_TIMEOUT_SECONDS,
    ) -> None:
        self.db_path = Path(db_path)
        self.config = config
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.monotonic = monotonic or time.monotonic
        self.log = log
        self.interval = float(interval)
        self.checker = checker or check_versions
        self.timeout_seconds = float(timeout_seconds)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_started: float | None = None
        self._last_result: dict[str, Any] | None = None

    def running(self) -> bool:
        """Whether a check is in flight."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def due(self) -> bool:
        """Whether a check may start now: none runs, and the interval has passed since the last one started."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if self._last_started is None:
                return True
            return (self.monotonic() - self._last_started) >= self.interval

    def start(self, *, force: bool = False) -> bool:
        """Start one check in the background when one is due and none runs; answers whether it started one."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if not force and self._last_started is not None:
                if (self.monotonic() - self._last_started) < self.interval:
                    return False
            self._last_started = self.monotonic()
            thread = threading.Thread(target=self._run, name="engine-version-check", daemon=True)
            self._thread = thread
        thread.start()
        return True

    def _run(self) -> None:
        """One check, in its own thread: the answer is logged and kept, and nothing here raises."""
        try:
            result = self.checker(
                self.db_path,
                config=self.config,
                timeout_seconds=self.timeout_seconds,
                now=self.clock(),
                log=self.log,
            )
        except Exception as exc:  # noqa: BLE001 - a check that fails never stops the Engine
            note = redaction.sanitize_exception(exc)
            with self._lock:
                self._last_result = {"at": None, "versions": {}, "changed": [], "errors": [note], "reason": None}
            self._write("CLI_VERSIONS_CHECK_FAILED", error=note)
            return
        with self._lock:
            self._last_result = result
        self._log_result(result)

    def _log_result(self, result: Mapping[str, Any]) -> None:
        """One Engine log line per check: what was read, or why nothing was."""
        if result.get("reason"):
            self._write("CLI_VERSIONS_SKIPPED", reason=str(result["reason"]))
            return
        watched = result.get("models") or {}
        backends = result.get("backends") or {}
        self._write(
            "CLI_VERSIONS_CHECKED",
            versions=dict(result.get("versions") or {}),
            changed=[dict(item) for item in result.get("changed") or []],
            models_changed=[dict(item) for item in watched.get("changed") or []],
            backends=str(backends.get("status") or "") or None,
            backends_changed={"appeared": list(backends.get("appeared") or []),
                              "disappeared": list(backends.get("disappeared") or []),
                              "login_changed": list(backends.get("login_changed") or []),
                              "plan_changed": list(backends.get("plan_changed") or [])},
            errors=list(result.get("errors") or []),
        )

    def _write(self, event: str, **fields: Any) -> None:
        _write(self.log, event, **fields)

    def last_result(self) -> dict[str, Any] | None:
        """The last answer, or ``None`` when no check has finished yet."""
        with self._lock:
            return copy.deepcopy(self._last_result)

    def wait(self, timeout: float | None = None) -> bool:
        """Wait for the running check, if any; answers whether none is running any more."""
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def stop(self, timeout: float = JOIN_TIMEOUT_SECONDS) -> None:
        """Wait for a running check, bounded: the thread is a daemon, so a CLI that outlives this is abandoned."""
        self.wait(timeout)
