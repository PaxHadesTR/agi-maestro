"""Orphans: the labelled resources a crashed start left behind (ADR 0017 §1, "Labels, teardown and orphans").

A context is removed only when its owner is gone: an Engine job that no longer exists or whose ``state`` is not one of
``RUNNING``, ``QUEUED``, ``WAITING`` or ``NEEDS_ATTENTION`` (a parked job still owns its context), or a foreground
process that is no longer alive, checked by pid and start time the way ADR 0015 §1 checks it. A resource whose owner
labels are missing or unreadable is left alone and reported, and nothing labelled ``agimaestro.keep=true`` (a holder
container) is ever touched. A ``runtime-contexts/<id>`` directory that no labelled resource names yet is swept by age
alone only when the owner file the start wrote there names no live process, so an export slower than the age bound is
never swept out from under its own start.

Every resource is found by ``--filter label=agimaestro.context``, one call per kind, answered as JSON lines with the
labels; nothing is ever found by name alone. A ``context`` label that is not 12 lowercase hex digits is reported as
unreadable and never used to build a path or a name. A listing that fails or times out says nothing about what is
live, so the whole pass answers ``{"skipped": "<reason>"}`` and removes nothing, the directory sweep included: an
empty answer would read as "no resource" and delete the snapshot of a running sandbox.

Docker being unreachable is ``{"skipped": "docker unreachable"}``, never an exception: the Engine's recovery pass and
the retention run both call this and neither may fail because of it.

The Engine calls it from its start-up and periodic recovery (``RUNTIME_CONTEXT_REAP_FAILED`` and
``RUNTIME_CONTEXT_REAPED``), and the maintenance retention run reports it as its ``runtime_contexts`` line.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import ci_check, paths, redaction
from agi_maestro.db import connect
from agi_maestro.runtime_context.sandbox import (
    CONTEXT_ID_RE,
    LABEL_CONTEXT,
    LABEL_JOB_ID,
    LABEL_KEEP,
    LABEL_PID,
    LABEL_PROCESS_START,
    OWNER_FILE_NAME,
    DockerRunner,
    default_runner,
)

LIST_TIMEOUT_SECONDS = 30
REMOVE_TIMEOUT_SECONDS = 60
# A directory whose context left no resource behind is an orphan once it has not been touched for this long: the
# teardown bound, so a start that is still creating its resources is never swept.
ORPHAN_DIRECTORY_SECONDS = 60
SKIPPED_DOCKER = "docker unreachable"
KINDS: tuple[str, ...] = ("containers", "networks", "volumes")
# The job states that still own their context: a parked job (``WAITING``, ``NEEDS_ATTENTION``) is not gone. Spelled
# here so this module never imports the Engine package, which imports the maintenance job that calls it.
JOB_OWNING_STATES: frozenset[str] = frozenset({"RUNNING", "QUEUED", "WAITING", "NEEDS_ATTENTION"})


def reap_orphans(
    db_path: Path | str,
    *,
    runner: DockerRunner | None = None,
    is_alive: Callable[[Any, Any], bool] | None = None,
    runtime: ci_check.DockerRuntime | None = None,
    home: Path | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Remove every context whose owner is gone, and report what was kept and why.

    ``runner`` is the one Docker seam; when it is ``None`` the default runner of ``runtime`` (or of
    ``ci_check.docker_runtime()``) is used, and Docker being unreachable answers ``{"skipped": "docker unreachable"}``.
    ``is_alive`` is ``engine.runner._process_alive`` by default. ``home`` is the program's data directory: its
    ``runtime-contexts/<id>`` directories are swept too. ``now`` is the epoch second the directory age is measured
    from, so a caller with its own clock never reads this process's.
    """
    resolved = runtime if runtime is not None else ci_check.docker_runtime()
    if resolved is None:
        return {"skipped": SKIPPED_DOCKER}
    run = runner if runner is not None else default_runner(resolved)
    alive = is_alive if is_alive is not None else _default_is_alive()
    moment = time.time() if now is None else float(now)
    resources, failure = _list_resources(run)
    if failure is not None:
        # A listing that failed says nothing about what is live: removing anything now could delete a running
        # sandbox's snapshot, so the whole pass is skipped.
        return {"skipped": failure}
    groups = _grouped(resources)
    removed: dict[str, list[str]] = {kind: [] for kind in KINDS}
    removed["directories"] = []
    kept: list[dict[str, str]] = []
    errors: list[str] = []
    for context_id in sorted(groups):
        if not CONTEXT_ID_RE.fullmatch(context_id):
            kept.append({"context": context_id, "reason": "the context label is not a context id"})
            continue
        group = groups[context_id]
        owner = _owner_of(group)
        if owner is None:
            kept.append({"context": context_id, "reason": "the owner labels are missing or unreadable"})
            continue
        gone = _owner_gone(owner, db_path, alive)
        if gone is None:
            kept.append({"context": context_id, "reason": "the owner cannot be read"})
            continue
        if not gone:
            kept.append({"context": context_id, "reason": "the owner is alive"})
            continue
        _remove_group(run, group, removed, errors)
        if home is not None:
            _remove_directory(Path(home), context_id, removed, errors)
    if home is not None:
        _sweep_directories(Path(home), set(groups), moment, alive, removed, errors)
    return {"removed": removed, "kept": kept, "errors": errors}


# --- the listing ------------------------------------------------------------------------------------------------------

def _list_resources(run: DockerRunner) -> tuple[dict[str, list[dict[str, Any]]], str | None]:
    """Every labelled container, network and volume, one call per kind, or the reason a listing failed."""
    resources: dict[str, list[dict[str, Any]]] = {}
    for kind, args in (
        ("containers", ("ps", "-a")),
        ("networks", ("network", "ls")),
        ("volumes", ("volume", "ls")),
    ):
        rows, failure = _labelled(run, *args)
        if failure is not None:
            return {}, failure
        resources[kind] = rows
    return resources, None


def _labelled(run: DockerRunner, *args: str) -> tuple[list[dict[str, Any]], str | None]:
    """One ``--format json`` listing filtered by the context label, or the reason it could not be read."""
    completed = _call(
        run, [*args, "--filter", f"label={LABEL_CONTEXT}", "--format", "json"], LIST_TIMEOUT_SECONDS
    )
    if completed is None:
        return [], f"docker {' '.join(args)} could not be run"
    if completed.returncode != 0:
        return [], _failure(f"docker {' '.join(args)}", completed)
    return _json_lines(completed.stdout or ""), None


def _grouped(resources: Mapping[str, list[dict[str, Any]]]) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """The resources grouped by their ``agimaestro.context`` label."""
    groups: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for kind in KINDS:
        for row in resources.get(kind) or []:
            context_id = str(_labels_of(row).get(LABEL_CONTEXT) or "").strip()
            if not context_id:
                continue
            groups.setdefault(context_id, {name: [] for name in KINDS})[kind].append(row)
    return groups


# --- the owner --------------------------------------------------------------------------------------------------------

def _owner_of(group: Mapping[str, list[dict[str, Any]]]) -> dict[str, str] | None:
    """The one owner every resource of a context names, or ``None`` when it is missing or unreadable."""
    owners: list[dict[str, str]] = []
    for kind in KINDS:
        for row in group.get(kind) or []:
            labels = _labels_of(row)
            job_id = str(labels.get(LABEL_JOB_ID) or "").strip()
            pid = str(labels.get(LABEL_PID) or "").strip()
            if job_id:
                owners.append({"kind": "job", "job_id": job_id})
            elif pid:
                owners.append(
                    {
                        "kind": "pid",
                        "pid": pid,
                        "process_start": str(labels.get(LABEL_PROCESS_START) or "").strip(),
                    }
                )
            else:
                return None
    if not owners:
        return None
    first = owners[0]
    if any(owner != first for owner in owners[1:]):
        return None
    return first


def _owner_gone(
    owner: Mapping[str, str], db_path: Path | str, alive: Callable[[Any, Any], bool]
) -> bool | None:
    """Whether the owner is gone; ``None`` when it cannot be read, which leaves the context alone.

    A job owner is gone when the job does not exist or its ``state`` is not one of :data:`JOB_OWNING_STATES`. A pid
    owner is gone when the process is not alive; a label that cannot be parsed (a non-integer pid or process start, a
    pid that is not positive) is unreadable, never "dead".
    """
    if owner.get("kind") == "job":
        readable, state = _job_state(db_path, str(owner.get("job_id") or ""))
        if not readable:
            return None
        return state not in JOB_OWNING_STATES
    try:
        pid = int(str(owner.get("pid") or ""))
    except (TypeError, ValueError):
        return None
    if pid <= 0:
        return None
    try:
        start = int(str(owner.get("process_start") or ""))
    except (TypeError, ValueError):
        return None
    try:
        return not bool(alive(pid, start))
    except Exception:  # noqa: BLE001 - an owner that cannot be checked is left alone
        return None


def _job_state(db_path: Path | str, job_id: str) -> tuple[bool, str | None]:
    """``(readable, state)`` for one Engine job; a job that does not exist is ``(True, None)``."""
    if not job_id:
        return True, None
    try:
        with connect(Path(db_path)) as conn:
            row = conn.execute("SELECT state FROM engine_jobs WHERE job_id=?", (job_id,)).fetchone()
    except (sqlite3.Error, OSError):
        return False, None
    return True, (str(row["state"]) if row is not None else None)


def _default_is_alive() -> Callable[[Any, Any], bool]:
    """``engine.runner._process_alive``: the pid and start-time check ADR 0015 §1 uses."""
    from agi_maestro.engine.runner import _process_alive

    return _process_alive


# --- the removal ------------------------------------------------------------------------------------------------------

def _remove_group(
    run: DockerRunner,
    group: Mapping[str, list[dict[str, Any]]],
    removed: dict[str, list[str]],
    errors: list[str],
) -> None:
    """Remove one dead context's containers, networks and volumes, never a ``agimaestro.keep=true`` resource."""
    for row in group.get("containers") or []:
        if _labels_of(row).get(LABEL_KEEP) == "true":
            continue
        container_id = str(row.get("ID") or "").strip()
        if not container_id:
            continue
        completed = _call(run, ["rm", "-f", container_id], REMOVE_TIMEOUT_SECONDS)
        if completed is not None and completed.returncode == 0:
            removed["containers"].append(container_id)
        else:
            errors.append(_failure("docker rm", completed))
    for row in group.get("networks") or []:
        if _labels_of(row).get(LABEL_KEEP) == "true":
            continue
        name = str(row.get("Name") or row.get("ID") or "").strip()
        if not name:
            continue
        completed = _call(run, ["network", "rm", name], REMOVE_TIMEOUT_SECONDS)
        if completed is not None and completed.returncode == 0:
            removed["networks"].append(name)
        else:
            errors.append(_failure("docker network rm", completed))
    for row in group.get("volumes") or []:
        if _labels_of(row).get(LABEL_KEEP) == "true":
            continue
        name = str(row.get("Name") or "").strip()
        if not name:
            continue
        completed = _call(run, ["volume", "rm", "-f", name], REMOVE_TIMEOUT_SECONDS)
        if completed is not None and completed.returncode == 0:
            removed["volumes"].append(name)
        else:
            errors.append(_failure("docker volume rm", completed))


def _directory_target(root: Path, name: str) -> Path | None:
    """The directory of one context under ``root``, or ``None`` when it is not a safe target.

    The name must be a context id, the entry must not be a link, and its resolved target must stay inside the
    resolved ``root``: a label is untrusted input, and ``..`` or an absolute path in it must never name a directory
    outside ``<home>/runtime-contexts``.
    """
    if not CONTEXT_ID_RE.fullmatch(str(name)):
        return None
    target = root / str(name)
    if target.is_symlink():
        return None
    try:
        resolved_root = root.resolve()
        resolved = target.resolve()
    except (OSError, RuntimeError):
        return None
    if resolved == resolved_root or not resolved.is_relative_to(resolved_root):
        return None
    return target


def _remove_directory(
    home: Path, context_id: str, removed: dict[str, list[str]], errors: list[str]
) -> None:
    """Delete ``<home>/runtime-contexts/<id>``, the snapshot directory of one dead context."""
    root = paths.runtime_contexts_dir(home)
    target = _directory_target(root, context_id)
    if target is None:
        errors.append(
            f"the snapshot directory of context {context_id!r} is a link or outside {root}; it is left alone"
        )
        return
    if not target.exists():
        return
    shutil.rmtree(target, ignore_errors=True)
    if target.exists():
        errors.append(f"the snapshot directory {target} could not be removed")
        return
    removed["directories"].append(str(target))


def _live_owner(target: Path, alive: Callable[[Any, Any], bool]) -> bool:
    """Whether the directory's owner file names a process that is still alive.

    A start writes that file (:func:`agi_maestro.runtime_context.sandbox.Sandbox._write_owner_file`) before its
    export, and its first labelled resource exists only afterwards: a long export leaves a directory with no resource
    and an old mtime, which the age rule alone would sweep away mid-export. A file that is missing, unreadable or
    unparsable names no owner, and one whose process cannot be checked is kept: the next pass decides again.
    """
    try:
        data = json.loads((target / OWNER_FILE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, Mapping):
        return False
    try:
        pid = int(data.get("pid") or 0)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        return bool(alive(pid, data.get("process_start")))
    except Exception:  # noqa: BLE001 - an owner that cannot be checked is left alone
        return True


def _sweep_directories(
    home: Path,
    known: set[str],
    moment: float,
    alive: Callable[[Any, Any], bool],
    removed: dict[str, list[str]],
    errors: list[str],
) -> None:
    """Remove a ``runtime-contexts/<id>`` directory whose context left no resource and that is not being written.

    A directory of a context that still has a resource is left to :func:`_remove_group`, which knows the owner. A
    directory with no resource at all carries no owner label, so the owner file the start wrote is what tells a start
    in progress from an orphan of a start that died before it created anything; a directory whose owner process is
    alive is kept, and only one without a live owner is swept once it has not been touched for
    :data:`ORPHAN_DIRECTORY_SECONDS`.
    """
    root = paths.runtime_contexts_dir(home)
    if not root.is_dir():
        return
    try:
        entries = sorted(root.iterdir())
    except OSError as exc:
        errors.append(f"the runtime-contexts directory {root} cannot be read: {exc}")
        return
    for entry in entries:
        if entry.name in known or entry.is_symlink() or not entry.is_dir():
            continue
        target = _directory_target(root, entry.name)
        if target is None:
            continue
        if _live_owner(target, alive):
            continue
        try:
            touched = target.stat().st_mtime
        except OSError:
            continue
        if moment - touched < ORPHAN_DIRECTORY_SECONDS:
            continue
        shutil.rmtree(target, ignore_errors=True)
        if target.exists():
            errors.append(f"the snapshot directory {target} could not be removed")
            continue
        removed["directories"].append(str(target))


# --- small helpers ----------------------------------------------------------------------------------------------------

def _call(run: DockerRunner, args: list[str], timeout: float) -> subprocess.CompletedProcess | None:
    """One Docker call; a runner that cannot run answers ``None`` instead of raising."""
    try:
        return run(list(args), float(timeout))
    except (OSError, subprocess.SubprocessError):
        return None


def _json_lines(text: str) -> list[dict[str, Any]]:
    """The JSON objects of a ``--format json`` answer, one per line; a line that is not one is skipped."""
    out: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def _labels_of(row: Mapping[str, Any]) -> dict[str, str]:
    """The labels of one ``--format json`` row: a mapping, or Docker's comma-separated string."""
    raw = row.get("Labels")
    if isinstance(raw, Mapping):
        return {str(key): str(value) for key, value in raw.items()}
    if not isinstance(raw, str):
        return {}
    out: dict[str, str] = {}
    for part in raw.split(","):
        key, _, value = part.partition("=")
        if key.strip():
            out[key.strip()] = value.strip()
    return out


def _failure(action: str, completed: subprocess.CompletedProcess | None) -> str:
    """A short reason for a failed Docker call: the action, its exit code and the first stderr line, redacted.

    The first line, like :func:`agi_maestro.runtime_context.sandbox._failure`, and redacted: the reason reaches the
    maintenance document and the Engine log verbatim, so a Docker error carrying a credential must not.
    """
    if completed is None:
        return f"{action} could not be run"
    stderr = str(completed.stderr or "").strip()
    first = stderr.splitlines()[0] if stderr else ""
    detail = f": {redaction.redact_text(first)[:200]}" if first else ""
    return f"{action} exited {completed.returncode}{detail}"


__all__ = [
    "JOB_OWNING_STATES",
    "KINDS",
    "ORPHAN_DIRECTORY_SECONDS",
    "SKIPPED_DOCKER",
    "reap_orphans",
]
