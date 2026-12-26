"""The benchmark fix acceptance: measure again (ADR 0017 §3, "A fix is accepted").

A ``PERF-BENCH`` finding is E1 evidence of a program's measurement, so its fix is accepted by measuring again, never by
reading the diff. :func:`benchmark_recheck` captures the fixed worktree as a commit object, measures the finding's
benchmark against the same base commit as the finding, and asks
:func:`agi_maestro.benchmarks.stats.fix_accepted` whether the new measurement accepts the fix.

- **the scope of a fix** is :func:`benchmark_scope_files`: the files ``git diff --name-only <base> <head>`` names for
  the measurement's own commits, minus the secret, database and link paths. ``repair.allowed_files`` and the diff
  policy both read it, so the writer's prompt and the check never disagree.
- **the commit** is a commit object, never a ref: a temporary index (``GIT_INDEX_FILE`` in a temporary directory),
  ``git add -A``, ``git write-tree`` and ``git commit-tree <tree> -p HEAD``. The worktree's branch, ``HEAD`` and
  ``git status`` are untouched, and the temporary index is removed.
- **the measurement** runs under the Engine's measurement lock: a job takes it with
  :func:`agi_maestro.benchmarks.lock.acquire_exclusive` (which excludes the job itself), a foreground caller with
  :func:`agi_maestro.benchmarks.lock.try_acquire` and records ``exclusive = 0`` when it cannot. A busy or timed-out
  lock is ``BENCH_UNVERIFIED`` with the reason ``the measurement lock was busy``, never a pass.
- **the verdict** is ``passed``, ``BENCH_STILL_SLOW`` or ``BENCH_UNVERIFIED``; the new measurement row is stored with
  ``finding_id`` set and ``run_id`` NULL.

Nothing here starts Docker itself: the measurement goes through :func:`agi_maestro.benchmarks.runner.measure`, whose
one Docker seam is injectable, and a measurement problem is ``unmeasured``, never an exception.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import osplatform, paths
from agi_maestro.benchmarks import declarations, lock, stats, store
from agi_maestro.benchmarks import runner as runner_module
from agi_maestro.benchmarks.findings import evidence_of
from agi_maestro.db import connect, normalize_rel_path
from agi_maestro.redaction import redact_report_text
from agi_maestro.runtime_context import store as context_store

# The recheck's verdicts (ADR 0017 §3, "A fix is accepted"). ``passed`` is the only value that lets a fix through: a
# measurement that did not run is ``BENCH_UNVERIFIED``, never a pass, because the fix cannot be verified without it.
BENCH_RECHECK_PASSED = "passed"
BENCH_RECHECK_STILL_SLOW = "BENCH_STILL_SLOW"
BENCH_RECHECK_UNVERIFIED = "BENCH_UNVERIFIED"
BENCH_RECHECK_STATUSES: tuple[str, ...] = (
    BENCH_RECHECK_PASSED,
    BENCH_RECHECK_STILL_SLOW,
    BENCH_RECHECK_UNVERIFIED,
)
# The reason a lock the recheck could not take is recorded with, word for word (ADR 0017 §3).
LOCK_BUSY_REASON = "the measurement lock was busy"
# The commit object the fixed worktree is captured as, and the prefix of the temporary directory that holds its index.
RECHECK_COMMIT_MESSAGE = "agimaestro recheck"
RECHECK_INDEX_PREFIX = "agimaestro-recheck-"
# The bound of the feedback text the next attempt is given, as the repair loop bounds its own.
MAX_FEEDBACK_CHARS = 6000


class RecheckError(RuntimeError):
    """The fixed worktree could not be captured as a commit object."""


# --- the scope of a fix ------------------------------------------------------------------------------------------------

def _is_link(path: Path) -> bool:
    """Whether a path is a symlink or a junction: a link is never part of a fix's scope."""
    try:
        if path.is_symlink():
            return True
        return osplatform.is_junction(path)
    except OSError:
        return False


def benchmark_scope_files(finding: Mapping[str, Any], *, worktree: Path | None = None) -> list[str]:
    """The files a ``PERF-BENCH`` fix may touch: the files the regression came from (ADR 0017 §3).

    The measurement's own commits are the base and the head of its evidence, and the worktree shares the object store
    with the repository the measurement ran in, so ``git diff --name-only <base> <head>`` runs there. Secret, database
    and link paths are removed: the diff policy refuses them anyway, and a fix must never be asked to change one. Test
    files stay in the list, exactly as the diff policy already treats them (any test file is allowed).

    A finding with no base commit (a budget violation only) has no file scope: nothing was compared, so nothing names
    the regression's origin, and the fix is the owner's by hand.
    """
    evidence = evidence_of(finding)
    base = str(evidence.get("base_commit") or "").strip()
    head = str(evidence.get("head_commit") or "").strip()
    if not base or not head or worktree is None:
        return []
    from agi_maestro.executor import is_forbidden_secret_or_db_file
    from agi_maestro.recovery import git_output

    root = Path(worktree)
    changed = git_output(root, "diff", "--name-only", base, head)
    files: list[str] = []
    for line in changed.splitlines():
        rel = normalize_rel_path(line)
        if not rel or rel in files:
            continue
        if is_forbidden_secret_or_db_file(rel):
            continue
        if _is_link(root / rel):
            continue
        files.append(rel)
    return files


# --- the commit object -------------------------------------------------------------------------------------------------

def _git(
    worktree: Path,
    *args: str,
    env: Mapping[str, str] | None = None,
    config: Sequence[str] = (),
) -> str:
    """One git command in the worktree; a non-zero exit is a :class:`RecheckError` with its first stderr line."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(worktree), *config, *args],
            capture_output=True,
            text=True,
            timeout=120,
            env=dict(env) if env is not None else None,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RecheckError(f"git {args[0] if args else ''} could not run: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        raise RecheckError(detail[0] if detail else f"git {args[0] if args else ''} failed")
    return completed.stdout


def _index_directory() -> Path:
    """A fresh temporary directory for the recheck's index: removed by :func:`capture_worktree_commit`."""
    return Path(tempfile.mkdtemp(prefix=RECHECK_INDEX_PREFIX))


def capture_worktree_commit(worktree: Path, *, message: str = RECHECK_COMMIT_MESSAGE) -> str:
    """The worktree's content as a commit object, without moving any ref (ADR 0017 §3).

    The index is a temporary file (``GIT_INDEX_FILE``), so the worktree's own index, its branch, ``HEAD`` and
    ``git status`` are exactly what they were; ``git write-tree`` writes the tree and ``git commit-tree`` the commit,
    and neither touches a ref. The temporary directory, and the index in it, are removed in a ``finally``. The
    export's sanitizer removes the secret and database files from the snapshot the measurement reads, so the captured
    tree may hold them without ever reaching a container.
    """
    from agi_maestro.executor import _CACHE_EXCLUDES, _commit_identity

    directory = _index_directory()
    try:
        env = {**os.environ, "GIT_INDEX_FILE": str(directory / "index")}
        _git(worktree, "add", "-A", "--", ".", *_CACHE_EXCLUDES, env=env)
        tree = _git(worktree, "write-tree", env=env).strip()
        if not tree:
            raise RecheckError("the worktree could not be written as a tree")
        commit = _git(
            worktree,
            "commit-tree",
            tree,
            "-p",
            "HEAD",
            "-m",
            message,
            env=env,
            config=_commit_identity(worktree),
        ).strip()
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    if not commit:
        raise RecheckError("the worktree could not be captured as a commit")
    return commit


# --- the finding's own measurement -------------------------------------------------------------------------------------

def _project_key(finding: Mapping[str, Any], db_path: Path) -> str:
    """The project key the declaration and the context are read with: the finding's own, else its row's."""
    key = str(finding.get("project_key") or "").strip()
    if key:
        return key
    finding_id = str(finding.get("finding_id") or "").strip()
    if not finding_id:
        return ""
    try:
        with connect(db_path) as conn:
            row = conn.execute(
                "SELECT project_key FROM findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
    except sqlite3.Error:
        return ""
    return str(row["project_key"] or "").strip() if row is not None else ""


def _before_measurement(conn: sqlite3.Connection, evidence: Mapping[str, Any]) -> dict[str, Any]:
    """The finding's own measurement: the stored row when it is still there, else the evidence it carries.

    ``stats.fix_accepted`` reads the base median and the budget of the measurement the finding was filed from, and the
    evidence holds both. The row is the authoritative document while retention keeps it; a pruned row leaves the
    evidence, which is the same numbers.
    """
    document = dict(evidence)
    measurement_id = str(evidence.get("measurement_id") or "").strip()
    if not measurement_id:
        return document
    row = conn.execute(
        "SELECT * FROM benchmark_measurements WHERE measurement_id=?", (measurement_id,)
    ).fetchone()
    if row is None:
        return document
    document.update(store._measurement_from_row(row))
    return document


def _number(value: Any) -> str:
    """A measurement's number as the report shows it: six significant digits, never a float's full repr."""
    if value is None or isinstance(value, bool):
        return "-"
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return "-"


def _unverified(result: dict[str, Any], reason: str) -> dict[str, Any]:
    """The result of a recheck that could not measure: ``BENCH_UNVERIFIED`` with the reason, never a pass."""
    result["status"] = BENCH_RECHECK_UNVERIFIED
    result["reason"] = redact_report_text(str(reason))[:MAX_FEEDBACK_CHARS]
    result["feedback"] = (
        f"The fix cannot be verified: {result['reason']}. The finding stays open."
    )[:MAX_FEEDBACK_CHARS]
    return result


def _still_slow_feedback(measurement: Mapping[str, Any], why: str) -> str:
    """The sentence the next attempt is given: the new medians and ratio, and why the fix was not accepted."""
    name = str(measurement.get("name") or "")
    metric = str(measurement.get("metric") or "")
    unit = str(measurement.get("unit") or "")
    base = _number(measurement.get("base_median"))
    head = _number(measurement.get("head_median"))
    ratio = _number(measurement.get("ratio_median"))
    return (
        f"The benchmark `{name}` ({metric}) is still not accepted: the new measurement's median is {head} {unit} "
        f"against the base's {base} {unit} (paired median ratio x{ratio}); {why}. The fix is accepted only when a new "
        f"measurement against the same base is not `unmeasured`, does not regress, has a paired median ratio of at "
        f"most {stats.FIX_RATIO:.2f}, and the head meets the budget (ADR 0017 §3)."
    )[:MAX_FEEDBACK_CHARS]


# --- the recheck -------------------------------------------------------------------------------------------------------

def benchmark_recheck(
    worktree: Path,
    finding: Mapping[str, Any],
    *,
    db_path: Path,
    home: Path,
    job_id: str | None = None,
    runner: Any = None,
    runtime: Any = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Measure the finding's benchmark again on the fixed worktree and accept or refuse the fix (ADR 0017 §3).

    The declaration must still exist for the project, and the project must still have a runtime context: without
    either there is nothing to measure in, so the result is ``BENCH_UNVERIFIED`` with the reason. The fixed worktree is
    captured as a commit object (:func:`capture_worktree_commit`), and the measurement runs against the same base
    commit as the finding, under the measurement lock. ``stats.fix_accepted`` decides: accepted is ``passed``; not
    accepted and the new measurement is ``unmeasured`` is ``BENCH_UNVERIFIED``; anything else is
    ``BENCH_STILL_SLOW``, with the new medians and ratio in ``feedback``. The new measurement row is stored with
    ``finding_id`` set and ``run_id`` NULL.

    ``job_id`` is the Engine job that runs the recheck: it takes the lock as that job, and a busy or timed-out lock is
    ``BENCH_UNVERIFIED`` with the reason ``the measurement lock was busy``. A foreground caller (no ``job_id``) takes
    the lock with its own pid and measures with ``exclusive = 0`` when it cannot. ``runner``, ``runtime``, ``clock``
    and ``sleep`` are the measurement's own seams, so a test fakes every container and never sleeps.
    """
    worktree = Path(worktree)
    db_path = Path(db_path)
    evidence = evidence_of(finding)
    name = str(evidence.get("name") or "").strip()
    metric = str(evidence.get("metric") or "").strip()
    result: dict[str, Any] = {
        "status": BENCH_RECHECK_UNVERIFIED,
        "reason": "",
        "feedback": "",
        "measurement_id": None,
        "name": name,
        "metric": metric,
    }
    if not name or not metric:
        return _unverified(result, "the finding carries no benchmark evidence")
    project_key = _project_key(finding, db_path)
    if not project_key:
        return _unverified(result, "the finding names no project")
    try:
        with connect(db_path) as conn:
            project = conn.execute(
                "SELECT project_key, repo_path, repo_rubric_hash FROM projects WHERE project_key=?",
                (project_key,),
            ).fetchone()
            before = _before_measurement(conn, evidence)
            context = context_store.load_context(conn, project_key)
    except sqlite3.Error as exc:
        return _unverified(result, f"the database cannot be read: {exc}")
    if project is None:
        return _unverified(result, f"project {project_key!r} is not registered")
    repo_text = str(project["repo_path"] or "").strip()
    if not repo_text:
        return _unverified(result, f"project {project_key!r} has no registered repository")
    repo_path = Path(repo_text)
    if context is None:
        return _unverified(
            result,
            f"project {project_key!r} has no runtime context; "
            f"run `agimaestro context set --project {project_key}`",
        )
    approved = str(project["repo_rubric_hash"]) if project["repo_rubric_hash"] else None
    try:
        config = paths.load_config()
    except paths.ConfigError as exc:
        return _unverified(result, f"the configuration file cannot be read: {exc}")
    declared = declarations.resolve_benchmarks_ordered(
        project_key, config=config, repo_path=repo_path, approved_hash=approved
    )
    benchmark = next(
        (
            entry
            for entry in declared.get("benchmarks") or []
            if str(entry.get("name") or "") == name and str(entry.get("metric") or "") == metric
        ),
        None,
    )
    if benchmark is None:
        return _unverified(
            result, f"the project no longer declares the benchmark {name!r} ({metric})"
        )
    try:
        head_commit = capture_worktree_commit(worktree)
    except RecheckError as exc:
        return _unverified(result, f"the fixed worktree could not be captured as a commit: {exc}")

    base_commit = str(evidence.get("base_commit") or "").strip() or None
    owner: dict[str, Any] = (
        {"job_id": str(job_id)}
        if job_id
        else {"pid": os.getpid(), "process_start": osplatform.process_start(os.getpid())}
    )

    def now_fn() -> datetime:
        """The lock's clock: the wall clock, never the measurement's monotonic one."""
        return datetime.now(timezone.utc)

    sleep_fn = sleep if sleep is not None else time.sleep
    try:
        wait_seconds = runner_module.lock_wait_seconds(config)
    except Exception as exc:  # noqa: BLE001 - an invalid [benchmark] table is a reason, never a crash of the loop
        return _unverified(result, f"the [benchmark] settings cannot be read: {exc}")
    acquired = False
    renew: Any = None
    if job_id:
        outcome = lock.acquire_exclusive(
            db_path,
            job_id=str(job_id),
            now_fn=now_fn,
            sleep_fn=sleep_fn,
            lock_wait_seconds=wait_seconds,
        )
        if outcome in (lock.BUSY, lock.TIMEOUT):
            return _unverified(result, LOCK_BUSY_REASON)
        exclusive = True
        # The lock is this job's for the whole measurement, so it is renewed while the runs go on (ADR 0017 §3).
        renew = lock.renewer(db_path, job_id=str(job_id))
    else:
        acquired = lock.try_acquire(
            db_path,
            pid=owner["pid"],
            process_start=owner.get("process_start"),
            now=now_fn(),
        )
        exclusive = bool(acquired)
        renew = lock.renewer(db_path, pid=owner["pid"]) if acquired else None
    try:
        stored = runner_module.measure(
            db_path,
            project_key=project_key,
            context=context,
            repo_path=repo_path,
            head_commit=head_commit,
            base_commit=base_commit,
            benchmark=benchmark,
            owner=owner,
            home=Path(home),
            run_id=None,
            exclusive=exclusive,
            runner=runner,
            runtime=runtime,
            clock=clock,
            sleep=sleep,
            renew=renew,
        )
    except Exception as exc:  # noqa: BLE001 - a recheck that cannot measure is unverified, never a crash
        return _unverified(result, f"the measurement could not run: {type(exc).__name__}: {exc}")
    finally:
        if job_id:
            lock.release(db_path, job_id=str(job_id))
        elif acquired:
            lock.release(db_path, pid=owner["pid"])

    measurement_id = str(stored.get("measurement_id") or "").strip()
    result["measurement_id"] = measurement_id or None
    finding_id = str(finding.get("finding_id") or "").strip()
    if measurement_id and finding_id:
        try:
            with connect(db_path) as conn:
                conn.execute(
                    "UPDATE benchmark_measurements SET finding_id=? WHERE measurement_id=?",
                    (finding_id, measurement_id),
                )
                conn.commit()
        except sqlite3.Error as exc:
            return _unverified(result, f"the new measurement cannot name its finding: {exc}")
    try:
        accepted, why = stats.fix_accepted(before=before, after_measurement=stored)
    except ValueError as exc:
        # A stored budget that no longer validates cannot decide the fix: unverified, never a crash of the loop.
        return _unverified(result, f"the fix cannot be judged: {exc}")
    if accepted:
        result["status"] = BENCH_RECHECK_PASSED
        return result
    if str(stored.get("status") or "") == stats.UNMEASURED:
        return _unverified(result, f"the new measurement is unmeasured: {stored.get('reason') or 'no reason'}")
    result["status"] = BENCH_RECHECK_STILL_SLOW
    result["reason"] = redact_report_text(str(why))[:MAX_FEEDBACK_CHARS]
    result["feedback"] = _still_slow_feedback(stored, str(why))
    return result


# --- the writer's prompt -----------------------------------------------------------------------------------------------

def benchmark_prompt_rules(finding: Mapping[str, Any]) -> list[str]:
    """The extra RULES a ``PERF-BENCH`` finding adds to the repair prompt (ADR 0017 §3).

    The benchmark, its metric, unit and direction and the numbers come from the program's own evidence
    (``benchmark_evidence_json``), never from a model and never from repository text. The acceptance rule is the ADR's,
    so the writer knows exactly what the recheck measures.
    """
    evidence = evidence_of(finding)
    name = str(evidence.get("name") or "").strip()
    if not name:
        return []
    metric = str(evidence.get("metric") or "").strip()
    unit = str(evidence.get("unit") or "").strip()
    direction = str(evidence.get("direction") or stats.LOWER).strip()
    base_median = _number(evidence.get("base_median"))
    head_median = _number(evidence.get("head_median"))
    ratio = _number(evidence.get("ratio_median"))
    better = "lower" if direction != stats.HIGHER else "higher"
    return [
        f"- The program measures `{name}` ({metric}) in {unit} again, {better} is better: the base median is "
        f"{base_median} {unit} and the head median {head_median} {unit} (paired median ratio x{ratio}).",
        f"- The fix is accepted when the new measurement against the same base is not `unmeasured`, does not regress, "
        f"has a paired median ratio of at most {stats.FIX_RATIO:.2f}, and the head meets the budget (ADR 0017 §3).",
    ]


__all__ = [
    "BENCH_RECHECK_PASSED",
    "BENCH_RECHECK_STATUSES",
    "BENCH_RECHECK_STILL_SLOW",
    "BENCH_RECHECK_UNVERIFIED",
    "LOCK_BUSY_REASON",
    "MAX_FEEDBACK_CHARS",
    "RECHECK_COMMIT_MESSAGE",
    "RECHECK_INDEX_PREFIX",
    "RecheckError",
    "benchmark_prompt_rules",
    "benchmark_recheck",
    "benchmark_scope_files",
    "capture_worktree_commit",
]
