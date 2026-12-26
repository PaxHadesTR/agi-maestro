"""The base commit a measurement compares against (ADR 0017 §3).

| Situation | Base |
|---|---|
| A feature branch | The merge-base with the default branch |
| The default branch, or a detached HEAD | The commit of the project's last completed audit |
| A recorded base that is missing from git | No base |

With no base only budgets are checked, and the report's scope says ``regression: no base commit``. With neither a base
nor a budget the benchmark is ``unmeasured: no base commit and no budget``.

Every commit is validated as hex before it is used, and the git calls go through :func:`agi_maestro.recovery.git_output`
unless a caller injects its own seam. The existence check is ``git cat-file -t <sha>^{commit}``: it prints ``commit``
for a commit that is there and nothing for one that is not, which is the same answer ``git cat-file -e`` gives through
its exit status, and the one a stdout-only seam can read.
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any, Callable

from agi_maestro import recovery

# A commit id: the 40 hex digits of SHA-1, or the 64 of SHA-256.
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
# The default branch names a repository may use when the caller names none.
DEFAULT_BRANCH_NAMES: tuple[str, ...] = ("main", "master")
# The run statuses that mean the audit finished: the same list `audit_scope.FINISHED_RUN_STATUSES` reads.
FINISHED_RUN_STATUSES: tuple[str, ...] = ("READY_FOR_REVIEW", "PENDING_APPROVAL", "PARTIAL", "COMPLETED")

# The git seam: `git(repo, *args) -> stdout`, empty when the command failed.
Git = Callable[..., str]


def _commit(value: Any) -> str | None:
    """A commit id, lower-cased, or ``None`` when the value is not one."""
    text = str(value or "").strip().lower()
    return text if COMMIT_RE.fullmatch(text) else None


def _exists(repo: Path | str, sha: str, run: Git) -> bool:
    """Whether git still has the commit: ``cat-file -t <sha>^{commit}`` answers ``commit``."""
    return run(repo, "cat-file", "-t", f"{sha}^{{commit}}").strip() == "commit"


def _branch(repo: Path | str, run: Git) -> str | None:
    """The checked-out branch, or ``None`` for a detached HEAD."""
    name = run(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
    if not name or name == "HEAD":
        return None
    return name


def select_base(
    repo: Path | str,
    *,
    default_branch: str,
    last_audit_commit: str | None,
    git: Git | None = None,
) -> dict[str, Any]:
    """The base commit of one measurement, the head, and the reason the base is what it is.

    ``last_audit_commit`` is the commit of the project's last completed audit
    (:func:`last_completed_audit_commit`). A recorded base that git no longer has gives no base, never a stale one.
    """
    run: Git = git if git is not None else recovery.git_output
    wanted_branch = str(default_branch or "").strip()
    if not wanted_branch:
        raise ValueError("a default branch is required to select a base")
    head = _commit(run(repo, "rev-parse", "HEAD"))
    if head is None:
        return {"base": None, "head": None, "reason": "the repository has no commit"}
    branch = _branch(repo, run)
    recorded = _commit(last_audit_commit)
    if branch is not None and branch != wanted_branch:
        base = _commit(run(repo, "merge-base", "HEAD", wanted_branch))
        if base is None:
            return {
                "base": None,
                "head": head,
                "reason": f"the feature branch {branch} has no merge-base with {wanted_branch}",
            }
        reason = f"the feature branch {branch}: the merge-base with {wanted_branch}"
    elif branch == wanted_branch:
        base = recorded
        reason = (
            f"the default branch {wanted_branch}: the commit of the project's last completed audit"
            if base is not None
            else f"the default branch {wanted_branch}, and the project has no completed audit"
        )
    else:
        base = recorded
        reason = (
            "a detached HEAD: the commit of the project's last completed audit"
            if base is not None
            else "a detached HEAD, and the project has no completed audit"
        )
    if base is not None and not _exists(repo, base, run):
        return {
            "base": None,
            "head": head,
            "reason": f"the recorded base {base[:12]} is missing from git",
        }
    return {"base": base, "head": head, "reason": reason}


def last_completed_audit_commit(conn: sqlite3.Connection, project_key: str) -> str | None:
    """The commit of the project's newest finished audit, or ``None`` when it has none.

    ``audit_runs.base_commit`` is the commit the audit ran on, which is what a later measurement compares against. The
    finished statuses are the ones ``audit_scope.FINISHED_RUN_STATUSES`` names, so a run still being written is never
    the base.
    """
    placeholders = ",".join("?" for _ in FINISHED_RUN_STATUSES)
    row = conn.execute(
        f"""SELECT base_commit FROM audit_runs
             WHERE project_key=? AND status IN ({placeholders})
               AND base_commit IS NOT NULL AND base_commit <> ''
             ORDER BY started_at DESC, rowid DESC LIMIT 1""",
        (str(project_key), *FINISHED_RUN_STATUSES),
    ).fetchone()
    if row is None:
        return None
    return _commit(row["base_commit"])


__all__ = [
    "COMMIT_RE",
    "DEFAULT_BRANCH_NAMES",
    "FINISHED_RUN_STATUSES",
    "last_completed_audit_commit",
    "select_base",
]
