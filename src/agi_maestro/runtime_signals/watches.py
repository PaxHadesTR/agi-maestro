"""The after-deploy runtime watch (ADR 0016 §3).

A finding whose fix was delivered gets one watch per signature that matches it. Each runtime pull first checks
whether the fix's commit is on the default branch (git ancestry in the project repository, or ``gh pr view`` for a
delivered pull request) and records ``merged_at`` once. A signature is **gone** when it is absent from every pull
since ``max(merged_at, last_present_at)``, with at least one pull taken ``[runtime] gone_after_days`` (default 7) or
more after it; a pull that sees it again resets the watch. Presence is recorded only by a pull strictly after the
merge, so the merge-detection pull's own 24h window (which still holds the pre-merge errors) never bricks the watch.

The watch is informational evidence only: it is shown with the finding and it never closes or reopens one. Nothing
here reads a raw log line: the caller passes the signature hashes the in-memory pipeline extracted.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agi_maestro.audit_scope import DEFAULT_BRANCH_NAMES
from agi_maestro.db import connect, record_event
from agi_maestro.redaction import sanitize_exception

WATCH_MERGED_EVENT = "RUNTIME_WATCH_MERGED"
WATCH_GONE_EVENT = "RUNTIME_WATCH_GONE"

# ``[runtime] gone_after_days`` (ADR 0016 §3): how long after the merge a pull must be taken before an absent
# signature counts as gone.
DEFAULT_GONE_AFTER_DAYS = 7
MAX_GONE_AFTER_DAYS = 365

# ``[runtime] watch_max_days`` (ADR 0016 §3): how long a delivered fix that never reached the default branch keeps
# the watch active, so a fix that never merges cannot keep an audit pulling forever.
DEFAULT_WATCH_MAX_DAYS = 60
MAX_WATCH_MAX_DAYS = 365

# The delivery modes that open a pull request (``auto_delivery``'s own names).
PULL_REQUEST_MODES: tuple[str, ...] = ("pull_request", "auto_merge")

# ``(argv, cwd) -> CompletedProcess``: the project's existing helpers, faked in tests.
Runner = Callable[[list[str], Path], "subprocess.CompletedProcess[str]"]


def _default_runner(argv: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run one read-only ``git``/``gh`` query through the delivery's own runner.

    ``auto_delivery.RUN`` is the project's existing helper: no shell, a bounded timeout, captured output and no
    stdin. It is imported here, not at module level, so the runtime signals never pull the repair loop in.
    """
    from agi_maestro.auto_delivery import RUN

    return RUN(argv, cwd)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def parse_stamp(value: Any) -> datetime | None:
    """A stored ``YYYY-MM-DD HH:MM:SS`` (or ISO-8601) stamp as an aware UTC datetime, or ``None``."""
    text = str(value or "").strip()
    if not text:
        return None
    raw = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _moment(now: Any) -> datetime:
    if isinstance(now, datetime):
        return now.astimezone(timezone.utc)
    parsed = parse_stamp(now)
    return parsed if parsed is not None else datetime.now(timezone.utc)


# --- the watches a project has --------------------------------------------------------------------------------------


def _delivered_fix(conn: Any, finding_id: str) -> dict[str, Any] | None:
    """The newest verified execution of a finding that produced a review commit, with its delivery record."""
    row = conn.execute(
        """SELECT e.exec_id, e.review_commit, e.review_branch, e.delivery_json
             FROM finding_executions fe
             JOIN execution_runs e ON e.exec_id = fe.exec_id
            WHERE fe.finding_id = ? AND fe.status = 'VERIFIED'
              AND e.review_commit IS NOT NULL AND e.review_commit <> ''
            ORDER BY e.started_at DESC, e.rowid DESC
            LIMIT 1""",
        (finding_id,),
    ).fetchone()
    if row is None:
        return None
    out = dict(row)
    try:
        delivery = json.loads(str(out.get("delivery_json") or "{}"))
    except ValueError:
        delivery = {}
    out["delivery"] = delivery if isinstance(delivery, dict) else {}
    return out


def ensure_watches(
    conn: Any,
    *,
    project_key: str,
    findings: Sequence[Mapping[str, Any]],
    signatures: Sequence[Mapping[str, Any]],
) -> int:
    """Create the watch of every delivered finding whose location a signature matches. Returns how many are new.

    ``signatures`` are the project's mapped signatures (``signature_hash``, ``signature_id``, ``mapped_location``).
    A finding without a delivered fix gets no watch: there is nothing to watch after a deploy that never happened.
    """
    from agi_maestro.runtime_signals.usage import location_matches

    created = 0
    for finding in findings:
        finding_id = str(finding.get("finding_id") or "")
        if not finding_id:
            continue
        matched = [
            signature
            for signature in signatures
            if location_matches(
                signature.get("mapped_location"),
                finding.get("file_path"),
                finding.get("line_start"),
                finding.get("line_end"),
            )
        ]
        if not matched:
            continue
        if _delivered_fix(conn, finding_id) is None:
            continue
        for signature in matched:
            cursor = conn.execute(
                """INSERT INTO runtime_watches(project_key, finding_id, signature_id, signature_hash)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(finding_id, signature_id) DO NOTHING""",
                (
                    project_key,
                    finding_id,
                    int(signature["signature_id"]),
                    str(signature["signature_hash"]),
                ),
            )
            created += int(cursor.rowcount or 0)
    return created


def watch_state_for_findings(
    conn: Any,
    project_key: str,
    finding_ids: Iterable[Any],
) -> dict[str, dict[str, Any]]:
    """``{finding_id: {"merged_at", "gone_at", "signatures"}}`` for the findings that have a watch.

    The earliest merge and the latest "gone" of the finding's watches: a finding is only reported gone when every
    signature it watches is gone.
    """
    ids = [str(fid) for fid in finding_ids if str(fid or "")]
    if not ids:
        return {}
    placeholders = ",".join("?" for _ in ids)
    try:
        rows = conn.execute(
            f"""SELECT finding_id, merged_at, gone_at FROM runtime_watches
                 WHERE project_key=? AND finding_id IN ({placeholders})""",
            (project_key, *ids),
        ).fetchall()
    except sqlite3.Error:
        # A database migrated before the watch existed has no table: no finding carries a watch.
        return {}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(str(row["finding_id"]), []).append(dict(row))
    out: dict[str, dict[str, Any]] = {}
    for finding_id, watches in grouped.items():
        merged = [str(w.get("merged_at") or "") for w in watches if w.get("merged_at")]
        gone = [str(w.get("gone_at") or "") for w in watches if w.get("gone_at")]
        out[finding_id] = {
            "merged_at": min(merged) if merged else None,
            "gone_at": max(gone) if gone and len(gone) == len(watches) else None,
            "signatures": len(watches),
        }
    return out


def has_active_watch(
    db_path: Path | str,
    project_key: str,
    *,
    watch_max_days: int = DEFAULT_WATCH_MAX_DAYS,
    now: Any = None,
) -> bool:
    """Whether the project has a watch that still needs a pull.

    A watch is active while its signature is not gone. A merged fix is watched until the signature disappears; a
    delivered fix that is not on the default branch yet is watched too, so a ``NO_CHANGES`` audit still pulls to
    detect the merge. That second kind stops being active ``watch_max_days`` after the watch was created, so a fix
    that never merges cannot keep an audit pulling forever.
    """
    moment = _moment(now)
    cutoff = _stamp(moment - timedelta(days=max(1, int(watch_max_days))))
    with connect(Path(db_path)) as conn:
        row = conn.execute(
            """SELECT 1 FROM runtime_watches
                WHERE project_key=? AND gone_at IS NULL
                  AND (merged_at IS NOT NULL OR created_at >= ?)
                LIMIT 1""",
            (project_key, cutoff),
        ).fetchone()
    return row is not None


# --- merge detection ------------------------------------------------------------------------------------------------


def _git_ancestor(runner: Runner, repo_path: Path, commit: str, ref: str) -> bool:
    """Whether ``commit`` is an ancestor of ``ref`` (``git merge-base --is-ancestor``)."""
    try:
        res = runner(["git", "merge-base", "--is-ancestor", commit, ref], repo_path)
    except (OSError, subprocess.SubprocessError):
        return False
    return int(getattr(res, "returncode", 1) or 0) == 0


def _default_branch(runner: Runner, repo_path: Path) -> str | None:
    """The repository's default branch name, read with the same runner as every other call.

    ``origin/HEAD`` when it resolves, else the first of ``main`` and ``master`` that exists locally or on the remote
    (the rule ``audit_scope.default_branch`` applies, routed through the runner so a test fakes every call). Never
    ``HEAD``: a review branch checked out as ``HEAD`` is not the default branch.
    """
    try:
        res = runner(
            ["git", "-C", str(repo_path), "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"],
            repo_path,
        )
    except (OSError, subprocess.SubprocessError):
        res = None
    if res is not None and int(getattr(res, "returncode", 1) or 0) == 0:
        name = str(getattr(res, "stdout", "") or "").strip()
        if name.startswith("origin/"):
            name = name[len("origin/"):]
        if name:
            return name
    for name in DEFAULT_BRANCH_NAMES:
        for ref in (f"refs/heads/{name}", f"refs/remotes/origin/{name}"):
            try:
                res = runner(["git", "-C", str(repo_path), "rev-parse", "--verify", "--quiet", ref], repo_path)
            except (OSError, subprocess.SubprocessError):
                continue
            if int(getattr(res, "returncode", 1) or 0) == 0 and str(getattr(res, "stdout", "") or "").strip():
                return name
    return None


def _merged_by_ancestry(runner: Runner, repo_path: Path, commit: str) -> bool:
    """Whether ``commit`` reached the default branch, by git ancestry in the project repository.

    Only the default branch counts: ``HEAD`` is whatever the checkout happens to be, so an unmerged review branch
    checked out as ``HEAD`` would otherwise make every delivered fix look merged.
    """
    branch = _default_branch(runner, repo_path)
    if not branch:
        return False
    for ref in (f"origin/{branch}", branch):
        if _git_ancestor(runner, repo_path, commit, ref):
            return True
    return False


def _merged_by_pull_request(
    runner: Runner, repo_path: Path, number: int
) -> tuple[str | None, str | None]:
    """``(mergedAt, mergeCommit)`` of a pull request, through ``gh pr view``; ``(None, None)`` when not merged."""
    try:
        res = runner(
            ["gh", "pr", "view", str(int(number)), "--json", "mergedAt,mergeCommit"],
            repo_path,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None
    if int(getattr(res, "returncode", 1) or 0) != 0:
        return None, None
    raw = str(getattr(res, "stdout", "") or "").strip()
    if not raw.startswith("{"):
        return None, None
    try:
        view = json.loads(raw)
    except ValueError:
        return None, None
    if not isinstance(view, dict):
        return None, None
    merged_at = str(view.get("mergedAt") or "").strip()
    merge_commit = view.get("mergeCommit")
    oid = ""
    if isinstance(merge_commit, dict):
        oid = str(merge_commit.get("oid") or "").strip()
    elif isinstance(merge_commit, str):
        oid = merge_commit.strip()
    # An unparseable ``mergedAt`` is not a merge: storing it would make the watch look merged while ``record_pull``
    # reads the same value as ``None`` and can never declare the signature gone.
    if not merged_at or parse_stamp(merged_at) is None:
        return None, None
    return merged_at, oid or None


def refresh_merges(
    db_path: Path | str,
    *,
    project_key: str,
    repo_path: Path | None,
    now: Any = None,
    runner: Runner | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Record ``merged_at`` once for every watch whose fix reached the default branch.

    A delivered pull request is read with ``gh pr view --json mergedAt,mergeCommit``; anything else is decided by git
    ancestry in the project repository. A repository that cannot be read leaves the watch unmerged: the next pull
    asks again, and nothing is ever guessed.
    """
    moment = _moment(now)
    run = runner or _default_runner
    merged = 0
    with connect(Path(db_path)) as conn:
        rows = conn.execute(
            """SELECT watch_id, finding_id, signature_hash FROM runtime_watches
                WHERE project_key=? AND merged_at IS NULL
                ORDER BY watch_id ASC""",
            (project_key,),
        ).fetchall()
        for row in rows:
            fix = _delivered_fix(conn, str(row["finding_id"]))
            if fix is None:
                continue
            commit = str(fix.get("review_commit") or "").strip()
            delivery = fix.get("delivery") or {}
            number = int(delivery.get("pr_number") or 0)
            mode = str(delivery.get("mode") or "")
            merged_at: str | None = None
            merged_commit: str | None = None
            if number and mode in PULL_REQUEST_MODES and repo_path is not None:
                merged_at, merged_commit = _merged_by_pull_request(run, Path(repo_path), number)
            elif commit and repo_path is not None:
                if _merged_by_ancestry(run, Path(repo_path), commit):
                    merged_at, merged_commit = _stamp(moment), commit
            if not merged_at:
                continue
            conn.execute(
                """UPDATE runtime_watches
                      SET merged_at=?, merged_commit=?, updated_at=?
                    WHERE watch_id=? AND merged_at IS NULL""",
                (merged_at, merged_commit, _stamp(moment), int(row["watch_id"])),
            )
            merged += 1
            record_event(
                conn,
                WATCH_MERGED_EVENT,
                project_key=project_key,
                details={
                    "finding_id": str(row["finding_id"]),
                    "signature_hash": str(row["signature_hash"]),
                    "merged_at": merged_at,
                },
                jsonl_path=jsonl_path,
            )
        conn.commit()
    return {"merged": merged}


# --- the pull -------------------------------------------------------------------------------------------------------


def record_pull(
    db_path: Path | str,
    *,
    project_key: str,
    seen_hashes: Iterable[str],
    pulled_at: Any = None,
    gone_after_days: int = DEFAULT_GONE_AFTER_DAYS,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Tell every watch whether its signature was seen in this pull, and declare it gone when the window passed.

    A signature seen in the pull is still present: the watch's ``gone_at`` is cleared, so a signature that comes back
    resets the watch. Presence is recorded only by a pull strictly after the merge, because the merge-detection pull's
    own 24h window still holds the pre-merge errors. A signature absent from every pull since
    ``max(merged_at, last_present_at)``, with this pull at least ``gone_after_days`` after that moment, is gone;
    ``gone_at`` is recorded once.
    """
    moment = _moment(pulled_at)
    stamp = _stamp(moment)
    window = max(1, int(gone_after_days))
    seen = {str(h) for h in seen_hashes}
    present = 0
    gone = 0
    rows: list[Any] = []
    with connect(Path(db_path)) as conn:
        rows = conn.execute(
            """SELECT watch_id, finding_id, signature_hash, merged_at, last_present_at, gone_at
                 FROM runtime_watches
                WHERE project_key=?
                ORDER BY watch_id ASC""",
            (project_key,),
        ).fetchall()
        for row in rows:
            watch_id = int(row["watch_id"])
            signature_hash = str(row["signature_hash"])
            merged = parse_stamp(row["merged_at"])
            last_present = parse_stamp(row["last_present_at"])
            if signature_hash in seen:
                present += 1
                if merged is None or moment > merged:
                    conn.execute(
                        """UPDATE runtime_watches
                              SET last_pull_at=?, last_present_at=?, gone_at=NULL, updated_at=?
                            WHERE watch_id=?""",
                        (stamp, stamp, stamp, watch_id),
                    )
                else:
                    # The merge-detection pull (or an earlier one) still sees the pre-merge errors: that is not
                    # presence after the merge, so it must not restart the ``gone_after_days`` window.
                    conn.execute(
                        "UPDATE runtime_watches SET last_pull_at=?, updated_at=? WHERE watch_id=?",
                        (stamp, stamp, watch_id),
                    )
                continue
            # Absence is measured from the later of the merge and the last pull that saw the signature: a
            # reappearance restarts the window, and the pre-merge logs of the merge pull never brick the watch.
            anchor = merged
            if last_present is not None and (anchor is None or last_present > anchor):
                anchor = last_present
            declare_gone = (
                merged is not None
                and anchor is not None
                and moment - anchor >= timedelta(days=window)
                and row["gone_at"] is None
            )
            if declare_gone:
                conn.execute(
                    """UPDATE runtime_watches
                          SET last_pull_at=?, gone_at=?, updated_at=?
                        WHERE watch_id=?""",
                    (stamp, stamp, stamp, watch_id),
                )
                gone += 1
                record_event(
                    conn,
                    WATCH_GONE_EVENT,
                    project_key=project_key,
                    details={
                        "finding_id": str(row["finding_id"]),
                        "signature_hash": signature_hash,
                        "gone_at": stamp,
                    },
                    jsonl_path=jsonl_path,
                )
            else:
                conn.execute(
                    "UPDATE runtime_watches SET last_pull_at=?, updated_at=? WHERE watch_id=?",
                    (stamp, stamp, watch_id),
                )
        conn.commit()
    return {"watches": len(rows), "present": present, "gone": gone}


def after_pull(
    db_path: Path | str,
    *,
    project_key: str,
    repo_path: Path | None,
    seen_hashes: Iterable[str],
    pulled_at: Any = None,
    gone_after_days: int = DEFAULT_GONE_AFTER_DAYS,
    runner: Runner | None = None,
    jsonl_path: Path | None = None,
    record: bool = True,
) -> dict[str, Any]:
    """The watch work of one pull: create the watches, record the merges, then record the pull.

    ``record`` is False when the pull did not read every source: a source that failed may have held the signature,
    so its absence is not evidence and the watch is left as it was. A failure here is reported, never raised: the
    signatures of the pull are already stored, and a watch that cannot be read is not evidence about a fix.
    """
    hashes = {str(h) for h in seen_hashes}
    try:
        with connect(Path(db_path)) as conn:
            signatures = [
                dict(row)
                for row in conn.execute(
                    """SELECT signature_id, signature_hash, mapped_location
                         FROM runtime_signatures
                        WHERE project_key=? AND mapped_location IS NOT NULL""",
                    (project_key,),
                )
            ]
            findings = [
                dict(row)
                for row in conn.execute(
                    """SELECT finding_id, file_path, line_start, line_end
                         FROM findings WHERE project_key=?""",
                    (project_key,),
                )
            ]
            created = ensure_watches(
                conn,
                project_key=project_key,
                findings=findings,
                signatures=signatures,
            )
            conn.commit()
        merged = refresh_merges(
            db_path,
            project_key=project_key,
            repo_path=repo_path,
            now=pulled_at,
            runner=runner,
            jsonl_path=jsonl_path,
        )
        recorded = (
            record_pull(
                db_path,
                project_key=project_key,
                seen_hashes=hashes,
                pulled_at=pulled_at,
                gone_after_days=gone_after_days,
                jsonl_path=jsonl_path,
            )
            if record
            else {"watches": 0, "present": 0, "gone": 0, "skipped": "incomplete pull"}
        )
    except Exception as exc:  # noqa: BLE001 - a watch never fails a pull or an audit
        return {"error": sanitize_exception(exc)}
    return {"created": created, **merged, **recorded}
