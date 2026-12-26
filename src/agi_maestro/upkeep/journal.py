"""The journal of what the program did by itself (ADR 0025 §6).

One row of ``upkeep_actions`` (migration 56) per repair, tuned setting, program update and return of a value: when,
what, why, decided by a rule or by the advisor, the value before and after, and what came of it. The Upkeep screen,
``agimaestro upkeep`` and the advisor's upkeep review read it, and :func:`already_done` is what keeps a repair inside
its limits.

- **Every action has a subject.** ``code`` says which repair or change it was (``audit_retry``, ``time_limit``) and
  ``subject`` what it was about (a job, a project, a setting key), so a limit is counted per subject.
- **``undo_json`` says how to undo it.** ``{"operation": <name>, ...}`` for an action that can be undone, ``None`` for
  one that only repeated something. The journal stores it and never runs it: the module that made the action does.
- **An undone action stays undone.** :func:`already_done` counts an ``UNDONE`` row as a permanent refusal for its code
  and subject: the owner said no, and the same repair must not come back an hour later.
- **Text is scrubbed.** ``reason`` and ``error`` pass through ``redaction.redact_text``, as every stored text does.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from agi_maestro.db import connect
from agi_maestro.redaction import redact_text

# What kind of thing was done.
REPAIR = "REPAIR"
TUNE = "TUNE"
UPDATE = "UPDATE"
REVERT = "REVERT"
KINDS: tuple[str, ...] = (REPAIR, TUNE, UPDATE, REVERT)

# Who decided it.
BY_RULE = "rule"
BY_ADVISOR = "advisor"
BY_OWNER = "owner"
DECIDERS: tuple[str, ...] = (BY_RULE, BY_ADVISOR, BY_OWNER)

# What came of it. A repair ends DONE or FAILED. A tuned setting is DONE while it is measured, and then KEPT or
# REVERTED. UNDONE is the owner's own word.
DONE = "DONE"
FAILED = "FAILED"
KEPT = "KEPT"
REVERTED = "REVERTED"
UNDONE = "UNDONE"
STATUSES: tuple[str, ...] = (DONE, FAILED, KEPT, REVERTED, UNDONE)

MAX_REASON_CHARS = 400
MAX_ERROR_CHARS = 500
DEFAULT_LIMIT = 50


def _iso(moment: datetime | None = None) -> str:
    value = moment or datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _json(value: Any) -> str | None:
    return None if value is None else json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _text(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    text = " ".join(redact_text(str(value)).split())
    return text[:limit] or None


def _document(row: sqlite3.Row) -> dict[str, Any]:
    """One action as the readers see it: the JSON columns parsed, a broken one as ``None``."""
    document = dict(row)
    for column in ("before", "after", "undo", "metric"):
        raw = document.pop(f"{column}_json", None)
        try:
            document[column] = json.loads(raw) if raw else None
        except ValueError:
            document[column] = None
    document["can_undo"] = bool(document["undo"]) and document["status"] in (DONE, KEPT)
    return document


def record(
    db_path: Path | str,
    *,
    kind: str,
    code: str,
    subject: str,
    reason: str,
    decided_by: str = BY_RULE,
    status: str = DONE,
    project_key: str | None = None,
    before: Any = None,
    after: Any = None,
    undo: Mapping[str, Any] | None = None,
    metric: Mapping[str, Any] | None = None,
    error: str | None = None,
    now: datetime | None = None,
) -> str:
    """Store one action and return its id. A value outside the closed lists is a programming error and raises."""
    if kind not in KINDS or decided_by not in DECIDERS or status not in STATUSES:
        raise ValueError(f"Unknown upkeep action: kind={kind!r}, decided_by={decided_by!r}, status={status!r}")
    moment = now or datetime.now(timezone.utc)
    action_id = f"UPK-{moment.astimezone(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
    with closing(connect(Path(db_path))) as conn, conn:
        conn.execute(
            """INSERT INTO upkeep_actions(
                   action_id, kind, code, subject, project_key, decided_by, status, reason, error,
                   before_json, after_json, undo_json, metric_json, created_at, updated_at)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (action_id, kind, code, str(subject), project_key, decided_by, status,
             _text(reason, MAX_REASON_CHARS) or code, _text(error, MAX_ERROR_CHARS),
             _json(before), _json(after), _json(undo), _json(metric), _iso(moment), _iso(moment)),
        )
    return action_id


def set_status(
    db_path: Path | str,
    action_id: str,
    status: str,
    *,
    metric: Mapping[str, Any] | None = None,
    error: str | None = None,
    now: datetime | None = None,
) -> bool:
    """Move an action to its next status; ``False`` when there is no such action or the status refuses the move.

    ``UNDONE`` is the owner's own word, and it only takes a value that is still ``DONE`` or ``KEPT``: a row
    :func:`agi_maestro.upkeep.tuning.settle` reverted, or one whose change failed, is somebody else's and keeps its
    status. Every other status is refused by a row that is already ``UNDONE``, so an undone action is never quietly
    rewritten. The undo itself claims its row with :func:`claim_undone`, which is the same move.
    """
    if status not in STATUSES:
        raise ValueError(f"Unknown upkeep status {status!r}")
    if status == UNDONE:
        guard, allowed = "status IN (?, ?)", (DONE, KEPT)
    else:
        guard, allowed = "status<>?", (UNDONE,)
    with closing(connect(Path(db_path))) as conn, conn:
        changed = conn.execute(
            f"""UPDATE upkeep_actions
                  SET status=?, error=COALESCE(?, error), metric_json=COALESCE(?, metric_json), updated_at=?
                WHERE action_id=? AND {guard}""",
            (
                status,
                _text(error, MAX_ERROR_CHARS),
                _json(metric),
                _iso(now),
                action_id,
                *allowed,
            ),
        ).rowcount
    return changed == 1


def claim_undone(db_path: Path | str, action_id: str, *, now: datetime | None = None) -> bool:
    """Take the owner's undo of one action, and answer whether this call is the one that took it.

    One conditional ``UPDATE`` moves the row from ``DONE`` or ``KEPT`` to ``UNDONE``, so exactly one of two undos of
    the same action — or an undo racing :func:`agi_maestro.upkeep.tuning.settle` — wins, and the winner is the one that
    runs the operation. The row is claimed before the operation runs, which is what keeps a state change from being
    applied twice; :func:`release_undone` puts it back when the operation fails.
    """
    with closing(connect(Path(db_path))) as conn, conn:
        changed = conn.execute(
            """UPDATE upkeep_actions SET status=?, updated_at=?
                WHERE action_id=? AND status IN (?, ?)""",
            (UNDONE, _iso(now), action_id, DONE, KEPT),
        ).rowcount
    return changed == 1


def release_undone(
    db_path: Path | str,
    action_id: str,
    status: str,
    *,
    error: str | None = None,
    now: datetime | None = None,
) -> bool:
    """Put a claimed row back after its operation failed: the former status, with the reason it failed.

    Only a claim this process made is released — the guard is the ``UNDONE`` this very call wrote — so a row another
    writer moved on is never overwritten.
    """
    if status not in STATUSES or status == UNDONE:
        raise ValueError(f"{status!r} is not a status an undo is released to")
    with closing(connect(Path(db_path))) as conn, conn:
        changed = conn.execute(
            """UPDATE upkeep_actions SET status=?, error=COALESCE(?, error), updated_at=?
                WHERE action_id=? AND status=?""",
            (status, _text(error, MAX_ERROR_CHARS), _iso(now), action_id, UNDONE),
        ).rowcount
    return changed == 1


def get(db_path: Path | str, action_id: str) -> dict[str, Any] | None:
    """One action, or ``None``."""
    with closing(connect(Path(db_path))) as conn:
        row = conn.execute("SELECT * FROM upkeep_actions WHERE action_id=?", (str(action_id),)).fetchone()
    return None if row is None else _document(row)


def recent(
    db_path: Path | str,
    *,
    limit: int = DEFAULT_LIMIT,
    kind: str | None = None,
    code: str | None = None,
    subject: str | None = None,
    since: datetime | None = None,
) -> list[dict[str, Any]]:
    """The newest actions first, optionally of one kind, code or subject, or since a moment."""
    where: list[str] = []
    values: list[Any] = []
    for column, value in (("kind", kind), ("code", code), ("subject", subject)):
        if value is not None:
            where.append(f"{column}=?")
            values.append(str(value))
    if since is not None:
        where.append("created_at>=?")
        values.append(_iso(since))
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    with closing(connect(Path(db_path))) as conn:
        rows = conn.execute(
            f"SELECT * FROM upkeep_actions {clause} ORDER BY created_at DESC, rowid DESC LIMIT ?",
            (*values, max(1, int(limit))),
        ).fetchall()
    return [_document(row) for row in rows]


def already_done(
    db_path: Path | str,
    code: str,
    subject: str,
    *,
    times: int = 1,
    within: timedelta | None = None,
    now: datetime | None = None,
) -> bool:
    """Whether a repair has used up its limit for a subject, or the owner undid it once.

    ``times`` actions of the code and subject are allowed, all together or inside ``within``. Failed attempts count: a
    repair that cannot work must not be tried every hour. An ``UNDONE`` row refuses for good.
    """
    moment = now or datetime.now(timezone.utc)
    with closing(connect(Path(db_path))) as conn:
        rows = conn.execute(
            "SELECT status, created_at FROM upkeep_actions WHERE code=? AND subject=?", (code, str(subject))
        ).fetchall()
    if any(row["status"] == UNDONE for row in rows):
        return True
    if within is not None:
        oldest = _iso(moment - within)
        rows = [row for row in rows if str(row["created_at"]) >= oldest]
    return len(rows) >= max(1, int(times))
