"""Undo one action the program took by itself (ADR 0025 §6).

The journal keeps how an action can be undone (``undo_json``: ``{"operation": <name>, ...}``) and never runs it; this
module is the one place that does. It is a small dispatch from an operation's name to the function that reverses it,
so a repair, a tuned setting and an update each register their own operation and nothing else has to know about them.

- **Undoing is the owner's word, and it is final.** The action's row becomes ``UNDONE`` and nothing else is written:
  no new row, no event, no alert. ``journal.already_done`` reads an ``UNDONE`` row as a permanent refusal for its code
  and subject, so the same repair never comes back an hour later (ADR 0025 §6).
- **The row is claimed before the operation runs.** One conditional ``UPDATE`` moves it from ``DONE`` or ``KEPT`` to
  ``UNDONE``, and only the caller that moved it runs the operation: two undos of one action, or an undo racing
  ``tuning.settle``, cannot both change the state. An operation that fails puts the row back with its former status and
  the reason, so a refused undo is never recorded as a done one.
- **An action that cannot be undone says so.** An action with no ``undo_json`` (one that only repeated something the
  owner already decided) and one an operation cannot reverse answer ``undone: False`` with the reason, and leave the
  row exactly as it is.
- **Only the operation's own fields are used.** A payload is read through the operation's function, so a row a hand
  edited cannot make the undo write somewhere the operation does not name.

The repairs of ADR 0025 §1 register ``repo_path`` here, and the tuned settings of §2 ``learned_setting``. An update of
the program has no operation: it goes back by itself when it does not work (§5), and otherwise the next one follows. A
code this module does not name is answered as not undoable, never guessed at.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro.db import connect
from agi_maestro.upkeep import journal

REPO_PATH = "repo_path"
LEARNED_SETTING = "learned_setting"
OPERATIONS: tuple[str, ...] = (REPO_PATH, LEARNED_SETTING)


class UndoError(ValueError):
    """The action cannot be undone as it stands: an unknown action, or a payload the operation refuses."""


def _text(value: Any) -> str:
    return str(value or "").strip()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def undo_repo_path(db_path: Path | str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Put a moved repository's old path back: the undo of ``repo_moved``.

    Only the path is written, and only for the project the action named; the key, the display name, the schedule and
    the runs stay exactly as they are. A project that has left the table is an error: the undo names an action the
    owner is looking at, and writing nothing while answering success would be a lie.
    """
    project_key = _text(payload.get("project_key"))
    path = _text(payload.get("path"))
    if not project_key or not path:
        raise UndoError("the action does not name a project and a path")
    with connect(Path(db_path)) as conn:
        changed = conn.execute(
            "UPDATE projects SET repo_path=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
            (path, project_key),
        ).rowcount
        conn.commit()
    if changed != 1:
        raise UndoError(f"there is no project {project_key} to move back")
    return {"project_key": project_key, "repo_path": path}


def undo_learned_setting(db_path: Path | str, payload: Mapping[str, Any], *, home: Path | None = None) -> dict[str, Any]:
    """Put back the value a tuned setting had before the program changed it: the undo of a ``TUNE`` action."""
    from agi_maestro.upkeep import tuning

    # The status is written by `undo` for every operation alike, so the action's id stays out of this call.
    answer = tuning.undo(db_path, {"undo": dict(payload)}, home=home)
    if not answer.get("undone"):
        raise UndoError(str(answer.get("reason") or "the setting could not be put back"))
    return {"key": answer["key"], "value": answer["value"]}


_DISPATCH: dict[str, Callable[..., dict[str, Any]]] = {
    REPO_PATH: undo_repo_path,
    LEARNED_SETTING: undo_learned_setting,
}


def can_undo(action: Mapping[str, Any]) -> bool:
    """Whether an action has an operation this module can run and a status that allows it."""
    operation = (action.get("undo") or {}).get("operation") if isinstance(action.get("undo"), Mapping) else None
    return bool(operation) and _text(operation) in _DISPATCH and bool(action.get("can_undo"))


def undo(
    db_path: Path | str, action_id: str, *, now: datetime | None = None, home: Path | None = None
) -> dict[str, Any]:
    """Undo one action and mark it ``UNDONE``, and answer what was reversed.

    ``home`` is the data directory the learned settings live in; without it the installation's own is used.

    An unknown action raises :class:`UndoError`: the owner asked for a row that is not there. An action with no
    operation, or one the operation refuses, answers ``undone: False`` with the reason and leaves the row as it is.

    The row is claimed first: one conditional ``UPDATE`` moves it from ``DONE`` or ``KEPT`` to ``UNDONE``, and only the
    call that moved it runs the operation. Two undos of the same action, or an undo racing ``tuning.settle``, can
    therefore never both change the state, and the one that loses says ``undone: False`` without touching anything. An
    operation that fails puts the row back to the status it had, with the reason, so a refused undo is not recorded as
    a done one.
    """
    action = journal.get(Path(db_path), str(action_id))
    if action is None:
        raise UndoError(f"there is no upkeep action {action_id}")
    document: dict[str, Any] = {
        "action_id": str(action_id),
        "code": action.get("code"),
        "subject": action.get("subject"),
        "project_key": action.get("project_key"),
        "operation": None,
        "undone": False,
        "status": action.get("status"),
        "reason": None,
        "before": action.get("before"),
        "after": action.get("after"),
    }
    payload = action.get("undo") if isinstance(action.get("undo"), Mapping) else None
    operation = _text((payload or {}).get("operation"))
    document["operation"] = operation or None
    if not payload or not operation:
        document["reason"] = "this action only repeated something you already decided, so there is nothing to undo"
        return document
    handler = _DISPATCH.get(operation)
    if handler is None:
        document["reason"] = f"the operation {operation} cannot be undone here"
        return document
    if not action.get("can_undo"):
        document["reason"] = f"the action is {action.get('status')}, so it cannot be undone any more"
        return document
    if not journal.claim_undone(Path(db_path), str(action_id), now=now):
        # Somebody else moved the row first — another undo, or a `settle` that reverted the change — and this call
        # must not run the operation on top of what they did.
        document["reason"] = "the action changed while it was being undone"
        return document
    try:
        extra = {"home": home} if operation == LEARNED_SETTING else {}
        document["undone_operation"] = handler(Path(db_path), payload, **extra)
    except (UndoError, sqlite3.Error, OSError) as exc:
        document["reason"] = str(exc) or type(exc).__name__
        journal.release_undone(
            Path(db_path), str(action_id), str(action.get("status")), error=document["reason"], now=now
        )
        return document
    document["undone"] = True
    document["status"] = journal.UNDONE
    return document
