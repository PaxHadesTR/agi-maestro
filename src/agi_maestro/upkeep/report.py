"""The upkeep document: what the program did by itself, and what it learned (ADR 0025 §6).

One document, built on every read from the program's own records, that three surfaces answer and that therefore cannot
disagree: ``GET /api/v1/upkeep``, ``GET /ui/api/upkeep`` (the Upkeep screen) and ``agimaestro upkeep [show] --json``.

    {"enabled": true, "last_check": "...Z" | null,
     "actions": [{"action_id", "kind", "code", "subject", "project_key", "decided_by", "status", "reason", "error",
                  "before", "after", "metric", "can_undo", "created_at", "updated_at"}],
     "counts": {"last_7_days": 4, "failed_last_7_days": 0},
     "learned": [{"key", "value", "default", "reason", "decided_by", "set_at", "action_id"}],
     "review": {"at", "status", "notes", "accepted", "dropped"} | null,
     "update": {...}}

- **The actions are the journal** (``upkeep_actions``), newest first, at most ``limit`` (default fifty, at most two
  hundred). ``can_undo`` is the journal's own answer: a row that carries an undo operation and is ``DONE`` or ``KEPT``.
- **The last check is the newest moment the program looked** — the record ``check_upkeep`` writes, the newest
  ``upkeep`` job and the newest journal row — because a healthy installation queues no job at all.
- **The counts are the last seven days** of the same table, one number for everything and one for what failed: a week
  is what a person can still remember.
- **The learned settings are the file** (``learned-settings.json``), each with the code's default so the screen can say
  how far the program moved it, and the action that set it.
- **The review is the newest review row** of the advisor's upkeep turn (kind ``TUNE``, code ``review``): its moment,
  its status, its notes and what it accepted and dropped. ``null`` when the advisor has never had a turn.
- **The update block is the update state** (``update-state.json``) in the words of the contract: the mode, the
  installed version and commit, what is offered, the status, the blockers and whether an installation may start now,
  the command that does it and the last result.

Nothing here writes and nothing here raises into its caller: a database that cannot be read, a missing file and an
unreadable origin state each answer the empty value of their block, so the screen still opens.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import paths, updates
from agi_maestro.upkeep import journal, learned, review

# The journal's answer: fifty rows by default, two hundred at most (the contract's `?limit=`).
DEFAULT_LIMIT = journal.DEFAULT_LIMIT
MAX_LIMIT = 200
# The counts look back a week: what a person can still remember.
COUNT_DAYS = 7
# The command the update block names as the way to install what is offered.
UPDATE_COMMAND = "agimaestro update"


def parse_limit(value: Any, *, default: int = DEFAULT_LIMIT) -> int:
    """``?limit=`` as a row count: 1-200, and the default for anything that is not a number."""
    try:
        number = int(str(value).strip())
    except (AttributeError, TypeError, ValueError):
        return default
    return max(1, min(number, MAX_LIMIT))


def _order(rows: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """The journal's rows in the contract's fields, newest first, at most ``limit``."""
    keys = ("action_id", "kind", "code", "subject", "project_key", "decided_by", "status", "reason", "error",
            "before", "after", "metric", "can_undo", "created_at", "updated_at")
    return [{key: row.get(key) for key in keys} for row in rows[:limit]]


def _counts(db_path: Path | str, moment: datetime) -> dict[str, int]:
    """How many actions there were in the last week, and how many of them failed."""
    path = Path(db_path)
    document = {"last_7_days": 0, "failed_last_7_days": 0}
    if not path.is_file():
        return document
    since = (moment - timedelta(days=COUNT_DAYS)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return document
    try:
        row = conn.execute(
            """SELECT COUNT(*), SUM(CASE WHEN status='FAILED' THEN 1 ELSE 0 END)
                 FROM upkeep_actions WHERE created_at>=?""",
            (since,),
        ).fetchone()
        document["last_7_days"] = int(row[0] or 0)
        document["failed_last_7_days"] = int(row[1] or 0)
    except (sqlite3.Error, TypeError, ValueError):
        return document
    finally:
        conn.close()
    return document


def _recorded_check(db_path: Path | str) -> str | None:
    """The newest ``upkeep`` pass, else the newest journal row: what the database itself remembers."""
    path = Path(db_path)
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return None
    try:
        row = conn.execute("SELECT MAX(created_at) FROM engine_jobs WHERE kind='upkeep'").fetchone()
        if row and row[0]:
            return str(row[0])
        row = conn.execute("SELECT MAX(created_at) FROM upkeep_actions").fetchone()
        return str(row[0]) if row and row[0] else None
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def _stamp_moment(value: Any) -> datetime | None:
    """One stored stamp as an aware UTC moment, or ``None`` when it cannot be read."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return moment.astimezone(timezone.utc) if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def _last_check(db_path: Path | str, home: Path | str) -> str | None:
    """When the program last looked at its own state: the newest of the check's own record and the database's rows.

    A quiet installation queues no ``upkeep`` job at all — the check only queues one when something waits, and writes
    no journal row either — so the moment the check records itself (``checker.record_last_check``) is the only answer
    a healthy installation has, and it is the newer one whenever the check found nothing to queue.
    """
    from agi_maestro.upkeep import checker

    found = [value for value in (_recorded_check(db_path), checker.last_check(home)) if value]
    if not found:
        return None
    return max(found, key=lambda value: _stamp_moment(value) or datetime.min.replace(tzinfo=timezone.utc))


def _learned(home: Path) -> list[dict[str, Any]]:
    """The settings the program tuned itself, each with the code's default and the action that set it."""
    try:
        stored = learned.load(home)
    except Exception:  # noqa: BLE001 - a broken file is no values, never a failed document
        return []
    entries: list[dict[str, Any]] = []
    for key in sorted(stored):
        one = stored[key]
        try:
            default = learned.tunable(key).default
        except learned.LearnedError:
            continue
        entries.append(
            {
                "key": str(key),
                "value": one.get("value"),
                "default": int(default),
                "reason": str(one.get("reason") or ""),
                "decided_by": str(one.get("decided_by") or journal.BY_RULE),
                "set_at": one.get("set_at"),
                "action_id": one.get("action_id"),
            }
        )
    return entries


def _review(db_path: Path | str) -> dict[str, Any] | None:
    """The newest review row: the advisor's upkeep turn, its status, its notes and what it decided."""
    try:
        rows = journal.recent(Path(db_path), code=review.REVIEW, limit=1)
    except Exception:  # noqa: BLE001 - a table that cannot be read is no review
        return None
    if not rows:
        return None
    row = rows[0]
    after = row.get("after") if isinstance(row.get("after"), Mapping) else {}
    return {
        "at": row.get("updated_at") or row.get("created_at"),
        "status": str(row.get("status") or ""),
        "notes": str((after or {}).get("notes") or row.get("reason") or ""),
        "accepted": list((after or {}).get("accepted") or []),
        "dropped": list((after or {}).get("dropped") or []),
    }


def update_document(
    home: Path,
    db_path: Path | str,
    *,
    config: Mapping[str, Any] | None = None,
    blockers: Callable[..., list[str]] | None = None,
    which: Callable[[str], str | None] | None = None,
    platform: str | None = None,
) -> dict[str, Any]:
    """The ``update`` block: the mode, the installed and the offered version, the status and the blockers.

    ``status`` is the contract's five words over ``updates.check``'s own: ``CURRENT`` for ``UP_TO_DATE``,
    ``AVAILABLE``, ``BLOCKED`` when something stands between the installation and now, ``OFFLINE`` when the question
    failed on the network, ``ERROR`` for any other failed question, ``OFF`` for ``mode = off`` and ``UNKNOWN`` when the
    origin was never asked. ``can_install`` is true only when something is offered and nothing blocks it.

    Reading it never writes and never asks the origin: the state file is what the last check left, and an installation
    that never ran one is ``UNKNOWN`` with an empty ``available``.
    """
    home_path = Path(home)
    state = updates.read_state(home_path)
    source = state.get("source") if isinstance(state.get("source"), Mapping) else {}
    installed = state.get("installed") if isinstance(state.get("installed"), Mapping) else {}
    available = state.get("available") if isinstance(state.get("available"), Mapping) else None
    last_result = state.get("last_result") if isinstance(state.get("last_result"), Mapping) else None
    try:
        mode = updates.UpdateSettings.from_config(config if config is not None else paths.load_config()).mode
    except updates.UpdateConfigError:
        mode = updates.DEFAULT_MODE
    except Exception:  # noqa: BLE001 - a config file that cannot be read keeps the default mode
        mode = updates.DEFAULT_MODE
    if not source or not installed:
        # Before the first check the state file is empty, and what is installed is known without asking anybody.
        try:
            present = updates.install_source()
            source = source or {"kind": present.kind}
            installed = installed or {"commit": present.commit}
        except Exception:  # noqa: BLE001 - an unreadable origin stays unknown
            pass
    answers: list[str] = []
    offered = str(state.get("status") or "") == updates.STATUS_AVAILABLE and available is not None
    if offered:
        try:
            source_document = updates.install_source()
        except Exception:  # noqa: BLE001 - an unreadable origin is why nothing may start
            source_document = None
        if source_document is None:
            answers.append("the installation's origin could not be read, so an update cannot start.")
        else:
            try:
                answers.extend(
                    (blockers or updates.blockers)(
                        home_path, Path(db_path), source_document, state=state, which=which
                    )
                )
            except Exception as exc:  # noqa: BLE001 - a blocker list that cannot be built is one reason more
                answers.append(f"the blockers could not be read ({exc})")
    return {
        "mode": mode,
        "current": {
            "version": installed.get("version") or updates.installed_version(),
            "commit": installed.get("commit"),
            "source": str(source.get("kind") or updates.KIND_UNKNOWN),
        },
        "available": None if available is None else {
            "version": available.get("version"),
            "commit": available.get("commit"),
            "tag": available.get("tag"),
        },
        "status": _status_word(state, mode),
        "checked_at": state.get("checked_at"),
        # Why the last question has no better answer: a failed one, and an installation that is never offered anything.
        "reason": None if str(state.get("status") or "") in ("", updates.STATUS_UP_TO_DATE, updates.STATUS_AVAILABLE)
        else (str(state.get("reason") or "") or None),
        "blockers": answers,
        "can_install": bool(offered) and not answers and mode != updates.MODE_OFF,
        "command": UPDATE_COMMAND,
        "last_result": None if last_result is None else _last_result(last_result),
    }


def _status_word(state: Mapping[str, Any], mode: str) -> str:
    """One of the contract's statuses for the state file's own."""
    raw = str(state.get("status") or "")
    if not raw:
        return "UNKNOWN"
    if raw in (updates.STATUS_OFF,) or mode == updates.MODE_OFF:
        return "OFF"
    if raw in (updates.STATUS_UP_TO_DATE, updates.STATUS_PINNED, updates.STATUS_UNSUPPORTED):
        return "CURRENT"
    if raw == updates.STATUS_AVAILABLE:
        return "AVAILABLE"
    if raw == updates.STATUS_ERROR:
        return "OFFLINE" if state.get("offline") else "ERROR"
    if raw == updates.STATUS_BLOCKED:
        return "BLOCKED"
    return "UNKNOWN"


def _last_result(last_result: Mapping[str, Any]) -> dict[str, Any]:
    """The helper's last answer in the contract's words: SUCCEEDED, ROLLED_BACK or FAILED."""
    status = str(last_result.get("status") or "").upper()
    word = {
        updates.RESULT_DONE: "SUCCEEDED",
        updates.RESULT_ROLLED_BACK: "ROLLED_BACK",
    }.get(status, "FAILED")
    to_document = last_result.get("to") if isinstance(last_result.get("to"), Mapping) else {}
    from_document = last_result.get("from") if isinstance(last_result.get("from"), Mapping) else {}
    return {
        "status": word,
        "from_version": from_document.get("version"),
        "to_version": to_document.get("version"),
        "finished_at": last_result.get("at"),
        "message": str(last_result.get("reason") or ""),
    }


def document(
    db_path: Path | str,
    home: Path | str,
    *,
    limit: Any = None,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
    blockers: Callable[..., list[str]] | None = None,
) -> dict[str, Any]:
    """The whole document the two routes and ``agimaestro upkeep --json`` answer (ADR 0025 §6).

    ``limit`` bounds the actions; ``config`` is the configuration the switches and the update mode are read from (the
    file when it is not given); ``now`` is the clock the counts and the last check are measured against; ``blockers``
    is ``updates.blockers`` for a test that must not read a real installation.
    """
    home_path = Path(home)
    moment = now if isinstance(now, datetime) else datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    count = parse_limit(limit)
    from agi_maestro.upkeep import checker

    try:
        enabled = checker.upkeep_settings(config).enabled
    except Exception:  # noqa: BLE001 - a broken [upkeep] table reads as the default, which is on
        enabled = True
    actions: list[dict[str, Any]] = []
    try:
        actions = _order(journal.recent(Path(db_path), limit=count), count)
    except Exception:  # noqa: BLE001 - a journal that cannot be read is an empty list, never a failed screen
        actions = []
    return {
        "enabled": enabled,
        "last_check": _last_check(db_path, home_path),
        "actions": actions,
        "counts": _counts(db_path, moment),
        "learned": _learned(home_path),
        "review": _review(db_path),
        "update": update_document(home_path, db_path, config=config, blockers=blockers),
    }


def text_lines(document: Mapping[str, Any]) -> list[str]:
    """The document as the short plain text ``agimaestro upkeep`` prints.

    Every line names one fact and the sentence the program recorded, so a person reads what happened without a screen.
    The update block comes last, because it is the only part that asks anything of the owner.
    """
    lines: list[str] = []
    enabled = bool(document.get("enabled"))
    lines.append("The program looks after itself: " + ("on" if enabled else "off ([upkeep] enabled = false)"))
    last = document.get("last_check")
    lines.append(f"Last check: {_short_time(last) if last else 'never'}")
    counts = document.get("counts") or {}
    lines.append(
        f"Actions in the last 7 days: {int(counts.get('last_7_days') or 0)}"
        f" ({int(counts.get('failed_last_7_days') or 0)} failed)"
    )
    actions = list(document.get("actions") or [])
    if not actions:
        lines.append("Nothing has been repaired or tuned yet.")
    else:
        lines.append("What it did, newest first:")
        for one in actions:
            lines.append(
                f"  {_short_time(one.get('created_at'))}  {one.get('kind')}/{one.get('code')}  "
                f"{one.get('status')}  {_one_line(one.get('reason'))}"
            )
            if one.get("can_undo"):
                lines.append(f"      undo: agimaestro upkeep undo {one.get('action_id')}")
    waiting = [one for one in actions if str(one.get("status")) == journal.FAILED]
    if waiting:
        lines.append(f"Waiting for you: {len(waiting)} action(s) that did not work.")
    learned_entries = list(document.get("learned") or [])
    if learned_entries:
        lines.append("Settings the program tuned itself:")
        for one in learned_entries:
            lines.append(
                f"  {one.get('key')}: {one.get('value')} (default {one.get('default')}) — "
                f"{_one_line(one.get('reason'))}"
            )
    else:
        lines.append("Settings the program tuned itself: none")
    reviewed = document.get("review")
    if reviewed:
        lines.append(
            f"Last review: {_short_time(reviewed.get('at'))} {reviewed.get('status')} — "
            f"{len(list(reviewed.get('accepted') or []))} accepted, "
            f"{len(list(reviewed.get('dropped') or []))} dropped"
        )
    block = document.get("update") or {}
    current = block.get("current") or {}
    offered = block.get("available") or {}
    lines.append(
        f"Program: {current.get('version') or 'unknown'}"
        + (f" ({str(current.get('commit'))[:12]})" if current.get("commit") else "")
        + f", update mode {block.get('mode') or 'unknown'}, status {block.get('status') or 'UNKNOWN'}"
    )
    if offered:
        lines.append(
            "Available: " + str(offered.get("version") or offered.get("tag") or str(offered.get("commit") or "")[:12])
            + (f" ({_short_time(block.get('checked_at'))})" if block.get("checked_at") else "")
        )
    for blocker in list(block.get("blockers") or []):
        lines.append(f"  blocked: {_one_line(blocker)}")
    if block.get("can_install"):
        lines.append("Install it with `agimaestro update`, or from the Upkeep screen.")
    return lines


def _one_line(value: Any) -> str:
    return " ".join(str(value or "").split())


def _short_time(value: Any) -> str:
    """One stored stamp as ``YYYY-MM-DD HH:MM``: a person reads the day, not the microseconds."""
    text = str(value or "").strip()
    if not text:
        return "unknown"
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return text
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
